"""Tools the agent can call. Each takes an open psycopg connection first.

Return values are plain dicts and lists so they can be sent back to the
model as JSON.
"""

import json
import os
import re
import urllib.request

# Embeddings: any OpenAI-compatible base URL (the part before /embeddings).
# Endpoint and key default to the chat ones, so one provider needs no extra settings.
EMBED_API_ENDPOINT = (
    os.environ.get("EMBED_API_ENDPOINT")
    or os.environ.get("LLM_API_ENDPOINT", "http://localhost:11434/v1")
).rstrip("/")
EMBED_API_KEY = os.environ.get("EMBED_API_KEY") or os.environ.get("LLM_API_KEY", "")
EMBED_MODEL = os.environ.get("EMBED_MODEL", "nomic-embed-text")

CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$")


def filter_kev(conn, vendor=None, product=None, added_since=None, limit=50):
    """Structured filter over the kev table. Left as an exercise.

    Spec (tests/test_tools.py checks this):
    - vendor, product: optional, case-insensitive substring match
      ("microsoft" matches "Microsoft"). Use ILIKE.
    - added_since: optional 'YYYY-MM-DD' string; keep rows with
      date_added >= added_since.
    - Any filter left as None is not applied.
    - Newest first (date_added DESC), at most `limit` rows, limit clamped
      to 1..200.
    - Return {"count": <total matches before the limit>,
              "results": [{"cve_id", "vendor_project", "product",
                           "vulnerability_name", "date_added" (as
                           'YYYY-MM-DD' string), "ransomware_use"}, ...]}
    - Only pass values as %s parameters, never format them into the SQL
      string: the model chooses these arguments, so treat them as untrusted.
    """
    limit = max(1, min(int(limit), 200))

    # Each filter only applies when its value is not NULL; values stay as parameters.
    rows = conn.execute(
        """
        SELECT cve_id, vendor_project, product, vulnerability_name, date_added,
               ransomware_use, count(*) OVER () AS total
        FROM kev
        WHERE (%(vendor)s::text IS NULL OR vendor_project ILIKE '%%' || %(vendor)s || '%%')
          AND (%(product)s::text IS NULL OR product ILIKE '%%' || %(product)s || '%%')
          AND (%(since)s::date IS NULL OR date_added >= %(since)s::date)
        ORDER BY date_added DESC, cve_id
        LIMIT %(limit)s
        """,
        {"vendor": vendor, "product": product, "since": added_since, "limit": limit},
    ).fetchall()

    return {
        "count": rows[0][6] if rows else 0,
        "results": [
            {
                "cve_id": cve_id,
                "vendor_project": vendor_project,
                "product": product_name,
                "vulnerability_name": name,
                "date_added": date_added.isoformat(),
                "ransomware_use": ransomware_use,
            }
            for cve_id, vendor_project, product_name, name, date_added, ransomware_use, _ in rows
        ],
    }


def epss_score(conn, cve_id):
    """Exploit probability for one CVE, plus whether it is in KEV."""
    cve_id = cve_id.strip().upper()
    if not CVE_PATTERN.match(cve_id):
        return {"cve_id": cve_id, "error": "not a CVE ID, expected CVE-YYYY-NNNN"}

    row = conn.execute(
        """
        SELECT e.epss, e.percentile, e.score_date, k.cve_id IS NOT NULL
        FROM epss e
        LEFT JOIN kev k USING (cve_id)
        WHERE e.cve_id = %s
        """,
        (cve_id,),
    ).fetchone()
    if row is None:
        return {"cve_id": cve_id, "found": False}

    epss, percentile, score_date, in_kev = row
    return {
        "cve_id": cve_id,
        "found": True,
        "epss": epss,
        "percentile": percentile,
        "score_date": score_date.isoformat(),
        "in_kev": in_kev,
    }


def search_docs(conn, query, source=None, limit=5):
    """Semantic search over KEV descriptions and ATT&CK techniques.

    source: None for both, or 'kev' / 'attack' to search one.
    """
    if source not in (None, "kev", "attack"):
        return {"error": "source must be 'kev', 'attack', or omitted"}
    limit = max(1, min(int(limit), 20))

    # nomic models pair "search_query: " queries with "search_document: " documents
    # (see scripts/embed.py). Other models take the text as is.
    prefix = "search_query: " if "nomic" in EMBED_MODEL else ""
    body = json.dumps({"model": EMBED_MODEL, "input": [prefix + query]})
    headers = {"Content-Type": "application/json"}
    if EMBED_API_KEY:
        headers["Authorization"] = f"Bearer {EMBED_API_KEY}"
    req = urllib.request.Request(f"{EMBED_API_ENDPOINT}/embeddings", data=body.encode(), headers=headers)
    with urllib.request.urlopen(req, timeout=30) as resp:
        vector = json.load(resp)["data"][0]["embedding"]

    rows = conn.execute(
        """
        SELECT source, source_id, content, embedding <=> %s::vector AS distance
        FROM documents
        WHERE %s::text IS NULL OR source = %s
        ORDER BY distance
        LIMIT %s
        """,
        (str(vector), source, source, limit),
    ).fetchall()

    results = []
    for src, source_id, content, distance in rows:
        title, _, description = content.partition("\n\n")
        results.append(
            {
                "source": src,
                "id": source_id,
                "title": title,
                "snippet": description[:300],
                "distance": round(distance, 4),
            }
        )
    return {"results": results}
