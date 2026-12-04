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


CWE_PATTERN = re.compile(r"^(?:CWE-)?(\d+)$", re.IGNORECASE)


def filter_kev(
    conn,
    vendor=None,
    product=None,
    added_since=None,
    ransomware_only=False,
    due_before=None,
    cwe=None,
    limit=50,
):
    """Structured filter over the kev table.

    - vendor, product: case-insensitive substring match ("microsoft" matches "Microsoft").
    - added_since: 'YYYY-MM-DD'; keep rows with date_added >= added_since.
    - ransomware_only: keep rows CISA marks as used in ransomware campaigns.
    - due_before: 'YYYY-MM-DD'; keep rows with a CISA due date before it.
      due_before=today means "overdue".
    - cwe: one weakness, 'CWE-78' or just '78'; keep rows that list it.
    - Any filter left as None/False is not applied.
    - Newest first, at most `limit` rows (clamped to 1..200). "count" is the
      total before the limit.

    The model chooses these arguments, so they are untrusted: values only
    ever go in as %s parameters, never into the SQL string.
    """
    limit = max(1, min(int(limit), 200))
    # Small models often send "" for arguments they mean to leave out.
    added_since, due_before, cwe = added_since or None, due_before or None, cwe or None

    if cwe is not None:
        match = CWE_PATTERN.match(str(cwe).strip())
        if not match:
            return {"error": "cwe must look like CWE-78 or 78"}
        cwe = f"CWE-{match.group(1)}"

    # Each filter only applies when its value is not NULL; values stay as parameters.
    rows = conn.execute(
        """
        SELECT cve_id, vendor_project, product, vulnerability_name, date_added,
               due_date, ransomware_use, cwes, count(*) OVER () AS total
        FROM kev
        WHERE (%(vendor)s::text IS NULL OR vendor_project ILIKE '%%' || %(vendor)s || '%%')
          AND (%(product)s::text IS NULL OR product ILIKE '%%' || %(product)s || '%%')
          AND (%(since)s::date IS NULL OR date_added >= %(since)s::date)
          AND (NOT %(ransomware_only)s OR ransomware_use = 'Known')
          AND (%(due_before)s::date IS NULL OR due_date < %(due_before)s::date)
          AND (%(cwe)s::text IS NULL OR %(cwe)s = ANY(cwes))
        ORDER BY date_added DESC, cve_id
        LIMIT %(limit)s
        """,
        {
            "vendor": vendor,
            "product": product,
            "since": added_since,
            "ransomware_only": bool(ransomware_only),
            "due_before": due_before,
            "cwe": cwe,
            "limit": limit,
        },
    ).fetchall()

    return {
        "count": rows[0][-1] if rows else 0,
        "results": [
            {
                "cve_id": cve_id,
                "vendor_project": vendor_project,
                "product": product_name,
                "vulnerability_name": name,
                "date_added": date_added.isoformat(),
                "due_date": due_date.isoformat() if due_date else None,
                "ransomware_use": ransomware_use,
                "cwes": cwes,
            }
            for cve_id, vendor_project, product_name, name, date_added, due_date, ransomware_use, cwes, _ in rows
        ],
    }


# Lexicographic, so the order is exact and easy to check:
# ransomware use first, then EPSS high to low, then earliest due date.
# "Overdue" is not a sort key: nearly every KEV entry is past its CISA due date.
PRIORITY_RULE = "ransomware use first, then EPSS (high to low), then earliest due date"


def prioritize(conn, vendor=None, product=None, added_since=None, ransomware_only=False, limit=10):
    """KEV entries ranked by what to patch first, with the facts behind each rank.

    Filters work like filter_kev. limit is clamped to 1..50.
    CVEs with no EPSS score rank after every scored one in their group.
    """
    limit = max(1, min(int(limit), 50))
    added_since = added_since or None  # "" from the model means no filter

    rows = conn.execute(
        """
        SELECT k.cve_id, k.vendor_project, k.product, k.vulnerability_name,
               coalesce(k.ransomware_use = 'Known', false) AS ransomware,  -- never NULL: DESC sorts NULLs first
               e.epss, e.percentile, k.due_date,
               k.due_date < current_date AS overdue,
               count(*) OVER () AS total
        FROM kev k
        LEFT JOIN epss e USING (cve_id)
        WHERE (%(vendor)s::text IS NULL OR k.vendor_project ILIKE '%%' || %(vendor)s || '%%')
          AND (%(product)s::text IS NULL OR k.product ILIKE '%%' || %(product)s || '%%')
          AND (%(since)s::date IS NULL OR k.date_added >= %(since)s::date)
          AND (NOT %(ransomware_only)s OR k.ransomware_use = 'Known')
        ORDER BY ransomware DESC, e.epss DESC NULLS LAST, k.due_date ASC NULLS LAST, k.cve_id
        LIMIT %(limit)s
        """,
        {
            "vendor": vendor,
            "product": product,
            "since": added_since,
            "ransomware_only": bool(ransomware_only),
            "limit": limit,
        },
    ).fetchall()

    return {
        "count": rows[0][-1] if rows else 0,
        "ranked_by": PRIORITY_RULE,
        "results": [
            {
                "rank": i,
                "cve_id": cve_id,
                "vendor_project": vendor_project,
                "product": product_name,
                "vulnerability_name": name,
                "ransomware": ransomware,
                "epss": epss,
                "percentile": percentile,
                "due_date": due_date.isoformat() if due_date else None,
                "overdue": overdue,
            }
            for i, (cve_id, vendor_project, product_name, name, ransomware, epss, percentile, due_date, overdue, _)
            in enumerate(rows, start=1)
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
