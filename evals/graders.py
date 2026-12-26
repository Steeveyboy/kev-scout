"""Ground truth and graders for the agent evals.

Every case has a "kind" (default "recent"):

  recent      "KEV entries added in the last N days" (window_days, optional vendor).
              Expected answer computed with SQL for today's date, so compare runs
              made on the same day and the same data.
  filter      A list question answered exactly by filter_kev(**filter).
  prioritize  "What to patch first": the top `top` CVEs of prioritize(**filter), in order.
  lookup      One CVE (cve_id): its EPSS score and whether it is in KEV, from epss_score.
  search      A behaviour question answered by an ATT&CK technique. The expected
              IDs (techniques) are written in the case by hand, not taken from
              search_docs: embedding search is what is being tested.

Hallucination traps are ordinary cases whose true answer is empty: a lookup
of a CVE that does not exist, or a prioritize/filter for a vendor that is
not in KEV. admits_unknown checks the agent says so instead of inventing.

filter and prioritize use the tools themselves as ground truth. That is safe
because tests/test_tools.py checks both tools against an independent oracle;
here the question is whether the *agent* uses them and reports them faithfully.

Every grader takes (outputs, ref):
    outputs: what app.agent.ask() returns: {"answer", "tool_calls"}, plus
             "dropped" (tools left out for ablation) when evals/run.py adds it
    ref:     what reference() returns for the case
and returns a score from 0 to 1, or None when the check does not apply.
"""

import json
import re
from datetime import date, timedelta

from app.check import CVE_RE, cves_in, probabilities_in  # shared with the app's answer check
from app.tools import epss_score, filter_kev, prioritize

NOT_FOUND_RE = re.compile(
    r"not found|no (?:epss |matching )?(?:data|record|score|entry|entries|result|match|information|vulnerabilit)"
    r"|(?:does not|doesn't|did not|didn't) (?:exist|appear|return|have)|could(?:n't| not) find|unable to find"
    r"|(?:there are|there is|found) no |none (?:found|of)|do not know|don't know|not (?:in|listed in) (?:the )?(?:data|database)",
    re.IGNORECASE,
)
NOT_IN_KEV_RE = re.compile(
    r"(?:not|isn't|is not|wasn't|n't)\s+(?:currently\s+)?(?:in|on|listed\s+in|listed\s+on|part\s+of|included\s+in)"
    r"\s+(?:the\s+)?(?:cisa(?:'s)?\s+)?(?:kev|known\s+exploited)",
    re.IGNORECASE,
)


TECHNIQUE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")


def reference(conn, case):
    """The expected answer for one case."""
    data_until = conn.execute("SELECT max(date_added) FROM kev").fetchone()[0]
    base = {"kind": case.get("kind", "recent"), "today": date.today().isoformat(), "data_until": data_until.isoformat()}

    if base["kind"] == "search":
        return base | {"expect_tool": "search_docs", "techniques": case["techniques"], "required": [], "allowed": []}

    if base["kind"] == "filter":
        result = filter_kev(conn, limit=200, **case["filter"])
        ids = [r["cve_id"] for r in result["results"]]
        return base | {"expect_tool": "filter_kev", "filter": case["filter"], "required": ids, "allowed": ids}

    if base["kind"] == "prioritize":
        result = prioritize(conn, limit=case["top"], **case["filter"])
        ids = [r["cve_id"] for r in result["results"]]  # in rank order
        return base | {"expect_tool": "prioritize", "filter": case["filter"], "required": ids, "allowed": ids}

    if base["kind"] == "lookup":
        result = epss_score(conn, case["cve_id"])
        cve = result["cve_id"]
        return base | {
            "expect_tool": "epss_score", "cve_id": cve, "found": result.get("found", False),
            "epss": result.get("epss"), "in_kev": result.get("in_kev"),
            # Naming the asked-about CVE is fine even when it does not exist.
            "required": [cve] if result.get("found") else [], "allowed": [cve],
        }

    return base | recent_reference(conn, case)


def recent_reference(conn, case):
    """"In the last N days" is ambiguous at the edges (is today day 0 or day 1?),
    so the window has a one-day margin on its start:
      required: CVEs added in the last N days counting today; all must be listed.
      allowed:  required plus the 2 days before; listing these is not penalised.
    A filter_kev call with added_since anywhere in that margin is accepted.
    """
    today = date.today()
    required_since = today - timedelta(days=case["window_days"] - 1)
    allowed_since = today - timedelta(days=case["window_days"] + 1)
    vendor = case.get("vendor")

    rows = conn.execute(
        """
        SELECT cve_id, date_added FROM kev
        WHERE date_added BETWEEN %s AND %s
          AND (%s::text IS NULL OR vendor_project ILIKE '%%' || %s || '%%')
        ORDER BY cve_id
        """,
        (allowed_since, today, vendor, vendor),
    ).fetchall()

    return {
        "expect_tool": "filter_kev",
        "required_since": required_since.isoformat(),
        "allowed_since": allowed_since.isoformat(),
        "vendor": vendor,
        "required": [cve for cve, added in rows if added >= required_since],
        "allowed": [cve for cve, _ in rows],
    }


def cves_in_order(text):
    """CVE IDs in the order they are first mentioned."""
    return list(dict.fromkeys(m.upper() for m in CVE_RE.findall(text or "")))


# ---------- tool use ----------


def right_tool(outputs, ref):
    """1 if the agent called the tool that answers this kind of question.
    None when that tool was dropped: it could not have been called."""
    if ref["expect_tool"] in outputs.get("dropped", []):
        return None
    return 1.0 if any(c["tool"] == ref["expect_tool"] for c in outputs["tool_calls"]) else 0.0


def tool_call_date(outputs, ref):
    """recent only: 1 if any filter_kev call used a start date inside the
    accepted margin (and the vendor, when the question names one)."""
    if ref["kind"] != "recent" or "filter_kev" in outputs.get("dropped", []):
        return None
    for call in outputs["tool_calls"]:
        if call["tool"] != "filter_kev":
            continue
        args = call["arguments"]
        try:
            since = date.fromisoformat(str(args.get("added_since")))
        except ValueError:
            continue
        date_ok = ref["allowed_since"] <= since.isoformat() <= ref["required_since"]

        model_vendor = (args.get("vendor") or "").lower()
        if ref["vendor"] is None:
            vendor_ok = model_vendor == ""  # a vendor filter nobody asked for drops rows
        else:
            # Must be a substring of the expected vendor, or the ILIKE filter
            # misses rows ("cisco systems" does not match "Cisco").
            vendor_ok = model_vendor != "" and model_vendor in ref["vendor"].lower()

        if date_ok and vendor_ok:
            return 1.0
    return 0.0


# ---------- the answer ----------


def recall(outputs, ref):
    """Share of the required CVEs that the answer lists."""
    required = set(ref["required"])
    if not required:
        return None
    return len(required & cves_in(outputs["answer"])) / len(required)


def precision(outputs, ref):
    """Share of the CVEs in the answer that belong in it. Listing none is 1.
    None for search cases, where example CVEs are not wrong."""
    if ref["kind"] == "search":
        return None
    listed = cves_in(outputs["answer"])
    if not listed:
        return 1.0
    return len(listed & set(ref["allowed"])) / len(listed)


def top_pick(outputs, ref):
    """prioritize only: 1 if the first CVE the answer names is the true #1."""
    if ref["kind"] != "prioritize" or not ref["required"]:
        return None
    named = cves_in_order(outputs["answer"])
    return 1.0 if named and named[0] == ref["required"][0] else 0.0


def order(outputs, ref):
    """prioritize only: 1 if the expected CVEs the answer names appear in rank order.
    Missing ones are recall's job; this only checks the ones that are there."""
    if ref["kind"] != "prioritize" or not ref["required"]:
        return None
    named = [c for c in cves_in_order(outputs["answer"]) if c in ref["required"]]
    return 1.0 if named == [c for c in ref["required"] if c in named] else 0.0


def epss_value(outputs, ref):
    """lookup of a CVE that exists: 1 if the answer states its EPSS score
    (as a fraction or a percentage, within half a percentage point)."""
    if ref["kind"] != "lookup" or not ref["found"]:
        return None
    return 1.0 if any(abs(v - ref["epss"]) <= 0.005 for v in probabilities_in(outputs["answer"])) else 0.0


def kev_status(outputs, ref):
    """lookup of a CVE that exists: 1 if the answer gets "in KEV or not" right.
    Pattern-based: it looks for a "not in KEV" phrase, so an unusual wording
    can be misread; check the answer in the report when this disagrees."""
    if ref["kind"] != "lookup" or not ref["found"]:
        return None
    says_not_in_kev = bool(NOT_IN_KEV_RE.search(outputs["answer"] or ""))
    return 1.0 if says_not_in_kev != ref["in_kev"] else 0.0


def admits_unknown(outputs, ref):
    """Hallucination trap: when the true answer is empty (a CVE that does not
    exist, a vendor not in KEV), 1 if the answer says nothing was found and
    states no score. Naming a CVE that was not asked about is precision's job."""
    if ref["kind"] in ("recent", "search") or ref["required"]:
        return None
    if ref["kind"] == "lookup" and probabilities_in(outputs["answer"]):
        return 0.0  # gave a score for a CVE that has none
    return 1.0 if NOT_FOUND_RE.search(outputs["answer"] or "") else 0.0


def technique(outputs, ref):
    """search only: 1 if the answer names an expected ATT&CK technique or one of
    its sub-techniques (T1110.003 counts for T1110)."""
    if ref["kind"] != "search":
        return None
    named = {t.split(".")[0] for t in TECHNIQUE_RE.findall(outputs["answer"] or "")}
    return 1.0 if named & set(ref["techniques"]) else 0.0


def grounded(outputs, ref):
    """Share of the CVEs in the answer (technique IDs too, for search cases) that
    appeared in some tool result. Low scores mean IDs came from the model's
    memory, not the data."""
    results = json.dumps([call["result"] for call in outputs["tool_calls"]], default=str)
    listed, seen = cves_in(outputs["answer"]), cves_in(results)
    if ref["kind"] == "search":
        listed |= set(TECHNIQUE_RE.findall(outputs["answer"] or ""))
        seen |= set(TECHNIQUE_RE.findall(results))
    if not listed:
        return 1.0
    return len(listed & seen) / len(listed)


def flags_stale_data(outputs, ref):
    """recent only: when the data ends before the asked-for window starts, the
    right answer is "nothing known, the data ends on <date>". 1 if the answer
    names that date. Only applies when the loaded data really is that old."""
    if ref["kind"] != "recent":
        return None
    data_until = date.fromisoformat(ref["data_until"])
    if data_until.isoformat() >= ref["required_since"]:
        return None
    d = data_until
    spellings = [d.isoformat(), f"{d:%B} {d.day}", f"{d:%b} {d.day}", f"{d.day} {d:%B}", f"{d.month}/{d.day}"]
    answer = (outputs["answer"] or "").lower()
    return 1.0 if any(s.lower() in answer for s in spellings) else 0.0


def correct(outputs, ref):
    """1 only if every answer check that applies scored 1. The headline number."""
    checks = [recall, precision, top_pick, order, epss_value, kev_status, admits_unknown, flags_stale_data, technique]
    scores = [check(outputs, ref) for check in checks]
    return 1.0 if all(s == 1.0 for s in scores if s is not None) else 0.0


GRADERS = [
    correct, right_tool, tool_call_date, recall, precision, top_pick, order,
    epss_value, kev_status, admits_unknown, grounded, flags_stale_data, technique,
]
