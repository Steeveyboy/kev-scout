"""Ground truth and graders for the "KEV entries added in the last N days" cases.

The right answer is computed with SQL for today's date (the same date.today()
the agent's system prompt uses), so nothing is hand-written and the cases
stay correct when the data is refreshed. Expected answers change from day to
day, so compare runs made on the same day and the same data.

Every grader takes (outputs, ref):
    outputs: what app.agent.ask() returns: {"answer", "tool_calls"}
    ref:     what reference() returns for the case
and returns a score from 0 to 1, or None when the check does not apply.
"""

import json
import re
from datetime import date, timedelta

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


def reference(conn, case):
    """The expected answer for one case, from the kev table.

    "In the last N days" is ambiguous at the edges (is today day 0 or day 1?),
    so the window has a one-day margin on its start:
      required: CVEs added in the last N days counting today; all must be listed.
      allowed:  required plus the 2 days before; listing these is not penalised.
    A filter_kev call with added_since anywhere in that margin is accepted.
    """
    data_until = conn.execute("SELECT max(date_added) FROM kev").fetchone()[0]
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
        "today": today.isoformat(),
        "data_until": data_until.isoformat(),
        "required_since": required_since.isoformat(),
        "allowed_since": allowed_since.isoformat(),
        "vendor": vendor,
        "required": [cve for cve, added in rows if added >= required_since],
        "allowed": [cve for cve, _ in rows],
    }


def cves_in(text):
    return {m.upper() for m in CVE_RE.findall(text or "")}


def tool_call_date(outputs, ref):
    """1 if any filter_kev call used a start date inside the accepted margin
    (and the vendor, when the question names one)."""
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


def recall(outputs, ref):
    """Share of the required CVEs that the answer lists."""
    required = set(ref["required"])
    if not required:
        return None
    return len(required & cves_in(outputs["answer"])) / len(required)


def precision(outputs, ref):
    """Share of the CVEs in the answer that belong in it. Listing none is 1."""
    listed = cves_in(outputs["answer"])
    if not listed:
        return 1.0
    return len(listed & set(ref["allowed"])) / len(listed)


def grounded(outputs, ref):
    """Share of the CVEs in the answer that appeared in some tool result.
    Low scores mean IDs came from the model's memory, not the data."""
    listed = cves_in(outputs["answer"])
    if not listed:
        return 1.0
    seen = cves_in(json.dumps([call["result"] for call in outputs["tool_calls"]], default=str))
    return len(listed & seen) / len(listed)


def flags_stale_data(outputs, ref):
    """When the data ends before the asked-for window starts, the right answer
    is "nothing known, the data ends on <date>". 1 if the answer names that date.
    Only applies when the loaded data really is that old."""
    data_until = date.fromisoformat(ref["data_until"])
    if data_until.isoformat() >= ref["required_since"]:
        return None
    d = data_until
    spellings = [d.isoformat(), f"{d:%B} {d.day}", f"{d:%b} {d.day}", f"{d.day} {d:%B}", f"{d.month}/{d.day}"]
    answer = (outputs["answer"] or "").lower()
    return 1.0 if any(s.lower() in answer for s in spellings) else 0.0


def correct(outputs, ref):
    """1 only if every answer check that applies scored 1. The headline number."""
    scores = [recall(outputs, ref), precision(outputs, ref), flags_stale_data(outputs, ref)]
    return 1.0 if all(s == 1.0 for s in scores if s is not None) else 0.0


GRADERS = [correct, tool_call_date, recall, precision, grounded, flags_stale_data]
