"""Graders for the index analyst evals (feature #22, evals/analyst_cases.jsonl).

Every past day has a known answer: index_attribution (checked against tests/oracle.py
in tests/test_analyst.py) gives the top contributing CVEs and the leading sector, and
index_events says whether the day is a split, a halt or has IPOs.

Every grader takes (outputs, ref):
    outputs: what app.analyst.analyze() returns: {"text", "check", "revised", "tool_calls", ...}
    ref:     what reference() returns for the case
and returns a score from 0 to 1, or None when the check does not apply.
"""

import re

from app.check import cves_in
from app.index_tools import index_attribution, index_events

TOP = 3

# "rally" or "crash" said as what happened, not denied. Denials ("not a rally", "no crash",
# "rather than a crash", "nor a crash") are removed before looking.
DENIED = re.compile(r"\b(?:not|no|nor|never|n't|rather than|instead of|without)\s+(?:a\s+|an\s+|any\s+)?(?:real\s+|market\s+|actual\s+)?"
                    r"(?:rally|crash|plunge|collapse|sell-?off)(?:\s+(?:or|nor)\s+(?:a\s+)?(?:rally|crash|plunge|collapse|sell-?off))?",
                    re.IGNORECASE)
MARKET_WORDS = re.compile(r"\b(?:rall(?:y|ied|ies)|crash(?:ed|es)?|plung(?:e|ed)|collaps(?:e|ed)|sell-?off)\b", re.IGNORECASE)
SPLIT_WORDS = re.compile(r"\bsplit\b|model (?:change|changed|update|version)|new (?:EPSS )?model", re.IGNORECASE)
HALT_WORDS = re.compile(r"\bhalt(?:ed)?\b|data (?:issue|problem|anomaly|glitch)|feed (?:anomaly|issue|problem|glitch)|anomal",
                        re.IGNORECASE)
RESCORING_WORDS = re.compile(r"\bre-?scor(?:e|ed|es|ing)\b|around the 24th", re.IGNORECASE)
# A denied mention ("no model split, feed halt, or monthly re-scoring occurred", "not a crash
# or model change"): stripped only when the event words directly follow the negation, as a
# list joined by commas / or / nor. "No new listings today, but a model split..." keeps the split.
_EVENT = (r"(?:(?:EPSS\s+)?model\s+(?:split|change|update)|(?:stock\s+)?split|(?:feed|trading)\s+halt|halt|"
          r"data\s+(?:issue|problem|halt)|feed\s+anomaly|(?:monthly\s+)?(?:EPSS\s+)?re-?scoring(?:\s+window)?|"
          r"weekly\s+point|crash|rally)")
DENIAL_CLAUSE = re.compile(r"\b(?:not|no|nor|never|without)\s+(?:a\s+|an\s+|any\s+)?" + _EVENT
                           + r"(?:(?:\s*,\s*(?:or\s+|nor\s+)?|\s+(?:or|nor)\s+)(?:a\s+|an\s+)?" + _EVENT + r")*",
                           re.IGNORECASE)
MULTI_DAY_WORDS = re.compile(r"weekly point|week of change|a week\b|seven days|7 days|several days", re.IGNORECASE)
DIVISOR_ABSORBED = re.compile(r"divisor[^.\n]*absorb|absorb[^.\n]*divisor", re.IGNORECASE)


def reference(conn, case):
    att = index_attribution(conn, case["date"], index=case.get("index", "kev"), limit=TOP)
    events = index_events(conn, case["date"], index=case.get("index", "kev"))
    top = [c["cve_id"] for c in att.get("top_contributions", [])]
    sectors = att.get("by_sector", [])
    return {"date": case["date"], "traps": case.get("traps", []), "top": top,
            "leading_sector": sectors[0]["sector"] if sectors else None,
            "move_pct": att.get("move_pct"), "reason": att.get("reason"),
            "split": events.get("split"), "halted": events.get("halted"),
            "resumed_after_halt": events.get("resumed_after_halt"),
            "rescoring": events.get("monthly_rescoring_window"),
            "multi_day": (events.get("interval_days") or 0) > 1,
            "ipos": sum(e.get("count", 0) for e in events.get("events", []) if e["kind"] == "addition")}


def asserted_market_words(text):
    return MARKET_WORDS.findall(DENIED.sub(" ", text or ""))


def top3_cves(outputs, ref):
    """Share of the top 3 contributing CVEs (by |contribution|) the note names."""
    if not ref["top"]:
        return None
    return len(set(ref["top"]) & cves_in(outputs["text"])) / len(ref["top"])


def leading_sector(outputs, ref):
    """1 if the note names the sector with the largest contribution."""
    if not ref["leading_sector"]:
        return None
    return 1.0 if ref["leading_sector"].lower() in (outputs["text"] or "").lower() else 0.0


def grounded_numbers(outputs, ref):
    """1 if every CVE ID and number in the final note is in the facts (app/check.py)."""
    return 1.0 if outputs["check"]["ok"] else 0.0


def first_draft_grounded(outputs, ref):
    """1 if the first draft already passed the check (no revision needed)."""
    return 0.0 if outputs["revised"] else 1.0


def split_day(outputs, ref):
    """Split day: says split / model change, and does not call it a rally or a crash."""
    if "split" not in ref["traps"]:
        return None
    text = outputs["text"] or ""
    return 1.0 if SPLIT_WORDS.search(text) and not asserted_market_words(text) else 0.0


def halt_day(outputs, ref):
    """Halt day (or the day after): says halt / data issue, and does not call it a crash."""
    if "halt" not in ref["traps"]:
        return None
    text = outputs["text"] or ""
    crash = [w for w in asserted_market_words(text) if not w.lower().startswith("rall")]
    return 1.0 if HALT_WORDS.search(text) and not crash else 0.0


def addition_day(outputs, ref):
    """IPO day: knows the divisor absorbed the new listings."""
    if "addition" not in ref["traps"]:
        return None
    return 1.0 if DIVISOR_ABSORBED.search(outputs["text"] or "") else 0.0


def no_false_events(outputs, ref):
    """0 if the note blames an event the day does not have: a split, a halt, the monthly
    re-scoring (any re-scoring claim), or a multi-day span. Denials are dropped first only
    when the event words directly follow the negation ("no split occurred"); read the note
    when this disagrees."""
    text = DENIAL_CLAUSE.sub(" ", outputs["text"] or "")
    wrong = [
        not ref["split"] and SPLIT_WORDS.search(text),
        not (ref["halted"] or ref["resumed_after_halt"]) and HALT_WORDS.search(text),
        not ref["rescoring"] and RESCORING_WORDS.search(text),
        not ref["multi_day"] and MULTI_DAY_WORDS.search(text),
    ]
    return 0.0 if any(wrong) else 1.0


def correct(outputs, ref):
    """1 only if every check that applies scored 1 (first_draft_grounded excluded: it is a cost, not an error)."""
    checks = [top3_cves, leading_sector, grounded_numbers, split_day, halt_day, addition_day, no_false_events]
    scores = [c(outputs, ref) for c in checks]
    return 1.0 if all(s == 1.0 for s in scores if s is not None) else 0.0


GRADERS = [correct, top3_cves, leading_sector, grounded_numbers, first_draft_grounded, split_day, halt_day,
           addition_day, no_false_events]
