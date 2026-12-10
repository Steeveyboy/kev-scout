"""Checking generated text against the facts it was written from (a slice of feature #21).

No model is involved: CVE IDs and numbers are pulled out of the text with regular
expressions and looked up in the facts. Asking a model to judge another model's
answer shares its blind spots; a lookup does not.

cves_in and probabilities_in are also what the eval graders (evals/graders.py)
use, so they live here: the app must not import from evals.
"""

import json
import math
import re

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
# A probability as the model might write it: 0.944, .94, 94.4%, 100 %.
# A bare integer is not one ("1." in a numbered list must not count as 1.0).
# The percentage branch goes first, or "99.9%" is read as the decimal 99.9.
PROBABILITY_RE = re.compile(r"(\d+(?:\.\d+)?\s*%|\d*\.\d+)")


def cves_in(text):
    return {m.upper() for m in CVE_RE.findall(text or "")}


def probabilities_in(text):
    """Every probability-looking number in the text, as a fraction 0..1."""
    values = []
    for m in PROBABILITY_RE.findall(text or ""):
        number = float(m.rstrip("% ").strip())
        values.append(number / 100 if m.strip().endswith("%") else number)
    return [v for v in values if 0 <= v <= 1]


# --- Grounding check: every CVE and number in a report must come from the facts ---------

MONTHS = (r"(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|June?|July?|Aug(?:ust)?|"
          r"Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)")
# Things that contain digits but are not claims to check: they are blanked out first.
NOT_NUMBERS = [
    CVE_RE,
    re.compile(r"\b\d{4}-\d{2}-\d{2}\b"),                                  # 2026-06-15
    re.compile(rf"\b{MONTHS}\.?\s+\d{{1,2}}\s*(?:-|–|to)\s*\d{{1,2}}\b", re.IGNORECASE),  # Nov 25-30
    re.compile(rf"\b{MONTHS}\.?\s+\d{{1,2}}(?:st|nd|rd|th)?(?:,?\s+\d{{4}})?\b", re.IGNORECASE),  # June 15, 2026
    re.compile(rf"\b\d{{1,2}}(?:st|nd|rd|th)?\s+(?:of\s+)?{MONTHS}\b(?:,?\s+\d{{4}})?", re.IGNORECASE),  # 15 June
    re.compile(r"\b\d{1,2}(?:st|nd|rd|th)\b", re.IGNORECASE),              # the 24th
    re.compile(r"\bv\d[\w.]*", re.IGNORECASE),                             # v2026.06.15 (model versions)
    re.compile(r"\b(?:CWE|T)-?\d+(?:\.\d+)?\b"),                           # CWE-78, T1190
    re.compile(r"\b(?:19|20)\d{2}\b"),                                     # a bare year
    re.compile(r"#\d+"),                                                   # feature #22
    re.compile(r"^\s*\d+[.)]\s", re.MULTILINE),                            # "1. " list markers
]
# A number as written: 1,234.5  -2.77%  +0.31  .31  (signs are ignored when matching:
# "fell 2.77%" and a move of -2.77 are the same claim).
# A number glued to letters ("800A", "SMA1000") is part of a name, not a quantity.
NUMBER_RE = re.compile(r"(?<![\w.])[-+−]?(\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+(?:\.\d+)?|\.\d+)(\s*%)?(?!\w)")
SMALL_COUNT = 10  # bare whole numbers up to this ("top 3", "2 sectors") are prose, not checked


def _blank(text):
    for pattern in NOT_NUMBERS:
        text = pattern.sub(lambda m: " " * len(m.group(0)), text)
    return text


def numbers_in(line):
    """[(value, decimals, written)] for each checkable number on one line."""
    out = []
    for m in NUMBER_RE.finditer(_blank(line)):
        digits, pct = m.group(1).replace(",", ""), m.group(2)
        decimals = len(digits.split(".")[1]) if "." in digits else 0
        value = float(digits)
        if decimals == 0 and not pct and value <= SMALL_COUNT:
            continue
        out.append((value, decimals, m.group(0).strip()))
    return out


def _numbers(obj):
    """Every number anywhere in a JSON-like value (bools are not numbers), including
    numbers written inside its strings."""
    if isinstance(obj, bool) or obj is None:
        return []
    if isinstance(obj, (int, float)):
        return [float(obj)] if math.isfinite(obj) else []
    if isinstance(obj, str):
        return [float(m.group(1).replace(",", "")) for m in re.finditer(r"(?<![\w.])(\d+(?:,\d{3})*(?:\.\d+)?)", _blank(obj))]
    if isinstance(obj, dict):
        return [n for v in obj.values() for n in _numbers(v)]
    if isinstance(obj, (list, tuple)):
        return [n for v in obj for n in _numbers(v)]
    return []


def fact_index(facts):
    """From any JSON-like facts: (all CVE IDs, {cve_id: numbers in a dict about it},
    every number). A dict "about" a CVE is one with a cve_id key. Numbers written
    inside the facts' text ("Windows 10", "AK-SM 800 Series") count as numbers of
    their dict too, so quoting a product name is not a claim to check; dates, CVE IDs
    and versions in that text do not count."""
    per_cve = {}

    def walk(obj):
        if isinstance(obj, str):
            return
        if isinstance(obj, dict):
            cve = obj.get("cve_id")
            if isinstance(cve, str):
                per_cve.setdefault(cve.upper(), []).extend(_numbers(obj))
            for v in obj.values():
                walk(v)
        elif isinstance(obj, (list, tuple)):
            for v in obj:
                walk(v)

    walk(facts)
    return cves_in(json.dumps(facts, default=str)), per_cve, _numbers(facts)


def matches(value, decimals, candidates):
    """True if `value`, written with `decimals` places, is some candidate rounded,
    as itself or as a percentage (x100). Signs are ignored."""
    tolerance = 0.5 * 10 ** -decimals + 1e-9
    for c in candidates:
        for form in (abs(c), abs(c) * 100):
            if abs(form - value) <= tolerance:
                return True
    return False


def check_grounding(text, facts):
    """Check every CVE ID and number in `text` against `facts` (any JSON-like value:
    the tool results the writer saw, plus what it was given).

    - A CVE ID that appears nowhere in the facts is listed in unknown_cves.
    - Pairing: a number on the same line (or bullet) as exactly one CVE belongs to
      that CVE and must match one of that CVE's numbers or a number not tied to any
      CVE (the day's move, say); otherwise it is listed in mismatched with the CVE.
    - A number on a line with no CVE, or with several (no guessing which), must
      match some number anywhere in the facts; otherwise it is listed in unpaired.
    - Matching allows the rounding the text shows (2.77 matches 2.7693) and a
      fraction written as a percentage (0.31 matches 31%).
    - Dates, years, versions, ordinals, list markers and whole numbers up to 10
      are not checked.

    Returns {"ok", "unknown_cves", "mismatched", "unpaired", "numbers_checked"}.
    """
    known_cves, per_cve, every = fact_index(facts)
    cve_numbers = {n for ns in per_cve.values() for n in ns}
    loose = [n for n in every if n not in cve_numbers]  # numbers not inside a CVE's dict

    unknown, mismatched, unpaired, checked = [], [], [], 0
    for line in (text or "").splitlines():
        on_line = sorted(cves_in(line))
        for cve in on_line:
            if cve not in known_cves and cve not in unknown:
                unknown.append(cve)
        for value, decimals, written in numbers_in(line):
            checked += 1
            if len(on_line) == 1:
                cve = on_line[0]
                if not matches(value, decimals, per_cve.get(cve, []) + loose):
                    mismatched.append({"cve_id": cve, "number": written, "line": line.strip(),
                                       "facts": sorted(set(per_cve.get(cve, [])))})
            elif not matches(value, decimals, every):
                unpaired.append({"number": written, "line": line.strip()})
    return {"ok": not (unknown or mismatched or unpaired), "unknown_cves": unknown,
            "mismatched": mismatched, "unpaired": unpaired, "numbers_checked": checked}
