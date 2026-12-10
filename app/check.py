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
#
# Field-aware: a number is a claim of some kind (an EPSS score, index points, a percent,
# a count of listings or days), read from the words around it, and it must match a fact
# of that kind. "EPSS fell to 0.12" next to a CVE whose contribution was -0.1163 points
# and whose EPSS is 0.034 fails: 0.12 is not one of its EPSS values.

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
    re.compile(r"\b(?:19|20)\d{2}\b(?![.,]\d)"),                           # a bare year, not 2013.4
    re.compile(r"#\d+"),                                                   # feature #22
    re.compile(r"^\s*\d+[.)]\s", re.MULTILINE),                            # "1. " list markers
]
# A number as written: 1,234.5  -2.77%  +0.31  .31  (signs are ignored when matching:
# "fell 2.77%" and a move of -2.77 are the same claim). Digits are never split: "800A"
# is one token, never "80" + "0A".
NUMBER_RE = re.compile(r"(?<![0-9.,])(\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+(?:\.\d+)?|\.\d+)(?![0-9])(\s*%)?")
TOKEN_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.]*[A-Za-z0-9])?")  # a name-like token: SMA1000, 800A, qwen3.5
SMALL_COUNT = 10  # bare whole numbers up to this are prose ("top 3"), unless a count word follows

# Spelled-out counts two to twenty are checked ("one-day moves" is prose, not a count).
SPELLED = {w: i for i, w in enumerate(
    "zero one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen "
    "sixteen seventeen eighteen nineteen twenty".split())}
# Count words and the fact fields a count of them can be.
LISTING_FIELDS = {"count", "joined_on_this_day", "joins_later", "constituents"}
COUNT_GROUPS = [
    (re.compile(r"listings?|entr(?:y|ies)|ipos?|additions?|members?|constituents?|new\s+cves?", re.I), LISTING_FIELDS),
    (re.compile(r"cves?|vulnerabilit(?:y|ies)", re.I), LISTING_FIELDS | {"contributors"}),
    (re.compile(r"days?", re.I), {"interval_days", "move_spans_days", "halted_days"}),
]
FILLER = r"(?:(?:new|more|kev|halted|trading|additional|other|consecutive|straight|separate|calendar)\s+){0,2}"
COUNT_AFTER = re.compile(r"^[\s-]+" + FILLER + r"(listings?|entr(?:y|ies)|ipos?|additions?|members?|constituents?|"
                         r"cves?|vulnerabilit(?:y|ies)|days?)\b", re.IGNORECASE)
SPELLED_RE = re.compile(r"\b(" + "|".join(w for w, i in SPELLED.items() if i >= 2) + r")\b(?=[\s-]+" + FILLER +
                        r"(?:listings?|entr(?:y|ies)|ipos?|additions?|members?|constituents?|cves?|vulnerabilit(?:y|ies)|days?|points?)\b)",
                        re.IGNORECASE)
EPSS_POINTS_AFTER = re.compile(r"^\s*(?:%\s*)?epss\s+points?\b", re.IGNORECASE)
POINTS_AFTER = re.compile(r"^[\s-]+(?:index\s+)?(?:points?|pts)\b", re.IGNORECASE)
# The last of these before a number (in its clause) says what the number is.
CONTEXT_RE = re.compile(r"(percentile)|(epss|score|probabilit)|(index|level|move|contribut|points?|share|sector|divisor)",
                        re.IGNORECASE)
POINTS_FIELDS = {"level", "prev_level", "sum_of_contributions", "contribution", "divisor", "old_divisor", "new_divisor"}


def _blank(text):
    for pattern in NOT_NUMBERS:
        text = pattern.sub(lambda m: " " * len(m.group(0)), text)
    return text


def field_kind(name, value):
    """What kind of number a fact field holds, from its name: epss, percentile, pct, points, count, other."""
    n = (name or "").lower()
    if "percentile" in n:
        return "percentile"
    if "epss" in n:
        return "epss"
    if n.endswith("pct"):
        return "pct"
    if "points" in n or n in POINTS_FIELDS:
        return "points"
    if isinstance(value, int):
        return "count"
    return "other"


def _claim_kind(blanked, start, end, pct):
    """The kind of claim a number is, from the words after it, then the last keyword before it."""
    after = blanked[end:]
    if EPSS_POINTS_AFTER.match(after):
        return ("epss", True)                     # "85.6 EPSS points": an EPSS value x100
    if POINTS_AFTER.match(after):
        return ("points", False)
    m = COUNT_AFTER.match(after)
    if m and not pct:
        return ("count", m.group(1))
    clause = re.split(r";|\.\s|\.$", blanked[:start])[-1]
    last = None
    for k in CONTEXT_RE.finditer(clause):
        last = k
    if last and last.group(1):
        return ("percentile", pct)
    if last and last.group(2):
        return ("epss", pct)
    return ("pct", True) if pct else ("any", False)


RANK_BEFORE = re.compile(r"\b(?:top|first|last|biggest|largest)\s+$", re.IGNORECASE)  # "the top three CVEs" is a rank


def numbers_in(line, text_tokens=frozenset()):
    """[{value, decimals, written, kind, detail}] for each checkable number on one line.

    A number glued to letters ("800A", "SMA1000", "0.0412x") is skipped only if that
    whole token appears in the facts' text (text_tokens, lowercased); otherwise it is
    checked like any other number.
    """
    blanked = _blank(line)
    out = []
    for m in SPELLED_RE.finditer(blanked):
        word = m.group(1).lower()
        after = blanked[m.end():]
        if RANK_BEFORE.search(blanked[:m.start()]):
            continue
        kind = ("points", False) if POINTS_AFTER.match(after) else ("count", COUNT_AFTER.match(after).group(1))
        out.append({"value": float(SPELLED[word]), "decimals": 0, "written": m.group(1), "kind": kind[0], "detail": kind[1]})
    for m in NUMBER_RE.finditer(blanked):
        digits, pct = m.group(1).replace(",", ""), bool(m.group(2))
        before, after = blanked[m.start() - 1:m.start()], blanked[m.end(1):m.end(1) + 1]
        if before.isalpha() or after.isalpha():
            token = next((t.group(0) for t in TOKEN_RE.finditer(blanked) if t.start() <= m.start() < t.end()), "")
            if token.lower() in text_tokens:
                continue
        decimals = len(digits.split(".")[1]) if "." in digits else 0
        value = float(digits)
        kind, detail = _claim_kind(blanked, m.start(), m.end(1), pct)
        if decimals == 0 and not pct and value <= SMALL_COUNT and (kind == "any" or RANK_BEFORE.search(blanked[:m.start()])):
            continue
        out.append({"value": value, "decimals": decimals, "written": m.group(0).strip(), "kind": kind,
                    "detail": detail})
    return out


def fact_index(facts):
    """From any JSON-like facts:
    (all CVE IDs, {cve_id: [(field, kind, value)]}, [(field, kind, value)] not tied to a CVE,
     lowercased name-like tokens with digits from the facts' text).

    A field belongs to a CVE when it is inside a dict with a cve_id key (at any depth).
    Numbers written inside strings ("AK-SM 800 Series") are kind "text": they ground a
    number only when nothing says what kind it is.
    """
    per_cve, loose, tokens = {}, [], set()

    def add(cve, item):
        (per_cve.setdefault(cve, []) if cve else loose).append(item)

    def walk(obj, cve=None, name=None):
        if isinstance(obj, bool) or obj is None:
            return
        if isinstance(obj, (int, float)):
            if math.isfinite(obj):
                add(cve, (name, field_kind(name, obj), float(obj)))
        elif isinstance(obj, str):
            blanked = _blank(obj)
            for t in TOKEN_RE.finditer(blanked):
                if any(ch.isdigit() for ch in t.group(0)):
                    tokens.add(t.group(0).lower())
            for m in re.finditer(r"(?<![0-9.,])(\d+(?:,\d{3})*(?:\.\d+)?)(?![0-9])", blanked):
                add(cve, (name, "text", float(m.group(1).replace(",", ""))))
        elif isinstance(obj, dict):
            if isinstance(obj.get("cve_id"), str):
                cve = obj["cve_id"].upper()
                per_cve.setdefault(cve, [])
            for k, v in obj.items():
                walk(v, cve, k)
        elif isinstance(obj, (list, tuple)):
            for v in obj:
                walk(v, cve, name)

    walk(facts)
    return cves_in(json.dumps(facts, default=str)), per_cve, loose, frozenset(tokens)


def _candidates(claim, pool):
    """The values a claim may match, in the form it is written (x100 for a fraction as a percent)."""
    kind, detail = claim["kind"], claim["detail"]
    if kind in ("epss", "percentile"):
        return [v * 100 if detail else v for _, k, v in pool if k == kind]
    if kind == "points":
        return [v for _, k, v in pool if k == "points"]
    if kind == "count":
        fields = next(f for pattern, f in COUNT_GROUPS if pattern.fullmatch(re.sub(r"\s+", " ", detail.lower())))
        return [v for name, k, v in pool if name in fields and k != "text"]
    if kind == "pct":
        return [v for _, k, v in pool if k == "pct"] + [v * 100 for _, k, v in pool if k in ("epss", "percentile")]
    return [v for _, k, v in pool]  # "any": a number with nothing saying what it is


def matches(value, decimals, candidates):
    """True if `value`, written with `decimals` places, is some candidate rounded to that
    precision. Signs are ignored."""
    tolerance = 0.5 * 10 ** -decimals + 1e-9
    return any(abs(abs(c) - value) <= tolerance for c in candidates)


def check_grounding(text, facts):
    """Check every CVE ID and number in `text` against `facts` (any JSON-like value:
    the tool results the writer saw, plus what it was given). Numbers only: wrong
    words ("a crash") are not caught here.

    - A CVE ID that appears nowhere in the facts is listed in unknown_cves.
    - Kind: each number is read as an EPSS score, a percentile, index points, a percent,
      a count of listings, CVEs or days (from the count word after it, including spelled
      out "seven new listings"), or unknown, and must match a fact field of that kind.
    - Pairing: a number on the same line (or bullet) as exactly one CVE must match one
      of that CVE's fields or a field not tied to any CVE (the day's move, say);
      otherwise it is listed in mismatched with the CVE.
    - A number on a line with no CVE, or with several (no guessing which), must match a
      field of its kind anywhere in the facts; otherwise it is listed in unpaired.
    - Matching allows the rounding the text shows (2.77 matches 2.7693); a percent
      matches a percent field, or an EPSS score or percentile x100.
    - Dates, years, versions, ordinals and list markers are not checked, nor whole
      numbers up to 10 with no count word after them, nor a name-like token ("SMA1000")
      that appears as is in the facts' text.

    Returns {"ok", "unknown_cves", "mismatched", "unpaired", "numbers_checked"}.
    """
    known_cves, per_cve, loose, tokens = fact_index(facts)
    every = loose + [item for items in per_cve.values() for item in items]

    unknown, mismatched, unpaired, checked = [], [], [], 0
    for line in (text or "").splitlines():
        on_line = sorted(cves_in(line))
        for cve in on_line:
            if cve not in known_cves and cve not in unknown:
                unknown.append(cve)
        for claim in numbers_in(line, tokens):
            checked += 1
            if len(on_line) == 1:
                cve = on_line[0]
                if not matches(claim["value"], claim["decimals"], _candidates(claim, per_cve.get(cve, []) + loose)):
                    mismatched.append({"cve_id": cve, "number": claim["written"], "kind": claim["kind"],
                                       "line": line.strip(),
                                       "facts": {f: v for f, k, v in per_cve.get(cve, []) if k != "text"}})
            elif not matches(claim["value"], claim["decimals"], _candidates(claim, every)):
                unpaired.append({"number": claim["written"], "kind": claim["kind"], "line": line.strip()})
    return {"ok": not (unknown or mismatched or unpaired), "unknown_cves": unknown,
            "mismatched": mismatched, "unpaired": unpaired, "numbers_checked": checked}
