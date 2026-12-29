"""The independent answer that filter_kev and prioritize are checked against.

It does not reuse the tools' SQL: every KEV row (joined to EPSS) is loaded
once, then filtered and sorted in plain Python. If both agree, the SQL means
what we think it means. A property check ("every row returned is due before
X") cannot see rows the query wrongly left out; this can.
"""

import re
from datetime import date


def load_rows(conn):
    rows = conn.execute(
        """
        SELECT k.cve_id, k.vendor_project, k.product, k.date_added, k.due_date,
               k.ransomware_use, k.cwes, e.epss
        FROM kev k LEFT JOIN epss e USING (cve_id)
        """
    ).fetchall()
    keys = ["cve_id", "vendor_project", "product", "date_added", "due_date", "ransomware_use", "cwes", "epss"]
    return [dict(zip(keys, r)) for r in rows]


def matches(row, vendor=None, product=None, added_since=None, ransomware_only=False, due_before=None, cwe=None):
    if cwe is not None:
        cwe = "CWE-" + cwe.strip().upper().removeprefix("CWE-")
    return (
        (vendor is None or vendor.lower() in row["vendor_project"].lower())
        and (product is None or product.lower() in row["product"].lower())
        and (added_since is None or row["date_added"] >= date.fromisoformat(added_since))
        and (not ransomware_only or row["ransomware_use"] == "Known")
        and (due_before is None or (row["due_date"] is not None and row["due_date"] < date.fromisoformat(due_before)))
        and (cwe is None or cwe in row["cwes"])
    )


def expected_filter(rows, limit, **filters):
    """(total count, first `limit` rows) in filter_kev's order: newest first, then CVE ID."""
    hits = [r for r in rows if matches(r, **filters)]
    hits.sort(key=lambda r: r["cve_id"])
    hits.sort(key=lambda r: r["date_added"], reverse=True)  # stable sort keeps CVE ID order within a day
    return len(hits), hits[:limit]


def expected_priority(rows, limit, **filters):
    """(total count, first `limit` rows) in prioritize's order."""
    hits = [r for r in rows if matches(r, **filters)]
    hits.sort(
        key=lambda r: (
            r["ransomware_use"] != "Known",                    # ransomware first
            r["epss"] is None, -(r["epss"] or 0),               # EPSS high to low, unscored last
            r["due_date"] is None, r["due_date"] or date.max,   # earliest due date
            r["cve_id"],
        )
    )
    return len(hits), hits[:limit]


def diff_kev(old_catalog, new_catalog):
    """(added, removed) CVE IDs between two KEV snapshots, each sorted.

    The catalogs are CISA's JSON (a dict with "vulnerabilities"). Checked against
    what scripts/ingest.py records in kev_seen, which compares the database's
    memory of earlier runs, not two files.
    """
    old = {v["cveID"] for v in old_catalog["vulnerabilities"]}
    new = {v["cveID"] for v in new_catalog["vulnerabilities"]}
    return sorted(new - old), sorted(old - new)


# --- Risk index (feature #20) -----------------------------------------------------------
# The KEV Blue Chip recomputed without ingest.py's code or its tables. ingest keeps a
# divisor (level = sum / divisor, divisor reset on events); this chain-links instead:
# each day's level is the previous level times how much the basket held since the
# previous day grew, which is the same index if the divisor logic is right.


def load_index_inputs(conn):
    """Raw inputs only: the unthinned loaded days, KEV date_added, and every KEV CVE's
    EPSS on each of those days (read through app/epss_history.py like everything else)."""
    from app.epss_history import loaded_days, scores_on

    days = [(d["score_date"], d["model_version"]) for d in loaded_days(conn) if not d["thinned"]]
    kev_added = dict(conn.execute("SELECT cve_id, date_added FROM kev").fetchall())
    ids = sorted(kev_added)
    scores = {}
    for d, _ in days:
        as_of, s = scores_on(conn, d, ids)
        if as_of == d:
            scores[d] = {c: e for c, (e, _) in s.items()}
    return days, kev_added, scores


def expected_kev_levels(days, kev_added, scores, halt_days):
    """{date: level} for the KEV Blue Chip, price-weighted, 100 on the first day with scores.

    - A KEV entry joins at the close of the first day on or after its date_added that
      scores it, so it only counts from the next day's change.
    - On a model change (split) the level is held.
    - On a halt day the last level is carried; the next day is compared with the last
      day before the halt.
    - A member with no score that day keeps its last score.
    """
    levels, basket, last = {}, set(), {}
    level = prev_model = None
    for d, model in days:
        if d in halt_days:
            if level is not None:
                levels[d] = level
            continue
        if d not in scores:
            continue
        s = scores[d]
        today = {c: s.get(c, last.get(c)) for c in basket}
        if level is None:
            level = 100.0
        elif model == prev_model:
            level = level * sum(today.values()) / sum(last[c] for c in basket)
        # else: split, level held
        levels[d] = level
        basket |= {c for c, added in kev_added.items() if added <= d and c in s}
        for c in basket:
            last[c] = s.get(c, last.get(c))
        prev_model = model
    return levels


def load_kev_vendors(conn):
    """{cve_id: (vendor_project, product)} for every KEV entry, for sub-index baskets."""
    return {c: (v, p) for c, v, p in conn.execute("SELECT cve_id, vendor_project, product FROM kev").fetchall()}


# Sector spot checks, written by hand from what each product is (not from
# app/risk_index.py): famous KEV entries and the sector they must land in.
EXPECTED_SECTORS = {
    "CVE-2014-6271": "os",          # Shellshock, GNU Bash
    "CVE-2017-0144": "os",          # EternalBlue, Windows SMBv1
    "CVE-2018-13379": "edge-vpn",   # Fortinet FortiOS SSL VPN
    "CVE-2019-11510": "edge-vpn",   # Pulse Connect Secure
    "CVE-2021-21972": "virt",       # VMware vCenter
    "CVE-2021-30551": "browsers",   # Chromium V8
    "CVE-2021-34473": "collab",     # ProxyShell, Exchange Server
    "CVE-2021-44228": "enterprise", # Log4Shell, Apache Log4j2
    "CVE-2022-26134": "collab",     # Confluence
    "CVE-2023-20198": "network",    # Cisco IOS XE
    "CVE-2023-34362": "enterprise", # MOVEit Transfer
}


# --- Index analyst tools (feature #22) ---------------------------------------------------


def expected_kev_added(rows, day, since=None):
    """KEV entries added on `day`, or after `since` up to `day`, from load_rows(), sorted
    like kev_added (date added, then CVE ID)."""
    from datetime import timedelta

    start = since or day - timedelta(days=1)
    hits = [r for r in rows if start < r["date_added"] <= day]
    return sorted(hits, key=lambda r: (r["date_added"], r["cve_id"]))


def expected_kev_events(days, kev_added, scores, halt_days):
    """{date: {"halted", "split", "additions"}} for the KEV Blue Chip, from the raw
    inputs of load_index_inputs(), walking the days the way expected_kev_levels does:

    - halted: the day is in halt_days.
    - split: the EPSS model version differs from the last computed day's.
    - additions: KEV entries that join at this day's close: added on or before it,
      scored that day, and not yet members. The first day is the base, not an addition.
    """
    out, basket = {}, set()
    prev_model = None
    for d, model in days:
        if d in halt_days:
            out[d] = {"halted": True, "split": False, "additions": set()}
            continue
        if d not in scores:
            continue
        s = scores[d]
        joining = {c for c, added in kev_added.items() if added <= d and c in s} - basket
        out[d] = {"halted": False, "split": prev_model is not None and model != prev_model,
                  "additions": joining if prev_model is not None else set()}
        basket |= joining
        prev_model = model
    return out


def expected_kev_join_days(days, kev_added, scores, halt_days):
    """{cve_id: the day it joins the KEV Blue Chip}: the first computed (unhalted, scored)
    day on or after its date_added on which EPSS scores it, base day included."""
    joined = {}
    for d, _ in days:
        if d in halt_days or d not in scores:
            continue
        for c, added in kev_added.items():
            if c not in joined and added <= d and c in scores[d]:
                joined[c] = d
    return joined


# NVD CVE -> CPE (ingest.py --nvd). Worked out from the raw feed records with a regex
# split, not ingest's split-and-walk, so the two do not share a parsing bug.
_CPE23_SEP = re.compile(r"(?<!\\):")  # a ':' not escaped by a backslash


def _cpe_product(cpe):
    """(part, vendor, product) of a CPE 2.3 string or a CPE 2.2 URI."""
    if cpe.startswith("cpe:/"):
        f = cpe.split(":")  # ['cpe', '/a', vendor, product, ...]
        return f[1][1:], f[2], f[3]
    f = _CPE23_SEP.split(cpe)  # ['cpe', '2.3', part, vendor, product, ...]
    return f[2], f[3], f[4]


def expected_cve_products(records):
    """{cve_id: {(part, vendor, product), ...}} for each NVD record (an item of a feed's
    vulnerabilities[]): the CPEs NVD marks vulnerable in its configurations, or, for a
    record with no configuration CPEs at all, every CPE in its affected blocks."""
    out = {}
    for r in records:
        c = r["cve"]
        matches = [m for cfg in c.get("configurations", []) for n in cfg["nodes"] for m in n["cpeMatch"]]
        if matches:
            cpes = [m["criteria"] for m in matches if m["vulnerable"]]
        else:
            cpes = [cpe for a in c.get("affected", []) for d in a["affectedData"] for cpe in d.get("cpes", [])]
        out[c["id"]] = {_cpe_product(cpe) for cpe in cpes}
    return out
