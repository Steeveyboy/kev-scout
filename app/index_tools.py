"""Deterministic tools for the index analyst (feature #22, app/analyst.py).

Each takes an open psycopg connection first and returns a plain dict, like
app/tools.py. They are not offered to the /ask agent. Every number the analyst
writes must come from one of these results (the grounding check in app/check.py
holds it to that), so they hand over derived numbers too (percent move, EPSS
change), rather than leave the model to compute them.

Checked against tests/oracle.py in tests/test_analyst.py. The tools' date argument is
named `date` for the model, so this module uses dt.date for the class.
"""

import datetime as dt

from app.dashboard import cve_detail
from app.risk_index import HALT_DAYS, INDEXES, SECTORS, _daily, _events, attribution, sector_of
from app.tools import CVE_PATTERN

HISTORY_POINTS = 10  # get_cve keeps only the latest EPSS points; the full history is on /cve/<id>
# Since the June 2026 model change EPSS re-scores many CVEs around the 24th of the month
# (analysis/03_case_studies.ipynb; risk-index-plan.md "Monthly re-scoring").
RESCORING_DAYS = range(22, 27)


def _day(value):
    try:
        return dt.date.fromisoformat(str(value).strip()), None
    except ValueError:
        return None, {"error": f"date must be YYYY-MM-DD, got {value!r}"}


def _index(value):
    index = (value or "kev").strip()
    if index not in INDEXES:
        return None, {"error": f"index must be one of: {', '.join(INDEXES)}"}
    return index, None


def index_attribution(conn, date, index="kev", limit=10):
    """Why an index moved on `date`: the move, and each constituent's and each
    sector's contribution to it, biggest first. Wraps risk_index.attribution(), whose
    contributions add up exactly to the move."""
    day, err = _day(date)
    if err:
        return err
    index, err = _index(index)
    if err:
        return err
    limit = max(1, min(int(limit or 10), 25))
    att = attribution(conn, index, day, limit=limit)
    if att is None:
        return {"index": index, "date": day.isoformat(), "error": "no index value computed for that day"}

    prev_level = None
    if att["prev_date"]:
        prev_level = conn.execute("SELECT level FROM index_daily WHERE index_id = %s AND score_date = %s",
                                  (index, att["prev_date"])).fetchone()[0]
    out = {
        "index": index, "index_name": INDEXES[index], "date": att["date"], "prev_date": att["prev_date"],
        "interval_days": (day - dt.date.fromisoformat(att["prev_date"])).days if att["prev_date"] else None,
        "level": round(att["level"], 4),
        "prev_level": round(prev_level, 4) if prev_level is not None else None,
        "move_points": round(att["move"], 4) if att["move"] is not None else None,
        "move_pct": round((att["level"] / prev_level - 1) * 100, 3) if prev_level else None,
        "reason": att["reason"],
        "contributors": att["contributors"],
    }
    if att["total"] is not None:
        out["sum_of_contributions"] = round(att["total"], 4)
        out["top_contributions"] = [
            {"cve_id": c["cve_id"], "vendor_project": c["vendor_project"], "product": c["product"],
             "sector": c["sector"], "epss_was": round(c["was"], 5), "epss_now": round(c["now"], 5),
             "epss_change": round(c["now"] - c["was"], 5), "contribution_points": round(c["contribution"], 4)}
            for c in att["contributions"]
        ]
        out["by_sector"] = [
            {"sector": s["sector"], "contribution_points": round(s["contribution"], 4),
             "share_of_move_pct": round(s["contribution"] / att["move"] * 100, 1) if att["move"] else None}
            for s in att["by_sector"]
        ]
    return out


def index_events(conn, date, index="kev"):
    """What happened to an index's basket or data on `date`: split (EPSS model change),
    halt (feed anomaly), addition (new KEV listings joined, "IPOs"), rebalance, base;
    plus whether the move spans several days (weekly points, resuming after a halt)
    and whether the day falls in the monthly re-scoring window."""
    day, err = _day(date)
    if err:
        return err
    index, err = _index(index)
    if err:
        return err
    rows = _daily(conn, "WHERE index_id = %s AND score_date = %s", (index, day))
    if not rows:
        return {"index": index, "date": day.isoformat(), "error": "no index value computed for that day"}
    row = rows[0]
    prev = dt.date.fromisoformat(row["prev_date"]) if row["prev_date"] else None
    skipped = sorted(h.isoformat() for h in HALT_DAYS if prev and prev < h < day)
    gap = (day - prev).days if prev else None
    first_split = conn.execute("SELECT min(event_date) FROM index_events WHERE kind = 'split'").fetchone()[0]

    events = []
    for e in _events(conn, "WHERE index_id = %s AND event_date = %s", (index, day)):
        if e["kind"] == "halt":
            continue  # reported as halted below, once
        item = {"kind": e["kind"], "note": e["note"]}
        if e["kind"] in ("addition", "rebalance", "split"):
            item["old_divisor"], item["new_divisor"] = round(e["old_divisor"], 6), round(e["new_divisor"], 6)
        if e["cves"]:
            item["count"] = len(e["cves"])
            item["cves"] = sorted(e["cves"])[:25]
        events.append(item)
    return {
        "index": index, "date": row["score_date"], "prev_date": row["prev_date"], "interval_days": gap,
        "halted": row["halted"], "split": row["split"],
        "resumed_after_halt": bool(skipped) and not row["halted"],
        "halt_days_skipped": skipped,
        "weekly_point": bool(gap and gap > 1 and not skipped),
        "monthly_rescoring_window": bool(first_split and day > first_split and day.day in RESCORING_DAYS
                                         and not row["halted"]),
        "events": events,
        "meaning": {
            "split": "the EPSS model changed: every score moved at once, the divisor was reset and the level held. Not a rally or a crash.",
            "halt": "FIRST's feed for these days is anomalous (scores dip and recover): the level is carried, not computed. Not a crash.",
            "addition": "new KEV listings (IPOs) joined at the close; the divisor absorbed them, so the listing itself did not move the level.",
            "rebalance": "the Broad Market basket was re-chosen (quarterly); the divisor absorbed it.",
        },
    }


def kev_added(conn, date, since=None):
    """KEV entries added on `date`, or, with `since`, added after `since` and up to
    `date` (for a move measured over several days): vendor, product, ransomware use, sector."""
    day, err = _day(date)
    if err:
        return err
    start = day - dt.timedelta(days=1)
    if since:
        start, err = _day(since)
        if err:
            return err
    rows = conn.execute(
        """
        SELECT cve_id, vendor_project, product, vulnerability_name, date_added, ransomware_use
        FROM kev WHERE date_added > %s AND date_added <= %s
        ORDER BY date_added, cve_id
        """,
        (start, day),
    ).fetchall()
    return {
        "added_after": start.isoformat(), "added_through": day.isoformat(), "count": len(rows),
        "results": [
            {"cve_id": c, "vendor_project": v, "product": p, "vulnerability_name": n,
             "date_added": d.isoformat(), "ransomware": r == "Known", "sector": SECTORS[sector_of(v, p)]}
            for c, v, p, n, d, r in rows
        ],
    }


def get_cve(conn, cve_id):
    """One CVE in detail (feature #3): the full KEV entry (required action, notes, due
    date), current EPSS, and its latest EPSS points. Same data as /api/cve/<id>, with
    the history trimmed to the last HISTORY_POINTS points."""
    cve_id = str(cve_id).strip().upper()
    if not CVE_PATTERN.match(cve_id):
        return {"cve_id": cve_id, "error": "not a CVE ID, expected CVE-YYYY-NNNN"}
    detail = cve_detail(conn, cve_id)
    if detail is None:
        return {"cve_id": cve_id, "found": False}
    history = detail.pop("history")
    detail.pop("history_span")
    detail["found"] = True
    detail["history_points"] = len(history)
    detail["history_latest"] = history[-HISTORY_POINTS:]
    if detail["kev"]:
        detail["kev"]["sector"] = SECTORS[sector_of(detail["kev"]["vendor_project"], detail["kev"]["product"])]
    return detail
