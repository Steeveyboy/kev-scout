"""Queries behind the dashboard page (/dashboard). Plain SQL, no model calls.

Each function takes an open psycopg connection, like app/tools.py.
"""

from datetime import date

from app.epss_history import cve_history, cve_scored_until, storage


def kev_page(conn, q=None, ransomware=False, offset=0, limit=60):
    """KEV entries newest first, with EPSS, for the card grid."""
    rows = conn.execute(
        """
        SELECT k.cve_id, k.vendor_project, k.product, k.vulnerability_name,
               k.short_description, k.required_action, k.date_added, k.due_date,
               k.ransomware_use, k.cwes, e.epss, e.percentile,
               count(*) OVER () AS total
        FROM kev k
        LEFT JOIN epss e USING (cve_id)
        WHERE (%(q)s::text IS NULL
               OR k.cve_id ILIKE '%%' || %(q)s || '%%'
               OR k.vendor_project ILIKE '%%' || %(q)s || '%%'
               OR k.product ILIKE '%%' || %(q)s || '%%'
               OR k.vulnerability_name ILIKE '%%' || %(q)s || '%%')
          AND (NOT %(ransomware)s OR k.ransomware_use = 'Known')
        ORDER BY k.date_added DESC, k.cve_id DESC
        LIMIT %(limit)s OFFSET %(offset)s
        """,
        {"q": q or None, "ransomware": ransomware, "limit": limit, "offset": offset},
    ).fetchall()

    return {
        "total": rows[0][-1] if rows else 0,
        "results": [
            {
                "cve_id": r[0],
                "vendor_project": r[1],
                "product": r[2],
                "vulnerability_name": r[3],
                "short_description": r[4],
                "required_action": r[5],
                "date_added": r[6].isoformat(),
                "due_date": r[7].isoformat() if r[7] else None,
                "ransomware": r[8] == "Known",
                "cwes": r[9],
                "epss": r[10],
                "percentile": r[11],
            }
            for r in rows
        ],
    }


def stats(conn):
    """Headline numbers and the ingredients for the horoscope."""
    total, ransomware, last_30, open_deadlines, as_of = conn.execute(
        """
        SELECT count(*),
               count(*) FILTER (WHERE ransomware_use = 'Known'),
               count(*) FILTER (WHERE date_added > current_date - 30),
               count(*) FILTER (WHERE due_date >= current_date),
               max(date_added)
        FROM kev
        """
    ).fetchone()

    # The oldest bug in the catalog, by CVE year then number.
    fossil = conn.execute(
        """
        SELECT cve_id, vendor_project, product, date_added
        FROM kev
        ORDER BY split_part(cve_id, '-', 2)::int, split_part(cve_id, '-', 3)::int
        LIMIT 1
        """
    ).fetchone()

    # Horoscope: the vendor with the most new KEVs this month...
    hot = conn.execute(
        """
        SELECT vendor_project, count(*) FROM kev
        WHERE date_added > current_date - 30
        GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 1
        """
    ).fetchone()
    # ...the riskiest recent addition...
    lucky = conn.execute(
        """
        SELECT k.cve_id, e.epss FROM kev k JOIN epss e USING (cve_id)
        WHERE k.date_added > current_date - 30
        ORDER BY e.epss DESC LIMIT 1
        """
    ).fetchone()
    # ...and, of the ten most-listed vendors, the one quiet for longest.
    calm = conn.execute(
        """
        SELECT vendor_project, max(date_added) FROM kev
        WHERE vendor_project IN (
            SELECT vendor_project FROM kev GROUP BY 1 ORDER BY count(*) DESC LIMIT 10)
        GROUP BY 1 ORDER BY 2 LIMIT 1
        """
    ).fetchone()

    return {
        "total": total,
        "ransomware": ransomware,
        "last_30_days": last_30,
        "open_deadlines": open_deadlines,
        "as_of": as_of.isoformat() if as_of else None,
        "fossil": fossil and {
            "cve_id": fossil[0], "vendor_project": fossil[1],
            "product": fossil[2], "date_added": fossil[3].isoformat(),
        },
        "horoscope": {
            "hot_vendor": hot and {"name": hot[0], "count": hot[1]},
            "lucky_cve": lucky and {"cve_id": lucky[0], "epss": lucky[1]},
            "calm_vendor": calm and {"name": calm[0], "since": calm[1].isoformat()},
        },
    }


def cve_detail(conn, cve_id):
    """Everything the CVE page shows: the KEV entry, today's EPSS, and EPSS over time.

    cve_id must already be a normalised CVE ID. Returns None when the CVE is in
    neither KEV nor EPSS (current or history), so the caller can answer 404.
    """
    kev = conn.execute(
        """
        SELECT vendor_project, product, vulnerability_name, short_description, required_action,
               date_added, due_date, ransomware_use, cwes, notes
        FROM kev WHERE cve_id = %s
        """,
        (cve_id,),
    ).fetchone()

    epss = conn.execute(
        "SELECT epss, percentile, score_date, model_version FROM epss WHERE cve_id = %s", (cve_id,)
    ).fetchone()

    history = cve_history(conn, cve_id)
    # Set when EPSS stopped scoring the CVE: the last history point holds until then.
    scored_until = cve_scored_until(conn, cve_id) if history else None

    if kev is None and epss is None and not history:
        return None

    # The span of loaded history and the days the EPSS model changed within it.
    # Scores are only comparable within one model version, so the chart marks these.
    span = conn.execute("SELECT min(score_date), max(score_date) FROM epss_history_days").fetchone()
    changes = conn.execute(
        """
        SELECT score_date, previous, model_version FROM (
            SELECT score_date, model_version,
                   lag(model_version) OVER (ORDER BY score_date) AS previous
            FROM epss_history_days
        ) d
        WHERE previous IS DISTINCT FROM model_version AND previous IS NOT NULL
        ORDER BY score_date
        """
    ).fetchall()

    return {
        "cve_id": cve_id,
        "kev": kev and {
            "vendor_project": kev[0],
            "product": kev[1],
            "vulnerability_name": kev[2],
            "short_description": kev[3],
            "required_action": kev[4],
            "date_added": kev[5].isoformat(),
            "due_date": kev[6].isoformat() if kev[6] else None,
            "ransomware": kev[7] == "Known",
            "cwes": kev[8],
            "notes": kev[9],
        },
        "epss": epss and {
            "epss": epss[0],
            "percentile": epss[1],
            "score_date": epss[2].isoformat(),
            "model_version": epss[3],
        },
        "history": [{"score_date": d.isoformat(), "epss": e, "percentile": p} for d, e, p in history],
        "history_scored_until": scored_until.isoformat() if scored_until else None,
        "history_span": {
            "start": span[0].isoformat() if span[0] else None,
            "end": span[1].isoformat() if span[1] else None,
        },
        "model_changes": [{"date": d.isoformat(), "from": a, "to": b} for d, a, b in changes],
    }


# The movers are precomputed by scripts/ingest.py --epss-movers (make movers), run
# daily. KEV membership is joined here, at read time, so it is always current.
MOVERS_QUERY = """
SELECT m.score_date, m.from_date, m.same_model, m.direction, m.cve_id, m.was, m.now, m.change,
       k.cve_id IS NOT NULL AS in_kev
FROM epss_movers m LEFT JOIN kev k USING (cve_id)
WHERE m.window_days = %(days)s
  AND m.score_date = (SELECT max(score_date) FROM epss_movers WHERE window_days = %(days)s)
ORDER BY m.direction DESC, m.rank
"""


def epss_trends(conn, days=7):
    """EPSS across all CVEs: one row of summary numbers per day (epss_history_stats),
    the days the EPSS model changed, and the latest stored risers and fallers over a
    `days`-day window (epss_movers; days is 1, 7 or 30). movers is None until
    ingest.py --epss-movers has run for that window. storage: rows the history
    stores against the CVE-days they represent (app/epss_history.py storage())."""
    stats = conn.execute(
        """
        SELECT score_date, model_version, cves, mean, p50, p90, p99, ge_01, ge_10, ge_50, ge_90
        FROM epss_history_stats ORDER BY score_date
        """
    ).fetchall()
    series = [
        {"score_date": r[0].isoformat(), "model_version": r[1], "cves": r[2], "mean": r[3],
         "p50": r[4], "p90": r[5], "p99": r[6], "ge_01": r[7], "ge_10": r[8], "ge_50": r[9], "ge_90": r[10]}
        for r in stats
    ]
    changes = [
        {"date": b["score_date"], "from": a["model_version"], "to": b["model_version"]}
        for a, b in zip(series, series[1:]) if a["model_version"] != b["model_version"]
    ]

    rows = conn.execute(MOVERS_QUERY, {"days": days}).fetchall()
    movers = None
    if rows:
        movers = {
            "from": rows[0][1].isoformat(),
            "to": rows[0][0].isoformat(),
            # Across a model change every score moves, so the list says more about the model than the CVEs.
            "same_model": rows[0][2],
            "risers": [],
            "fallers": [],
        }
        for _, _, _, direction, c, w, n, ch, kev in rows:
            movers[direction + "s"].append({"cve_id": c, "was": w, "now": n, "change": ch, "in_kev": kev})

    return {"series": series, "model_changes": changes, "movers": movers, "storage": storage(conn)}


# --- "What changed" digest -------------------------------------------------------
# New KEV entries come from kev_seen and ingest_runs, which scripts/ingest.py fills
# on every normal run. EPSS jumps are the stored 1-day risers (epss_movers).
#
# Dates: "today" and the time zone come from the caller (the dashboard sends the
# browser's), so due dates, overdue and "first seen on or after" all use one
# calendar. The database session's own current_date (UTC) is not used.

DUE_SOON_DAYS = 14
NEW_KEV_LIMIT = 100
# The whole feed's mean score moving this much (relative) between the two days of a
# mover window means the feed shifted (the 2026-11-25 dip), not that CVEs moved.
FEED_SHIFT = 0.05

NEW_KEV_QUERY = """
SELECT s.cve_id, k.vendor_project, k.product, k.vulnerability_name, k.date_added, k.due_date,
       k.ransomware_use, e.epss, e.percentile, s.first_seen, s.baseline, count(*) OVER ()
FROM kev_seen s
JOIN kev k USING (cve_id)
LEFT JOIN epss e USING (cve_id)
WHERE CASE WHEN %(since)s::date IS NULL THEN s.first_run = %(run)s AND NOT s.baseline
           -- The baseline run saw everything at once, so CISA's dateAdded stands in for first seen.
           ELSE (CASE WHEN s.baseline THEN k.date_added
                      ELSE (s.first_seen AT TIME ZONE %(tz)s)::date END) >= %(since)s::date END
ORDER BY e.epss DESC NULLS LAST, s.cve_id
LIMIT %(limit)s
"""

# Before the first tracked ingest (no runs recorded), a date can still be answered from dateAdded.
NEW_KEV_BY_DATE_ADDED = """
SELECT k.cve_id, k.vendor_project, k.product, k.vulnerability_name, k.date_added, k.due_date,
       k.ransomware_use, e.epss, e.percentile, NULL::timestamptz, true, count(*) OVER ()
FROM kev k LEFT JOIN epss e USING (cve_id)
WHERE k.date_added >= %(since)s::date
ORDER BY e.epss DESC NULLS LAST, k.cve_id
LIMIT %(limit)s
"""

RUN_COLUMNS = """id, started_at, finished_at, kev_count, epss_score_date, new_kev_count, delisted_count,
                 baseline, delistings_skipped"""


def _kev_row(r):
    return {
        "cve_id": r[0], "vendor_project": r[1], "product": r[2], "vulnerability_name": r[3],
        "date_added": r[4].isoformat(), "due_date": r[5].isoformat() if r[5] else None,
        "ransomware": r[6] == "Known", "epss": r[7], "percentile": r[8],
    }


def _run(r):
    return r and {
        "id": r[0], "started_at": r[1].isoformat(), "finished_at": r[2] and r[2].isoformat(),
        "kev_count": r[3], "epss_score_date": r[4] and r[4].isoformat(),
        "new_kev_count": r[5], "delisted_count": r[6], "baseline": r[7], "delistings_skipped": r[8],
    }


def digest(conn, since=None, today=None, tz="UTC"):
    """What changed: new KEV entries, delisted ones, the day's biggest EPSS risers, and
    KEV due dates in the next DUE_SOON_DAYS days (plus how many are already overdue).

    since=None: what the latest ingest run that changed anything found (a re-run
    with the same catalog does not hide it), compared with the run before it.
    since=date: everything first seen on or after that date in time zone `tz` (for
    entries in the first, baseline run, CISA's dateAdded is used, since tracking
    began with them). today: the date due dates count from (default: the server's).
    At most NEW_KEV_LIMIT new entries are listed; new_kev_total has the full count.
    """
    today = today or date.today()
    tracking = conn.execute("SELECT to_regclass('kev_seen') IS NOT NULL").fetchone()[0]
    last = shown = previous = None
    if tracking:
        last = conn.execute(f"SELECT {RUN_COLUMNS} FROM ingest_runs ORDER BY id DESC LIMIT 1").fetchone()
        shown = conn.execute(
            f"""
            SELECT {RUN_COLUMNS} FROM ingest_runs
            WHERE baseline OR new_kev_count > 0 OR delisted_count > 0
            ORDER BY id DESC LIMIT 1
            """
        ).fetchone() or last
    if shown:
        previous = conn.execute(
            f"SELECT {RUN_COLUMNS} FROM ingest_runs WHERE id < %s ORDER BY id DESC LIMIT 1", (shown[0],)
        ).fetchone()

    params = {"since": since, "run": shown and shown[0], "tz": tz, "limit": NEW_KEV_LIMIT}
    rows, delisted = [], []
    if shown:
        rows = conn.execute(NEW_KEV_QUERY, params).fetchall()
        delisted = [
            {"cve_id": c, "vendor_project": v, "product": p, "vulnerability_name": n, "delisted_at": d.isoformat()}
            for c, v, p, n, d in conn.execute(
                """
                SELECT cve_id, vendor_project, product, vulnerability_name, delisted_at FROM kev_seen
                WHERE CASE WHEN %(since)s::date IS NULL THEN delisted_run = %(run)s
                           ELSE (delisted_at AT TIME ZONE %(tz)s)::date >= %(since)s::date END
                ORDER BY cve_id
                """,
                params,
            ).fetchall()
        ]
    elif since is not None:
        rows = conn.execute(NEW_KEV_BY_DATE_ADDED, params).fetchall()
    new_kev = [
        {**_kev_row(r), "first_seen": r[9] and r[9].isoformat(), "baseline": r[10]} for r in rows
    ]

    due = conn.execute(
        """
        SELECT k.cve_id, k.vendor_project, k.product, k.vulnerability_name, k.date_added, k.due_date,
               k.ransomware_use, e.epss, e.percentile
        FROM kev k LEFT JOIN epss e USING (cve_id)
        WHERE k.due_date BETWEEN %(today)s::date AND %(today)s::date + %(days)s
        ORDER BY k.due_date, k.cve_id
        """,
        {"today": today, "days": DUE_SOON_DAYS},
    ).fetchall()
    overdue = conn.execute("SELECT count(*) FROM kev WHERE due_date < %s", (today,)).fetchone()[0]

    return {
        "since": since.isoformat() if since else None,
        "tz": tz,
        "tracking": last is not None,
        "run": _run(shown),
        "previous_run": _run(previous),
        "last_run": _run(last),
        "new_kev": new_kev,
        "new_kev_total": rows[0][11] if rows else 0,
        "delisted": delisted,
        "epss_jumps": epss_jumps(conn),
        "due_soon": {
            "today": today.isoformat(),
            "days": DUE_SOON_DAYS,
            "entries": [_kev_row(r) for r in due],
            "overdue": overdue,
        },
    }


def epss_jumps(conn):
    """The latest stored 1-day risers, with warnings when they may mislead: computed for an
    older day than the newest EPSS data (stale), across an EPSS model change, or across
    a day the whole feed shifted. None until ingest.py --epss-movers has run."""
    rows = conn.execute(MOVERS_QUERY, {"days": 1}).fetchall()
    if not rows:
        return None
    to_day, from_day, same_model = rows[0][0], rows[0][1], rows[0][2]
    risers = [
        {"cve_id": c, "was": w, "now": n, "change": ch, "in_kev": kev}
        for _, _, _, direction, c, w, n, ch, kev in rows if direction == "riser"
    ]

    warnings = []
    newest = conn.execute("SELECT max(score_date) FROM epss").fetchone()[0]
    if newest and to_day < newest:
        warnings.append(
            f"These risers were computed for {to_day}; the newest EPSS data is {newest}. "
            "Run make movers to update them."
        )
    if not same_model:
        warnings.append(
            "The two days use different EPSS models, so most of these moves come from the model change."
        )
    means = dict(conn.execute(
        "SELECT score_date, mean FROM epss_history_stats WHERE score_date IN (%s, %s)", (from_day, to_day)
    ).fetchall())
    was_mean, now_mean = means.get(from_day), means.get(to_day)
    if was_mean and now_mean and abs(now_mean - was_mean) / was_mean > FEED_SHIFT:
        warnings.append(
            f"The mean EPSS score of all CVEs moved {100 * (now_mean - was_mean) / was_mean:+.0f}% between "
            f"{from_day} and {to_day}: the whole feed shifted, so these moves may say more about the feed than the CVEs."
        )

    return {
        "from": from_day.isoformat(), "to": to_day.isoformat(), "same_model": same_model,
        "risers": risers, "warnings": warnings,
    }
