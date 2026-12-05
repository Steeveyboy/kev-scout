"""Queries behind the dashboard page (/dashboard). Plain SQL, no model calls.

Each function takes an open psycopg connection, like app/tools.py.
"""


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

    # epss_history is keyed (score_date, cve_id), so "WHERE cve_id = X" alone would
    # read the whole table. Instead, look the CVE up once per loaded day: one
    # primary-key probe each. Thinned days are listed too and simply return no row.
    history = conn.execute(
        """
        SELECT h.score_date, h.epss, h.percentile
        FROM epss_history_days d
        JOIN epss_history h ON h.score_date = d.score_date AND h.cve_id = %s
        ORDER BY h.score_date
        """,
        (cve_id,),
    ).fetchall()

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
    ingest.py --epss-movers has run for that window."""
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

    return {"series": series, "model_changes": changes, "movers": movers}
