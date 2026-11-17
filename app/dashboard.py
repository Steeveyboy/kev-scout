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
