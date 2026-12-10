"""Read-only queries behind the Ask lab page (/ask/lab). Plain SQL, no model calls.

Each function takes an open psycopg connection, like app/tools.py and app/dashboard.py.
"""

from app.epss_history import cve_history, loaded_days

SPARK_POINTS = 60  # enough for a 120-px sparkline; the full history is on /cve/<id>


def meta(conn):
    """What the Ask page shows before a question: how fresh the data is, a few
    headline numbers, and starter questions built from today's data."""
    kev_total, ransomware, last_30, kev_as_of = conn.execute(
        """
        SELECT count(*),
               count(*) FILTER (WHERE ransomware_use = 'Known'),
               count(*) FILTER (WHERE date_added > current_date - 30),
               max(date_added)
        FROM kev
        """
    ).fetchone()
    epss_as_of, epss_model, epss_total = conn.execute(
        "SELECT max(score_date), max(model_version), count(*) FROM epss"
    ).fetchone()
    docs = dict(conn.execute("SELECT source, count(*) FROM documents GROUP BY 1").fetchall())
    days = loaded_days(conn)

    # Starters: the vendor with the most KEV additions in the last 90 days, and the
    # recent KEV addition with the highest EPSS. Both change as the data does.
    hot = conn.execute(
        """
        SELECT vendor_project FROM kev
        WHERE date_added > current_date - 90
        GROUP BY 1 ORDER BY count(*) DESC, 1 LIMIT 1
        """
    ).fetchone()
    risky = conn.execute(
        """
        SELECT k.cve_id FROM kev k JOIN epss e USING (cve_id)
        WHERE k.date_added > current_date - 30
        ORDER BY e.epss DESC LIMIT 1
        """
    ).fetchone()
    # The days the EPSS model changed within the loaded history: sparklines mark them,
    # because every score moves that day.
    changes = [
        {"date": b["score_date"].isoformat(), "from": a["model_version"], "to": b["model_version"]}
        for a, b in zip(days, days[1:])
        if a["model_version"] != b["model_version"]
    ]
    vendor = hot[0] if hot else "Fortinet"
    cve = risky[0] if risky else "CVE-2021-44228"

    return {
        "kev": {
            "as_of": kev_as_of.isoformat() if kev_as_of else None,
            "total": kev_total,
            "ransomware": ransomware,
            "last_30_days": last_30,
        },
        "epss": {
            "as_of": epss_as_of.isoformat() if epss_as_of else None,
            "model_version": epss_model,
            "total": epss_total,
            "history_days": len(days),
            "history_start": days[0]["score_date"].isoformat() if days else None,
            "model_changes": changes,
        },
        "documents": {"kev": docs.get("kev", 0), "attack": docs.get("attack", 0)},
        "starters": [
            {"kind": "Prioritize", "question": f"What should I patch first among {vendor} KEVs?"},
            {"kind": "Look up", "question": f"What is the EPSS score for {cve}?"},
            {"kind": "Filter", "question": "Which KEVs used in ransomware campaigns were added in the last 30 days?"},
            {"kind": "Techniques", "question": "Which ATT&CK techniques relate to dumping credentials?"},
        ],
    }


def cve_cards(conn, cve_ids):
    """Short facts per CVE for the chips and hover cards: KEV summary, current EPSS,
    and a downsampled EPSS history for a sparkline. CVEs in neither KEV nor EPSS
    come back with found=False, so the page can flag IDs the data does not know."""
    rows = conn.execute(
        """
        SELECT ids.cve_id, k.vendor_project, k.product, k.vulnerability_name, k.date_added,
               k.due_date, k.ransomware_use = 'Known', e.epss, e.percentile, e.score_date
        FROM unnest(%s::text[]) AS ids(cve_id)
        LEFT JOIN kev k USING (cve_id)
        LEFT JOIN epss e USING (cve_id)
        """,
        (list(cve_ids),),
    ).fetchall()

    cards = {}
    for cve_id, vendor, product, name, added, due, ransom, epss, pctl, scored in rows:
        in_kev = vendor is not None
        history = cve_history(conn, cve_id) if (in_kev or epss is not None) else []
        step = max(1, -(-len(history) // SPARK_POINTS))  # ceil division
        spark = [[d.isoformat(), e] for d, e, _ in history[::step]]
        if history and spark[-1][0] != history[-1][0].isoformat():
            spark.append([history[-1][0].isoformat(), history[-1][1]])  # always end on the latest point
        cards[cve_id] = {
            "cve_id": cve_id,
            "found": in_kev or epss is not None,
            "in_kev": in_kev,
            "vendor_project": vendor,
            "product": product,
            "vulnerability_name": name,
            "date_added": added.isoformat() if added else None,
            "due_date": due.isoformat() if due else None,
            "ransomware": bool(ransom),
            "epss": epss,
            "percentile": pctl,
            "score_date": scored.isoformat() if scored else None,
            "spark": spark,
        }
    return cards
