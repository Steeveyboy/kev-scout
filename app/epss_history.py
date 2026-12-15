"""Reading EPSS history. The one place that knows how history is stored.

Everything that needs a past EPSS score (the CVE page, the risk index, the
digest) reads it through these functions, so the storage underneath can
change (one row per CVE per day today; only changed scores later, feature #6
option 3) without touching the readers.

Each function takes an open psycopg connection, like app/tools.py.
"""


def loaded_days(conn):
    """Every loaded history day, oldest first.

    Returns a list of dicts: score_date, model_version, thinned. A thinned day
    (make thin) is listed but has no scores of its own: scores_on() for that
    date answers from the nearest earlier day that has them.
    """
    rows = conn.execute(
        """
        SELECT score_date, model_version, thinned_at IS NOT NULL
        FROM epss_history_days
        ORDER BY score_date
        """
    ).fetchall()
    return [{"score_date": d, "model_version": m, "thinned": t} for d, m, t in rows]


def scores_on(conn, day, cve_ids=None):
    """EPSS scores as known on `day`.

    Answers from the nearest loaded, unthinned day on or before `day`.
    Returns (as_of, scores): as_of is the date the scores come from (None if no
    history reaches back that far), and scores is {cve_id: (epss, percentile)}.
    With cve_ids, only those CVEs are looked up; a CVE with no score is absent
    from the dict.
    """
    row = conn.execute(
        """
        SELECT max(score_date) FROM epss_history_days
        WHERE score_date <= %s AND thinned_at IS NULL AND row_count > 0
        """,
        (day,),
    ).fetchone()
    as_of = row[0]
    if as_of is None:
        return None, {}

    # epss_history is keyed (score_date, cve_id): one day, optionally narrowed
    # to a list of CVEs, is a primary-key range or a set of key probes.
    if cve_ids is None:
        rows = conn.execute(
            "SELECT cve_id, epss, percentile FROM epss_history WHERE score_date = %s",
            (as_of,),
        ).fetchall()
    else:
        rows = conn.execute(
            """
            SELECT cve_id, epss, percentile FROM epss_history
            WHERE score_date = %s AND cve_id = ANY(%s)
            """,
            (as_of, list(cve_ids)),
        ).fetchall()
    return as_of, {c: (e, p) for c, e, p in rows}


def cve_history(conn, cve_id):
    """One CVE's EPSS history as points, oldest first: [(score_date, epss, percentile)].

    Each value holds until the next point. With daily storage there is a point
    for every loaded day that has scores; with change-only storage there is a
    point only where the score changed. Readers must not assume one point per day.
    """
    # epss_history is keyed (score_date, cve_id), so "WHERE cve_id = X" alone would
    # read the whole table. Instead, look the CVE up once per loaded day: one
    # primary-key probe each. Thinned days are listed too and simply return no row.
    return conn.execute(
        """
        SELECT h.score_date, h.epss, h.percentile
        FROM epss_history_days d
        JOIN epss_history h ON h.score_date = d.score_date AND h.cve_id = %s
        ORDER BY h.score_date
        """,
        (cve_id,),
    ).fetchall()


def cve_scored_until(conn, cve_id):
    """The day EPSS stopped scoring this CVE, if it has, else None: the first scored
    day after its last row. Its last cve_history() point holds until then, not to
    the end of the history (the CVE page draws it that way)."""
    # Same per-day primary-key probes as cve_history, then one look at the day list.
    row = conn.execute(
        """
        SELECT min(score_date) FROM epss_history_days
        WHERE thinned_at IS NULL AND row_count > 0
          AND score_date > (
            SELECT max(h.score_date)
            FROM epss_history_days d
            JOIN epss_history h ON h.score_date = d.score_date AND h.cve_id = %s
          )
        """,
        (cve_id,),
    ).fetchone()
    return row[0] if row else None
