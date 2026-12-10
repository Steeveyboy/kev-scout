"""Reading EPSS history. The one place that knows how history is stored.

Everything that needs a past EPSS score (the CVE page, the risk index, the
digest) reads it through these three functions, so the storage underneath can
change without touching the readers.

Storage (feature #6 option 3, "store only changes"): epss_changes holds one row
per CVE per day on which its epss score changed, keyed (cve_id, score_date). A
CVE's score on day X is its latest row on or before X; a row with epss NULL means
the CVE stopped being scored that day. A baseline day (the first day, and every
day the EPSS model_version changes) stores every CVE, so no row before the latest
baseline is needed to rebuild a later day. scripts/ingest.py writes it.

epss is exact for every day. percentile is exact on the day a row was stored and
carried until the next one, which comes when epss changes or the percentile has
moved 0.01 or more from the stored value (PERCENTILE_STEP in scripts/ingest.py).
So a percentile from here is within 0.01 of the published one. The percentile is a
rank among all CVEs and shifts a little for nearly every CVE every day; storing
every shift would mean storing nearly every row.
"""

# Every CVE's (cve_id, epss, percentile) as of %(day)s, which must be a scored day.
# The latest row per CVE, read from %(baseline)s, the last baseline on or before
# the day: it has a row for every CVE alive then, so nothing older can matter.
# Get both parameters from day_state_params(). The baseline is passed as a value,
# not a subquery, so the planner knows how much it reads and picks the primary key
# read backwards (cve_id DESC: it includes epss and percentile): an index-only scan
# with no sort: about 0.7 s for 420k CVEs (1.1 s fetched) instead of 4-9 s sorting on
# disk. For early days the planner may still choose a sort (about 1.2 s).
# scripts/ingest.py uses it too, to diff a new day against the day before.
DAY_STATE = """
SELECT cve_id, epss, percentile FROM (
    SELECT DISTINCT ON (cve_id) cve_id, epss, percentile
    FROM epss_changes
    WHERE score_date <= %(day)s AND score_date >= %(baseline)s
    ORDER BY cve_id DESC, score_date DESC
) latest
WHERE epss IS NOT NULL
"""


def day_state_params(conn, day):
    """The parameters for DAY_STATE: the day and its last baseline on or before it."""
    baseline = conn.execute(
        "SELECT max(score_date) FROM epss_history_days WHERE is_baseline AND score_date <= %s", (day,)
    ).fetchone()[0]
    return {"day": day, "baseline": baseline}


# Above this many CVEs, scores_on() rebuilds the whole day and picks from it: one
# index scan beats that many separate lookups (150k: ~1.6 s as lookups, ~1.2 s this way).
WHOLE_DAY_ABOVE = 20_000

# The scored day on or before %(day)s that answers for it (NULL if none).
AS_OF = """
SELECT max(score_date) FROM epss_history_days
WHERE score_date <= %(day)s AND thinned_at IS NULL AND cves_scored > 0
"""


def loaded_days(conn):
    """Every loaded history day, oldest first.

    Returns a list of dicts: score_date, model_version, thinned. A thinned day
    (the old make thin) is listed but has no scores of its own: scores_on() for
    that date answers from the nearest earlier day that has them.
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
    epss is exactly that day's score; percentile is the one stored with the CVE's
    last row on or before as_of, within 0.01 of that day's (module docstring).
    With cve_ids, only those CVEs are looked up; a CVE with no score is absent
    from the dict.

    The answer is the same as with the old one-row-per-day storage, as_of
    included. Change-only storage could drop the as_of step (the latest change
    on or before `day` is the same score), but as_of is part of the contract:
    readers such as the risk index report it, and it must match across storage.
    """
    as_of = conn.execute(AS_OF, {"day": day}).fetchone()[0]
    if as_of is None:
        return None, {}

    if cve_ids is not None and len(cve_ids) > WHOLE_DAY_ABOVE:
        _, scores = scores_on(conn, as_of)
        return as_of, {c: scores[c] for c in cve_ids if c in scores}
    if cve_ids is None:
        rows = conn.execute(DAY_STATE, day_state_params(conn, as_of)).fetchall()
    else:
        # One primary-key probe per CVE: its latest row on or before as_of.
        rows = conn.execute(
            """
            SELECT c.cve_id, x.epss, x.percentile
            FROM unnest(%(ids)s::text[]) AS c(cve_id)
            CROSS JOIN LATERAL (
                SELECT epss, percentile FROM epss_changes e
                WHERE e.cve_id = c.cve_id AND e.score_date <= %(day)s
                ORDER BY e.score_date DESC LIMIT 1
            ) x
            WHERE x.epss IS NOT NULL
            """,
            {"ids": list(cve_ids), "day": as_of},
        ).fetchall()
    return as_of, {c: (e, p) for c, e, p in rows}


def cve_history(conn, cve_id):
    """One CVE's EPSS history as points, oldest first: [(score_date, epss, percentile)].

    Each value holds until the next point. With change-only storage there is a
    point only where the score changed, where the percentile moved 0.01 or more,
    and on each baseline day (the first day and each model change, where every
    CVE is stored). So consecutive points can have the same epss. Readers must not
    assume one point per day. The day a CVE stops being scored is stored
    (epss NULL) but not returned here: its last value is simply the last point.
    """
    # The primary key starts with cve_id: one index range.
    return conn.execute(
        """
        SELECT score_date, epss, percentile FROM epss_changes
        WHERE cve_id = %s AND epss IS NOT NULL
        ORDER BY score_date
        """,
        (cve_id,),
    ).fetchall()


def storage(conn):
    """How much the change-only storage saves, from the per-day counts ingest keeps:
    rows stored in epss_changes, and the CVE-days they stand for (one per CVE per
    scored day). Returns a dict: days, baselines, rows_stored, cve_days."""
    days, baselines, rows, cve_days = conn.execute(
        """
        SELECT count(*) FILTER (WHERE thinned_at IS NULL AND cves_scored > 0),
               count(*) FILTER (WHERE is_baseline),
               coalesce(sum(changes_stored), 0), coalesce(sum(cves_scored), 0)
        FROM epss_history_days
        """
    ).fetchone()
    return {"days": days, "baselines": baselines, "rows_stored": rows, "cve_days": cve_days}
