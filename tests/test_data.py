"""Checks on what ingest.py loaded (run ingest.py first).

    uv run --env-file .env pytest tests/test_data.py
"""

import datetime
import os

import psycopg
import pytest

from app.epss_history import cve_history, loaded_days, scores_on

pytestmark = pytest.mark.skipif(
    not os.environ.get("DATABASE_URL"), reason="DATABASE_URL is not set"
)


@pytest.fixture(scope="module")
def conn():
    with psycopg.connect(os.environ["DATABASE_URL"]) as c:
        yield c


def has_table(conn, name):
    return conn.execute("SELECT to_regclass(%s)", (name,)).fetchone()[0] is not None


# --- epss_changes: EPSS history storing only changes (feature #6 option 3) -----------


def test_history_has_the_current_epss_day(conn):
    """ingest.py stores the day in epss: rebuilt from epss_changes, it is the same CVEs
    with the same epss scores."""
    score_date = conn.execute("SELECT max(score_date) FROM epss").fetchone()[0]
    as_of, scores = scores_on(conn, score_date)
    assert as_of == score_date
    current = {c: e for c, e in conn.execute("SELECT cve_id, epss FROM epss")}
    assert {c: e for c, (e, _) in scores.items()} == current


def test_nothing_left_to_compact(conn):
    """Every listed day is in epss_changes (changes_stored set). If not, ingest refuses to
    run: make compact."""
    assert conn.execute("SELECT count(*) FROM epss_history_days WHERE changes_stored IS NULL").fetchone()[0] == 0


def test_history_days_match_their_rows(conn):
    """Every day in epss_history_days has exactly the epss_changes rows it says
    (changes_stored; 0 for a thinned day), and no rows lack a day. A mismatch means a
    compact, backfill or append half-finished."""
    bad = conn.execute(
        """
        SELECT coalesce(d.score_date, c.score_date), d.changes_stored, c.n
        FROM epss_history_days d
        FULL JOIN (SELECT score_date, count(*) AS n FROM epss_changes GROUP BY score_date) c USING (score_date)
        WHERE d.changes_stored IS DISTINCT FROM coalesce(c.n, 0)
        """
    ).fetchall()
    assert bad == []


def test_old_history_days_match_their_rows(conn):
    """The old epss_history table (kept as the reference until dropped) still has exactly
    row_count rows per day: compacting only reads it."""
    if not has_table(conn, "epss_history"):
        pytest.skip("epss_history has been dropped")
    bad = conn.execute(
        """
        SELECT coalesce(d.score_date, h.score_date), d.row_count, h.n
        FROM epss_history_days d
        FULL JOIN (SELECT score_date, count(*) AS n FROM epss_history GROUP BY score_date) h USING (score_date)
        WHERE d.row_count IS DISTINCT FROM coalesce(h.n, 0)
        """
    ).fetchall()
    assert bad == []


def test_thinned_days_are_listed_but_store_nothing(conn):
    """A day the old --epss-thin cut is still listed (so the backfill never reloads it) but
    has no scores: no rows, no CVE count, not a baseline. Thinning only ever cut
    non-Mondays, and left row_count 0."""
    bad = conn.execute(
        """
        SELECT score_date FROM epss_history_days
        WHERE thinned_at IS NOT NULL
          AND (changes_stored <> 0 OR cves_scored IS NOT NULL OR is_baseline
               OR extract(isodow FROM score_date) = 1 OR row_count <> 0)
        """
    ).fetchall()
    assert bad == []


def test_history_key_is_cve_then_date(conn):
    """One row per CVE per day at most, and keyed by CVE first, so "a CVE's latest row on
    or before a day" is one index range."""
    pk = conn.execute(
        "SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = 'epss_changes'::regclass AND contype = 'p'"
    ).fetchone()[0]
    assert pk == "PRIMARY KEY (cve_id, score_date) INCLUDE (epss, percentile)"


def test_baselines_include_the_first_day_and_model_changes(conn):
    """The first scored day and every day whose model differs from the scored day before
    are baselines (a backfill into the past also makes the day after the loaded day one),
    and a baseline stores every CVE scored that day."""
    bad = conn.execute(
        """
        SELECT score_date, is_baseline, prev_model, model_version, cves_scored, changes_stored FROM (
            SELECT *, lag(model_version) OVER (ORDER BY score_date) AS prev_model
            FROM epss_history_days WHERE thinned_at IS NULL AND cves_scored > 0
        ) d
        WHERE ((prev_model IS NULL OR prev_model <> model_version) AND NOT is_baseline)
           OR (is_baseline AND changes_stored < cves_scored)
        """
    ).fetchall()
    assert bad == []


def test_rows_on_ordinary_days_are_changes(conn):
    """Outside baseline days, a row is stored only when the CVE's epss differs from its
    row before, its percentile moved at least 0.01 from it, or it is new (or back after
    a NULL row). A repeat would mean the diff stored a score that had not changed."""
    repeats = conn.execute(
        """
        SELECT count(*) FROM (
            SELECT c.score_date, c.epss, c.percentile,
                   lag(c.epss) OVER w AS epss_before, lag(c.percentile) OVER w AS pct_before
            FROM epss_changes c
            WINDOW w AS (PARTITION BY c.cve_id ORDER BY c.score_date)
        ) r
        JOIN epss_history_days d USING (score_date)
        WHERE NOT d.is_baseline AND r.epss IS NOT DISTINCT FROM r.epss_before
          AND abs(r.percentile - r.pct_before) < 0.01
        """
    ).fetchone()[0]
    assert repeats == 0


# Days checked against the old table: the first scored day (a baseline), the first
# scored day after a run of thinned days, the model change, the first of the
# unthinned daily days, and the latest day.
def sample_days(conn, among):
    listed = [d for d in loaded_days(conn) if d["score_date"] in among or d["thinned"]]
    days = [d for d in listed if not d["thinned"]]
    after_thinned = next(
        d["score_date"] for d, before in zip(listed[1:], listed) if before["thinned"] and not d["thinned"]
        and d["score_date"] != days[0]["score_date"]
    )
    model_change = next(b["score_date"] for a, b in zip(days, days[1:]) if a["model_version"] != b["model_version"])
    daily = next(b["score_date"] for a, b in zip(days, days[1:]) if (b["score_date"] - a["score_date"]).days == 1)
    return sorted({days[0]["score_date"], after_thinned, model_change, daily, days[-1]["score_date"]})


def test_rebuilt_days_match_the_old_table(conn):
    """The oracle check, on a sample (make compact VERIFY=1 checks every day): scores_on()
    rebuilt from epss_changes gives the same CVEs with exactly the same epss as the day's
    rows in epss_history. Percentiles are exact on the days a CVE's row was stored (the
    KEV CVEs' history points); in between they are carried, within 0.01."""
    if not has_table(conn, "epss_history"):
        pytest.skip("epss_history has been dropped: nothing to compare with")
    kev = [c for (c,) in conn.execute("SELECT cve_id FROM kev ORDER BY cve_id")]
    # Only days the old table holds (row_count > 0): days loaded since are not in it.
    in_old = {d for (d,) in conn.execute("SELECT score_date FROM epss_history_days WHERE row_count > 0")}
    for day in sample_days(conn, in_old):
        as_of, scores = scores_on(conn, day)
        assert as_of == day
        old = {c: (e, p) for c, e, p in conn.execute(
            "SELECT cve_id, epss, percentile FROM epss_history WHERE score_date = %s", (day,))}
        assert scores.keys() == old.keys(), day
        assert all(scores[c][0] == old[c][0] for c in old), day
        assert max(abs(scores[c][1] - old[c][1]) for c in old) <= 0.0101, day  # float32 rounding
        # The list form answers the same as the full day.
        _, some = scores_on(conn, day, kev)
        assert some == {c: scores[c] for c in kev if c in scores}, day
    for cve in kev[:200]:
        for score_date, epss, percentile in cve_history(conn, cve):
            if score_date not in in_old:
                continue
            row = conn.execute(
                "SELECT epss, percentile FROM epss_history WHERE score_date = %s AND cve_id = %s", (score_date, cve)
            ).fetchone()
            assert row == (epss, percentile), (cve, score_date)


def test_thinned_day_answers_from_the_day_before(conn):
    """scores_on() for a thinned day answers as of the nearest earlier scored day."""
    listed = loaded_days(conn)
    pair = next(((a, b) for a, b in zip(listed, listed[1:]) if not a["thinned"] and b["thinned"]), None)
    if pair is None:
        pytest.skip("no thinned days")
    as_of, _ = scores_on(conn, pair[1]["score_date"], ["CVE-2021-44228"])
    assert as_of == pair[0]["score_date"]
    assert scores_on(conn, listed[0]["score_date"] - datetime.timedelta(days=1)) == (None, {})


def test_every_loaded_day_has_stats(conn):
    """ingest.py computes epss_history_stats for each day it loads, and catches up older days.
    For a scored day, the stats count every CVE scored that day."""
    bad = conn.execute(
        """
        SELECT d.score_date, d.cves_scored, s.cves FROM epss_history_days d
        LEFT JOIN epss_history_stats s USING (score_date)
        WHERE d.thinned_at IS NULL AND d.cves_scored > 0 AND s.cves IS DISTINCT FROM d.cves_scored
        """
    ).fetchall()
    assert bad == []


def test_movers_are_complete_and_ranked(conn):
    """Each stored (day, window, direction) has ranks 1..n with no gaps, and rank 1 is the
    biggest move: risers' change never goes up with rank, fallers' never goes down.
    An empty table passes: make movers has not run yet."""
    gaps = conn.execute(
        """
        SELECT score_date, window_days, direction FROM epss_movers
        GROUP BY 1, 2, 3 HAVING min(rank) <> 1 OR max(rank) <> count(*)
        """
    ).fetchall()
    out_of_order = conn.execute(
        """
        SELECT score_date, window_days, direction, rank FROM (
            SELECT *, lag(change) OVER (PARTITION BY score_date, window_days, direction ORDER BY rank) AS prev
            FROM epss_movers
        ) m
        WHERE CASE direction WHEN 'riser' THEN change > prev ELSE change < prev END
        """
    ).fetchall()
    assert gaps == [] and out_of_order == []
