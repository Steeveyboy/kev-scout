"""Checks on what ingest.py loaded (run ingest.py first).

    uv run --env-file .env pytest tests/test_data.py
"""

import os

import psycopg
import pytest

pytestmark = pytest.mark.skipif(
    not os.environ.get("DATABASE_URL"), reason="DATABASE_URL is not set"
)


@pytest.fixture(scope="module")
def conn():
    with psycopg.connect(os.environ["DATABASE_URL"]) as c:
        yield c


def test_history_has_the_current_epss_day(conn):
    """ingest.py appends the day in epss to epss_history: same date, same rows."""
    score_date, current = conn.execute("SELECT max(score_date), count(*) FROM epss").fetchone()
    in_history = conn.execute("SELECT count(*) FROM epss_history WHERE score_date = %s", (score_date,)).fetchone()[0]
    assert in_history == current


def test_history_days_match_their_rows(conn):
    """Every day in epss_history_days has exactly the rows it says (0 once thinned),
    and no rows lack a day. A mismatch means a backfill, append or thin half-finished."""
    bad = conn.execute(
        """
        SELECT coalesce(d.score_date, h.score_date), d.row_count, h.n
        FROM epss_history_days d
        FULL JOIN (SELECT score_date, count(*) AS n FROM epss_history GROUP BY score_date) h USING (score_date)
        WHERE d.row_count IS DISTINCT FROM coalesce(h.n, 0)
        """
    ).fetchall()
    assert bad == []


def test_thinning_only_removes_non_mondays(conn):
    """--epss-thin keeps Mondays; a thinned day has row_count 0 and a thinned_at time."""
    bad = conn.execute(
        """
        SELECT score_date, row_count FROM epss_history_days
        WHERE thinned_at IS NOT NULL AND (extract(isodow FROM score_date) = 1 OR row_count <> 0)
        """
    ).fetchall()
    assert bad == []


def test_history_one_score_per_cve_per_day(conn):
    """The primary key guarantees this; the check documents the intent."""
    pk = conn.execute(
        "SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = 'epss_history'::regclass AND contype = 'p'"
    ).fetchone()[0]
    assert pk == "PRIMARY KEY (score_date, cve_id)"


def test_every_loaded_day_has_stats(conn):
    """ingest.py computes epss_history_stats for each day it loads, and catches up older days.
    For a day that still has its rows, the stats count every row."""
    bad = conn.execute(
        """
        SELECT d.score_date, d.row_count, s.cves FROM epss_history_days d
        LEFT JOIN epss_history_stats s USING (score_date)
        WHERE d.row_count > 0 AND s.cves IS DISTINCT FROM d.row_count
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
