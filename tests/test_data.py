"""Checks on what ingest.py loaded (run ingest.py first).

    uv run --env-file .env pytest tests/test_data.py
"""

import datetime
import os
import sys
from pathlib import Path

import psycopg
import pytest

from app.epss_history import DAY_STATE, WHOLE_DAY_ABOVE, cve_history, day_state_params, loaded_days, scores_on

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
# unthinned daily days, and the latest day. Kinds the data lacks are left out.
def sample_days(conn, among):
    listed = [d for d in loaded_days(conn) if d["score_date"] in among or d["thinned"]]
    days = [d for d in listed if not d["thinned"]]
    if not days:
        return []
    pairs = list(zip(days, days[1:]))
    picks = {
        days[0]["score_date"],
        days[-1]["score_date"],
        next((d["score_date"] for d, before in zip(listed[1:], listed)
              if before["thinned"] and not d["thinned"] and d["score_date"] != days[0]["score_date"]), None),
        next((b["score_date"] for a, b in pairs if a["model_version"] != b["model_version"]), None),
        next((b["score_date"] for a, b in pairs if (b["score_date"] - a["score_date"]).days == 1), None),
    }
    return sorted(picks - {None})


def test_rebuilt_days_match_the_old_table(conn):
    """The oracle check, on a sample (make compact VERIFY=1 checks every day): scores_on()
    rebuilt from epss_changes gives the same CVEs with exactly the same epss as the day's
    rows in epss_history. Percentiles are exact on the days a CVE's row was stored (the
    KEV CVEs' history points), except on a day a backfill rewrote; in between they are
    carried, within 0.01."""
    if not has_table(conn, "epss_history"):
        pytest.skip("epss_history has been dropped: nothing to compare with")
    kev = [c for (c,) in conn.execute("SELECT cve_id FROM kev ORDER BY cve_id")]
    # Only days the old table holds (row_count > 0): days loaded since are not in it.
    in_old = {d for (d,) in conn.execute("SELECT score_date FROM epss_history_days WHERE row_count > 0")}
    rewritten = {d for (d,) in conn.execute("SELECT score_date FROM epss_history_days WHERE rewritten_at IS NOT NULL")}
    days = sample_days(conn, in_old)
    if not days:
        pytest.skip("no day is in both stores")
    for day in days:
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
            if score_date in rewritten:
                assert row[0] == epss and abs(row[1] - percentile) <= 0.0101, (cve, score_date)
            else:
                assert row == (epss, percentile), (cve, score_date)


def test_long_cve_lists_answer_like_short_ones(conn):
    """Above WHOLE_DAY_ABOVE ids, scores_on() rebuilds the whole day and picks from it.
    It must give what the per-CVE lookups give, on a baseline, the model change, a
    middle day and the latest day. Unknown ids are absent, and a generator works."""
    days = [d for d in loaded_days(conn) if not d["thinned"]]
    if not days:
        pytest.skip("no EPSS history loaded")
    change = next((b for a, b in zip(days, days[1:]) if a["model_version"] != b["model_version"]), None)
    picks = {days[0]["score_date"], days[len(days) // 2]["score_date"], days[-1]["score_date"]}
    if change:
        picks.add(change["score_date"])
    for day in sorted(picks):
        _, full = scores_on(conn, day)
        ids = sorted(full)[::10] + ["CVE-1999-99999", "CVE-2099-0001"]
        assert len(ids) > WHOLE_DAY_ABOVE, "too few CVEs to reach the whole-day path"
        _, long = scores_on(conn, day, (c for c in ids))
        assert long == {c: full[c] for c in ids if c in full}, day
        short = {}
        for i in range(0, len(ids), WHOLE_DAY_ABOVE):
            short.update(scores_on(conn, day, ids[i:i + WHOLE_DAY_ABOVE])[1])
        assert short == long, day


def ingest_module():
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
    import ingest
    return ingest


def test_storing_the_same_day_again_changes_nothing():
    """Re-running the daily ingest on the day in epss (store_day from the epss table)
    stores exactly the rows it stored before. Inside a transaction that is rolled back."""
    ingest = ingest_module()
    with psycopg.connect(os.environ["DATABASE_URL"]) as c, c.cursor() as cur:
        day, model = cur.execute("SELECT score_date, model_version FROM epss LIMIT 1").fetchone()
        info = "SELECT is_baseline, cves_scored, changes_stored FROM epss_history_days WHERE score_date = %s"
        before_info = cur.execute(info, (day,)).fetchone()
        if before_info is None:
            pytest.skip("the day in epss is not in the history")
        rows = "SELECT cve_id, epss, percentile FROM epss_changes WHERE score_date = %s ORDER BY cve_id"
        before = cur.execute(rows, (day,)).fetchall()
        cur.execute("CREATE TEMP TABLE day_scores AS SELECT cve_id, epss, percentile FROM epss")
        ingest.store_day(cur, day, model)
        assert cur.execute(rows, (day,)).fetchall() == before
        assert cur.execute(info, (day,)).fetchone() == before_info
        c.rollback()


def test_backfill_into_the_past_keeps_later_days():
    """Loading a day before the first one (synthetic scores: some changed, some gone,
    some new) stores it as a baseline and rewrites the old first day as a baseline of
    what it rebuilt to, marked rewritten_at. Every later day rebuilds exactly as before.
    Inside a transaction that is rolled back."""
    ingest = ingest_module()
    with psycopg.connect(os.environ["DATABASE_URL"]) as c, c.cursor() as cur:
        listed = loaded_days(c)
        days = [d for d in listed if not d["thinned"]]
        if not days:
            pytest.skip("no EPSS history loaded")
        first, second, last = days[0], days[min(1, len(days) - 1)], days[-1]
        new_day = listed[0]["score_date"] - datetime.timedelta(days=1)
        before = {d["score_date"]: scores_on(c, d["score_date"]) for d in (first, second, last)}

        cur.execute("CREATE TEMP TABLE day_scores AS " + DAY_STATE, day_state_params(cur, first["score_date"]))
        cur.execute("""
            UPDATE day_scores SET epss = least(epss + 0.001, 1)
            WHERE cve_id IN (SELECT cve_id FROM day_scores ORDER BY cve_id LIMIT 100)""")
        cur.execute("DELETE FROM day_scores WHERE cve_id IN (SELECT cve_id FROM day_scores ORDER BY cve_id DESC LIMIT 10)")
        cur.execute("INSERT INTO day_scores VALUES ('CVE-2099-0001', 0.5, 0.9), ('CVE-2099-0002', 0.01, 0.2)")
        synthetic = {k: (e, p) for k, e, p in cur.execute("SELECT * FROM day_scores")}

        ingest.store_day(cur, new_day, first["model_version"])
        assert scores_on(c, new_day) == (new_day, synthetic)
        for d, answer in before.items():
            assert scores_on(c, d) == answer, d
        flags = "SELECT is_baseline, rewritten_at IS NOT NULL FROM epss_history_days WHERE score_date = %s"
        assert cur.execute(flags, (new_day,)).fetchone() == (True, False)
        assert cur.execute(flags, (first["score_date"],)).fetchone() == (True, True)
        c.rollback()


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


def test_reads_fall_back_to_the_old_table_before_compaction():
    """While a day is not compacted yet (changes_stored NULL), app/epss_history.py reads
    epss_history, so the pages work between upgrading and make compact. Simulated in a
    transaction that is rolled back; the answers keep the same CVEs and epss."""
    with psycopg.connect(os.environ["DATABASE_URL"]) as c:
        if not has_table(c, "epss_history"):
            pytest.skip("epss_history has been dropped")
        day = c.execute("SELECT max(score_date) FROM epss_history_days WHERE row_count > 0").fetchone()[0]
        if day is None:
            pytest.skip("the old table has no days")
        kev = [k for (k,) in c.execute("SELECT cve_id FROM kev")]
        new = scores_on(c, day, kev)
        new_history = cve_history(c, "CVE-2021-44228")
        c.execute("UPDATE epss_history_days SET changes_stored = NULL WHERE score_date = %s", (day,))
        old = scores_on(c, day, kev)
        assert old[0] == new[0] and {k: e for k, (e, _) in old[1].items()} == {k: e for k, (e, _) in new[1].items()}
        old_history = cve_history(c, "CVE-2021-44228")
        assert len(old_history) >= len(new_history)  # the old store has a point for every day
        assert {p[0] for p in new_history if p[0] <= day} <= {p[0] for p in old_history}
        c.rollback()
