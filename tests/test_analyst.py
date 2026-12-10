"""The index analyst's deterministic tools (app/index_tools.py) against tests/oracle.py.

Needs the index computed (make index). No model calls.

    uv run --env-file .env pytest tests/test_analyst.py
"""

import math
import os
from datetime import date

import psycopg
import pytest

from app.dashboard import cve_detail
from app.index_tools import get_cve, index_attribution, index_events, kev_added
from app.risk_index import HALT_DAYS
from oracle import (expected_kev_added, expected_kev_events, expected_kev_join_days, expected_kev_levels,
                    load_index_inputs, load_rows)

pytestmark = pytest.mark.skipif(
    not os.environ.get("DATABASE_URL"), reason="DATABASE_URL is not set"
)


@pytest.fixture(scope="module")
def conn():
    with psycopg.connect(os.environ["DATABASE_URL"]) as c:
        if not c.execute("SELECT to_regclass('index_daily') IS NOT NULL AND EXISTS (SELECT 1 FROM index_daily)").fetchone()[0]:
            pytest.skip("index_daily is empty: run make index")
        yield c


@pytest.fixture(scope="module")
def inputs(conn):
    return load_index_inputs(conn)


@pytest.fixture(scope="module")
def kev_days(conn):
    return [d for (d,) in conn.execute(
        "SELECT score_date FROM index_daily WHERE index_id = 'kev' ORDER BY score_date").fetchall()]


# --- index_events ------------------------------------------------------------------------


def test_index_events_match_oracle_every_day(conn, inputs, kev_days):
    expected = expected_kev_events(*inputs, halt_days=HALT_DAYS)
    assert set(expected) == set(kev_days)
    for d in kev_days:
        got = index_events(conn, d.isoformat())
        exp = expected[d]
        kinds = {e["kind"] for e in got["events"]}
        assert got["halted"] == exp["halted"], d
        assert got["split"] == exp["split"] == ("split" in kinds), d
        additions = [e for e in got["events"] if e["kind"] == "addition"]
        if exp["additions"]:
            assert len(additions) == 1, d
            assert additions[0]["count"] == len(exp["additions"]), d
            assert set(additions[0]["cves"]) <= exp["additions"], d
        else:
            assert not additions, d


def test_index_events_trap_days(conn):
    split = index_events(conn, "2026-06-15")
    assert split["split"] and any(e["kind"] == "split" for e in split["events"])
    resumed = index_events(conn, "2026-12-01")
    assert resumed["resumed_after_halt"] and not resumed["halted"]
    assert resumed["halt_days_skipped"] == sorted(h.isoformat() for h in HALT_DAYS)
    assert not resumed["weekly_point"] and resumed["move_spans_days"] == 7 and resumed["halted_days"] == 6
    assert "after the halt" in resumed["move_meaning"] and "not a weekly point" in resumed["move_meaning"]
    assert split["move_spans_days"] == 7 and "week" in split["move_meaning"]
    assert index_events(conn, "2026-09-24")["move_meaning"].startswith("this move covers 1 day")
    halted = index_events(conn, "2026-11-26")
    assert halted["halted"] and not halted["resumed_after_halt"]
    assert index_events(conn, "2026-09-24")["monthly_rescoring_window"]
    assert not index_events(conn, "2026-12-01")["monthly_rescoring_window"]


def test_index_events_bad_input(conn):
    assert "error" in index_events(conn, "yesterday")
    assert "error" in index_events(conn, "2026-12-01", index="nasdaq")
    assert "error" in index_events(conn, "1999-01-01")


# --- index_attribution -------------------------------------------------------------------


def test_index_attribution_matches_oracle_levels(conn, inputs, kev_days):
    levels = expected_kev_levels(*inputs, halt_days=HALT_DAYS)
    for d in ["2026-12-01", "2026-09-24", "2026-10-25", "2026-06-29"]:
        got = index_attribution(conn, d)
        prev = date.fromisoformat(got["prev_date"])
        want_pct = (levels[date.fromisoformat(d)] / levels[prev] - 1) * 100
        assert got["move_pct"] == pytest.approx(want_pct, abs=0.0005), d
        assert got["sum_of_contributions"] == pytest.approx(got["move_points"], abs=1e-4), d
        assert math.fsum(s["contribution_points"] for s in got["by_sector"]) == pytest.approx(got["move_points"], abs=1e-3), d
        top = got["top_contributions"]
        assert len(top) == 10
        assert [abs(c["contribution_points"]) for c in top] == sorted((abs(c["contribution_points"]) for c in top), reverse=True)
        for c in top:
            assert c["epss_change"] == pytest.approx(c["epss_now"] - c["epss_was"], abs=2e-5)


def test_index_attribution_split_and_halt(conn):
    split = index_attribution(conn, "2026-06-15")
    assert split["move_points"] == 0 and "split" in split["reason"] and "top_contributions" not in split
    halt = index_attribution(conn, "2026-11-27")
    assert "halt" in halt["reason"] and halt["move_pct"] == 0


# --- kev_added -----------------------------------------------------------------------------


@pytest.mark.parametrize("day,since", [("2026-12-01", None), ("2026-12-01", "2026-11-24"),
                                       ("2026-09-09", None), ("2026-06-15", "2026-06-08"), ("2026-01-03", None)])
def test_kev_added_matches_oracle(conn, inputs, day, since):
    got = kev_added(conn, day, since=since)
    d, s = date.fromisoformat(day), date.fromisoformat(since) if since else None
    joins = expected_kev_join_days(*inputs, halt_days=HALT_DAYS)
    in_window = expected_kev_added(load_rows(conn), d, s)
    ids = {r["cve_id"] for r in in_window}
    joined_today = sorted((r for r in load_rows(conn) if joins.get(r["cve_id"]) == d and r["cve_id"] not in ids),
                          key=lambda r: (r["date_added"], r["cve_id"]))
    exp = sorted(in_window + joined_today, key=lambda r: (r["date_added"], r["cve_id"]))
    assert [(r["cve_id"], r["vendor_project"], r["product"], r["ransomware"]) for r in got["results"]] == [
        (r["cve_id"], r["vendor_project"], r["product"], r["ransomware_use"] == "Known") for r in exp]
    for r in got["results"]:
        j = joins.get(r["cve_id"])
        assert r["joins_index_on"] == (j.isoformat() if j else None), r["cve_id"]
    assert got["joined_on_this_day"] == sum(1 for r in exp if joins.get(r["cve_id"]) == d)
    assert got["joined_on_this_day"] + got["joined_earlier"] + got["joins_later"] == len(exp)


def test_kev_added_0615_late_joiner(conn):
    """CVE-2026-20262 was added on 2026-06-15 but had no EPSS score until later: it joins 06-22."""
    got = kev_added(conn, "2026-06-15", since="2026-06-08")
    late = {r["cve_id"]: r for r in got["results"]}["CVE-2026-20262"]
    assert late["joins_index_on"] == "2026-06-22" and not late["joined_on_this_day"]
    assert got["joined_on_this_day"] == index_events(conn, "2026-06-15")["events"][0]["count"] == 6


def test_kev_added_bad_date(conn):
    assert "error" in kev_added(conn, "12/01/2026")


# --- get_cve -------------------------------------------------------------------------------


def test_get_cve_matches_cve_page(conn):
    got = get_cve(conn, " cve-2021-44228 ")
    full = cve_detail(conn, "CVE-2021-44228")
    assert got["found"] and got["kev"]["required_action"] == full["kev"]["required_action"]
    assert got["epss"] == full["epss"]
    assert got["history_points"] == len(full["history"])
    assert got["history_latest"] == full["history"][-10:]
    assert got["kev"]["sector"] == "Enterprise apps"
    row = conn.execute("SELECT notes, due_date FROM kev WHERE cve_id = 'CVE-2021-44228'").fetchone()
    assert got["kev"]["notes"] == row[0] and got["kev"]["due_date"] == row[1].isoformat()


def test_get_cve_not_found_and_bad_id(conn):
    assert get_cve(conn, "CVE-1999-0000001") == {"cve_id": "CVE-1999-0000001", "found": False}
    assert "error" in get_cve(conn, "log4shell")
