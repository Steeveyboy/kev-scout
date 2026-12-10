"""Risk index tests (feature #20) against the local database.

Run make index (scripts/ingest.py --index) first. The KEV Blue Chip levels in
index_daily are compared with tests/oracle.py, which recomputes them in plain
Python from the raw KEV and EPSS rows with a different formulation (chain-linked
ratios instead of a divisor).

    uv run --env-file .env pytest tests/test_index.py
    RUN_SLOW=1 uv run --env-file .env pytest tests/test_index.py   # also runs --index twice (~6 min)
"""

import importlib.util
import os
from datetime import timedelta
from pathlib import Path

import psycopg
import pytest

from app.epss_history import scores_on
from app.risk_index import (BROAD_THRESHOLD, HALT_DAYS, NOT_IN_KEV, attribution, components, contributions,
                            prices_as_of, report)
from oracle import EXPECTED_SECTORS, expected_kev_levels, load_index_inputs, load_kev_vendors

pytestmark = pytest.mark.skipif(
    not os.environ.get("DATABASE_URL"), reason="DATABASE_URL is not set"
)

REL = 1e-9  # both sides are float sums of the same scores; only rounding differs


@pytest.fixture(scope="module")
def conn():
    with psycopg.connect(os.environ["DATABASE_URL"]) as c:
        if not c.execute("SELECT to_regclass('index_daily') IS NOT NULL AND EXISTS (SELECT 1 FROM index_daily)").fetchone()[0]:
            pytest.skip("index_daily is empty: run make index")
        yield c


@pytest.fixture(scope="module")
def levels(conn):
    """index_daily's KEV Blue Chip levels: {date: row dict}."""
    rows = conn.execute(
        "SELECT score_date, level, prev_date, divisor, halted, split FROM index_daily WHERE index_id = 'kev'"
    ).fetchall()
    return {d: {"level": l, "prev_date": p, "divisor": dv, "halted": h, "split": s} for d, l, p, dv, h, s in rows}


@pytest.fixture(scope="module")
def inputs(conn):
    return load_index_inputs(conn)


@pytest.fixture(scope="module")
def oracle_levels(inputs):
    return expected_kev_levels(*inputs, halt_days=HALT_DAYS)


def kev_event_days(conn, kind):
    return [d for (d,) in conn.execute(
        "SELECT event_date FROM index_events WHERE index_id = 'kev' AND kind = %s ORDER BY event_date", (kind,)
    ).fetchall()]


def test_same_days_as_oracle(levels, oracle_levels):
    assert sorted(levels) == sorted(oracle_levels)


def test_base_day_is_100(levels):
    first = min(levels)
    assert levels[first]["level"] == 100.0
    assert levels[first]["prev_date"] is None


def test_normal_day(conn, levels, oracle_levels):
    """A daily-era day with no event at all: the plain sum / divisor."""
    events = set(kev_event_days(conn, "addition")) | set(kev_event_days(conn, "split"))
    normal = [d for d, r in sorted(levels.items())
              if r["prev_date"] and d - r["prev_date"] == timedelta(days=1)
              and d not in events and not r["halted"] and not r["split"]]
    assert normal, "no normal daily day to check"
    day = normal[-1]
    assert levels[day]["level"] == pytest.approx(oracle_levels[day], rel=REL)


def test_split_day(conn, levels, oracle_levels):
    """The 2026-06-15 model change: level held, divisor reset."""
    splits = kev_event_days(conn, "split")
    assert splits, "no split event: is the 2026-06-15 model change loaded?"
    day = splits[0]
    row = levels[day]
    assert row["split"]
    assert row["level"] == levels[row["prev_date"]]["level"]
    assert row["level"] == pytest.approx(oracle_levels[day], rel=REL)
    assert row["divisor"] != levels[row["prev_date"]]["divisor"]
    # The day after the split moves again, measured with the new divisor.
    after = min(d for d in levels if d > day)
    assert levels[after]["level"] == pytest.approx(oracle_levels[after], rel=REL)


def test_addition_day(conn, levels, oracle_levels):
    """A day with KEV additions ("IPOs"): the new members do not move that day's level."""
    days = [d for d in kev_event_days(conn, "addition")
            if levels[d]["prev_date"] and d - levels[d]["prev_date"] == timedelta(days=1)]
    assert days, "no addition on a daily day"
    day = days[-1]
    assert levels[day]["level"] == pytest.approx(oracle_levels[day], rel=REL)
    assert levels[day]["divisor"] != levels[levels[day]["prev_date"]]["divisor"]
    # And the next day, when they count for the first time.
    later = [d for d in levels if d > day]
    if later:
        assert levels[min(later)]["level"] == pytest.approx(oracle_levels[min(later)], rel=REL)


def test_every_day_matches_oracle(levels, oracle_levels):
    wrong = {d: (levels[d]["level"], oracle_levels[d]) for d in oracle_levels
             if levels[d]["level"] != pytest.approx(oracle_levels[d], rel=REL)}
    assert not wrong


def test_halt_carries_level(levels):
    halted = sorted(d for d, r in levels.items() if r["halted"])
    assert set(halted) == {d for d in HALT_DAYS if d in levels}
    for d in halted:
        assert levels[d]["level"] == levels[levels[d]["prev_date"]]["level"]
        assert levels[levels[d]["prev_date"]]["halted"] is False


def test_attribution_adds_up(conn, levels):
    """Feature #22 relies on this: the constituents' contributions sum to the day's move."""
    additions = set(kev_event_days(conn, "addition"))
    days = [d for d, r in sorted(levels.items())
            if r["prev_date"] and not r["halted"] and not r["split"]]
    picks = [days[-1]] + [d for d in days if d in additions][-1:]
    for day in picks:
        att = attribution(conn, "kev", day)
        total = sum(c["contribution"] for c in att["contributions"])
        assert total == pytest.approx(att["move"], abs=1e-9), day
        assert att["total"] == pytest.approx(att["move"], abs=1e-9), day
        assert sum(s["contribution"] for s in att["by_sector"]) == pytest.approx(att["move"], abs=1e-9)


def index_levels(conn, index_id):
    return dict(conn.execute("SELECT score_date, level FROM index_daily WHERE index_id = %s", (index_id,)).fetchall())


def test_microsoft_index_matches_oracle(conn, inputs):
    """The Magnificent One, with the oracle's own rule: vendor_project is Microsoft."""
    days, kev_added, scores = inputs
    vendors = load_kev_vendors(conn)
    ms = {c: d for c, d in kev_added.items() if vendors[c][0] == "Microsoft"}
    expected = expected_kev_levels(days, ms, scores, HALT_DAYS)
    got = index_levels(conn, "microsoft")
    assert sorted(got) == sorted(expected)
    assert all(got[d] == pytest.approx(expected[d], rel=REL) for d in expected)


@pytest.mark.parametrize("cve_id,sector", sorted(EXPECTED_SECTORS.items()))
def test_sector_membership_spot_checks(conn, cve_id, sector):
    rows = [i for (i,) in conn.execute(
        "SELECT index_id FROM index_constituents WHERE cve_id = %s AND index_id LIKE 'sector-%%'", (cve_id,)
    ).fetchall()]
    assert rows == [f"sector-{sector}"]


def test_sector_index_matches_oracle(conn, inputs):
    """Edge & VPN: membership as stored (spot-checked above), levels recomputed by the oracle."""
    days, kev_added, scores = inputs
    basket = {c for (c,) in conn.execute(
        "SELECT DISTINCT cve_id FROM index_constituents WHERE index_id = 'sector-edge-vpn'").fetchall()}
    assert len(basket) > 100
    expected = expected_kev_levels(days, {c: kev_added[c] for c in basket}, scores, HALT_DAYS)
    got = index_levels(conn, "sector-edge-vpn")
    assert sorted(got) == sorted(expected)
    assert all(got[d] == pytest.approx(expected[d], rel=REL) for d in expected)


# --- Attribution: contributions add up to the move ---------------------------------------


def assert_adds_up(att):
    assert att["move"] is not None and att["reason"] is None
    assert att["total"] == pytest.approx(att["move"], abs=1e-9)
    assert sum(s["contribution"] for s in att["by_sector"]) == pytest.approx(att["move"], abs=1e-9)


def test_attribution_after_halt(conn):
    att = attribution(conn, "kev", min(HALT_DAYS) + timedelta(days=6))  # 2026-12-01
    assert att["prev_date"] == (min(HALT_DAYS) - timedelta(days=1)).isoformat()
    assert_adds_up(att)


def test_attribution_carried_member_returns(conn):
    """Days where a KEV member had no score, and the day after (it returns): the price
    used for the missing days must be its last score, as ingest uses."""
    days = [d for (d,) in conn.execute(
        "SELECT score_date FROM index_daily WHERE index_id = 'kev' AND carried > 0 ORDER BY 1").fetchall()]
    if not days:
        pytest.skip("no carried KEV member in this data")
    nxt = conn.execute("SELECT min(score_date) FROM index_daily WHERE index_id = 'kev' AND score_date > %s",
                       (days[-1],)).fetchone()[0]
    for d in [days[0], nxt]:
        assert_adds_up(attribution(conn, "kev", d))


def test_attribution_broad_rebalance_day(conn):
    day = conn.execute(
        "SELECT max(event_date) FROM index_events WHERE index_id = 'broad' AND kind = 'rebalance'").fetchone()[0]
    att = attribution(conn, "broad", day, limit=10)
    assert_adds_up(att)
    assert len(att["contributions"]) == min(10, att["contributors"])
    assert NOT_IN_KEV in {s["sector"] for s in att["by_sector"]}


def test_attribution_sector_addition_day(conn):
    index_id, day = conn.execute(
        """
        SELECT e.index_id, e.event_date FROM index_events e
        JOIN index_daily d ON d.index_id = e.index_id AND d.score_date = e.event_date
        WHERE e.kind = 'addition' AND e.index_id LIKE 'sector-%%' AND d.score_date - d.prev_date = 1
        ORDER BY e.event_date DESC LIMIT 1
        """
    ).fetchone()
    assert_adds_up(attribution(conn, index_id, day))


def test_carried_pricing_pure():
    """A member missing on prev_date that comes back at a different score: priced at its
    last score on prev_date (ingest's rule), so the contributions still sum to the move."""
    from datetime import date
    d1, d2, halt, d3 = date(2026, 1, 1), date(2026, 1, 2), date(2026, 1, 3), date(2026, 1, 4)
    history = {d1: {"A": 0.10, "B": 0.20}, d2: {"B": 0.30}, halt: {"A": 0.99, "B": 0.99}, d3: {"A": 0.50, "B": 0.25}}
    lookup = lambda d, ids: {c: e for c, e in history[d].items() if c in ids}
    computed = [d1, d2, d3]  # the halt day is not computed
    then = prices_as_of(d2, ["A", "B"], computed, lookup)
    now = prices_as_of(d3, ["A", "B"], computed, lookup)
    assert then == {"A": 0.10, "B": 0.30}  # A carried from d1; the halt day never used
    # Ingest's levels: divisor 0.4 on d2 (level 1.0), then level(d3) = (0.50 + 0.25) / 0.4.
    divisor = 0.4
    move = (0.50 + 0.25) / divisor - (0.10 + 0.30) / divisor
    top, by_sector, total, count = contributions([("A", 1), ("B", 1)], now, then, divisor,
                                                 lambda c: "X" if c == "A" else "Y", limit=1)
    assert total == pytest.approx(move)
    assert sum(by_sector.values()) == pytest.approx(move)
    assert [t[1] for t in top] == ["A"] and count == 2


def test_broad_market_basket_at_rebalance(conn):
    """At each rebalance the Broad Market holds exactly the CVEs scoring >= 1% that day."""
    days = [d for (d,) in conn.execute(
        "SELECT event_date FROM index_events WHERE index_id = 'broad' AND kind IN ('base', 'rebalance') ORDER BY 1"
    ).fetchall()]
    assert len(days) >= 2
    day = days[-1]
    _, scores = scores_on(conn, day)
    expected = {c for c, (e, _) in scores.items() if e >= BROAD_THRESHOLD}
    members = {c for (c,) in conn.execute(
        """
        SELECT cve_id FROM index_constituents
        WHERE index_id = 'broad' AND effective_from <= %(d)s AND (effective_to IS NULL OR effective_to > %(d)s)
        """,
        {"d": day},
    ).fetchall()}
    assert members == expected


def test_report_has_disclaimer_and_numbers(conn, levels):
    r = report(conn)
    assert r["disclaimer"] == "Not security advice."
    assert r["headline"]
    assert f"{levels[max(levels)]['level']:.2f}" in " ".join(r["paragraphs"])


# Words that would claim a cause or a mood the data cannot show.
INVENTED_CAUSES = ["mercury", "horoscope", "vibes", "frenzy", "panic", "analysts blame", "hackers",
                   "rumor", "rumour", "sentiment", "investors", "patch rally", "fear grips", "euphoria"]


def test_every_headline_is_grounded(conn):
    """Every day's headline names something from that day's facts, claims no event the
    day does not have, and uses none of the invented-cause words."""
    days = [d for (d,) in conn.execute("SELECT score_date FROM index_daily WHERE index_id = 'kev' ORDER BY 1")]
    for day in days:
        r = report(conn, day)
        h, f = r["headline"], r["facts"]
        low = h.lower()
        assert not [w for w in INVENTED_CAUSES if w in low], (day, h)
        events = {  # event word -> whether the day's facts have it
            "split": f["split"], "halt": f["halted"] or f["resumed_after_halt"],
            "rebalance": "rebalance" in f["events"], "ipo": bool(f["ipos"]),
            "re-scoring": f["monthly_rescoring_window"], "base day": f["prev_date"] is None,
        }
        for word, present in events.items():
            if word in low:
                assert present, (day, word, h)
        tokens = [w for w, present in events.items() if present]
        for key in ("top_contributor", "ipo_named"):
            if f[key]:
                tokens += [f[key]["cve_id"].lower(), f[key]["vendor_project"].lower()]
        if f["lead_sector"]:
            tokens.append(f["lead_sector"]["sector"].lower())
        assert any(t in low for t in tokens), (day, h, tokens)


def test_report_on_trap_days(conn):
    """The split and halt days must not read as a rally or a crash."""
    split = kev_event_days(conn, "split")[0]
    assert "split" in report(conn, split)["headline"].lower()
    halt = min(HALT_DAYS)
    assert "halt" in report(conn, halt)["headline"].lower()


@pytest.mark.skipif(not os.environ.get("RUN_SLOW"), reason="runs --index twice (~6 min); set RUN_SLOW=1")
def test_index_is_idempotent():
    """Running --index again gives identical rows in all three tables."""
    spec = importlib.util.spec_from_file_location("ingest", Path(__file__).parent.parent / "scripts" / "ingest.py")
    ingest = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ingest)
    tables = ["index_constituents", "index_daily", "index_events"]
    with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as c:
        ingest.compute_indexes(c)
        before = {t: c.execute(f"SELECT * FROM {t} ORDER BY 1, 2, 3").fetchall() for t in tables}
        ingest.compute_indexes(c)
        after = {t: c.execute(f"SELECT * FROM {t} ORDER BY 1, 2, 3").fetchall() for t in tables}
    for t in tables:
        assert before[t] == after[t], t


# --- Components (the drill-down on /index) ------------------------------------------------


def members_at(conn, index_id, day):
    return {c for (c,) in conn.execute(
        """
        SELECT cve_id FROM index_constituents
        WHERE index_id = %(i)s AND effective_from <= %(d)s AND (effective_to IS NULL OR effective_to > %(d)s)
        """,
        {"i": index_id, "d": day},
    ).fetchall()}


def test_components_match_constituents_and_move(conn, levels):
    """Every member of a sector index on a daily day, with contributions that add up to the move."""
    day = max(d for d, r in levels.items() if r["prev_date"] and not r["halted"] and not r["split"])
    r = components(conn, "sector-edge-vpn", day, "contribution", 2000)
    assert {m["cve_id"] for m in r["members"]} == members_at(conn, "sector-edge-vpn", day)
    assert r["constituents"] == len(r["members"])
    prev_level = conn.execute("SELECT level FROM index_daily WHERE index_id = 'sector-edge-vpn' AND score_date = %s",
                              (r["prev_date"],)).fetchone()[0]
    total = sum(m["contribution"] for m in r["members"] if m["contribution"] is not None)
    assert total == pytest.approx(r["level"] - prev_level, abs=1e-9)
    sizes = [abs(m["contribution"] or 0) for m in r["members"]]
    assert sizes == sorted(sizes, reverse=True)


def test_components_epss_matches_oracle(conn, inputs, levels):
    """The KEV members' EPSS on a day equals the raw scores the oracle loaded for that day."""
    days, kev_added, scores = inputs
    day = max(levels)
    r = components(conn, "kev", day, "epss", 2000)
    assert r["constituents"] == len(members_at(conn, "kev", day))
    for m in r["members"]:
        if m["cve_id"] in scores[day]:
            assert m["epss"] == scores[day][m["cve_id"]]
    epss = [m["epss"] for m in r["members"]]
    assert epss == sorted(epss, reverse=True)
    assert all(kev_added[m["cve_id"]].isoformat() <= m["joined"] for m in r["members"])


def test_components_broad_top_n(conn, levels):
    day = max(levels)
    r = components(conn, "broad", day, "epss", 20)
    assert len(r["members"]) == 20
    assert r["constituents"] == len(members_at(conn, "broad", day))
    assert r["constituents"] > 100_000


def test_components_halt_and_split_have_no_contributions(conn):
    for day in (min(HALT_DAYS), kev_event_days(conn, "split")[0]):
        r = components(conn, "kev", day, "contribution", 5)
        assert r["reason"] and r["sort"] == "epss"
        assert all(m["contribution"] is None for m in r["members"])
