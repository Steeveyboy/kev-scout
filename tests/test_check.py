"""The grounding check (app/check.py) with planted errors. No database, no model.

    uv run pytest tests/test_check.py
"""

from app.check import check_grounding, cves_in, numbers_in, probabilities_in

FACTS = [
    {"index": "kev", "date": "2026-12-01", "prev_date": "2026-11-24", "level": 114.0128,
     "prev_level": 111.6985, "move_points": 2.3143, "move_pct": 2.072, "contributors": 350},
    {"top_contributions": [
        {"cve_id": "CVE-2026-63030", "epss_was": 0.10649, "epss_now": 0.96261, "epss_change": 0.85612,
         "contribution_points": 0.1024, "sector": "Enterprise apps"},
        {"cve_id": "CVE-2026-15409", "epss_was": 0.06795, "epss_now": 0.91485, "epss_change": 0.8469,
         "contribution_points": 0.1013, "sector": "Edge & VPN"},
    ],
     "by_sector": [{"sector": "Enterprise apps", "contribution_points": 0.7607, "share_of_move_pct": 32.9}]},
    {"events": [{"kind": "addition", "count": 16, "cves": ["CVE-2023-25914"]}]},
]

GOOD = """The KEV Blue Chip rose 2.07% to 114.01 on 2026-12-01, measured from November 24.
- CVE-2026-63030 (WordPress Core) jumped from 0.106 to 0.963, adding 0.10 points.
- CVE-2026-15409 went from 6.8% to 91.5%.
Enterprise apps led with 0.76 points, 32.9% of the move. 16 IPOs joined; the divisor absorbed them.
1. Top 3 contributors explained 0.31 points.
"""


def test_clean_report_passes():
    # 0.31 is not a fact: it is the one planted ungrounded number in an otherwise clean report.
    result = check_grounding(GOOD.replace("explained 0.31 points", "explained most of it"), FACTS)
    assert result == {"ok": True, "unknown_cves": [], "mismatched": [], "unpaired": [],
                      "numbers_checked": result["numbers_checked"]}
    assert result["numbers_checked"] >= 9


def test_wrong_score_next_to_a_cve():
    text = "CVE-2026-63030 jumped from 0.106 to 0.851."  # 0.851 is CVE-2026-15409's change, not this CVE's
    result = check_grounding(text, FACTS)
    assert not result["ok"]
    assert [m["number"] for m in result["mismatched"]] == ["0.851"]
    assert result["mismatched"][0]["cve_id"] == "CVE-2026-63030"


def test_cve_not_in_facts():
    result = check_grounding("CVE-2021-44228 (Log4Shell) drove the move.", FACTS)
    assert result["unknown_cves"] == ["CVE-2021-44228"]
    assert not result["ok"]


def test_nonexistent_cve():
    result = check_grounding("The rally was led by CVE-2026-9999999 at 0.96261.", FACTS)
    assert result["unknown_cves"] == ["CVE-2026-9999999"]
    # The number cannot belong to a CVE the facts do not know: it is a mismatch, not a guess.
    assert [m["number"] for m in result["mismatched"]] == ["0.96261"]


def test_unpaired_number_is_reported():
    result = check_grounding(GOOD, FACTS)
    assert [u["number"] for u in result["unpaired"]] == ["0.31"]
    assert not result["ok"]


def test_wrong_move():
    result = check_grounding("The index fell 2.77% to 114.01.", FACTS)
    assert [u["number"] for u in result["unpaired"]] == ["2.77%"]


def test_two_cves_on_a_line_are_not_paired():
    # 0.85612 belongs to the first CVE; with two CVEs on the line it is checked against all facts.
    result = check_grounding("CVE-2026-63030 and CVE-2026-15409 rose by 0.85612 and 0.8469.", FACTS)
    assert result["ok"]


def test_dates_versions_and_small_counts_are_not_checked():
    text = ("On 2026-06-15 (June 15, 2026, the 15th) EPSS moved to v2026.06.15; "
            "see feature #22, CWE-78 and T1190. Top 3 sectors, 2 splits.")
    assert numbers_in(text) == []
    assert check_grounding(text, FACTS)["ok"]


def test_rounding_and_percent_forms():
    assert check_grounding("Level 114.", FACTS)["ok"]               # 114.0128 rounded
    assert check_grounding("Up 2.1%.", FACTS)["ok"]                 # 2.072 at one decimal
    assert not check_grounding("Up 2.2%.", FACTS)["ok"]
    assert check_grounding("CVE-2026-63030 now scores 96.3%.", FACTS)["ok"]  # 0.96261 as a percentage
    assert check_grounding("Level 1,000.", {"x": 1000})["ok"]


def test_moved_helpers_still_work():
    assert cves_in("cve-2021-44228 and CVE-2021-44228") == {"CVE-2021-44228"}
    assert probabilities_in("94.4% and .5 and 7") == [0.9440000000000001, 0.5]


def test_date_ranges_are_not_checked():
    assert numbers_in("the halt (Nov 25-30) and November 25 to 30, 2026") == []


def test_numbers_in_names_are_not_claims():
    facts = [{"cve_id": "CVE-2023-25914", "product": "AK-SM 800A Series"},
             {"cve_id": "CVE-2026-15409", "product": "SMA1000 Appliances"},
             {"cve_id": "CVE-2026-10001", "product": "Windows 10", "date_added": "2026-11-25"}]
    assert check_grounding("- CVE-2023-25914 (Danfoss AK-SM 800A Series)", facts)["ok"]
    assert check_grounding("- CVE-2023-25914 (Danfoss AK-SM 800 Series)", facts)["ok"]   # 800 is in its product name
    assert check_grounding("- CVE-2026-15409 (SonicWall SMA1000)", facts)["ok"]
    assert check_grounding("- CVE-2026-10001 (Windows 10)", facts)["ok"]
    # A date inside the facts' text does not ground a number in the note.
    assert not check_grounding("- CVE-2026-10001 rose 25%", facts)["ok"]


# --- Review probes: each must fail -------------------------------------------------------

FACTS_0924 = [
    {"index": "kev", "date": "2026-09-24", "prev_date": "2026-09-23", "level": 103.9782, "prev_level": 106.9389,
     "move_points": -2.9607, "move_pct": -2.769, "contributors": 1500},
    {"top_contributions": [
        {"cve_id": "CVE-2026-31431", "vendor_project": "Linux", "product": "Kernel", "sector": "Operating systems",
         "epss_was": 0.99907, "epss_now": 0.03437, "epss_change": -0.9647, "contribution_points": -0.1163}]},
]
FACTS_0615 = [
    {"index": "kev", "date": "2026-06-15", "prev_date": "2026-06-08", "interval_days": 7, "move_spans_days": 7,
     "split": True, "events": [{"kind": "addition", "count": 6, "cves": ["CVE-2026-10520"]}]},
    {"joined_on_this_day": 6, "joins_later": 1,
     "results": [{"cve_id": "CVE-2026-20262", "date_added": "2026-06-15", "joins_index_on": "2026-06-22"}]},
]


def test_probe_epss_claim_must_match_an_epss_field():
    # 0.12 rounds the CVE's contribution (-0.1163 points), not its EPSS (0.034 now).
    result = check_grounding("- CVE-2026-31431: EPSS fell to 0.12 today", FACTS_0924)
    assert [m["number"] for m in result["mismatched"]] == ["0.12"]
    assert check_grounding("- CVE-2026-31431: EPSS fell to 0.034 today", FACTS_0924)["ok"]
    assert check_grounding("- CVE-2026-31431: EPSS fell from 99.9% to 3.4%", FACTS_0924)["ok"]
    assert check_grounding("- CVE-2026-31431: -0.12 points", FACTS_0924)["ok"]
    assert not check_grounding("- CVE-2026-31431: -0.97 points", FACTS_0924)["ok"]  # that is its EPSS change


def test_probe_glued_and_marked_up_numbers_are_checked():
    assert not check_grounding("- CVE-2026-31431: EPSS fell to _0.12_", FACTS_0924)["ok"]
    assert not check_grounding("- CVE-2026-31431 contributed 0.0412x the move", FACTS_0924)["ok"]


def test_probe_year_like_number_is_checked():
    assert not check_grounding("The index fell 2013.4 points", FACTS_0924)["ok"]


def test_probe_small_and_spelled_counts_with_count_words():
    assert not check_grounding("The index fell 9 points", FACTS_0924)["ok"]
    assert not check_grounding("Seven new listings joined.", FACTS_0615)["ok"]   # 6 joined; 7 is the day span
    assert check_grounding("Six new listings joined.", FACTS_0615)["ok"]
    assert check_grounding("6 IPOs joined; the move covers 7 days.", FACTS_0615)["ok"]
    assert not check_grounding("The move covers 6 days.", FACTS_0615)["ok"]
    assert check_grounding("The top 3 contributors.", FACTS_0615)["ok"]          # no count word: prose


def test_ranks_are_not_counts():
    assert check_grounding("The top three CVEs driving the index were:", FACTS_0615)["ok"]
    assert check_grounding("The top 3 CVEs:", FACTS_0615)["ok"]
    assert not check_grounding("Three CVEs drove the move.", FACTS_0615)["ok"]   # a count: no fact says 3


def test_one_is_not_a_spelled_count():
    assert check_grounding("Re-scoring drives large one-day moves.", FACTS_0615)["ok"]
    assert not check_grounding("A two-day halt.", FACTS_0615)["ok"]
