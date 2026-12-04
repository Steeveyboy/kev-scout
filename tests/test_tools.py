"""Tool tests against the local database (run ingest.py and embed.py first).

    uv run --env-file .env pytest
"""

import os

import psycopg
import pytest

from app.tools import epss_score, filter_kev, prioritize, search_docs
from oracle import expected_filter, expected_priority, load_rows
from tool_report import write_report

pytestmark = pytest.mark.skipif(
    not os.environ.get("DATABASE_URL"), reason="DATABASE_URL is not set"
)


@pytest.fixture(scope="module")
def conn():
    with psycopg.connect(os.environ["DATABASE_URL"]) as c:
        yield c


# epss_score


def test_epss_known_cve(conn):
    result = epss_score(conn, "CVE-2021-44228")  # Log4Shell
    assert result["found"] is True
    assert result["in_kev"] is True
    assert 0.9 < result["epss"] <= 1


def test_epss_normalises_input(conn):
    assert epss_score(conn, "  cve-2021-44228 ")["cve_id"] == "CVE-2021-44228"


def test_epss_unknown_cve(conn):
    assert epss_score(conn, "CVE-1900-99999") == {"cve_id": "CVE-1900-99999", "found": False}


def test_epss_rejects_non_cve(conn):
    assert "error" in epss_score(conn, "'; DROP TABLE epss; --")


# search_docs


def test_search_finds_log4shell(conn):
    results = search_docs(conn, "Apache Log4j JNDI remote code execution", source="kev")["results"]
    assert "CVE-2021-44228" in [r["id"] for r in results]


def test_search_finds_technique(conn):
    results = search_docs(conn, "stealing credentials from LSASS memory", source="attack")["results"]
    assert any(r["id"].startswith("T1003") for r in results)


def test_search_source_filter(conn):
    results = search_docs(conn, "phishing", source="attack", limit=10)["results"]
    assert len(results) == 10
    assert all(r["source"] == "attack" for r in results)


def test_search_both_sources(conn):
    results = search_docs(conn, "ransomware encrypting files", limit=20)["results"]
    assert {r["source"] for r in results} == {"kev", "attack"}


def test_search_rejects_bad_source(conn):
    assert "error" in search_docs(conn, "anything", source="epss")


def test_search_clamps_limit(conn):
    assert len(search_docs(conn, "vpn", limit=1000)["results"]) == 20


# filter_kev (exercise: make these pass)


def test_filter_vendor_case_insensitive(conn):
    result = filter_kev(conn, vendor="microsoft")
    assert result["count"] > 100
    assert all("microsoft" in r["vendor_project"].lower() for r in result["results"])


def test_filter_added_since_newest_first(conn):
    result = filter_kev(conn, added_since="2026-01-01")
    dates = [r["date_added"] for r in result["results"]]
    assert dates and all(d >= "2026-01-01" for d in dates)
    assert dates == sorted(dates, reverse=True)


def test_filter_count_is_before_limit(conn):
    result = filter_kev(conn, vendor="microsoft", limit=3)
    assert len(result["results"]) == 3
    assert result["count"] > 3


def test_filter_combined(conn):
    result = filter_kev(conn, vendor="apache", product="log4j")
    assert "CVE-2021-44228" in [r["cve_id"] for r in result["results"]]


def test_filter_no_filters_returns_everything_counted(conn):
    total = conn.execute("SELECT count(*) FROM kev").fetchone()[0]
    assert filter_kev(conn)["count"] == total


def test_filter_injection_is_harmless(conn):
    result = filter_kev(conn, vendor="x' OR '1'='1")
    assert result["count"] == 0


def test_filter_cwe_rejects_garbage(conn):
    assert "error" in filter_kev(conn, cwe="'; DROP TABLE kev; --")


def test_filter_empty_strings_mean_no_filter(conn):
    # Small models send "" for arguments they mean to leave out.
    assert filter_kev(conn, cwe="", due_before="", added_since="")["count"] == filter_kev(conn)["count"]


# filter_kev and prioritize against the oracle (tests/oracle.py).
# Each check is compared in full (count and every CVE ID, in order) and drawn
# in data/reports/tool-tests.html. "TODAY" is replaced with the database's date.

FILTER_CASES = [
    ("Ransomware only", {"ransomware_only": True}),
    ("Overdue (due before today)", {"due_before": "TODAY"}),
    ("Due before 2022", {"due_before": "2022-01-01"}),
    ("CWE by ID", {"cwe": "CWE-78"}),
    ("CWE by bare number", {"cwe": "78"}),
    ("CWE in lower case", {"cwe": "cwe-78"}),
    ("Vendor + ransomware + CWE together", {"vendor": "microsoft", "ransomware_only": True, "cwe": "CWE-787"}),
    ("Added since + ransomware", {"added_since": "2026-01-01", "ransomware_only": True}),
]

PRIORITY_CASES = [
    ("Top 50 overall", {}),
    ("One vendor", {"vendor": "fortinet"}),
    ("Ransomware added this year", {"ransomware_only": True, "added_since": "2026-01-01"}),
    ("Vendor + product", {"vendor": "microsoft", "product": "windows"}),
    ("No match gives an empty list", {"vendor": "no-such-vendor"}),
]


@pytest.fixture(scope="module")
def oracle_rows(conn):
    return load_rows(conn)


@pytest.fixture(scope="module")
def today(conn):
    # The database's date, so "overdue" means the same thing on both sides.
    return conn.execute("SELECT current_date").fetchone()[0].isoformat()


@pytest.fixture(scope="module")
def report(conn, today):
    """Collects every oracle comparison; writes the HTML report after the last one."""
    checks = []
    yield checks
    if checks:
        data_until = conn.execute("SELECT max(date_added) FROM kev").fetchone()[0]
        path = write_report(checks, today, data_until)
        print(f"\ntool report: {path}")


def compare(report, title, tool, args, got, exp_count, exp_rows):
    got_ids = [r["cve_id"] for r in got["results"]]
    exp_ids = [r["cve_id"] for r in exp_rows]
    ok = got["count"] == exp_count and got_ids == exp_ids
    report.append({
        "title": title, "tool": tool, "args": args, "ok": ok,
        "note": f"count: tool {got['count']}, expected {exp_count}",
        "got": got["results"], "expected": exp_rows,
    })
    assert got["count"] == exp_count
    assert got_ids == exp_ids


@pytest.mark.parametrize("title, args", FILTER_CASES, ids=[c[0] for c in FILTER_CASES])
def test_filter_matches_oracle(conn, oracle_rows, today, report, title, args):
    args = {k: today if v == "TODAY" else v for k, v in args.items()}
    got = filter_kev(conn, limit=200, **args)
    exp_count, exp_rows = expected_filter(oracle_rows, 200, **args)
    assert exp_count > 0, "case matches nothing in this data; pick another filter"
    compare(report, title, "filter_kev", args, got, exp_count, exp_rows)


@pytest.mark.parametrize("title, args", PRIORITY_CASES, ids=[c[0] for c in PRIORITY_CASES])
def test_prioritize_matches_oracle(conn, oracle_rows, report, title, args):
    got = prioritize(conn, limit=50, **args)
    exp_count, exp_rows = expected_priority(oracle_rows, 50, **args)
    compare(report, title, "prioritize", args, got, exp_count, exp_rows)
    assert [r["rank"] for r in got["results"]] == list(range(1, len(got["results"]) + 1))


def test_prioritize_clamps_limit(conn):
    assert len(prioritize(conn, limit=1000)["results"]) == 50


def test_prioritize_says_how_it_ranks(conn):
    assert "EPSS" in prioritize(conn, limit=1)["ranked_by"]
