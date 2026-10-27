"""Tool tests against the local database (run ingest.py and embed.py first).

    uv run --env-file .env pytest
"""

import os

import psycopg
import pytest

from app.tools import epss_score, filter_kev, search_docs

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
