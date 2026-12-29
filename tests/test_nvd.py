"""The NVD ingest (ingest.py --nvd): CVE -> CPE rows, checked against tests/oracle.py.

    uv run --env-file .env pytest tests/test_nvd.py

The fixture is seven real NVD records (tests/fixtures/nvd_sample.json), one per case:
a KEV CVE with version ranges, an AND configuration with a platform row, an escaped
CPE, CNA-only CPEs (2.2 URIs), CISA ADP-only CPEs, a Rejected CVE, and one with none.

The database tests create the NVD tables in a scratch schema inside one transaction
and roll it back, so the real cve / cve_cpe tables are never touched. The parser tests
need no database.
"""

import copy
import gzip
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path

import psycopg
import pytest

from oracle import expected_cve_products

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = json.loads((Path(__file__).parent / "fixtures" / "nvd_sample.json").read_text())
RECORDS = SAMPLE["vulnerabilities"]

# scripts/ is not a package; load ingest.py by path.
_spec = importlib.util.spec_from_file_location("ingest", ROOT / "scripts" / "ingest.py")
ingest = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ingest)

needs_db = pytest.mark.skipif(not os.environ.get("DATABASE_URL"), reason="DATABASE_URL is not set")


def write_feed(folder, feed, records, sha256=None, modified="2026-12-25T03:00:00-05:00"):
    """Write an NVD feed file and its .meta, as fetch-data.sh leaves them. sha256: what the
    .meta claims (default: the real hash of the uncompressed JSON)."""
    raw = json.dumps({"resultsPerPage": len(records), "format": "NVD_CVE", "version": "2.0",
                      "vulnerabilities": records}).encode()
    path = Path(folder) / f"nvdcve-2.0-{feed}.json.gz"
    path.write_bytes(gzip.compress(raw))
    sha = sha256 or hashlib.sha256(raw).hexdigest().upper()  # NVD writes it in upper case
    path.with_name(f"nvdcve-2.0-{feed}.meta").write_text(
        f"lastModifiedDate:{modified}\r\nsize:{len(raw)}\r\nsha256:{sha}\r\n")
    return path


# --- parser, no database -------------------------------------------------------------

@pytest.mark.parametrize("chunk_size", [7, 4096, 1 << 20])
def test_iter_nvd_reads_every_record_whatever_the_chunk_size(chunk_size):
    text = json.dumps({"format": "NVD_CVE", "vulnerabilities": RECORDS}, indent=1)
    got = list(ingest.iter_nvd(io.StringIO(text), chunk_size=chunk_size))
    assert got == RECORDS


def test_iter_nvd_rejects_a_truncated_file():
    text = json.dumps({"vulnerabilities": RECORDS})
    with pytest.raises(ValueError, match="truncated"):
        list(ingest.iter_nvd(io.StringIO(text[: len(text) // 2]), chunk_size=4096))


@pytest.mark.parametrize("cpe, expected", [
    ("cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*", ("o", "fortinet", "fortios", "*")),
    ("cpe:2.3:a:foo\\:bar:baz:1.0:*:*:*:*:*:*:*", ("a", "foo\\:bar", "baz", "1.0")),
    ("cpe:2.3:a:obox:launchpad_-_coming_soon_\\&_maintenance_mode_plugin:*:*:*:*:*:wordpress:*:*",
     ("a", "obox", "launchpad_-_coming_soon_\\&_maintenance_mode_plugin", "*")),
    ("cpe:/a:redhat:jboss_enterprise_application_platform_eus:7.1::el7",
     ("a", "redhat", "jboss_enterprise_application_platform_eus", "7.1")),
    ("cpe:/o:redhat:enterprise_linux:6", ("o", "redhat", "enterprise_linux", "6")),
    ("not a cpe", (None, None, None, None)),
])
def test_cpe_fields(cpe, expected):
    assert ingest.cpe_fields(cpe) == expected


# --- loading, in a scratch schema ----------------------------------------------------

@pytest.fixture
def db():
    """A connection whose NVD tables live in a scratch schema, all rolled back at the end."""
    with psycopg.connect(os.environ["DATABASE_URL"]) as conn:
        try:
            conn.execute(f"CREATE SCHEMA nvd_test_{os.getpid()}")
            conn.execute(f"SET LOCAL search_path TO nvd_test_{os.getpid()}")
            conn.execute(ingest.NVD_SCHEMA)
            yield conn
        finally:
            conn.rollback()


def products(conn):
    rows = conn.execute("SELECT cve_id, part, vendor, product FROM cve_cpe WHERE vulnerable").fetchall()
    out = {}
    for cve_id, *p in rows:
        out.setdefault(cve_id, set()).add(tuple(p))
    return out


@needs_db
def test_load_matches_the_oracle(db, tmp_path):
    cves, changed, cpe_rows = ingest.load_nvd_file(db, write_feed(tmp_path, "2023", RECORDS))
    assert cves == changed == len(RECORDS)
    assert cpe_rows == db.execute("SELECT count(*) FROM cve_cpe").fetchone()[0] > 0

    expected = {c: p for c, p in expected_cve_products(RECORDS).items() if p}
    assert products(db) == expected
    assert db.execute("SELECT count(*) FROM cve").fetchone()[0] == len(RECORDS)

    sources = dict(db.execute("SELECT cve_id, array_agg(DISTINCT source)::text FROM cve_cpe GROUP BY 1").fetchall())
    assert sources["CVE-2024-21762"] == "{nvd}"   # has CNA CPEs too, but NVD's win
    assert sources["CVE-2023-5685"] == "{cna}"    # 2.2 URIs from Red Hat
    assert sources["CVE-2023-50734"] == "{adp}"   # CISA Vulnrichment
    assert "CVE-2023-0039" not in sources         # Rejected
    assert "CVE-2023-20587" not in sources        # Deferred, no CPEs anywhere

    # The TP-Link router: firmware vulnerable, the hardware it runs on stored but not vulnerable.
    platform = db.execute(
        "SELECT part, product, vulnerable FROM cve_cpe WHERE cve_id = 'CVE-2023-1389' ORDER BY part"
    ).fetchall()
    assert ("h", "archer_ax21", False) in platform and ("o", "archer_ax21_firmware", True) in platform

    # Ranges are kept for later version matching.
    assert db.execute(
        "SELECT count(*) FROM cve_cpe WHERE cve_id = 'CVE-2024-21762' AND version_end_excl IS NOT NULL"
    ).fetchone()[0] > 0
    row = db.execute("SELECT cvss_v3, cvss_source, cwes, cpe_first_seen IS NOT NULL FROM cve "
                     "WHERE cve_id = 'CVE-2024-21762'").fetchone()
    assert row[0] is not None and row[1] and row[2] and row[3]
    assert db.execute("SELECT cpe_first_seen FROM cve WHERE cve_id = 'CVE-2023-20587'").fetchone()[0] is None


@needs_db
def test_same_file_is_skipped_and_same_records_change_nothing(db, tmp_path):
    path = write_feed(tmp_path, "2023", RECORDS)
    ingest.load_nvd_file(db, path)
    before = db.execute("SELECT count(*) FROM cve_cpe").fetchone()[0]
    assert ingest.load_nvd_file(db, path) is None  # same sha256: skipped without reading

    # The same records in another feed (as when recent repeats what a yearly file has).
    cves, changed, cpe_rows = ingest.load_nvd_file(db, write_feed(tmp_path, "recent", RECORDS))
    assert (cves, changed, cpe_rows) == (len(RECORDS), 0, 0)
    assert db.execute("SELECT count(*) FROM cve_cpe").fetchone()[0] == before


@needs_db
def test_newest_record_wins_in_any_order(db, tmp_path):
    old = next(r for r in RECORDS if r["cve"]["id"] == "CVE-2023-20587")  # Deferred, no CPEs
    new = copy.deepcopy(old)
    new["cve"]["lastModified"] = "2026-12-28T00:00:00.000"
    new["cve"]["descriptions"] = [{"lang": "en", "value": "Analysed at last."}]
    new["cve"]["configurations"] = [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [
        {"vulnerable": True, "criteria": "cpe:2.3:o:amd:example_firmware:*:*:*:*:*:*:*:*",
         "versionEndExcluding": "1.2", "matchCriteriaId": "00000000-0000-0000-0000-000000000000"}]}]}]

    ingest.load_nvd_file(db, write_feed(tmp_path, "modified", [new]))
    assert ingest.load_nvd_file(db, write_feed(tmp_path, "2023", [old]))[1] == 0  # older: ignored

    desc, first = db.execute(
        "SELECT description, cpe_first_seen IS NOT NULL FROM cve WHERE cve_id = %s", (old["cve"]["id"],)
    ).fetchone()
    assert desc == "Analysed at last." and first
    assert products(db) == {old["cve"]["id"]: {("o", "amd", "example_firmware")}}


@needs_db
def test_a_file_that_fails_its_check_loads_nothing(db, tmp_path):
    good = write_feed(tmp_path, "2023", RECORDS[:3])
    write_feed(tmp_path, "2024", RECORDS[3:], sha256="0" * 64)
    with pytest.raises(ValueError, match="does not match"):
        ingest.load_nvd_file(db, tmp_path / "nvdcve-2.0-2024.json.gz")
    assert db.execute("SELECT count(*) FROM cve").fetchone()[0] == 0

    # load_nvd goes on with the other files and reports the failure.
    assert ingest.load_nvd(db, tmp_path) is False
    assert db.execute("SELECT count(*) FROM cve").fetchone()[0] == 3
    assert db.execute("SELECT name FROM nvd_files").fetchall() == [(good.name,)]
