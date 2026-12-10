"""The "What changed" digest: ingest.py's record of new and delisted KEV entries,
and dashboard.digest on top of it. /api/digest is tested in test_api.py.

    uv run --env-file .env pytest tests/test_digest.py

The snapshot test reloads kev, but inside one transaction that it rolls back, so
the database ends as it started. While it runs, kev is locked (a few seconds).
"""

import importlib.util
import json
import os
from pathlib import Path

import psycopg
import pytest

from app.dashboard import digest
from oracle import diff_kev

pytestmark = pytest.mark.skipif(
    not os.environ.get("DATABASE_URL"), reason="DATABASE_URL is not set"
)

ROOT = Path(__file__).resolve().parent.parent
REMOVED = json.loads((Path(__file__).parent / "fixtures" / "kev_removed.json").read_text())

# scripts/ is not a package; load ingest.py by path.
_spec = importlib.util.spec_from_file_location("ingest", ROOT / "scripts" / "ingest.py")
ingest = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ingest)


def full_catalog(conn):
    """The current KEV catalog: the downloaded file if there is one, else rebuilt from
    the kev table in CISA's format (same fields load_kev reads)."""
    if ingest.KEV_FILE.exists():
        return json.loads(ingest.KEV_FILE.read_text())
    rows = conn.execute(
        """
        SELECT cve_id, vendor_project, product, vulnerability_name, short_description,
               required_action, date_added, due_date, ransomware_use, cwes, notes
        FROM kev
        """
    ).fetchall()
    return {"vulnerabilities": [
        {"cveID": r[0], "vendorProject": r[1], "product": r[2], "vulnerabilityName": r[3],
         "shortDescription": r[4], "requiredAction": r[5], "dateAdded": r[6].isoformat(),
         "dueDate": r[7].isoformat() if r[7] else "", "knownRansomwareCampaignUse": r[8],
         "cwes": r[9], "notes": r[10] or ""}
        for r in rows
    ]}


def test_snapshots_report_exactly_the_removed_entries(tmp_path):
    with psycopg.connect(os.environ["DATABASE_URL"]) as conn:
        full = full_catalog(conn)
        removed_ids = {v["cveID"] for v in REMOVED["vulnerabilities"]}
        assert removed_ids <= {v["cveID"] for v in full["vulnerabilities"]}, "fixture entries left the catalog"
        reduced = {"vulnerabilities": [v for v in full["vulnerabilities"] if v["cveID"] not in removed_ids]}
        full_path, reduced_path = tmp_path / "full.json", tmp_path / "reduced.json"
        full_path.write_text(json.dumps(full))
        reduced_path.write_text(json.dumps(reduced))
        added, dropped = diff_kev(reduced, full)
        assert added == sorted(removed_ids) and dropped == []

        def run(path):
            count, version = ingest.load_kev(cur, path)
            return ingest.record_kev_changes(cur, count, version)

        try:
            with conn.cursor() as cur:
                cur.execute(ingest.CHANGES_SCHEMA)
                cur.execute("DELETE FROM kev_seen")  # a fresh database, inside this transaction
                cur.execute("DELETE FROM ingest_runs")

                # No runs recorded yet: a date is answered from CISA's dateAdded.
                since = cur.execute("SELECT max(date_added) - 30 FROM kev").fetchone()[0]
                expected = [c for (c,) in cur.execute(
                    "SELECT cve_id FROM kev WHERE date_added >= %s ORDER BY cve_id", (since,))]
                d = digest(conn, since=since)
                assert not d["tracking"] and d["run"] is None
                assert sorted(r["cve_id"] for r in d["new_kev"]) == expected
                assert d["new_kev_total"] == len(expected)

                _, new, delisted, baseline, skipped = run(reduced_path)
                assert (new, delisted, baseline, skipped) == (0, 0, True, False), "the first run is the baseline"

                _, new, delisted, baseline, _ = run(reduced_path)
                assert (new, delisted, baseline) == (0, 0, False), "same file again: nothing changed"

                run_id, new, delisted, _, _ = run(full_path)
                assert new == len(added) and delisted == 0
                first_seen = [c for (c,) in cur.execute(
                    "SELECT cve_id FROM kev_seen WHERE first_run = %s ORDER BY cve_id", (run_id,))]
                assert first_seen == added
                d = digest(conn)
                assert sorted(r["cve_id"] for r in d["new_kev"]) == added
                assert d["delisted"] == []
                assert d["run"]["id"] == run_id and d["previous_run"]["id"] < run_id

                # A re-run with the same file finds nothing, but must not hide what the run before found.
                rerun_id, new, delisted, _, _ = run(full_path)
                assert (new, delisted) == (0, 0)
                d = digest(conn)
                assert sorted(r["cve_id"] for r in d["new_kev"]) == added
                assert d["run"]["id"] == run_id and d["last_run"]["id"] == rerun_id

                # By date: first seen today (in UTC, the zone now() is converted with).
                today = cur.execute("SELECT (now() AT TIME ZONE 'UTC')::date").fetchone()[0]
                d = digest(conn, since=today, today=today, tz="UTC")
                assert sorted(r["cve_id"] for r in d["new_kev"] if not r["baseline"]) == added

                # Back to the older snapshot: the same entries now count as delisted.
                _, new, delisted, _, _ = run(reduced_path)
                _, gone = diff_kev(full, reduced)
                assert (new, delisted) == (0, len(gone))
                d = digest(conn)
                assert d["new_kev"] == []
                assert [r["cve_id"] for r in d["delisted"]] == gone
                assert {r["vulnerability_name"] for r in d["delisted"]} == {
                    v["vulnerabilityName"] for v in REMOVED["vulnerabilities"]}

                # And forward again: listed once more, but not new.
                _, new, delisted, _, _ = run(full_path)
                assert (new, delisted) == (0, 0)
                assert cur.execute("SELECT count(*) FROM kev_seen WHERE delisted_run IS NOT NULL").fetchone()[0] == 0
                assert digest(conn)["new_kev"] == []

                # A catalog that suddenly lost half its entries, or all: likely a bad download,
                # so nothing is marked delisted.
                half = tmp_path / "half.json"
                half.write_text(json.dumps({"vulnerabilities": full["vulnerabilities"][::2]}))
                _, new, delisted, _, skipped = run(half)
                assert (new, delisted, skipped) == (0, 0, True)
                empty = tmp_path / "empty.json"
                empty.write_text(json.dumps({"vulnerabilities": []}))
                _, new, delisted, baseline, skipped = run(empty)
                assert (new, delisted, baseline, skipped) == (0, 0, False, True)
        finally:
            conn.rollback()  # kev, kev_seen and ingest_runs go back to how they were
