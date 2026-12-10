"""Load the KEV, EPSS, and ATT&CK snapshots from data/raw/ into Postgres.

Idempotent: each run replaces the contents of kev, epss, and attack_techniques
in a single transaction, so a failed run leaves the previous data in place.
The same transaction appends the day's EPSS scores to epss_history
(replacing that day if it is already there), so history grows by one day per run.

    ./scripts/fetch-data.sh
    uv run --env-file .env scripts/ingest.py

Backfill past EPSS days (off by default; only loads days not already in
epss_history, and commits each day, so it can be stopped and re-run):

    EPSS_HISTORY_DAYS=90 ./scripts/fetch-data.sh
    uv run --env-file .env scripts/ingest.py --epss-backfill
    uv run --env-file .env scripts/ingest.py --epss-backfill --delete-loaded   # and delete each file once its day is in

Backfill never uses the network: fetch-data.sh downloads, ingest.py only reads
local files, so the air-gapped profile can backfill from files carried in.

Every normal run is recorded in ingest_runs, and each KEV ID's first sighting
in kev_seen, so the "What changed" digest (/api/digest) can list new KEV
entries. The first run on an empty kev_seen records the whole catalog as the
baseline instead of reporting it all as new.

Thin old history to one day a week (off by default): keep every day for the
last 90 days and only Mondays before that.

    uv run --env-file .env scripts/ingest.py --epss-thin --dry-run              # what would go
    uv run --env-file .env scripts/ingest.py --epss-thin [--keep-daily 90]

Before changing this file, read the rules in .github/ingestion-plan.md
("Rules for changing ingest and embed").
"""

import argparse
import csv
import gzip
import json
import os
import sys
import time
from pathlib import Path

import psycopg

RAW = Path(__file__).resolve().parent.parent / "data" / "raw"
KEV_FILE = RAW / "kev" / "known_exploited_vulnerabilities.json"
EPSS_FILE = RAW / "epss" / "epss_scores-current.csv.gz"
EPSS_HISTORY_DIR = RAW / "epss" / "history"  # epss_scores-YYYY-MM-DD.csv.gz, from fetch-data.sh
ATTACK_FILE = RAW / "mitre" / "enterprise-attack.json"

SCHEMA = """
CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE IF NOT EXISTS kev (
    cve_id             text PRIMARY KEY,
    vendor_project     text NOT NULL,
    product            text NOT NULL,
    vulnerability_name text NOT NULL,
    short_description  text NOT NULL,
    required_action    text NOT NULL,
    date_added         date NOT NULL,
    due_date           date,
    ransomware_use     text,
    cwes               text[] NOT NULL DEFAULT '{}',
    notes              text
);
CREATE INDEX IF NOT EXISTS kev_date_added_idx ON kev (date_added);
CREATE INDEX IF NOT EXISTS kev_vendor_idx ON kev (lower(vendor_project));

CREATE TABLE IF NOT EXISTS epss (
    cve_id        text PRIMARY KEY,
    epss          real NOT NULL,
    percentile    real NOT NULL,
    score_date    date NOT NULL,
    model_version text NOT NULL
);

-- One row per loaded day. Scores are only comparable within one model_version:
-- the day a new EPSS model ships, thousands of scores move at once.
CREATE TABLE IF NOT EXISTS epss_history_days (
    score_date    date PRIMARY KEY,
    model_version text NOT NULL,
    row_count     integer NOT NULL,
    loaded_at     timestamptz NOT NULL DEFAULT now()
);
-- Set when --epss-thin removed the day's rows (row_count is then 0). The day
-- stays listed so the backfill treats it as done and never loads it again.
ALTER TABLE epss_history_days ADD COLUMN IF NOT EXISTS thinned_at timestamptz;

-- Every CVE's score for every loaded day (~420k rows a day). Keyed by date
-- first: questions compare whole days, and a day is replaced or skipped as a unit.
CREATE TABLE IF NOT EXISTS epss_history (
    score_date date NOT NULL,
    cve_id     text NOT NULL,
    epss       real NOT NULL,
    percentile real NOT NULL,
    PRIMARY KEY (score_date, cve_id)
);

-- Summary numbers per day, for the EPSS trends page (/epss). Computed once per day
-- at ingest, because computing them live means reading all of epss_history. Kept
-- when --epss-thin deletes a day's rows, so the trend stays daily after thinning.
CREATE TABLE IF NOT EXISTS epss_history_stats (
    score_date    date PRIMARY KEY,
    model_version text NOT NULL,
    cves          integer NOT NULL,   -- CVEs scored that day
    mean          real NOT NULL,
    p50           real NOT NULL,      -- median score
    p90           real NOT NULL,
    p99           real NOT NULL,
    ge_01         integer NOT NULL,   -- CVEs scoring at least 1%
    ge_10         integer NOT NULL,   -- ... at least 10%
    ge_50         integer NOT NULL,   -- ... at least 50%
    ge_90         integer NOT NULL    -- ... at least 90%
);

-- The biggest EPSS risers and fallers per day, for the EPSS trends page. Computed by
-- --epss-movers (make movers), meant to run daily after ingest: comparing two whole
-- days takes about 2 s per window, too slow to do on every page load.
CREATE TABLE IF NOT EXISTS epss_movers (
    score_date  date NOT NULL,       -- the later day
    window_days integer NOT NULL,    -- 1, 7 or 30
    direction   text NOT NULL CHECK (direction IN ('riser', 'faller')),
    rank        smallint NOT NULL,   -- 1 = biggest move
    cve_id      text NOT NULL,
    was         real NOT NULL,
    now         real NOT NULL,
    change      real NOT NULL,       -- now - was
    from_date   date NOT NULL,       -- the loaded day closest to window_days before score_date
    same_model  boolean NOT NULL,    -- false: the two days use different EPSS models
    computed_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (score_date, window_days, direction, rank)
);

CREATE TABLE IF NOT EXISTS attack_techniques (
    technique_id     text PRIMARY KEY,
    name             text NOT NULL,
    description      text NOT NULL,
    tactics          text[] NOT NULL DEFAULT '{}',
    platforms        text[] NOT NULL DEFAULT '{}',
    is_subtechnique  boolean NOT NULL,
    parent_id        text,
    url              text
);
"""

# The "What changed" digest's tables. Part of SCHEMA; kept as its own string so the
# tests can create just these tables without running the rest of the schema.
CHANGES_SCHEMA = """
-- One row per normal ingest run (not the --epss-* modes). Written in the run's own
-- transaction, so a failed run leaves no row.
CREATE TABLE IF NOT EXISTS ingest_runs (
    id              integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    started_at      timestamptz NOT NULL DEFAULT now(),
    finished_at     timestamptz,
    kev_count       integer NOT NULL,
    kev_catalog     text,              -- catalogVersion from the KEV file
    epss_score_date date,
    new_kev_count   integer NOT NULL DEFAULT 0,
    delisted_count  integer NOT NULL DEFAULT 0,
    baseline        boolean NOT NULL DEFAULT false  -- true: the first run, everything recorded as already known
);

-- Every KEV ID any run has seen, and when it first appeared. The kev table is
-- replaced on every run, so this is the only memory of earlier catalogs.
-- Name fields are copied at first sight so a delisted entry can still be shown.
CREATE TABLE IF NOT EXISTS kev_seen (
    cve_id             text PRIMARY KEY,
    first_seen         timestamptz NOT NULL,
    first_run          integer NOT NULL REFERENCES ingest_runs (id),
    baseline           boolean NOT NULL,  -- seen in the first run: not reported as new
    vendor_project     text NOT NULL,
    product            text NOT NULL,
    vulnerability_name text NOT NULL,
    delisted_run       integer REFERENCES ingest_runs (id),  -- set while the ID is missing from KEV
    delisted_at        timestamptz
);
CREATE INDEX IF NOT EXISTS kev_seen_first_run_idx ON kev_seen (first_run);
-- Set when the catalog was empty or shrank more than KEV_DROP_LIMIT: delistings were not recorded.
ALTER TABLE ingest_runs ADD COLUMN IF NOT EXISTS delistings_skipped boolean NOT NULL DEFAULT false;
"""
SCHEMA += CHANGES_SCHEMA


def load_kev(cur, path=KEV_FILE):
    """Replace kev with the catalog in `path`. Returns (rows loaded, catalogVersion)."""
    catalog = json.loads(Path(path).read_text())
    rows = [
        (
            v["cveID"],
            v["vendorProject"],
            v["product"],
            v["vulnerabilityName"],
            v["shortDescription"],
            v["requiredAction"],
            v["dateAdded"],
            v.get("dueDate") or None,
            v.get("knownRansomwareCampaignUse"),
            v.get("cwes") or [],
            v.get("notes") or None,
        )
        for v in catalog["vulnerabilities"]
    ]
    cur.execute("TRUNCATE kev")
    cur.executemany(
        "INSERT INTO kev VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)", rows
    )
    return len(rows), catalog.get("catalogVersion")


# A catalog this much smaller than the previous run's is more likely a broken
# download than CISA removing entries, so delistings are not recorded for it.
KEV_DROP_LIMIT = 0.10


def record_kev_changes(cur, kev_count, catalog_version=None):
    """Compare the kev just loaded with kev_seen; record the run and what changed.

    Call it in the same transaction as load_kev. Returns (run id, new, delisted,
    baseline, delistings_skipped). New: IDs never seen before. Delisted: IDs seen
    before and now missing; one that comes back is no longer delisted, and not new
    either. The first run (kev_seen empty) marks everything as baseline, so it
    reports nothing as new. Re-running with the same KEV file changes nothing.
    An empty catalog, or one more than KEV_DROP_LIMIT smaller than the previous
    run's, records no delistings (and an empty one is never the baseline).
    """
    previous = cur.execute("SELECT kev_count FROM ingest_runs ORDER BY id DESC LIMIT 1").fetchone()
    skip_delistings = kev_count == 0 or (previous is not None and kev_count < previous[0] * (1 - KEV_DROP_LIMIT))
    baseline = kev_count > 0 and cur.execute("SELECT NOT EXISTS (SELECT 1 FROM kev_seen)").fetchone()[0]
    run_id = cur.execute(
        "INSERT INTO ingest_runs (kev_count, kev_catalog, baseline, delistings_skipped) VALUES (%s, %s, %s, %s) RETURNING id",
        (kev_count, catalog_version, baseline, skip_delistings),
    ).fetchone()[0]
    # Back in the catalog after being delisted.
    cur.execute(
        """
        UPDATE kev_seen s SET delisted_run = NULL, delisted_at = NULL
        WHERE s.delisted_run IS NOT NULL AND EXISTS (SELECT 1 FROM kev k WHERE k.cve_id = s.cve_id)
        """
    )
    cur.execute(
        """
        INSERT INTO kev_seen (cve_id, first_seen, first_run, baseline, vendor_project, product, vulnerability_name)
        SELECT cve_id, now(), %s, %s, vendor_project, product, vulnerability_name FROM kev
        ON CONFLICT (cve_id) DO NOTHING
        """,
        (run_id, baseline),
    )
    new = 0 if baseline else cur.rowcount
    delisted = 0
    if not skip_delistings:
        cur.execute(
            """
            UPDATE kev_seen s SET delisted_run = %s, delisted_at = now()
            WHERE s.delisted_run IS NULL AND NOT EXISTS (SELECT 1 FROM kev k WHERE k.cve_id = s.cve_id)
            """,
            (run_id,),
        )
        delisted = cur.rowcount
    cur.execute(
        "UPDATE ingest_runs SET new_kev_count = %s, delisted_count = %s WHERE id = %s",
        (new, delisted, run_id),
    )
    return run_id, new, delisted, baseline, skip_delistings


def load_epss(cur):
    with gzip.open(EPSS_FILE, "rt", newline="") as f:
        # First line is metadata: #model_version:v2025.03.14,score_date:2025-...T00:00:00+0000
        meta = dict(part.split(":", 1) for part in f.readline().lstrip("#").strip().split(","))
        score_date = meta["score_date"][:10]
        model_version = meta["model_version"]

        cur.execute("TRUNCATE epss")
        count = 0
        with cur.copy("COPY epss (cve_id, epss, percentile, score_date, model_version) FROM STDIN") as copy:
            for row in csv.DictReader(f):
                copy.write_row((row["cve"], row["epss"], row["percentile"], score_date, model_version))
                count += 1
    return count


# One day's (or several days') summary row for epss_history_stats; takes a list of dates.
DAY_STATS = """
INSERT INTO epss_history_stats
SELECT d.score_date, d.model_version, count(*), avg(h.epss),
       percentile_cont(0.5) WITHIN GROUP (ORDER BY h.epss),
       percentile_cont(0.9) WITHIN GROUP (ORDER BY h.epss),
       percentile_cont(0.99) WITHIN GROUP (ORDER BY h.epss),
       count(*) FILTER (WHERE h.epss >= 0.01), count(*) FILTER (WHERE h.epss >= 0.1),
       count(*) FILTER (WHERE h.epss >= 0.5), count(*) FILTER (WHERE h.epss >= 0.9)
FROM epss_history_days d JOIN epss_history h USING (score_date)
WHERE d.score_date = ANY(%s)
GROUP BY d.score_date, d.model_version
ON CONFLICT (score_date) DO UPDATE SET
    model_version = EXCLUDED.model_version, cves = EXCLUDED.cves, mean = EXCLUDED.mean,
    p50 = EXCLUDED.p50, p90 = EXCLUDED.p90, p99 = EXCLUDED.p99,
    ge_01 = EXCLUDED.ge_01, ge_10 = EXCLUDED.ge_10, ge_50 = EXCLUDED.ge_50, ge_90 = EXCLUDED.ge_90
"""


def append_epss_history(cur):
    """Copy the day just loaded into epss from epss to epss_history.
    Re-running on the same day replaces that day instead of duplicating it."""
    score_date, model_version = cur.execute("SELECT score_date, model_version FROM epss LIMIT 1").fetchone()
    cur.execute("DELETE FROM epss_history WHERE score_date = %s", (score_date,))
    cur.execute(
        "INSERT INTO epss_history (score_date, cve_id, epss, percentile) "
        "SELECT score_date, cve_id, epss, percentile FROM epss"
    )
    count = cur.rowcount
    cur.execute(
        """
        INSERT INTO epss_history_days (score_date, model_version, row_count) VALUES (%s, %s, %s)
        ON CONFLICT (score_date) DO UPDATE
        SET model_version = EXCLUDED.model_version, row_count = EXCLUDED.row_count, loaded_at = now(),
            thinned_at = NULL
        """,
        (score_date, model_version, count),
    )
    cur.execute(DAY_STATS, ([score_date],))
    return score_date, count


def fill_missing_stats(conn):
    """Compute epss_history_stats for loaded days that have rows but no stats yet.
    Normally that is nothing; the first run after epss_history_stats was added
    catches up every day already loaded, in one pass over epss_history (about
    1.5 minutes for 338 days; one query per day took 5). A thinned day with no
    stats has no rows left to compute them from, so it stays without."""
    days = [d for (d,) in conn.execute(
        """
        SELECT d.score_date FROM epss_history_days d
        LEFT JOIN epss_history_stats s USING (score_date)
        WHERE s.score_date IS NULL AND d.row_count > 0
        ORDER BY d.score_date
        """
    ).fetchall()]
    if days:
        print(f"  epss_history_stats: computing {len(days)} days, {days[0]} to {days[-1]}...")
        conn.execute(DAY_STATS, (days,))
    return len(days)


def backfill_epss_history(conn, delete_loaded=False):
    """Load every file in data/raw/epss/history/ whose day is not in epss_history yet.
    Each day is its own transaction, so an interrupted run keeps the days it finished.

    delete_loaded: delete a file once its day is in the database, either just
    committed or already loaded by an earlier run. A file whose load failed, or
    that was skipped for another reason, is kept. Deleting needs a writable
    folder; if it is read-only (Docker Compose mounts data/raw that way), the
    files are kept and the run still succeeds.
    """
    files = sorted(EPSS_HISTORY_DIR.glob("epss_scores-*.csv.gz"))
    if not files:
        print(f"epss_history: no files in {EPSS_HISTORY_DIR}, nothing to load "
              "(download with EPSS_HISTORY_DAYS=90 ./scripts/fetch-data.sh)")
        return
    # One query for every loaded day; the loop then never asks the database per file.
    loaded = {d for (d,) in conn.execute("SELECT score_date::text FROM epss_history_days").fetchall()}

    added = skipped = deleted = kept = 0
    delete_error = None
    for path in files:
        in_db = False  # set once this file's day is known to be committed
        with gzip.open(path, "rt", newline="") as f:
            first = f.readline()
            if not first.startswith("#"):  # files before 2022 have no metadata line
                print(f"  {path.name}: no model_version line, skipped and kept")
                continue
            # The header's date, not the file name: it is the date the rows are stored under.
            meta = dict(part.split(":", 1) for part in first.lstrip("#").strip().split(","))
            score_date = meta["score_date"][:10]

            if score_date in loaded:
                skipped += 1
                in_db = True
            else:
                with conn.transaction(), conn.cursor() as cur:  # commits when the block ends
                    count = 0
                    with cur.copy("COPY epss_history (score_date, cve_id, epss, percentile) FROM STDIN") as copy:
                        for row in csv.DictReader(f):
                            copy.write_row((score_date, row["cve"], row["epss"], row["percentile"]))
                            count += 1
                    cur.execute(
                        "INSERT INTO epss_history_days (score_date, model_version, row_count) VALUES (%s, %s, %s)",
                        (score_date, meta["model_version"], count),
                    )
                    cur.execute(DAY_STATS, ([score_date],))
                loaded.add(score_date)
                added += 1
                in_db = True
                print(f"  {score_date}  {meta['model_version']}  {count:>7} rows")

        # Only here: the transaction has committed and the file is closed.
        if delete_loaded and in_db:
            try:
                path.unlink()
                deleted += 1
            except OSError as e:
                kept += 1
                delete_error = delete_error or e

    total = conn.execute("SELECT count(*), min(score_date), max(score_date) FROM epss_history_days").fetchone()
    print(f"epss_history: {added} days added, {skipped} already loaded; now {total[0]} days, {total[1]} to {total[2]}")
    if delete_loaded:
        print(f"files: {deleted} deleted" + (f", {kept} kept because they could not be deleted ({delete_error})" if kept else ""))


def load_attack(cur):
    bundle = json.loads(ATTACK_FILE.read_text())
    rows = []
    for obj in bundle["objects"]:
        if obj["type"] != "attack-pattern":
            continue
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        ref = next(r for r in obj["external_references"] if r["source_name"] == "mitre-attack")
        technique_id = ref["external_id"]
        is_sub = obj.get("x_mitre_is_subtechnique", False)
        rows.append(
            (
                technique_id,
                obj["name"],
                obj.get("description", ""),
                [
                    p["phase_name"]
                    for p in obj.get("kill_chain_phases", [])
                    if p["kill_chain_name"] == "mitre-attack"
                ],
                obj.get("x_mitre_platforms", []),
                is_sub,
                technique_id.split(".")[0] if is_sub else None,
                ref.get("url"),
            )
        )
    cur.execute("TRUNCATE attack_techniques")
    cur.executemany(
        "INSERT INTO attack_techniques VALUES (%s, %s, %s, %s, %s, %s, %s, %s)", rows
    )
    return len(rows)


MOVERS_WINDOWS = (1, 7, 30)  # days; the trends page offers these three
MOVERS_TOP = 10

# Compares two whole days (~420k rows each) once, then takes both ends of the list.
# A plain SELECT, so it can also be run on its own to preview the result.
MOVERS_SELECT = """
WITH d AS MATERIALIZED (
    SELECT a.cve_id, b.epss AS was, a.epss AS now, a.epss - b.epss AS change
    FROM epss_history a
    JOIN epss_history b ON b.score_date = %(then)s AND b.cve_id = a.cve_id
    WHERE a.score_date = %(now)s
)
(SELECT %(now)s::date, %(days)s, 'riser', row_number() OVER (ORDER BY change DESC, cve_id),
        cve_id, was, now, change, %(then)s::date, %(same_model)s
 FROM (SELECT * FROM d ORDER BY change DESC, cve_id LIMIT %(top)s) r)
UNION ALL
(SELECT %(now)s::date, %(days)s, 'faller', row_number() OVER (ORDER BY change ASC, cve_id),
        cve_id, was, now, change, %(then)s::date, %(same_model)s
 FROM (SELECT * FROM d ORDER BY change ASC, cve_id LIMIT %(top)s) f)
"""


def compute_epss_movers(conn):
    """Store the top risers and fallers for the latest day that has rows, over each
    window in MOVERS_WINDOWS. Each window compares that day with the latest loaded
    day at least window_days before it (thinned days have no rows and are passed over).
    Re-running replaces that day's movers, so the daily job can run more than once."""
    latest = conn.execute(
        "SELECT score_date, model_version FROM epss_history_days WHERE row_count > 0 ORDER BY score_date DESC LIMIT 1"
    ).fetchone()
    if not latest:
        print("epss_movers: no EPSS history loaded, nothing to compare")
        return
    now, now_model = latest
    print(f"epss_movers: latest loaded day {now} (model {now_model})")
    # The ingest just added ~420k rows for a new day. Until autovacuum analyzes them, the
    # planner thinks that day is nearly empty and can pick a plan that runs for hours.
    t = time.monotonic()
    conn.execute("ANALYZE epss_history")
    print(f"  analyzed epss_history ({time.monotonic() - t:.1f}s)")
    # A bad plan should fail in a minute or two, not run on in the database after the job is killed.
    conn.execute("SET statement_timeout = '120s'")
    start = time.monotonic()
    with conn.transaction():
        t = time.monotonic()
        conn.execute("DELETE FROM epss_movers WHERE score_date = %s", (now,))
        print(f"  cleared earlier movers for {now} ({time.monotonic() - t:.1f}s)")
        for days in MOVERS_WINDOWS:
            earlier = conn.execute(
                """
                SELECT score_date, model_version FROM epss_history_days
                WHERE row_count > 0 AND score_date <= %s::date - %s::int
                ORDER BY score_date DESC LIMIT 1
                """,
                (now, days),
            ).fetchone()
            if not earlier:
                print(f"  {days:>2}-day window: no loaded day on or before {days} days earlier, skipped")
                continue
            then, then_model = earlier
            # Printed before the join, so if a run hangs the last line names the window it is stuck on.
            print(f"  {days:>2}-day window: comparing {then} -> {now}...")
            t = time.monotonic()
            conn.execute(
                "INSERT INTO epss_movers (score_date, window_days, direction, rank, cve_id, was, now, change,"
                " from_date, same_model)" + MOVERS_SELECT,
                {"now": now, "then": then, "days": days, "top": MOVERS_TOP, "same_model": then_model == now_model},
            )
            note = "" if then_model == now_model else f"  (model changed: {then_model} -> {now_model})"
            print(f"  {days:>2}-day window: {then} -> {now} done ({time.monotonic() - t:.1f}s){note}")
        print("  committing...")
    print(f"epss_movers: top {MOVERS_TOP} risers and fallers stored for {now} ({time.monotonic() - start:.1f}s total)")


def thin_epss_history(conn, keep_daily=90, dry_run=False):
    """Option 2 in .github/feature-ideas.md: keep every day for the last
    `keep_daily` days, and only Mondays before that.

    Mondays, to match fetch-data.sh EPSS_HISTORY_WEEKS. The cut-off uses the
    database's current_date (UTC). Each day is deleted in its own transaction,
    so it can be stopped and re-run. A thinned day stays in epss_history_days
    with thinned_at set and row_count 0, so the backfill does not reload it.
    """
    days = conn.execute(
        """
        SELECT score_date, row_count FROM epss_history_days
        WHERE score_date < current_date - %s::int
          AND extract(isodow FROM score_date) <> 1   -- 1 = Monday
          AND thinned_at IS NULL
        ORDER BY score_date
        """,
        (keep_daily,),
    ).fetchall()
    cutoff = conn.execute("SELECT current_date - %s::int", (keep_daily,)).fetchone()[0]
    rows = sum(n for _, n in days)
    print(f"epss_history: thinning days before {cutoff} to Mondays: {len(days)} days, {rows} rows to remove")
    if dry_run or not days:
        if dry_run:
            print("dry run: nothing deleted")
        return

    for i, (score_date, _) in enumerate(days, start=1):
        with conn.transaction():
            # The primary key starts with score_date, so this reads one contiguous index range.
            conn.execute("DELETE FROM epss_history WHERE score_date = %s", (score_date,))
            conn.execute(
                "UPDATE epss_history_days SET row_count = 0, thinned_at = now() WHERE score_date = %s",
                (score_date,),
            )
        if i % 25 == 0 or i == len(days):
            print(f"  {i}/{len(days)} days thinned (last: {score_date})")

    # Plain VACUUM marks the deleted rows' space as reusable by future appends, without
    # locking the table. The files only shrink on disk with VACUUM FULL (see below).
    conn.execute("VACUUM (ANALYZE) epss_history")
    size = conn.execute("SELECT pg_size_pretty(pg_total_relation_size('epss_history'))").fetchone()[0]
    print(f"epss_history: {len(days)} days thinned; on disk still {size}. "
          "To give the space back: VACUUM FULL epss_history; (locks the table while it rewrites it)")


def main():
    parser = argparse.ArgumentParser(
        description="Load the snapshots in data/raw/ into Postgres. With no options: the normal daily load."
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--epss-backfill", action="store_true",
                      help="load data/raw/epss/history/ files for days not in epss_history yet")
    mode.add_argument("--epss-movers", action="store_true",
                      help="store the top EPSS risers and fallers (1, 7, 30 days) for the latest loaded day")
    mode.add_argument("--epss-thin", action="store_true",
                      help="delete epss_history rows older than --keep-daily days, except Mondays")
    parser.add_argument("--delete-loaded", action="store_true",
                        help="with --epss-backfill: delete each file once its day is in the database")
    parser.add_argument("--keep-daily", type=int, metavar="DAYS",
                        help="with --epss-thin: days to keep in full (default 90)")
    parser.add_argument("--dry-run", action="store_true", help="with --epss-thin: show what would go, delete nothing")
    args = parser.parse_args()
    if args.delete_loaded and not args.epss_backfill:
        parser.error("--delete-loaded only applies with --epss-backfill")
    if (args.dry_run or args.keep_daily is not None) and not args.epss_thin:
        parser.error("--keep-daily and --dry-run only apply with --epss-thin")
    if args.keep_daily is None:
        args.keep_daily = 90
    if args.keep_daily < 0:
        parser.error("--keep-daily must be 0 or more")

    dsn = os.environ.get("DATABASE_URL")
    if not dsn:
        sys.exit("DATABASE_URL is not set (see .env.example)")

    if args.epss_backfill or args.epss_thin or args.epss_movers:
        # connect_timeout and lock_timeout: fail with a clear error instead of waiting on a stuck session.
        with psycopg.connect(dsn, autocommit=True, connect_timeout=30, options="-c lock_timeout=60000") as conn:  # each day commits in its own transaction
            # The backend pid matches pg_stat_activity.pid, to see what a stuck run is waiting on.
            print(f"connected (backend pid {conn.info.backend_pid}), creating schema if missing...")
            t = time.monotonic()
            conn.execute(SCHEMA)
            print(f"  schema ready ({time.monotonic() - t:.1f}s)")
            if args.epss_backfill:
                backfill_epss_history(conn, delete_loaded=args.delete_loaded)
                fill_missing_stats(conn)
            elif args.epss_movers:
                compute_epss_movers(conn)
            else:
                thin_epss_history(conn, keep_daily=args.keep_daily, dry_run=args.dry_run)
        return

    missing = [str(p) for p in (KEV_FILE, EPSS_FILE, ATTACK_FILE) if not p.exists()]
    if missing:
        sys.exit("missing snapshots, run scripts/fetch-data.sh first:\n  " + "\n  ".join(missing))

    with psycopg.connect(dsn, connect_timeout=30, options="-c lock_timeout=60000") as conn, conn.cursor() as cur:
        cur.execute(SCHEMA)
        kev_count, catalog_version = load_kev(cur)
        print(f"kev:               {kev_count:>7} rows")
        run_id, new, delisted, baseline, skipped = record_kev_changes(cur, kev_count, catalog_version)
        if skipped:
            print(f"WARNING: the KEV catalog has {kev_count} entries, more than {KEV_DROP_LIMIT:.0%} fewer than the "
                  "last run's (or none); delistings not recorded. Check the download.")
        if baseline:
            print(f"kev_seen:          {kev_count:>7} IDs recorded as the baseline (run {run_id}); later runs report what is new")
        else:
            print(f"kev changes:       {new:>7} new, {delisted} delisted (run {run_id})")
        print(f"epss:              {load_epss(cur):>7} rows")
        score_date, count = append_epss_history(cur)
        print(f"epss_history:      {count:>7} rows for {score_date}")
        if caught_up := fill_missing_stats(conn):
            print(f"epss_history_stats: caught up {caught_up} earlier days")
        print(f"attack_techniques: {load_attack(cur):>7} rows")
        cur.execute(
            "UPDATE ingest_runs SET epss_score_date = %s, finished_at = clock_timestamp() WHERE id = %s",
            (score_date, run_id),
        )


if __name__ == "__main__":
    main()
