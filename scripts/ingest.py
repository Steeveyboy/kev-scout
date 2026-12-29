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
last 30 days and only Mondays before that.

    uv run --env-file .env scripts/ingest.py --epss-thin --dry-run              # what would go
    uv run --env-file .env scripts/ingest.py --epss-thin [--keep-daily 30]

Recompute the cyber risk indexes (feature #20) over every loaded day, after
the daily load (about 3 minutes for a year; replaces the index tables whole):

    uv run --env-file .env scripts/ingest.py --index

Load the NVD CVE feeds in data/raw/nvd/ into cve and cve_cpe (the CVE <-> CPE pivot).
One transaction per file; files already loaded (same sha256) are skipped, and each
file is checked against its .meta first. Never uses the network:

    ./scripts/fetch-data.sh                     # yearly files the first time, then modified + recent
    uv run --env-file .env scripts/ingest.py --nvd

Before changing this file, read the rules in .github/ingestion-plan.md
("Rules for changing ingest and embed").
"""

import argparse
import csv
import datetime
import gzip
import hashlib
import json
import math
import os
import sys
import time
from pathlib import Path

import psycopg

# The app package is installed in the venv (uv sync), so ingest can read EPSS history
# the one way everything else does, and share the index definitions with the page.
from app.epss_history import loaded_days, scores_on
from app.risk_index import BROAD_THRESHOLD, HALT_DAYS, INDEXES, kev_indexes_of

RAW = Path(__file__).resolve().parent.parent / "data" / "raw"
KEV_FILE = RAW / "kev" / "known_exploited_vulnerabilities.json"
EPSS_FILE = RAW / "epss" / "epss_scores-current.csv.gz"
EPSS_HISTORY_DIR = RAW / "epss" / "history"  # epss_scores-YYYY-MM-DD.csv.gz, from fetch-data.sh
ATTACK_FILE = RAW / "mitre" / "enterprise-attack.json"
NVD_DIR = RAW / "nvd"  # nvdcve-2.0-<year|modified|recent>.json.gz and .meta, from fetch-data.sh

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

-- The cyber risk index (feature #20, .github/risk-index-plan.md), computed by --index
-- (make index) over every loaded, unthinned day. All three tables are derived data:
-- each run replaces them whole, in one transaction.
--
-- Who is in each index and when. A CVE is a member at the end of day d when
-- effective_from <= d and (effective_to IS NULL OR effective_to > d).
CREATE TABLE IF NOT EXISTS index_constituents (
    index_id       text NOT NULL,     -- kev, broad, microsoft, sector-<slug> (app/risk_index.py INDEXES)
    cve_id         text NOT NULL,
    effective_from date NOT NULL,     -- the day it joined (entered the basket at that day's close)
    effective_to   date,              -- the day it left; NULL while still a member
    weight         real NOT NULL DEFAULT 1,  -- v1 is price-weighted: always 1
    PRIMARY KEY (index_id, cve_id, effective_from)
);

-- One row per index per computed day. To attribute a day's move to constituents
-- (feature #22): the members at the end of prev_date, each contributing
-- weight * (epss(score_date) - epss(prev_date)) / divisor(prev_date); the sum is
-- level - level(prev_date). app/risk_index.py attribution() does this.
CREATE TABLE IF NOT EXISTS index_daily (
    index_id     text NOT NULL,
    score_date   date NOT NULL,
    level        double precision NOT NULL,
    prev_date    date,              -- the day the move is measured from: the last computed, unhalted day
    divisor      double precision NOT NULL,  -- in effect from this day's close (after its events)
    price_sum    double precision NOT NULL,  -- sum of members' EPSS at the close = level * divisor
    constituents integer NOT NULL,           -- members at the close
    advancers    integer,           -- members (as of prev_date) whose EPSS rose since prev_date
    decliners    integer,
    unchanged    integer,
    carried      integer NOT NULL DEFAULT 0, -- members with no score that day, priced at their last score
    volatility   double precision,  -- std dev of members' EPSS changes since prev_date; NULL on split and halt days
    halted       boolean NOT NULL DEFAULT false,  -- feed anomaly: level carried from prev_date
    split        boolean NOT NULL DEFAULT false,  -- EPSS model changed: divisor reset, level unchanged
    PRIMARY KEY (index_id, score_date)
);

CREATE TABLE IF NOT EXISTS index_events (
    index_id    text NOT NULL,
    event_date  date NOT NULL,
    kind        text NOT NULL CHECK (kind IN ('base', 'addition', 'rebalance', 'split', 'halt')),
    old_divisor double precision,
    new_divisor double precision,
    cves        text[],             -- addition: the new members
    note        text,
    PRIMARY KEY (index_id, event_date, kind)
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

# The index analyst's notes (feature #22). Written by scripts/index_report.py, which
# calls the LLM and so lives outside this file; only the table is created here. Kept as
# its own string so that script can create just this table without running all of SCHEMA.
INDEX_REPORTS_SCHEMA = """
CREATE TABLE IF NOT EXISTS index_reports (
    index_id     text NOT NULL,
    score_date   date NOT NULL,
    text         text NOT NULL,              -- the analyst's note, failed items marked [unverified]
    reasons      text[] NOT NULL DEFAULT '{}',  -- why the day was picked: big move, split, halt end, IPOs, rebalance
    facts        jsonb NOT NULL,             -- what the analyst was given and every tool result it saw
    tool_calls   jsonb NOT NULL,             -- [{tool, arguments}] in order, both passes
    model        text NOT NULL,
    check_result jsonb NOT NULL,             -- app/check.py check_grounding() of the final text, plus status
    revised      boolean NOT NULL DEFAULT false,  -- the first draft failed the check and was rewritten once
    created_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (index_id, score_date)
);
"""
SCHEMA += INDEX_REPORTS_SCHEMA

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

# NVD CVEs and their CPEs, loaded by --nvd (make nvd). Part of SCHEMA; kept as its own
# string so the tests can create just these tables in a scratch schema.
NVD_SCHEMA = """
-- One row per CVE in the NVD feeds (all of them, ~454k). A feed only replaces a row
-- whose last_modified is older, so the order files are loaded in does not matter.
CREATE TABLE IF NOT EXISTS cve (
    cve_id         text PRIMARY KEY,
    published      timestamptz NOT NULL,
    last_modified  timestamptz NOT NULL,
    vuln_status    text NOT NULL,        -- Analyzed, Modified, Deferred, Awaiting Analysis, Rejected, ...
    description    text,                 -- English
    cvss_v3        real,                 -- v3.1, else v3.0
    cvss_v40       real,
    cvss_v2        real,
    cvss_source    text,                 -- who scored the first of cvss_v3, cvss_v40, cvss_v2 that is set
    cwes           text[] NOT NULL DEFAULT '{}',
    first_seen     timestamptz NOT NULL DEFAULT now(),  -- the ingest that first loaded it
    cpe_first_seen timestamptz           -- the ingest that first saw a vulnerable CPE for it
);

-- The CPEs of each CVE. source 'nvd': NVD's analysed configurations. 'cna' and 'adp'
-- (CISA's Vulnrichment): the CPEs in the record's affected blocks, loaded only when NVD
-- has no configurations for the CVE, so a CPE is never counted from two sources.
-- A CVE's rows are replaced whole whenever its cve row is.
CREATE TABLE IF NOT EXISTS cve_cpe (
    cve_id     text NOT NULL,
    source     text NOT NULL CHECK (source IN ('nvd', 'cna', 'adp')),
    cfg        smallint NOT NULL,        -- position in the record: configuration (or affected entry),
    node       smallint NOT NULL,        -- node (or affectedData item),
    seq        integer NOT NULL,         -- match (or cpe); together they rebuild the AND/OR logic
    criteria   text NOT NULL,            -- the CPE as NVD gives it (2.3, or a 2.2 URI from some CNAs)
    part       text,                     -- a application, o operating system, h hardware
    vendor     text,                     -- as written in the CPE, backslash escapes kept
    product    text,
    version    text,                     -- '*' when a range below applies
    vulnerable boolean NOT NULL,         -- false: a platform it runs on, not the vulnerable thing
    version_start_incl text,             -- NVD's range, stored for later version matching
    version_start_excl text,
    version_end_incl   text,
    version_end_excl   text,
    PRIMARY KEY (cve_id, source, cfg, node, seq)
);
CREATE INDEX IF NOT EXISTS cve_cpe_product_idx ON cve_cpe (vendor, product) WHERE vulnerable;

-- One row per feed file loaded. A file whose sha256 matches its row is skipped.
CREATE TABLE IF NOT EXISTS nvd_files (
    name           text PRIMARY KEY,     -- nvdcve-2.0-2026.json.gz, nvdcve-2.0-modified.json.gz, ...
    sha256         text NOT NULL,        -- of the uncompressed JSON, from the .meta file
    feed_timestamp timestamptz NOT NULL, -- lastModifiedDate in the .meta file
    cves           integer NOT NULL,     -- CVEs in the file
    cves_changed   integer NOT NULL,     -- of those, inserted or newer than what was stored
    loaded_at      timestamptz NOT NULL DEFAULT now()
);
"""
SCHEMA += NVD_SCHEMA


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


CISA_ADP = "134c704f-9b21-4f2e-91b3-4a467353bcc0"  # CISA's ADP ("Vulnrichment") in affected[].source
NVD_DELTA_DAYS = 8  # the modified feed holds the last 8 days of changes


def iter_nvd(f, chunk_size=1 << 20):
    """Yield each item of an NVD 2.0 feed's vulnerabilities[] from text file `f`, one at a time.

    The 2026 file is 705 MB of JSON; json.load would need several GB, and the ingest
    pod has 1 Gi. This reads `chunk_size` characters at a time and decodes one item at
    a time, so memory stays at a few chunks whatever the file size.
    """
    dec = json.JSONDecoder()
    buf = ""
    while (key := buf.find('"vulnerabilities"')) < 0 or (start := buf.find("[", key)) < 0:
        data = f.read(chunk_size)
        if not data:
            raise ValueError("not an NVD 2.0 CVE feed: no vulnerabilities array")
        buf += data
    buf, pos = buf[start + 1:], 0
    while True:
        while pos < len(buf) and buf[pos] in " \t\r\n,":
            pos += 1
        if pos < len(buf) and buf[pos] == "]":
            return
        try:
            if pos == len(buf):
                raise json.JSONDecodeError("end of buffer", buf, pos)
            item, pos = dec.raw_decode(buf, pos)
        except json.JSONDecodeError:
            data = f.read(chunk_size)  # the item runs past the buffer: read on and try again
            if not data:
                raise ValueError("truncated NVD feed: the vulnerabilities array never ends") from None
            buf, pos = buf[pos:] + data, 0
            continue
        yield item


def read_nvd_meta(path):
    """The .meta file beside a feed (nvdcve-2.0-2026.json.gz -> nvdcve-2.0-2026.meta) as a dict:
    lastModifiedDate, size, zipSize, gzSize, sha256 (of the uncompressed JSON, lowercased here)."""
    meta_path = path.with_name(path.name.removesuffix(".json.gz") + ".meta")
    if not meta_path.exists():
        raise ValueError(f"no {meta_path.name} beside it, so it cannot be verified (fetch-data.sh saves both)")
    meta = dict(line.strip().split(":", 1) for line in meta_path.read_text().splitlines() if ":" in line)
    meta["sha256"] = meta["sha256"].lower()
    return meta


def gunzip_sha256(path):
    """sha256 of the uncompressed file: what NVD's .meta lists."""
    h = hashlib.sha256()
    with gzip.open(path, "rb") as f:
        while data := f.read(1 << 20):
            h.update(data)
    return h.hexdigest()


def cpe_fields(cpe):
    """(part, vendor, product, version) of a CPE, or Nones if it is not one.

    Takes the CPE 2.3 form (cpe:2.3:a:vendor:product:version:...), where a ':' inside a
    field is escaped as '\\:', and the older 2.2 URI form (cpe:/a:vendor:product:version)
    that some CNAs still send. Fields are returned as written, escapes kept, so they match
    NVD's own CPE strings.
    """
    if cpe.startswith("cpe:/"):
        fields = cpe[5:].split(":")
    elif cpe.startswith("cpe:2.3:"):
        rest = cpe[8:]
        if "\\" not in rest:
            fields = rest.split(":", 4)
        else:  # rare: walk it, so an escaped ':' stays inside its field
            fields, cur, i = [], "", 0
            while i < len(rest):
                if rest[i] == "\\" and i + 1 < len(rest):
                    cur += rest[i:i + 2]
                    i += 2
                    continue
                if rest[i] == ":":
                    fields.append(cur)
                    cur = ""
                else:
                    cur += rest[i]
                i += 1
            fields.append(cur)
    else:
        return None, None, None, None
    fields = (fields + [None] * 4)[:4]
    return tuple(f or None for f in fields)


def utc(ts):
    """NVD writes times without a zone ('2026-12-17T15:24:42.450'); they are UTC."""
    return ts + "+00:00" if ts else None


def nvd_cvss(metrics):
    """(cvss_v3, cvss_v40, cvss_v2, source) from a record's metrics. For each version: NVD's
    own score if it has one, else the one marked Primary, else the first. source is who
    scored the first of v3, v4.0, v2 that is set (the risk index prefers them in that order)."""
    def pick(*keys):
        entries = [m for k in keys for m in metrics.get(k, [])]
        if not entries:
            return None, None
        best = (next((m for m in entries if m.get("source") == "nvd@nist.gov"), None)
                or next((m for m in entries if m.get("type") == "Primary"), None) or entries[0])
        return best["cvssData"]["baseScore"], best.get("source")

    v3, v4, v2 = pick("cvssMetricV31", "cvssMetricV30"), pick("cvssMetricV40"), pick("cvssMetricV2")
    source = next((s for score, s in (v3, v4, v2) if score is not None), None)
    return v3[0], v4[0], v2[0], source


def nvd_cpe_rows(c):
    """The cve_cpe rows of one NVD record, as dicts: NVD's configurations, or, when it has
    none, the CPEs listed in the record's affected blocks (CNA and CISA ADP)."""
    rows = []
    for ci, cfg in enumerate(c.get("configurations", [])):
        for ni, node in enumerate(cfg.get("nodes", [])):
            for si, m in enumerate(node.get("cpeMatch", [])):
                part, vendor, product, version = cpe_fields(m["criteria"])
                rows.append({
                    "source": "nvd", "cfg": ci, "node": ni, "seq": si, "criteria": m["criteria"],
                    "part": part, "vendor": vendor, "product": product, "version": version,
                    "vulnerable": m["vulnerable"],
                    "version_start_incl": m.get("versionStartIncluding"),
                    "version_start_excl": m.get("versionStartExcluding"),
                    "version_end_incl": m.get("versionEndIncluding"),
                    "version_end_excl": m.get("versionEndExcluding"),
                })
    if rows:
        return rows
    for ai, affected in enumerate(c.get("affected", [])):
        source = "adp" if affected.get("source") == CISA_ADP else "cna"
        for di, data in enumerate(affected.get("affectedData", [])):
            for si, cpe in enumerate(data.get("cpes", [])):
                part, vendor, product, version = cpe_fields(cpe)
                # The affected block lists the product the CVE is in; its version ranges use
                # the CVE record format, not NVD's, and are not stored.
                rows.append({
                    "source": source, "cfg": ai, "node": di, "seq": si, "criteria": cpe,
                    "part": part, "vendor": vendor, "product": product, "version": version,
                    "vulnerable": True,
                })
    return rows


def nvd_cve_row(c):
    """The staging row for one NVD record: the cve columns, has_cpe, and its CPE rows as JSON."""
    cpes = nvd_cpe_rows(c)
    v3, v4, v2, cvss_source = nvd_cvss(c.get("metrics", {}))
    cwes = []
    for w in c.get("weaknesses", []):
        for d in w.get("description", []):
            if d["value"].startswith("CWE-") and d["value"] not in cwes:
                cwes.append(d["value"])
    return (
        c["id"], utc(c["published"]), utc(c["lastModified"]), c.get("vulnStatus", ""),
        next((d["value"] for d in c.get("descriptions", []) if d["lang"] == "en"), None),
        v3, v4, v2, cvss_source, cwes,
        any(r["vulnerable"] for r in cpes), json.dumps(cpes),
    )


NVD_STAGE = """
DROP TABLE IF EXISTS pg_temp.nvd_stage;
CREATE TEMP TABLE nvd_stage (
    cve_id text, published timestamptz, last_modified timestamptz, vuln_status text, description text,
    cvss_v3 real, cvss_v40 real, cvss_v2 real, cvss_source text, cwes text[], has_cpe boolean, cpes jsonb
) ON COMMIT DROP;
DROP TABLE IF EXISTS pg_temp.nvd_changed;
CREATE TEMP TABLE nvd_changed (cve_id text PRIMARY KEY) ON COMMIT DROP;
"""

# Newest wins: a row is only replaced by a newer last_modified, so loading an old yearly
# file after the modified feed changes nothing. RETURNING lists the rows inserted or updated.
NVD_UPSERT = """
WITH changed AS (
    INSERT INTO cve (cve_id, published, last_modified, vuln_status, description,
                     cvss_v3, cvss_v40, cvss_v2, cvss_source, cwes, cpe_first_seen)
    SELECT cve_id, published, last_modified, vuln_status, description,
           cvss_v3, cvss_v40, cvss_v2, cvss_source, cwes, CASE WHEN has_cpe THEN now() END
    FROM nvd_stage
    ON CONFLICT (cve_id) DO UPDATE SET
        published = EXCLUDED.published, last_modified = EXCLUDED.last_modified,
        vuln_status = EXCLUDED.vuln_status, description = EXCLUDED.description,
        cvss_v3 = EXCLUDED.cvss_v3, cvss_v40 = EXCLUDED.cvss_v40, cvss_v2 = EXCLUDED.cvss_v2,
        cvss_source = EXCLUDED.cvss_source, cwes = EXCLUDED.cwes,
        cpe_first_seen = coalesce(cve.cpe_first_seen, EXCLUDED.cpe_first_seen)
    WHERE cve.last_modified < EXCLUDED.last_modified
    RETURNING cve_id
)
INSERT INTO nvd_changed SELECT cve_id FROM changed
"""

NVD_CPE_INSERT = """
INSERT INTO cve_cpe
SELECT s.cve_id, r.source, r.cfg, r.node, r.seq, r.criteria, r.part, r.vendor, r.product, r.version,
       r.vulnerable, r.version_start_incl, r.version_start_excl, r.version_end_incl, r.version_end_excl
FROM nvd_stage s
JOIN nvd_changed USING (cve_id)
CROSS JOIN LATERAL jsonb_to_recordset(s.cpes) AS r(
    source text, cfg smallint, node smallint, seq integer, criteria text, part text, vendor text,
    product text, version text, vulnerable boolean, version_start_incl text, version_start_excl text,
    version_end_incl text, version_end_excl text)
"""


def load_nvd_file(conn, path):
    """Load one NVD 2.0 CVE feed (path to the .json.gz; its .meta must be beside it) in one
    transaction. Returns (cves in the file, cves inserted or updated, cpe rows written), or
    None if the file was skipped because this exact file (same sha256) is already loaded.
    Raises ValueError if the file does not match its .meta: nothing of it is loaded.
    """
    path = Path(path)
    meta = read_nvd_meta(path)
    stored = conn.execute("SELECT sha256 FROM nvd_files WHERE name = %s", (path.name,)).fetchone()
    if stored and stored[0] == meta["sha256"]:
        return None
    got = gunzip_sha256(path)
    if got != meta["sha256"]:
        raise ValueError(f"sha256 {got} does not match its .meta ({meta['sha256']}): damaged or a different file")

    with conn.transaction(), conn.cursor() as cur:
        cur.execute(NVD_STAGE)
        cves = 0
        with gzip.open(path, "rt", encoding="utf-8") as f, cur.copy(
            "COPY nvd_stage (cve_id, published, last_modified, vuln_status, description, cvss_v3, cvss_v40,"
            " cvss_v2, cvss_source, cwes, has_cpe, cpes) FROM STDIN"
        ) as copy:
            for item in iter_nvd(f):
                copy.write_row(nvd_cve_row(item["cve"]))
                cves += 1
        cur.execute(NVD_UPSERT)
        changed = cur.execute("SELECT count(*) FROM nvd_changed").fetchone()[0]
        cur.execute("DELETE FROM cve_cpe c USING nvd_changed x WHERE c.cve_id = x.cve_id")
        cur.execute(NVD_CPE_INSERT)
        cpe_rows = cur.rowcount
        cur.execute(
            """
            INSERT INTO nvd_files (name, sha256, feed_timestamp, cves, cves_changed) VALUES (%s, %s, %s, %s, %s)
            ON CONFLICT (name) DO UPDATE SET sha256 = EXCLUDED.sha256, feed_timestamp = EXCLUDED.feed_timestamp,
                cves = EXCLUDED.cves, cves_changed = EXCLUDED.cves_changed, loaded_at = now()
            """,
            (path.name, meta["sha256"], meta["lastModifiedDate"], cves, changed),
        )
    return cves, changed, cpe_rows


def nvd_feed(path):
    """Which feed a file is: '2026', 'modified', 'recent', or None for any other file."""
    name = Path(path).name
    if not (name.startswith("nvdcve-2.0-") and name.endswith(".json.gz")):
        return None
    feed = name.removeprefix("nvdcve-2.0-").removesuffix(".json.gz")
    return feed if feed.isdigit() or feed in ("modified", "recent") else None


def nvd_feed_order(path):
    """Yearly files oldest first, then modified, then recent. The newest-wins upsert makes
    the order irrelevant to the result; this order just does the least rewriting."""
    feed = nvd_feed(path)
    return (0, int(feed)) if feed.isdigit() else (1, ["modified", "recent"].index(feed))


def load_nvd(conn, nvd_dir=NVD_DIR):
    """--nvd: load every feed in data/raw/nvd/ that is not loaded yet, one transaction per
    file. A file that fails its check is reported and skipped; the others still load, and
    the run then exits non-zero. Never uses the network: fetch-data.sh downloads."""
    files = sorted((p for p in Path(nvd_dir).glob("nvdcve-2.0-*.json.gz") if nvd_feed(p)), key=nvd_feed_order)
    if not files:
        print(f"nvd: no feeds in {nvd_dir}, nothing to load (download with ./scripts/fetch-data.sh)")
        return True
    # When the modified feed was last loaded, for the gap check below.
    last_delta = conn.execute(
        "SELECT feed_timestamp FROM nvd_files WHERE name = 'nvdcve-2.0-modified.json.gz'"
    ).fetchone()
    loaded = skipped = 0
    yearly_loaded = False
    failed = []
    for path in files:
        t = time.monotonic()
        try:
            result = load_nvd_file(conn, path)
        except ValueError as e:
            failed.append(path.name)
            print(f"  {path.name}: NOT LOADED: {e}")
            continue
        if result is None:
            skipped += 1
            continue
        cves, changed, cpe_rows = result
        loaded += 1
        yearly_loaded = yearly_loaded or nvd_feed(path).isdigit()
        print(f"  {path.name}: {cves:>7} CVEs, {changed:>7} new or updated, {cpe_rows:>8} CPE rows "
              f"({time.monotonic() - t:.0f}s)")

    # The modified feed only covers the last NVD_DELTA_DAYS days. If the previous one is older
    # than that, changes in between are missing unless the yearly files were refreshed too.
    delta = conn.execute(
        "SELECT feed_timestamp FROM nvd_files WHERE name = 'nvdcve-2.0-modified.json.gz'"
    ).fetchone()
    if (last_delta and delta and not yearly_loaded
            and delta[0] - last_delta[0] > datetime.timedelta(days=NVD_DELTA_DAYS)):
        print(f"WARNING: the modified feed was last loaded {last_delta[0]:%Y-%m-%d}, more than "
              f"{NVD_DELTA_DAYS} days before this one ({delta[0]:%Y-%m-%d}): changes in between are "
              "missing. Fetch the yearly files again (NVD_FULL=1 ./scripts/fetch-data.sh) and re-run.")
    if loaded:
        conn.execute("ANALYZE cve")
        conn.execute("ANALYZE cve_cpe")
    totals = conn.execute(
        "SELECT (SELECT count(*) FROM cve), (SELECT count(DISTINCT cve_id) FROM cve_cpe WHERE vulnerable)"
    ).fetchone()
    print(f"nvd: {loaded} files loaded, {skipped} unchanged, {len(failed)} failed; "
          f"now {totals[0]} CVEs, {totals[1]} with a vulnerable CPE")
    return not failed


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


def pstdev(xs):
    """Population standard deviation. statistics.pstdev is exact but far too slow for 150k values."""
    if len(xs) < 2:
        return None
    mean = math.fsum(xs) / len(xs)
    return math.sqrt(math.fsum((x - mean) ** 2 for x in xs) / len(xs))


def compute_indexes(conn):
    """Recompute every risk index over every loaded, unthinned day (feature #20, v1).

    Price-weighted like the Dow: level = sum(epss of members) / divisor, 100 on the
    first day with scores. The divisor changes only on events, each set so the event
    itself does not move the level:
      - addition ("IPO"): a KEV entry joins at the close of the first computed day on
        or after its date_added on which EPSS scores it;
      - rebalance: the Broad Market is every CVE with EPSS >= BROAD_THRESHOLD, chosen
        again on the first computed day of each calendar quarter;
      - split: the EPSS model version changed, so the level is held and the divisor
        reset to the new prices;
      - halt: the days in HALT_DAYS are not computed; the last level is carried.
    A member with no score on a day keeps its last score ("carried").

    Reads EPSS only through app/epss_history.py. Everything is computed in memory,
    then the three tables are replaced in one transaction: a stopped run leaves the
    previous result, and a re-run gives identical rows (sums use math.fsum, which
    does not depend on order).
    """
    days = [d for d in loaded_days(conn) if not d["thinned"]]
    if not days:
        print("index: no unthinned EPSS history loaded, nothing to compute")
        return
    kev = conn.execute("SELECT cve_id, vendor_project, product, date_added FROM kev ORDER BY cve_id").fetchall()
    kev_ids = [c for c, _, _, _ in kev]
    # Which KEV-based indexes each KEV entry belongs to; added by date_added for the IPO check.
    kev_member_of = {c: kev_indexes_of(v, p) for c, v, p, _ in kev}
    kev_added = {c: d for c, _, _, d in kev}
    print(f"index: {len(days)} computed days, {days[0]['score_date']} to {days[-1]['score_date']}; "
          f"{len(kev)} KEV entries")

    members = {i: {} for i in INDEXES}  # index_id -> {cve_id: effective_from}
    constituents = []                   # closed membership rows
    state = {}                          # index_id -> {"level", "divisor", "price_sum"}
    daily, events = [], []
    last_price = {}                     # cve_id -> its price at the last computed day
    prev = None                         # the last computed, unhalted day (a loaded_days dict)
    broad_quarter = None
    carried_total = 0
    t0 = time.monotonic()

    for n, day in enumerate(days, start=1):
        d = day["score_date"]

        if d in HALT_DAYS:
            if prev is None:
                continue  # nothing to carry yet
            for i, st in state.items():
                daily.append((i, d, st["level"], prev["score_date"], st["divisor"], st["price_sum"],
                              len(members[i]), None, None, None, 0, None, True, False))
                events.append((i, d, "halt", st["divisor"], st["divisor"], None,
                               f"EPSS feed anomaly: level carried from {prev['score_date']}"))
            continue

        quarter = (d.year, (d.month - 1) // 3)
        rebalance = quarter != broad_quarter
        split = prev is not None and day["model_version"] != prev["model_version"]
        # A rebalance needs every CVE's score; other days only the members' and KEV's.
        wanted = None if rebalance else sorted(set(kev_ids) | set(members["broad"]))
        as_of, scores = scores_on(conn, d, wanted)
        if as_of != d:
            print(f"  {d}: no scores of its own (as_of {as_of}), skipped")
            continue

        # Today's price for everything that is or becomes a member: its score, else its last price.
        if rebalance:
            new_broad = {c for c, (e, _) in scores.items() if e >= BROAD_THRESHOLD}
        else:
            new_broad = set(members["broad"])
        joining = {}  # index_id -> CVEs that join at today's close
        for c in kev_ids:
            if c in scores and kev_added[c] <= d:
                for i in kev_member_of[c]:
                    if c not in members[i]:
                        joining.setdefault(i, []).append(c)
        joining["broad"] = sorted(new_broad - set(members["broad"]))
        leaving_broad = sorted(set(members["broad"]) - new_broad)

        needed = set(new_broad) | set(members["broad"]) | {c for c in kev_ids if c in scores or c in last_price}
        price, carried = {}, set()
        for c in needed:
            if c in scores:
                price[c] = scores[c][0]
            elif c in last_price:
                price[c] = last_price[c]
                carried.add(c)

        for i in INDEXES:
            old = members[i]
            if prev is None or i not in state:
                level, adv, dec, unch, vol = 100.0, None, None, None, None
                old_divisor = None
            else:
                st = state[i]
                old_divisor = st["divisor"]
                changes = [price[c] - last_price[c] for c in old]
                adv = sum(1 for x in changes if x > 0)
                dec = sum(1 for x in changes if x < 0)
                unch = len(changes) - adv - dec
                if split:
                    level, vol = st["level"], None
                else:
                    level = math.fsum(price[c] for c in old) / st["divisor"]
                    vol = pstdev(changes)

            for c in joining.get(i, []):
                old[c] = d
            if i == "broad":
                for c in leaving_broad:
                    constituents.append((i, c, old.pop(c), d))
            price_sum = math.fsum(price[c] for c in old)
            if not old:
                continue  # an index with no members yet starts on its first day with one
            changed_basket = bool(joining.get(i)) or (i == "broad" and bool(leaving_broad))
            if old_divisor is None or changed_basket or split:
                divisor = price_sum / level
            else:
                divisor = old_divisor
            state[i] = {"level": level, "divisor": divisor, "price_sum": price_sum}
            n_carried = sum(1 for c in old if c in carried)
            carried_total += n_carried
            daily.append((i, d, level, prev["score_date"] if prev and old_divisor is not None else None,
                          divisor, price_sum, len(old), adv, dec, unch, n_carried, vol, False, split))

            if old_divisor is None:
                events.append((i, d, "base", None, divisor, None, f"index starts at 100 with {len(old)} members"))
                continue
            if split:
                events.append((i, d, "split", old_divisor, divisor, None,
                               f"EPSS model {prev['model_version']} -> {day['model_version']}: level held, divisor reset"))
            if i == "broad" and rebalance:
                events.append((i, d, "rebalance", old_divisor, divisor, None,
                               f"quarterly rebalance at EPSS >= {BROAD_THRESHOLD:.0%}: {len(joining['broad'])} in, "
                               f"{len(leaving_broad)} out, {len(old)} members"))
            elif joining.get(i):
                events.append((i, d, "addition", old_divisor, divisor, joining[i],
                               f"{len(joining[i])} new KEV listing(s)"))

        if rebalance:
            broad_quarter = quarter
        last_price.update(price)
        prev = day
        if n % 10 == 0 or n == len(days):
            print(f"  {n}/{len(days)} days ({d}, {time.monotonic() - t0:.0f}s)")

    for i, m in members.items():
        constituents.extend((i, c, f, None) for c, f in m.items())

    with conn.transaction():
        conn.execute("DELETE FROM index_constituents")
        conn.execute("DELETE FROM index_daily")
        conn.execute("DELETE FROM index_events")
        with conn.cursor() as cur:
            with cur.copy("COPY index_constituents (index_id, cve_id, effective_from, effective_to) FROM STDIN") as copy:
                for row in constituents:
                    copy.write_row(row)
            with cur.copy("COPY index_daily (index_id, score_date, level, prev_date, divisor, price_sum, constituents,"
                          " advancers, decliners, unchanged, carried, volatility, halted, split) FROM STDIN") as copy:
                for row in daily:
                    copy.write_row(row)
            with cur.copy("COPY index_events (index_id, event_date, kind, old_divisor, new_divisor, cves, note)"
                          " FROM STDIN") as copy:
                for row in events:
                    copy.write_row(row)
    kev_levels = [r[2] for r in daily if r[0] == "kev"]
    print(f"index: {len(daily)} daily rows, {len(events)} events, {len(constituents)} constituent rows; "
          f"KEV Blue Chip {min(kev_levels):.2f} to {max(kev_levels):.2f}, last {kev_levels[-1]:.2f}; "
          f"{carried_total} member-days priced at a carried score ({time.monotonic() - t0:.0f}s)")


def thin_epss_history(conn, keep_daily=30, dry_run=False):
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
    mode.add_argument("--index", action="store_true",
                      help="recompute the cyber risk indexes over every loaded day (run after ingest, like --epss-movers)")
    mode.add_argument("--nvd", action="store_true",
                      help="load the NVD CVE feeds in data/raw/nvd/ (cve, cve_cpe) not loaded yet")
    parser.add_argument("--delete-loaded", action="store_true",
                        help="with --epss-backfill: delete each file once its day is in the database")
    parser.add_argument("--keep-daily", type=int, metavar="DAYS",
                        help="with --epss-thin: days to keep in full (default 30)")
    parser.add_argument("--dry-run", action="store_true", help="with --epss-thin: show what would go, delete nothing")
    args = parser.parse_args()
    if args.delete_loaded and not args.epss_backfill:
        parser.error("--delete-loaded only applies with --epss-backfill")
    if (args.dry_run or args.keep_daily is not None) and not args.epss_thin:
        parser.error("--keep-daily and --dry-run only apply with --epss-thin")
    if args.keep_daily is None:
        args.keep_daily = 30
    if args.keep_daily < 0:
        parser.error("--keep-daily must be 0 or more")

    dsn = os.environ.get("DATABASE_URL")
    if not dsn:
        sys.exit("DATABASE_URL is not set (see .env.example)")

    if args.epss_backfill or args.epss_thin or args.epss_movers or args.index or args.nvd:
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
            elif args.index:
                compute_indexes(conn)
            elif args.nvd:
                if not load_nvd(conn):
                    sys.exit("nvd: some files failed their check and were not loaded (see above)")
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
