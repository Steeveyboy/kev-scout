"""Load the KEV, EPSS, and ATT&CK snapshots from data/raw/ into Postgres.

Idempotent: each run replaces the contents of kev, epss, and attack_techniques
in a single transaction, so a failed run leaves the previous data in place.
The same transaction adds the day's EPSS scores to the history, epss_changes,
storing only the scores that changed since the day before (replacing that day
if it is already there), so history grows by one day per run.

    ./scripts/fetch-data.sh
    uv run --env-file .env scripts/ingest.py

Backfill past EPSS days (off by default; only loads days not listed in
epss_history_days, and commits each day, so it can be stopped and re-run):

    EPSS_HISTORY_DAYS=90 ./scripts/fetch-data.sh
    uv run --env-file .env scripts/ingest.py --epss-backfill
    uv run --env-file .env scripts/ingest.py --epss-backfill --delete-loaded   # and delete each file once its day is in

Backfill never uses the network: fetch-data.sh downloads, ingest.py only reads
local files, so the air-gapped profile can backfill from files carried in.

Every normal run is recorded in ingest_runs, and each KEV ID's first sighting
in kev_seen, so the "What changed" digest (/api/digest) can list new KEV
entries. The first run on an empty kev_seen records the whole catalog as the
baseline instead of reporting it all as new.

Move a database from the old one-row-per-CVE-per-day table (epss_history) to
epss_changes, once (one day per transaction, resumable; epss_history is only read):

    uv run --env-file .env scripts/ingest.py --epss-compact --dry-run           # what would be copied
    uv run --env-file .env scripts/ingest.py --epss-compact --verify            # copy, then check every day

Recompute the cyber risk indexes (feature #20) over every loaded day, after
the daily load (about 3 minutes for a year; replaces the index tables whole):

    uv run --env-file .env scripts/ingest.py --index

Before changing this file, read the rules in .github/ingestion-plan.md
("Rules for changing ingest and embed").
"""

import argparse
import csv
import gzip
import json
import math
import os
import sys
import time
from pathlib import Path

import psycopg

# The app package is installed in the venv (uv sync), so ingest can read EPSS history
# the one way everything else does, and share the index definitions with the page.
from app.epss_history import DAY_STATE, day_state_params, loaded_days, scores_on
from app.risk_index import BROAD_THRESHOLD, HALT_DAYS, INDEXES, kev_indexes_of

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
    row_count     integer NOT NULL DEFAULT 0,
    loaded_at     timestamptz NOT NULL DEFAULT now()
);
-- row_count: rows in the old epss_history table for that day. Kept as it was for
-- days loaded before feature #6 option 3; 0 for every day loaded since (ingest no
-- longer writes epss_history), and meaningless once epss_history is dropped.
ALTER TABLE epss_history_days ALTER COLUMN row_count SET DEFAULT 0;
-- Set when the old --epss-thin removed the day's rows (row_count is then 0). The
-- day stays listed so the backfill treats it as done and never loads it again.
ALTER TABLE epss_history_days ADD COLUMN IF NOT EXISTS thinned_at timestamptz;
-- For epss_changes: is_baseline = every CVE stored that day (first day, model
-- change, or the day after a day a backfill loaded into the past); cves_scored =
-- CVEs with a score that day (NULL for a thinned day); changes_stored = rows in
-- epss_changes for that day, NULL until --epss-compact has moved the day over from
-- epss_history (0 for a thinned day).
ALTER TABLE epss_history_days ADD COLUMN IF NOT EXISTS is_baseline boolean;
ALTER TABLE epss_history_days ADD COLUMN IF NOT EXISTS cves_scored integer;
ALTER TABLE epss_history_days ADD COLUMN IF NOT EXISTS changes_stored integer;
-- Set when a backfill loaded a day just before this one and rewrote this day as a
-- baseline of what it rebuilt to: its rows then hold carried percentiles (within
-- PERCENTILE_STEP), not the ones published that day. epss stays exact.
ALTER TABLE epss_history_days ADD COLUMN IF NOT EXISTS rewritten_at timestamptz;

-- EPSS history, storing only changes (feature #6 option 3). One row per CVE per
-- day its score changed versus the previous scored day; epss NULL: the CVE stopped
-- being scored that day. A baseline day stores every CVE. A CVE's score on day X
-- is its latest row on or before X (app/epss_history.py). Keyed by CVE first, so
-- that lookup is one index range; about 1% of a day's scores change. The key
-- INCLUDEs the scores, so rebuilding a whole day is one backward index-only scan
-- from the last baseline, with no sort (~0.7 s instead of 9 s for 420k CVEs). Work
-- by date (replacing one day) reads the table instead: it is small.
CREATE TABLE IF NOT EXISTS epss_changes (
    cve_id     text NOT NULL,
    score_date date NOT NULL,
    epss       real,
    percentile real,
    PRIMARY KEY (cve_id, score_date) INCLUDE (epss, percentile)
);

-- The old store, one row per CVE per loaded day (~420k a day), is no longer
-- created or written: epss_history (score_date, cve_id, epss, percentile). On a
-- database that has it, --epss-compact copies it into epss_changes and --verify
-- checks the copy against it; then it can be dropped (docs/developer-setup.md).

-- Summary numbers per day, for the EPSS trends page (/epss). Computed once per day
-- at ingest, from the day's full list of scores, because computing them live means
-- rebuilding every day. Thinned days kept theirs, so the trend stays daily.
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
-- --epss-movers (make movers), meant to run daily after ingest: rebuilding and
-- comparing two whole days takes seconds, too slow to do on every page load.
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


# One day's summary row for epss_history_stats, from a table holding that day's full
# list of scores (cve_id, epss, percentile): epss itself at the daily ingest, the
# day_scores temp table in the backfill and when catching up.
DAY_STATS = """
INSERT INTO epss_history_stats
SELECT %(day)s, %(model)s, count(*), avg(epss),
       percentile_cont(0.5) WITHIN GROUP (ORDER BY epss),
       percentile_cont(0.9) WITHIN GROUP (ORDER BY epss),
       percentile_cont(0.99) WITHIN GROUP (ORDER BY epss),
       count(*) FILTER (WHERE epss >= 0.01), count(*) FILTER (WHERE epss >= 0.1),
       count(*) FILTER (WHERE epss >= 0.5), count(*) FILTER (WHERE epss >= 0.9)
FROM {source}
ON CONFLICT (score_date) DO UPDATE SET
    model_version = EXCLUDED.model_version, cves = EXCLUDED.cves, mean = EXCLUDED.mean,
    p50 = EXCLUDED.p50, p90 = EXCLUDED.p90, p99 = EXCLUDED.p99,
    ge_01 = EXCLUDED.ge_01, ge_10 = EXCLUDED.ge_10, ge_50 = EXCLUDED.ge_50, ge_90 = EXCLUDED.ge_90
"""

# The epss_changes rows for one day, from that day's scores ({today}) and the scores
# of the scored day before it ({before}): on a baseline day every CVE, otherwise only
# CVEs that are new, whose epss changed, or whose percentile moved PERCENTILE_STEP or
# more from the one last stored; on both, an epss NULL row for each CVE that was
# scored before and is not any more.
# Why the percentile only counts past a step: it is a rank among all CVEs, so it
# moves a little for ~99% of CVEs every day (new CVEs push everyone along), while
# epss changes for ~1%. Storing every percentile move would store nearly every row
# again (47M rows for 2026, as many as the old table); ignoring it lets the carried
# percentile drift by up to 0.106 within one model. The step keeps it within 0.01.
PERCENTILE_STEP = 0.01
DAY_DIFF = """
INSERT INTO epss_changes (cve_id, score_date, epss, percentile)
SELECT cve_id, %(day)s, t.epss, t.percentile
FROM {today} t FULL JOIN {before} p USING (cve_id)
WHERE %(baseline)s OR t.cve_id IS NULL OR p.cve_id IS NULL OR t.epss <> p.epss
   OR abs(t.percentile - p.percentile) >= %(step)s
"""

# Scored days: loaded, not thinned, with scores (see app/epss_history.py).
PREV_DAY = """
SELECT score_date, model_version FROM epss_history_days
WHERE score_date < %s AND thinned_at IS NULL AND cves_scored > 0
ORDER BY score_date DESC LIMIT 1
"""
NEXT_DAY = """
SELECT score_date, model_version FROM epss_history_days
WHERE score_date > %s AND thinned_at IS NULL AND cves_scored > 0
ORDER BY score_date LIMIT 1
"""


def store_day(cur, score_date, model_version, stats=True):
    """Store one day of EPSS scores in epss_changes, from the temp table day_scores
    (cve_id, epss, percentile) holding every CVE scored that day.

    The day is compared with the scored day before it, rebuilt from epss_changes.
    It is a baseline (every CVE stored) if there is no day before it or the model
    changed. Re-running a day replaces it. If a scored day follows (a backfill into
    the past), that day is rewritten as a baseline of what it rebuilt to before, so
    it and every day after it rebuild exactly as before. Runs inside the caller's
    transaction.
    Returns (is_baseline, rows stored, CVEs scored)."""
    prev = cur.execute(PREV_DAY, (score_date,)).fetchone()
    nxt = cur.execute(NEXT_DAY, (score_date,)).fetchone()

    cur.execute("DROP TABLE IF EXISTS prev_state, next_state")
    if prev:
        cur.execute("CREATE TEMP TABLE prev_state ON COMMIT DROP AS " + DAY_STATE, day_state_params(cur, prev[0]))
    else:
        cur.execute("CREATE TEMP TABLE prev_state ON COMMIT DROP AS SELECT * FROM day_scores LIMIT 0")
    if nxt:
        # Rebuilt now, before this day's rows change what the next day rebuilds to.
        cur.execute("CREATE TEMP TABLE next_state ON COMMIT DROP AS " + DAY_STATE, day_state_params(cur, nxt[0]))
    # Fresh temp tables have no statistics; without them the planner guesses badly.
    cur.execute("ANALYZE day_scores, prev_state" + (", next_state" if nxt else ""))

    baseline = prev is None or prev[1] != model_version
    cur.execute("DELETE FROM epss_changes WHERE score_date = %s", (score_date,))
    cur.execute(DAY_DIFF.format(today="day_scores", before="prev_state"),
                {"day": score_date, "baseline": baseline, "step": PERCENTILE_STEP})
    stored = cur.rowcount
    scored = cur.execute("SELECT count(*) FROM day_scores").fetchone()[0]
    cur.execute(
        """
        INSERT INTO epss_history_days (score_date, model_version, is_baseline, cves_scored, changes_stored)
        VALUES (%s, %s, %s, %s, %s)
        ON CONFLICT (score_date) DO UPDATE
        SET model_version = EXCLUDED.model_version, is_baseline = EXCLUDED.is_baseline,
            cves_scored = EXCLUDED.cves_scored, changes_stored = EXCLUDED.changes_stored,
            loaded_at = now(), thinned_at = NULL, rewritten_at = NULL
        """,
        (score_date, model_version, baseline, scored, stored),
    )
    if stats:
        cur.execute(DAY_STATS.format(source="day_scores"), {"day": score_date, "model": model_version})

    if nxt:
        # The next day was stored relative to the day before this one, and every later
        # day relative to it. It must rebuild to exactly what it did, carried
        # percentiles included, or the days after it would drift past PERCENTILE_STEP.
        # So it becomes a baseline holding its previous state (plus an epss NULL row
        # for CVEs this day has and it does not). A backfill that extends history into
        # the past costs nothing extra: the old first day was a baseline already.
        cur.execute("DELETE FROM epss_changes WHERE score_date = %s", (nxt[0],))
        cur.execute(DAY_DIFF.format(today="next_state", before="day_scores"),
                    {"day": nxt[0], "baseline": True, "step": PERCENTILE_STEP})
        next_stored = cur.rowcount
        cur.execute(
            "UPDATE epss_history_days SET is_baseline = true, changes_stored = %s, rewritten_at = now()"
            " WHERE score_date = %s",
            (next_stored, nxt[0]),
        )
        print(f"    {nxt[0]} rewritten as a baseline after {score_date}: {next_stored} rows")
    return baseline, stored, scored


def check_compacted(conn):
    """Stop if days are still only in the old epss_history table: a new day must be
    stored relative to the days before it, which must be in epss_changes first."""
    pending = conn.execute("SELECT count(*) FROM epss_history_days WHERE changes_stored IS NULL").fetchone()[0]
    if pending:
        sys.exit(f"epss_history_days: {pending} days are not in epss_changes yet. "
                 "Run `make compact` (scripts/ingest.py --epss-compact) first; see docs/developer-setup.md.")


def append_epss_history(cur):
    """Store the day just loaded into epss in epss_changes (see store_day).
    Re-running on the same day replaces that day instead of duplicating it."""
    score_date, model_version = cur.execute("SELECT score_date, model_version FROM epss LIMIT 1").fetchone()
    cur.execute("DROP TABLE IF EXISTS day_scores")
    cur.execute("CREATE TEMP TABLE day_scores ON COMMIT DROP AS SELECT cve_id, epss, percentile FROM epss")
    baseline, stored, scored = store_day(cur, score_date, model_version)
    return score_date, baseline, stored, scored


def fill_missing_stats(conn):
    """Compute epss_history_stats for scored days that have none yet, rebuilding each
    day from epss_changes (a second or two per day). Normally that is nothing: the
    daily ingest and the backfill compute each day as they store it. A thinned day
    with no stats has nothing left to compute them from, so it stays without."""
    days = conn.execute(
        """
        SELECT d.score_date, d.model_version FROM epss_history_days d
        LEFT JOIN epss_history_stats s USING (score_date)
        WHERE s.score_date IS NULL AND d.thinned_at IS NULL AND d.cves_scored > 0
        ORDER BY d.score_date
        """
    ).fetchall()
    if days:
        print(f"  epss_history_stats: computing {len(days)} days, {days[0][0]} to {days[-1][0]}...")
    for score_date, model_version in days:
        with conn.transaction(), conn.cursor() as cur:
            cur.execute("DROP TABLE IF EXISTS day_scores")
            cur.execute("CREATE TEMP TABLE day_scores ON COMMIT DROP AS " + DAY_STATE, day_state_params(cur, score_date))
            cur.execute(DAY_STATS.format(source="day_scores"), {"day": score_date, "model": model_version})
    return len(days)


def backfill_epss_history(conn, delete_loaded=False):
    """Load every file in data/raw/epss/history/ whose day is not in epss_history_days yet.
    Each day is its own transaction, so an interrupted run keeps the days it finished.
    A day earlier than days already stored rewrites the next day's rows (store_day).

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
    check_compacted(conn)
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
                    cur.execute("DROP TABLE IF EXISTS day_scores")
                    cur.execute("CREATE TEMP TABLE day_scores (cve_id text, epss real, percentile real) ON COMMIT DROP")
                    with cur.copy("COPY day_scores (cve_id, epss, percentile) FROM STDIN") as copy:
                        for row in csv.DictReader(f):
                            copy.write_row((row["cve"], row["epss"], row["percentile"]))
                    baseline, stored, scored = store_day(cur, score_date, meta["model_version"])
                loaded.add(score_date)
                added += 1
                in_db = True
                kind = "baseline" if baseline else "changes"
                print(f"  {score_date}  {meta['model_version']}  {scored:>7} CVEs, {stored:>7} rows stored ({kind})")

        # Only here: the transaction has committed and the file is closed.
        if delete_loaded and in_db:
            try:
                path.unlink()
                deleted += 1
            except OSError as e:
                kept += 1
                delete_error = delete_error or e

    total = conn.execute("SELECT count(*), min(score_date), max(score_date) FROM epss_history_days").fetchone()
    print(f"epss history: {added} days added, {skipped} already loaded; now {total[0]} days, {total[1]} to {total[2]}")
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

# Compares two whole days, rebuilt into the temp tables movers_now and movers_then,
# once, then takes both ends of the list.
MOVERS_SELECT = """
WITH d AS MATERIALIZED (
    SELECT a.cve_id, b.epss AS was, a.epss AS now, a.epss - b.epss AS change
    FROM movers_now a JOIN movers_then b USING (cve_id)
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
    """Store the top risers and fallers for the latest scored day, over each window
    in MOVERS_WINDOWS. Each window compares that day with the latest scored day at
    least window_days before it (thinned days have no scores and are passed over).
    Both days are rebuilt from epss_changes. Re-running replaces that day's movers,
    so the daily job can run more than once."""
    check_compacted(conn)
    latest = conn.execute(
        """
        SELECT score_date, model_version FROM epss_history_days
        WHERE thinned_at IS NULL AND cves_scored > 0 ORDER BY score_date DESC LIMIT 1
        """
    ).fetchone()
    if not latest:
        print("epss_movers: no EPSS history loaded, nothing to compare")
        return
    now, now_model = latest
    print(f"epss_movers: latest loaded day {now} (model {now_model})")
    # A day just stored adds thousands of rows. Until autovacuum analyzes them, the
    # planner can misjudge the rebuild; analyzing first keeps the plan predictable.
    t = time.monotonic()
    conn.execute("ANALYZE epss_changes")
    print(f"  analyzed epss_changes ({time.monotonic() - t:.1f}s)")
    # A bad plan should fail in a minute or two, not run on in the database after the job is killed.
    conn.execute("SET statement_timeout = '120s'")
    start = time.monotonic()
    with conn.transaction():
        t = time.monotonic()
        conn.execute("DELETE FROM epss_movers WHERE score_date = %s", (now,))
        conn.execute("CREATE TEMP TABLE movers_now ON COMMIT DROP AS " + DAY_STATE, day_state_params(conn, now))
        conn.execute("ANALYZE movers_now")
        print(f"  rebuilt {now} ({time.monotonic() - t:.1f}s)")
        for days in MOVERS_WINDOWS:
            earlier = conn.execute(
                """
                SELECT score_date, model_version FROM epss_history_days
                WHERE thinned_at IS NULL AND cves_scored > 0 AND score_date <= %s::date - %s::int
                ORDER BY score_date DESC LIMIT 1
                """,
                (now, days),
            ).fetchone()
            if not earlier:
                print(f"  {days:>2}-day window: no loaded day on or before {days} days earlier, skipped")
                continue
            then, then_model = earlier
            # Printed before the work, so if a run hangs the last line names the window it is stuck on.
            print(f"  {days:>2}-day window: comparing {then} -> {now}...")
            t = time.monotonic()
            conn.execute("DROP TABLE IF EXISTS movers_then")
            conn.execute("CREATE TEMP TABLE movers_then ON COMMIT DROP AS " + DAY_STATE, day_state_params(conn, then))
            conn.execute("ANALYZE movers_then")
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


def compact_epss_history(conn, dry_run=False):
    """Feature #6 option 3: copy the old epss_history table (every CVE, every day)
    into epss_changes (only changes), oldest day first.

    Each day is its own transaction and a day already copied (changes_stored set)
    is skipped, so it can be stopped and re-run. epss_history is only read, never
    changed: it stays as the reference for --verify until you drop it. A thinned
    day has no rows: it is only marked done (changes_stored 0). The next scored day
    is compared with the scored day before the gap."""
    if conn.execute("SELECT to_regclass('epss_history')").fetchone()[0] is None:
        print("epss_history: no such table, nothing to compact")
        return
    days = conn.execute(
        """
        SELECT score_date, model_version, row_count, thinned_at IS NOT NULL FROM epss_history_days
        WHERE changes_stored IS NULL ORDER BY score_date
        """
    ).fetchall()
    with_rows = [d for d in days if d[2] > 0]
    print(f"epss_history -> epss_changes: {len(days)} days to compact, {len(with_rows)} with rows "
          f"({sum(d[2] for d in with_rows)} rows), {len(days) - len(with_rows)} thinned")
    if dry_run or not days:
        if dry_run:
            print("dry run: nothing written")
        return

    start = time.monotonic()
    for i, (score_date, model_version, row_count, thinned) in enumerate(days, start=1):
        t = time.monotonic()
        with conn.transaction(), conn.cursor() as cur:
            if row_count == 0:  # thinned: listed, no scores
                cur.execute(
                    "UPDATE epss_history_days SET is_baseline = false, cves_scored = NULL, changes_stored = 0"
                    " WHERE score_date = %s",
                    (score_date,),
                )
                continue
            cur.execute("DROP TABLE IF EXISTS day_scores")
            cur.execute(
                "CREATE TEMP TABLE day_scores ON COMMIT DROP AS"
                " SELECT cve_id, epss, percentile FROM epss_history WHERE score_date = %s",
                (score_date,),
            )
            # The day keeps the stats it already has (computed from the same rows).
            baseline, stored, scored = store_day(cur, score_date, model_version, stats=False)
            if scored != row_count:
                raise RuntimeError(f"{score_date}: read {scored} rows, epss_history_days says {row_count}")
        kind = "baseline" if baseline else "changes"
        print(f"  {i}/{len(days)}  {score_date}  {scored:>7} CVEs -> {stored:>7} rows ({kind}, {time.monotonic() - t:.1f}s)")

    conn.execute("ANALYZE epss_changes")
    print(f"epss_changes: {len(days)} days compacted ({time.monotonic() - start:.0f}s)")
    print_sizes(conn)


def print_sizes(conn):
    for table in ("epss_history", "epss_changes"):
        if conn.execute("SELECT to_regclass(%s)", (table,)).fetchone()[0] is None:
            continue
        size, = conn.execute(
            "SELECT pg_size_pretty(pg_total_relation_size(%s::regclass))", (table,)
        ).fetchone()
        print(f"  {table}: {size} on disk, indexes included")


# One day rebuilt from epss_changes and compared with the same day in epss_history.
# Written independently of DAY_STATE (no baseline shortcut: the latest row on or
# before the day, over all of epss_changes), so it checks that query too.
# Columns: CVEs only in epss_changes, only in epss_history, epss differs, percentile
# differs on a row stored that day (not checked on a day a backfill rewrote: it
# holds carried percentiles), percentile off by PERCENTILE_STEP or more (all must
# be 0); percentile differs at all, and by how much at most (see DAY_DIFF).
VERIFY_DAY = """
WITH s AS (
    SELECT DISTINCT ON (cve_id) cve_id, score_date AS since, epss, percentile
    FROM epss_changes WHERE score_date <= %(day)s
    ORDER BY cve_id DESC, score_date DESC
), h AS (
    SELECT cve_id, epss, percentile FROM epss_history WHERE score_date = %(day)s
)
SELECT count(*) FILTER (WHERE h.cve_id IS NULL AND s.epss IS NOT NULL),
       count(*) FILTER (WHERE h.cve_id IS NOT NULL AND s.epss IS NULL),
       count(*) FILTER (WHERE s.epss <> h.epss),
       count(*) FILTER (WHERE s.since = %(day)s AND NOT %(rewritten)s AND s.percentile <> h.percentile),
       count(*) FILTER (WHERE abs(s.percentile - h.percentile) >= %(step)s),
       count(*) FILTER (WHERE s.percentile <> h.percentile),
       coalesce(max(abs(s.percentile - h.percentile)), 0)
FROM s FULL JOIN h USING (cve_id)
"""


def verify_epss_changes(conn):
    """Check every day that still has rows in epss_history against epss_changes:
    the same CVEs, exactly the same epss, the same percentile wherever a row was
    stored that day (except on days a backfill rewrote, rewritten_at) and within
    PERCENTILE_STEP everywhere. Read-only. Prints how
    far the carried percentiles drift. Returns the number of days that fail."""
    if conn.execute("SELECT to_regclass('epss_history')").fetchone()[0] is None:
        print("epss_history: no such table, nothing to verify against")
        return 0
    days = conn.execute(
        """
        SELECT score_date, row_count, cves_scored, rewritten_at IS NOT NULL FROM epss_history_days
        WHERE row_count > 0 AND thinned_at IS NULL ORDER BY score_date
        """
    ).fetchall()
    print(f"verify: rebuilding {len(days)} days from epss_changes and comparing with epss_history...")
    start = time.monotonic()
    bad = drifted = 0
    worst = 0.0
    for score_date, row_count, cves_scored, rewritten in days:
        extra, missing, epss_differ, stored_pct_differ, pct_far, pct_differ, pct_max = conn.execute(
            VERIFY_DAY, {"day": score_date, "step": PERCENTILE_STEP, "rewritten": rewritten}
        ).fetchone()
        drifted += pct_differ
        worst = max(worst, pct_max)
        if extra or missing or epss_differ or stored_pct_differ or pct_far or cves_scored != row_count:
            bad += 1
            print(f"  {score_date}  DIFFERS: {extra} extra, {missing} missing, {epss_differ} epss, "
                  f"{stored_pct_differ} stored percentiles, {pct_far} percentiles off by {PERCENTILE_STEP}+, "
                  f"cves_scored {cves_scored} vs {row_count} rows")
    print(f"verify: {len(days) - bad} of {len(days)} days pass (same CVEs, identical epss, percentile within "
          f"{PERCENTILE_STEP}), {bad} differ "
          f"({time.monotonic() - start:.0f}s)")
    print(f"verify: percentiles carried from the last stored row: {drifted} CVE-days differ from "
          f"that day's published percentile, by at most {worst:.5f}")
    return bad


def main():
    parser = argparse.ArgumentParser(
        description="Load the snapshots in data/raw/ into Postgres. With no options: the normal daily load."
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--epss-backfill", action="store_true",
                      help="load data/raw/epss/history/ files for days not loaded yet")
    mode.add_argument("--epss-movers", action="store_true",
                      help="store the top EPSS risers and fallers (1, 7, 30 days) for the latest loaded day")
    mode.add_argument("--epss-compact", action="store_true",
                      help="copy the old epss_history table into epss_changes (only changes), day by day")
    mode.add_argument("--index", action="store_true",
                      help="recompute the cyber risk indexes over every loaded day (run after ingest, like --epss-movers)")
    parser.add_argument("--delete-loaded", action="store_true",
                        help="with --epss-backfill: delete each file once its day is in the database")
    parser.add_argument("--dry-run", action="store_true",
                        help="with --epss-compact: show what would be copied, write nothing")
    parser.add_argument("--verify", action="store_true",
                        help="with --epss-compact: then check every day against epss_history (exit 1 if any differs)")
    args = parser.parse_args()
    if args.delete_loaded and not args.epss_backfill:
        parser.error("--delete-loaded only applies with --epss-backfill")
    if (args.dry_run or args.verify) and not args.epss_compact:
        parser.error("--dry-run and --verify only apply with --epss-compact")

    dsn = os.environ.get("DATABASE_URL")
    if not dsn:
        sys.exit("DATABASE_URL is not set (see .env.example)")

    if args.epss_backfill or args.epss_compact or args.epss_movers or args.index:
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
            else:
                compact_epss_history(conn, dry_run=args.dry_run)
                if args.verify and not args.dry_run and verify_epss_changes(conn):
                    sys.exit(1)
        return

    missing = [str(p) for p in (KEV_FILE, EPSS_FILE, ATTACK_FILE) if not p.exists()]
    if missing:
        sys.exit("missing snapshots, run scripts/fetch-data.sh first:\n  " + "\n  ".join(missing))

    with psycopg.connect(dsn, connect_timeout=30, options="-c lock_timeout=60000") as conn, conn.cursor() as cur:
        cur.execute(SCHEMA)
        # Committed on its own, so the new tables and columns exist even when the check
        # below stops the run (the web app needs them to tell it is not compacted yet).
        conn.commit()
        check_compacted(conn)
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
        score_date, epss_baseline, stored, scored = append_epss_history(cur)
        kind = "baseline, every CVE" if epss_baseline else "changed scores only"
        print(f"epss_changes:      {stored:>7} rows for {score_date} ({scored} CVEs scored; {kind})")
        if caught_up := fill_missing_stats(conn):
            print(f"epss_history_stats: caught up {caught_up} earlier days")
        print(f"attack_techniques: {load_attack(cur):>7} rows")
        cur.execute(
            "UPDATE ingest_runs SET epss_score_date = %s, finished_at = clock_timestamp() WHERE id = %s",
            (score_date, run_id),
        )


if __name__ == "__main__":
    main()
