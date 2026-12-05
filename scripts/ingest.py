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
"""

import csv
import gzip
import json
import os
import sys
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

-- Every CVE's score for every loaded day (~420k rows a day). Keyed by date
-- first: questions compare whole days, and a day is replaced or skipped as a unit.
CREATE TABLE IF NOT EXISTS epss_history (
    score_date date NOT NULL,
    cve_id     text NOT NULL,
    epss       real NOT NULL,
    percentile real NOT NULL,
    PRIMARY KEY (score_date, cve_id)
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


def load_kev(cur):
    catalog = json.loads(KEV_FILE.read_text())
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
    return len(rows)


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
        SET model_version = EXCLUDED.model_version, row_count = EXCLUDED.row_count, loaded_at = now()
        """,
        (score_date, model_version, count),
    )
    return score_date, count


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


def main():
    dsn = os.environ.get("DATABASE_URL")
    if not dsn:
        sys.exit("DATABASE_URL is not set (see .env.example)")

    args = sys.argv[1:]
    unknown = [a for a in args if a not in ("--epss-backfill", "--delete-loaded")]
    if unknown:
        sys.exit(f"unknown option {unknown[0]}; usage: ingest.py [--epss-backfill [--delete-loaded]]")
    if "--delete-loaded" in args and "--epss-backfill" not in args:
        sys.exit("--delete-loaded only applies with --epss-backfill")

    if "--epss-backfill" in args:
        with psycopg.connect(dsn, autocommit=True) as conn:  # each day commits in its own transaction
            conn.execute(SCHEMA)
            backfill_epss_history(conn, delete_loaded="--delete-loaded" in args)
        return

    missing = [str(p) for p in (KEV_FILE, EPSS_FILE, ATTACK_FILE) if not p.exists()]
    if missing:
        sys.exit("missing snapshots, run scripts/fetch-data.sh first:\n  " + "\n  ".join(missing))

    with psycopg.connect(dsn) as conn, conn.cursor() as cur:
        cur.execute(SCHEMA)
        print(f"kev:               {load_kev(cur):>7} rows")
        print(f"epss:              {load_epss(cur):>7} rows")
        score_date, count = append_epss_history(cur)
        print(f"epss_history:      {count:>7} rows for {score_date}")
        print(f"attack_techniques: {load_attack(cur):>7} rows")


if __name__ == "__main__":
    main()
