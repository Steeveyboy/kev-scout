"""Load the KEV, EPSS, and ATT&CK snapshots from data/raw/ into Postgres.

Idempotent: each run replaces the contents of all three tables in a single
transaction, so a failed run leaves the previous data in place.

    ./scripts/fetch-data.sh
    uv run --env-file .env scripts/ingest.py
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
    missing = [str(p) for p in (KEV_FILE, EPSS_FILE, ATTACK_FILE) if not p.exists()]
    if missing:
        sys.exit("missing snapshots, run scripts/fetch-data.sh first:\n  " + "\n  ".join(missing))

    with psycopg.connect(dsn) as conn, conn.cursor() as cur:
        cur.execute(SCHEMA)
        print(f"kev:               {load_kev(cur):>7} rows")
        print(f"epss:              {load_epss(cur):>7} rows")
        print(f"attack_techniques: {load_attack(cur):>7} rows")


if __name__ == "__main__":
    main()
