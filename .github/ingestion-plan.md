# Ingestion plan

How KEV, EPSS, and ATT&CK data gets into Postgres for kev-scout.

## Flow

1. `scripts/fetch-data.sh` downloads the current snapshots into `data/raw/` (gitignored).
2. `scripts/ingest.py` reads those local files and loads them into Postgres.
3. `scripts/embed.py` embeds KEV and ATT&CK text from those tables into `documents` using local Ollama (`nomic-embed-text`).

Fetch and load are separate so the load step needs no network access, which is what the air-gapped profile requires.

| Source | URL | Local file |
| --- | --- | --- |
| CISA KEV | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | `data/raw/kev/known_exploited_vulnerabilities.json` |
| FIRST EPSS | `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz` | `data/raw/epss/epss_scores-current.csv.gz` |
| MITRE ATT&CK (Enterprise, STIX 2.1) | `https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json` | `data/raw/mitre/enterprise-attack.json` |

## Running it

Requires the pgvector container (`pgv`, port 5433), local Ollama with `nomic-embed-text`, and a `.env` with `DATABASE_URL` (and optionally `OLLAMA_URL`, see `.env.example`).

```bash
./scripts/fetch-data.sh
uv run --env-file .env scripts/ingest.py
uv run --env-file .env scripts/embed.py
```

Optional EPSS backfill (off by default), for the days before today:

```bash
EPSS_HISTORY_DAYS=90 ./scripts/fetch-data.sh        # daily files into data/raw/epss/history/
uv run --env-file .env scripts/ingest.py --epss-backfill                   # add --delete-loaded to remove each file once loaded
make backfill                                       # both steps; EPSS_HISTORY_DAYS=30, DELETE_LOADED=1
```

## Tables

| Table | Key | Columns |
| --- | --- | --- |
| `kev` | `cve_id` | `vendor_project`, `product`, `vulnerability_name`, `short_description`, `required_action`, `date_added`, `due_date`, `ransomware_use`, `cwes[]`, `notes` |
| `epss` | `cve_id` | `epss`, `percentile`, `score_date`, `model_version` |
| `epss_history` | `(score_date, cve_id)` | `epss`, `percentile` |
| `epss_history_days` | `score_date` | `model_version`, `row_count`, `loaded_at` |
| `attack_techniques` | `technique_id` | `name`, `description`, `tactics[]`, `platforms[]`, `is_subtechnique`, `parent_id`, `url` |
| `documents` | `(source, source_id)` | `content`, `content_hash`, `embedding vector(768)`, `updated_at` |

`kev` joins to `epss` and `epss_history` on `cve_id`; `epss_history` joins to `epss_history_days` on `score_date`. `documents.source` is `kev` or `attack`, and `source_id` is the CVE or technique ID. Indexes: `kev (date_added)`, `kev (lower(vendor_project))`, and HNSW cosine on `documents (embedding)`.

## Design decisions

- **Idempotent by replacement.** Each run truncates and reloads `kev`, `epss` and `attack_techniques` in one transaction, so a failed run leaves the previous data in place and re-running never duplicates rows.
- **EPSS history is appended, one day at a time.** The same transaction copies the day just loaded into `epss` to `epss_history`, replacing that day if it is already there. History therefore grows by one day per ingest run, including the daily CronJob.
- **Backfill is opt-in and resumable.** `fetch-data.sh` downloads past days only when `EPSS_HISTORY_DAYS` is set; `ingest.py --epss-backfill` loads only days missing from `epss_history_days`, one transaction per day. Files from before 2022 (no `model_version` line) are skipped.
- **Backfill stays offline.** `fetch-data.sh` downloads; `ingest.py --epss-backfill` reads only local files and never touches the network, so the air-gapped profile can backfill from files carried in.
- **`--delete-loaded` deletes a file only once its day is committed.** That covers days just loaded and days an earlier run loaded. A file whose load fails is kept, along with every file after it, because the run stops there. If the folder is read-only (Docker Compose mounts `data/raw` read-only), files are kept and the run still succeeds. Because `fetch-data.sh` cannot see the database, it re-downloads deleted days on its next history run; ingest then skips and deletes them.
- **History is keyed by date first.** Questions compare whole days ("what moved this week"), and a day is replaced or skipped as a unit. A per-CVE trend query scans the index by date; add an index on `(cve_id, score_date)` when a tool needs that.
- **`model_version` is per day, not per row.** It is the same for all ~420k rows of a day, so it lives in `epss_history_days`. Only compare scores within one `model_version`: when a new EPSS model ships, thousands of scores move at once.
- **History is not pruned.** About 420k rows a day; see the size note in `docs/developer-setup.md`.
- **Schema lives in the script.** `ingest.py` runs `CREATE TABLE IF NOT EXISTS`, so there is no separate migration step.
- **EPSS uses `COPY`.** It is about 420k rows; KEV and ATT&CK are small enough for plain inserts.
- **EPSS metadata is kept per row.** `score_date` and `model_version` come from the comment line at the top of the CSV.
- **Embeddings are upserted, not reloaded.** `content` is the name plus description; its sha256 is stored, and only new or changed rows are sent to Ollama. Each batch commits, so an interrupted run resumes where it stopped. Rows removed from the source are left in `documents`.
- **ATT&CK is techniques only.** Only `attack-pattern` objects are loaded; revoked and deprecated ones are skipped. Groups, software, and mitigations are not loaded.

## Not built yet

- **Containerised ingest.** The script runs from the host with `uv`; it is not yet a `docker compose` service or Kubernetes Job.
