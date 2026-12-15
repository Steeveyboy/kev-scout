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

Requires the pgvector container (`pgv`, port 5433), an embeddings endpoint (local Ollama with `nomic-embed-text` by default), and a `.env` with `DATABASE_URL` and the model settings (`LLM_API_ENDPOINT`, `EMBED_API_ENDPOINT`, `EMBED_MODEL`; see `.env.example`).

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
make backfill EPSS_HISTORY_WEEKS=13                 # one day a week (Mondays) instead of every day
```

## Tables

| Table | Key | Columns |
| --- | --- | --- |
| `kev` | `cve_id` | `vendor_project`, `product`, `vulnerability_name`, `short_description`, `required_action`, `date_added`, `due_date`, `ransomware_use`, `cwes[]`, `notes` |
| `epss` | `cve_id` | `epss`, `percentile`, `score_date`, `model_version` |
| `epss_changes` | `(cve_id, score_date)` | `epss`, `percentile` (both NULL: the CVE stopped being scored that day) |
| `epss_history_days` | `score_date` | `model_version`, `is_baseline`, `cves_scored`, `changes_stored`, `loaded_at`, `thinned_at`, `row_count` (legacy) |
| `epss_history` (legacy) | `(score_date, cve_id)` | `epss`, `percentile`; no longer created or written, kept only as the source and reference for `--epss-compact` until dropped |
| `epss_history_stats` | `score_date` | `model_version`, `cves`, `mean`, `p50`, `p90`, `p99`, `ge_01`, `ge_10`, `ge_50`, `ge_90` |
| `epss_movers` | `(score_date, window_days, direction, rank)` | `cve_id`, `was`, `now`, `change`, `from_date`, `same_model`, `computed_at` |
| `attack_techniques` | `technique_id` | `name`, `description`, `tactics[]`, `platforms[]`, `is_subtechnique`, `parent_id`, `url` |
| `documents` | `(source, source_id)` | `content`, `content_hash`, `embedding vector(768)`, `updated_at` |

`kev` joins to `epss` and `epss_changes` on `cve_id`; `epss_changes` joins to `epss_history_days` on `score_date`. Read history through `app/epss_history.py` (`loaded_days`, `scores_on`, `cve_history`), not with SQL on `epss_changes`. `documents.source` is `kev` or `attack`, and `source_id` is the CVE or technique ID. Indexes: `kev (date_added)`, `kev (lower(vendor_project))`, and HNSW cosine on `documents (embedding)`.

## Rules for changing ingest and embed

What a change to `scripts/ingest.py` or `scripts/embed.py` must not break. The reasons are under [Design decisions](#design-decisions).

1. **Only `fetch-data.sh` uses the internet.** `ingest.py` reads files under `data/raw/` and talks only to Postgres: no HTTP, no downloads. The air-gapped profile carries the files in, so an ingest that reaches out fails there.
2. **`embed.py` talks only to `EMBED_API_ENDPOINT`** (an OpenAI-compatible API, in-cluster Ollama when air-gapped), plus Postgres. No other hosts, no model or data downloads.
3. **Schema changes must be safe to re-run.** The schema is the `SCHEMA` strings in `ingest.py` and `embed.py`, run on every start; there is no migration tool. Use `CREATE ... IF NOT EXISTS`. `CREATE TABLE IF NOT EXISTS` does not change a table that already exists, so a new column on an existing table needs `ALTER TABLE ... ADD COLUMN IF NOT EXISTS` as well (example: `epss_history_days.thinned_at`).
4. **Every step can be stopped and re-run.** The main load replaces `kev`, `epss` and `attack_techniques` in one transaction; the backfill and `--epss-compact` commit one day at a time and skip finished days; embed skips rows whose content hash is unchanged and commits each batch. A new step follows the same pattern: running it twice gives the same result as running it once.
5. **`documents` is derived data.** After changing `EMBED_MODEL` or `EMBED_DIM`, run `embed.py --rebuild`; old vectors do not match new queries.

## Design decisions

- **Idempotent by replacement.** Each run truncates and reloads `kev`, `epss` and `attack_techniques` in one transaction, so a failed run leaves the previous data in place and re-running never duplicates rows.
- **EPSS history stores only changes (feature #6 option 3).** The same transaction compares the day just loaded into `epss` with the previous scored day (rebuilt from `epss_changes`) and stores a row only for CVEs whose `epss` changed (or whose percentile moved 0.01 or more, below), CVEs that are new, and (with `epss` NULL) CVEs no longer scored. Re-running a day replaces it. History therefore grows by one day per ingest run, including the daily CronJob, at about 1% of a full copy.
- **Baselines.** The first day, and every day whose `model_version` differs from the previous scored day, store every CVE (`is_baseline`). A day is rebuilt from its last baseline onwards ("latest row per CVE on or before the day"), so nothing older is read; a model change touches every score anyway.
- **The percentile is stored in steps of 0.01, not every move.** The percentile is a rank among all CVEs, so it moves for ~99% of CVEs every day as new CVEs arrive, while `epss` moves for ~1%. Storing every percentile move would store nearly every row again (measured on the 2026 data: 46.9M rows, as many as `epss_history`). Ignoring it let the carried percentile drift up to 0.106 by the end of a model period. So a row is also stored when the percentile is 0.01 or more away from the CVE's last stored one (`PERCENTILE_STEP`). `epss` is exact for every day; the percentile is exact on the day a row was stored and within 0.01 in between.
- **A day loaded into the past rewrites the day after it, as a baseline.** Each day's rows are relative to the scored day before it. When the backfill inserts a day before an existing one, the next scored day is rebuilt first, then rewritten as a baseline holding exactly what it rebuilt to (carried percentiles included), in the same transaction. A plain diff against the new day would keep `epss` exact but shift that day's carried percentiles, and the days after it, stored against the old values, would drift past 0.01 (seen in testing: up to 0.0107). The rewritten day is marked `rewritten_at`: its rows hold carried percentiles (within 0.01), not the ones published that day, so `--verify` and the tests check only `epss` exactly there. A backfill run that extends history into the past costs nothing extra: it loads oldest first, and the old first day was a baseline already.
- **Moving an old database over: `--epss-compact`.** Builds `epss_changes` from `epss_history` oldest day first, one transaction per day, skipping days already done (`changes_stored` set). It only reads `epss_history`. `--verify` then rebuilds every day and compares it with `epss_history`: same CVEs, identical `epss`, identical percentiles on stored rows and within 0.01 elsewhere. The daily ingest, the backfill and the movers refuse to run while any day is not compacted, because a new day must be a diff against the days before it (the ingest commits the schema first, so the new tables exist). Until then `app/epss_history.py` reads `epss_history` (`_legacy`), so the pages work during the upgrade. After a clean verify, `DROP TABLE epss_history;` gives the space back.
- **Backfill is opt-in and resumable.** `fetch-data.sh` downloads past days only when `EPSS_HISTORY_DAYS` (every day) or `EPSS_HISTORY_WEEKS` (Mondays only) is set; `ingest.py --epss-backfill` loads only days missing from `epss_history_days`, one transaction per day. Files from before 2022 (no `model_version` line) are skipped.
- **Weekly sampling uses a fixed weekday.** About 98% of scores are identical from one day to the next (measured on 2026-11 data), so one day a week keeps the meaningful moves at ~1/7 of the rows. It always picks Mondays, so runs on different days choose the same dates. The daily ingest still appends every day, so history can mix spacings: weekly further back, daily recently. A question like "change over the last week" should compare against the nearest loaded day on or before the target date, not assume a row exists for every day.
- **Backfill stays offline.** `fetch-data.sh` downloads; `ingest.py --epss-backfill` reads only local files and never touches the network, so the air-gapped profile can backfill from files carried in.
- **`--delete-loaded` deletes a file only once its day is committed.** That covers days just loaded and days an earlier run loaded. A file whose load fails is kept, along with every file after it, because the run stops there. If the folder is read-only (Docker Compose mounts `data/raw` read-only), files are kept and the run still succeeds. Because `fetch-data.sh` cannot see the database, it re-downloads deleted days on its next history run; ingest then skips and deletes them.
- **History is keyed by CVE first.** `epss_changes` is keyed `(cve_id, score_date)`: "a CVE's latest score on or before a day" and a CVE's whole history are one index range. The key INCLUDEs `epss` and `percentile`, so rebuilding a whole day from its baseline is one backward index-only scan with no sort (about 0.7 s in the database for 420k CVEs, 1.1-1.6 s into Python; with a plain key and a `score_date` index it sorted on disk and took 9 s). Replacing one day (`DELETE ... WHERE score_date = ...`, at every append, backfilled day and successor rewrite) reads the whole table: ~0.2 s at 3.85M rows, so roughly 1 s after five years. An index on `score_date` would be small (dates deduplicate: 16 MB measured) but made the planner rebuild early days with an index scan plus an on-disk sort instead of the backward key scan, so it is left out until the delete matters.
- **Daily summary numbers are computed once, at ingest.** `epss_history_stats` holds one row per day (CVEs scored, mean, median, 90th and 99th percentile, CVEs at or above 1/10/50/90%) for the EPSS trends page (`/epss`). Computing them live would mean rebuilding every day on every page load. The daily append computes the day from the full `epss` table and the backfill from the day's file, before any diffing; any scored day still missing stats is caught up by rebuilding that day from `epss_changes` (a few seconds a day). Days thinned in the past kept their stats, so the trend stays daily.
- **Movers are precomputed by a separate daily step.** `ingest.py --epss-movers` (`make movers`) stores the top 10 risers and fallers for the latest scored day, over 1, 7 and 30 days, each window against the latest scored day at least that far back. Both days are rebuilt from `epss_changes` into temp tables and joined. It is not part of the normal ingest; run it daily after ingest. About 5 s for all three windows (each day rebuilt in about 1 s), well under the 120 s statement timeout; re-running replaces that day. KEV membership is joined when the page reads them, not stored.
- **KEV changes are recorded, not diffed from files.** `kev` is replaced on every run, so `kev_seen` (each ID's first run, and its delisting) and `ingest_runs` (one row per normal run) are the only memory of earlier catalogs. Both are written in the main transaction, right after the KEV load, so a failed run records nothing. The first run on an empty `kev_seen` is the baseline: everything is recorded as known, nothing reported as new. Re-running with the same file changes nothing.
- **`model_version` is per day, not per row.** It is the same for every CVE of a day, so it lives in `epss_history_days`. Only compare scores within one `model_version`: when a new EPSS model ships, thousands of scores move at once.
- **Thinning is gone.** `--epss-thin` (option 2: keep only Mondays before the last 90 days) was removed once history stored only changes; `make thin` now says why. Days it thinned stay listed with `thinned_at` set and no scores (`changes_stored = 0`, `cves_scored` NULL), so the backfill never reloads them, and `scores_on()` answers them from the scored day before. The next scored day is stored relative to the scored day before the gap.
- **Schema lives in the script.** `ingest.py` runs `CREATE TABLE IF NOT EXISTS`, so there is no separate migration step.
- **EPSS uses `COPY`.** It is about 420k rows; KEV and ATT&CK are small enough for plain inserts. The backfill copies a file into a temp table (`day_scores`) and diffs that.
- **EPSS metadata is kept per row.** `score_date` and `model_version` come from the comment line at the top of the CSV.
- **Embeddings are upserted, not reloaded.** `content` is the name plus description; its sha256 is stored, and only new or changed rows are sent to Ollama. Each batch commits, so an interrupted run resumes where it stopped. Rows removed from the source are left in `documents`.
- **ATT&CK is techniques only.** Only `attack-pattern` objects are loaded; revoked and deprecated ones are skipped. Groups, software, and mitigations are not loaded.

## Not built yet

- **EPSS backfill in Kubernetes.** Ingest runs as the `ingest` service in `compose.yaml` and as the daily `ingest` CronJob in the Helm chart, but the backfill is not wired into the chart, and the Postgres volume is 1 Gi: enough for about two years of change-only history (459 MB for the 2026 test year), but not for the old `epss_history` table or a migration that still holds both.
