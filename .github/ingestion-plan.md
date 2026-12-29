# Ingestion plan

How KEV, EPSS, ATT&CK and NVD data gets into Postgres for kev-scout. Where each source comes from, its terms, and who produced each NVD field: [datasources.md](../datasources.md).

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
| NIST NVD CVE feeds (JSON 2.0) | `https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-<YYYY\|modified\|recent>.json.gz` and `.meta` | `data/raw/nvd/nvdcve-2.0-*.json.gz`, `data/raw/nvd/nvdcve-2.0-*.meta` |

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

NVD CVEs and their CPEs (separate step, after the normal ingest):

```bash
./scripts/fetch-data.sh                             # yearly files if missing (~256 MB), then modified + recent (~7 MB)
NVD_FULL=1 ./scripts/fetch-data.sh                  # refresh every yearly file that changed
uv run --env-file .env scripts/ingest.py --nvd      # ~90 s the first time, seconds after; files already loaded are skipped
```

## Tables

| Table | Key | Columns |
| --- | --- | --- |
| `kev` | `cve_id` | `vendor_project`, `product`, `vulnerability_name`, `short_description`, `required_action`, `date_added`, `due_date`, `ransomware_use`, `cwes[]`, `notes` |
| `epss` | `cve_id` | `epss`, `percentile`, `score_date`, `model_version` |
| `epss_history` | `(score_date, cve_id)` | `epss`, `percentile` |
| `epss_history_days` | `score_date` | `model_version`, `row_count`, `loaded_at`, `thinned_at` |
| `epss_history_stats` | `score_date` | `model_version`, `cves`, `mean`, `p50`, `p90`, `p99`, `ge_01`, `ge_10`, `ge_50`, `ge_90` |
| `epss_movers` | `(score_date, window_days, direction, rank)` | `cve_id`, `was`, `now`, `change`, `from_date`, `same_model`, `computed_at` |
| `attack_techniques` | `technique_id` | `name`, `description`, `tactics[]`, `platforms[]`, `is_subtechnique`, `parent_id`, `url` |
| `documents` | `(source, source_id)` | `content`, `content_hash`, `embedding vector(768)`, `updated_at` |
| `cve` | `cve_id` | `published`, `last_modified`, `vuln_status`, `description`, `cvss_v3`, `cvss_v40`, `cvss_v2`, `cvss_source`, `cwes[]`, `first_seen`, `cpe_first_seen` |
| `cve_cpe` | `(cve_id, source, cfg, node, seq)` | `criteria`, `part`, `vendor`, `product`, `version`, `vulnerable`, `version_start_incl`, `version_start_excl`, `version_end_incl`, `version_end_excl` |
| `nvd_files` | `name` | `sha256`, `feed_timestamp`, `cves`, `cves_changed`, `loaded_at` |

`kev` joins to `epss` and `epss_history` on `cve_id`; `epss_history` joins to `epss_history_days` on `score_date`. `documents.source` is `kev` or `attack`, and `source_id` is the CVE or technique ID. `cve_cpe` joins to `cve`, and through `cve_id` to `kev` and `epss`: pivot on the CVE ID, never on KEV's free-text vendor and product names. `cve_cpe.source` is `nvd`, `cna` or `adp` (who produced the CPE; see [datasources.md](../datasources.md#nvd-provenance)). Indexes: `kev (date_added)`, `kev (lower(vendor_project))`, `cve_cpe (vendor, product) WHERE vulnerable`, and HNSW cosine on `documents (embedding)`.

## Rules for changing ingest and embed

What a change to `scripts/ingest.py` or `scripts/embed.py` must not break. The reasons are under [Design decisions](#design-decisions).

1. **Only `fetch-data.sh` uses the internet.** `ingest.py` reads files under `data/raw/` and talks only to Postgres: no HTTP, no downloads. The air-gapped profile carries the files in, so an ingest that reaches out fails there.
2. **`embed.py` talks only to `EMBED_API_ENDPOINT`** (an OpenAI-compatible API, in-cluster Ollama when air-gapped), plus Postgres. No other hosts, no model or data downloads.
3. **Schema changes must be safe to re-run.** The schema is the `SCHEMA` strings in `ingest.py` and `embed.py`, run on every start; there is no migration tool. Use `CREATE ... IF NOT EXISTS`. `CREATE TABLE IF NOT EXISTS` does not change a table that already exists, so a new column on an existing table needs `ALTER TABLE ... ADD COLUMN IF NOT EXISTS` as well (example: `epss_history_days.thinned_at`).
4. **Every step can be stopped and re-run.** The main load replaces `kev`, `epss` and `attack_techniques` in one transaction; the backfill and thinning commit one day at a time and skip finished days; embed skips rows whose content hash is unchanged and commits each batch. A new step follows the same pattern: running it twice gives the same result as running it once.
5. **`documents` is derived data.** After changing `EMBED_MODEL` or `EMBED_DIM`, run `embed.py --rebuild`; old vectors do not match new queries.

## Design decisions

- **Idempotent by replacement.** Each run truncates and reloads `kev`, `epss` and `attack_techniques` in one transaction, so a failed run leaves the previous data in place and re-running never duplicates rows.
- **EPSS history is appended, one day at a time.** The same transaction copies the day just loaded into `epss` to `epss_history`, replacing that day if it is already there. History therefore grows by one day per ingest run, including the daily CronJob.
- **Backfill is opt-in and resumable.** `fetch-data.sh` downloads past days only when `EPSS_HISTORY_DAYS` (every day) or `EPSS_HISTORY_WEEKS` (Mondays only) is set; `ingest.py --epss-backfill` loads only days missing from `epss_history_days`, one transaction per day. Files from before 2022 (no `model_version` line) are skipped.
- **Weekly sampling uses a fixed weekday.** About 98% of scores are identical from one day to the next (measured on 2026-11 data), so one day a week keeps the meaningful moves at ~1/7 of the rows. It always picks Mondays, so runs on different days choose the same dates. The daily ingest still appends every day, so history can mix spacings: weekly further back, daily recently. A question like "change over the last week" should compare against the nearest loaded day on or before the target date, not assume a row exists for every day.
- **Backfill stays offline.** `fetch-data.sh` downloads; `ingest.py --epss-backfill` reads only local files and never touches the network, so the air-gapped profile can backfill from files carried in.
- **`--delete-loaded` deletes a file only once its day is committed.** That covers days just loaded and days an earlier run loaded. A file whose load fails is kept, along with every file after it, because the run stops there. If the folder is read-only (Docker Compose mounts `data/raw` read-only), files are kept and the run still succeeds. Because `fetch-data.sh` cannot see the database, it re-downloads deleted days on its next history run; ingest then skips and deletes them.
- **History is keyed by date first.** Questions compare whole days ("what moved this week"), and a day is replaced or skipped as a unit. A per-CVE trend query scans the index by date; add an index on `(cve_id, score_date)` when a tool needs that.
- **Daily summary numbers are computed once, at ingest.** `epss_history_stats` holds one row per day (CVEs scored, mean, median, 90th and 99th percentile, CVEs at or above 1/10/50/90%) for the EPSS trends page (`/epss`). Computing them live would read all of `epss_history` (118M rows) on every page load. The daily append and the backfill compute each new day; any loaded day still missing stats is caught up in one pass (about 1.5 minutes for 338 days, the first time). Thinning keeps a day's stats, so the trend stays daily after its rows are gone.
- **Movers are precomputed by a separate daily step.** `ingest.py --epss-movers` (`make movers`) stores the top 10 risers and fallers for the latest day with rows, over 1, 7 and 30 days, each window against the latest loaded day at least that far back. It is not part of the normal ingest; run it daily after ingest. About 2 s for all three windows; re-running replaces that day. KEV membership is joined when the page reads them, not stored.
- **KEV changes are recorded, not diffed from files.** `kev` is replaced on every run, so `kev_seen` (each ID's first run, and its delisting) and `ingest_runs` (one row per normal run) are the only memory of earlier catalogs. Both are written in the main transaction, right after the KEV load, so a failed run records nothing. The first run on an empty `kev_seen` is the baseline: everything is recorded as known, nothing reported as new. Re-running with the same file changes nothing.
- **`model_version` is per day, not per row.** It is the same for all ~420k rows of a day, so it lives in `epss_history_days`. Only compare scores within one `model_version`: when a new EPSS model ships, thousands of scores move at once.
- **Old history can be thinned to weekly.** `ingest.py --epss-thin` (`make thin`) keeps every day for the last 30 days (`--keep-daily`, default 30) and only Mondays before that, one transaction per day, with `--dry-run` to preview. It is opt-in, not part of the daily run. A thinned day keeps its `epss_history_days` row with `row_count = 0` and `thinned_at` set, so the backfill counts it as done and never reloads it; the daily append clears `thinned_at` if it ever re-adds that day. Option 3 (store only changed scores) was built and reverted; why is in `.github/feature-ideas.md` #6.
- **Reindex after a backfill into the past.** The 2026 backfill inserted older days after newer ones, which split index pages in half: 70 B a row instead of 41. `REINDEX TABLE epss_history` fixes it.
- **Schema lives in the script.** `ingest.py` runs `CREATE TABLE IF NOT EXISTS`, so there is no separate migration step.
- **EPSS uses `COPY`.** It is about 420k rows; KEV and ATT&CK are small enough for plain inserts.
- **EPSS metadata is kept per row.** `score_date` and `model_version` come from the comment line at the top of the CSV.
- **Embeddings are upserted, not reloaded.** `content` is the name plus description; its sha256 is stored, and only new or changed rows are sent to Ollama. Each batch commits, so an interrupted run resumes where it stopped. Rows removed from the source are left in `documents`.
- **NVD is upserted, newest record wins.** Unlike `kev`, `cve` is not replaced: each file updates a CVE only when its `lastModified` is newer than the stored one, so the order files are loaded in does not matter, and an old yearly file loaded after `modified` changes nothing. A CVE's `cve_cpe` rows are replaced whenever its `cve` row is. `first_seen` and `cpe_first_seen` are set once and never changed, for the risk index's as-known series (`.github/risk-index-plan.md`, "revisions").
- **NVD files are checked twice, then recorded.** `fetch-data.sh` keeps a download only when the sha256 of its uncompressed JSON matches the `.meta`; `ingest.py --nvd` checks again before loading, so a damaged carried-in copy fails. A file that fails is reported and skipped, the rest still load, and the run exits non-zero. Each loaded file gets an `nvd_files` row with its sha256; a file whose sha256 matches its row is skipped without being read.
- **One transaction per NVD file, read as a stream.** The 2026 file is 705 MB of JSON and the ingest pod has 1 Gi, so `iter_nvd` decodes one record at a time (peak ~66 MB for the full load). Records go to a temporary table by `COPY`, with each CVE's CPE rows as one JSON value, and are expanded into `cve_cpe` in SQL.
- **CPEs: NVD's first, the CNA's only as a fallback.** A CVE's CPEs come from NVD's `configurations` when it has any. Otherwise they come from the `cpes` in the record's `affected` blocks (CNA or CISA ADP), so nothing is counted from two sources. Platform rows (`vulnerable = false`) are kept; product queries filter on `vulnerable`. Version ranges are stored but not used yet: v1 pivots on vendor and product only.
- **The NVD delta window is 8 days.** Daily fetches take `modified` and `recent` only. If the `modified` feed being loaded is more than 8 days newer than the last one loaded and no yearly file came with it, `--nvd` warns that changes are missing; fetch with `NVD_FULL=1`.
- **ATT&CK is techniques only.** Only `attack-pattern` objects are loaded; revoked and deprecated ones are skipped. Groups, software, and mitigations are not loaded.

## Not built yet

- **NVD in Kubernetes and Compose.** `--nvd` runs locally (`ingest.py --nvd`) but is not in the `ingest` CronJob, `compose.yaml` or the Makefile yet. The chart needs the NVD downloads in its fetch step (yearly files once, then `modified` and `recent`), a Postgres volume bigger than 1 Gi (`cve_cpe` is ~780 MB and `cve` ~245 MB), and `--nvd` after the main ingest.
- **EPSS backfill in Kubernetes.** Ingest runs as the `ingest` service in `compose.yaml` and as the daily `ingest` CronJob in the Helm chart, but the backfill is not wired into the chart, and the Postgres volume (1 Gi) is too small for much history.
