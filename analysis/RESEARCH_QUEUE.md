# EPSS research queue

At most **2 research agents run at once** (16 GB machine). When one finishes, the next
`queued` item starts.

Data source: the Postgres database (`DATABASE_URL` from `../.env`), which holds daily
EPSS history 2026-01-01 → 2026-12-04 (338 days; model v2025.03.14 then v2026.06.15).

Shared rules for every item:
- Connect with `psycopg.connect(url, autocommit=True)`: a long-open transaction holds locks that block `scripts/ingest.py`. Analyse `score_date <= '2026-12-04'` so a newly ingested day doesn't shift results.
- Each connection starts with `SET statement_timeout='5min'; SET work_mem='64MB'; SET max_parallel_workers_per_gather=0;` (parallel workers fail with "could not resize shared memory segment" in this Docker container)
- Aggregate in SQL and fetch only results (at most ~200k rows into pandas).
- Always filter `epss_history` by `score_date` (its leading key column); day-to-day changes join a day to the next loaded day instead of running window functions over all ~140M rows.
- Leave out the model-change day pair (last v2025.03.14 day → first v2026.06.15 day) unless it is the contrast being shown.
- One notebook, one question, exactly 2 visualizations, ending with "Findings" and "Further questions".

| # | Notebook | Question | Status |
|---|----------|----------|--------|
| 1 | `01_update_frequency.ipynb` | How often are EPSS scores updated, outside of a model-version change? | done |
| 2 | `03_case_studies.ipynb` | Case studies: why do some CVEs' scores change all of a sudden? (with web research) | done |
| 3 | `02_score_vs_cve_age.ipynb` | Do EPSS scores change the longer a CVE is around? | done |

Known data quirks (found by #2):
- 2026-11-25 → 2026-12-01: feed anomaly. About 113k CVEs changed on 11-25 and about 109k went back to their exact 11-24 values on 12-01.
- Since the 06-15 model change, many material moves land on one day a month around the 24th.

`build_history.py` (Parquet cache from the raw CSV snapshots) is an offline fallback for
when the database is down; the notebooks don't use it.
