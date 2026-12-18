# Deploy to Cloud Run + Cloud SQL

The same image as the other deploys ([developer-setup.md](developer-setup.md), [gke-deploy.md](gke-deploy.md)), run as one Cloud Run service and two Cloud Run jobs, with Postgres in Cloud SQL:

| Piece | Where it runs |
| --- | --- |
| Web app | Cloud Run service `kev-scout-web` (scales to zero) |
| Daily ingest | Cloud Run job `kev-scout-ingest`, started by Cloud Scheduler (`kev-scout-ingest-scheduler-trigger`, 16:00 America/Toronto) or by hand |
| EPSS history backfill | Cloud Run job `kev-scout-backfill`, by hand only |
| Postgres + pgvector | Cloud SQL for PostgreSQL, instance `free-trial-first-project`, reached over the Cloud SQL connection (`--set-cloudsql-instances`) |
| Image | `gcr.io/kev-scout/kev-scout-app`, built with Cloud Build |
| Secrets | Secret Manager: `kev-scout-database-url` (`DATABASE_URL`), `kev-scout-llm-key` (`LLM_API_KEY`) |
| Chat + embeddings | External OpenAI-compatible API (`LLM_API_ENDPOINT`, `CHAT_MODEL`, `EMBED_MODEL`, `EMBED_DIM`) |

The image holds no data. Every job downloads today's snapshots first (`scripts/fetch-data.sh`), so a job is always: fetch, then ingest steps.

## 0. Shell variables

```bash
export PROJECT_ID=kev-scout
export REGION=northamerica-northeast2
export INSTANCE=free-trial-first-project
export IMAGE=gcr.io/$PROJECT_ID/kev-scout-app
gcloud config set project $PROJECT_ID
gcloud config set run/region $REGION
```

## 1. Build the image

From the repo root, on the commit you want to deploy:

```bash
git status --short                 # deploy a clean, committed tree
TAG=$(git rev-parse --short HEAD)
gcloud builds submit --tag $IMAGE:$TAG .
```

Tagging with the commit makes it obvious which code is running, and gives rollback (step 8) a name to go back to.

## 2. Roll the image out to all three

The service and both jobs must run the **same** image: the jobs write the schema the web app reads.

```bash
gcloud run services update kev-scout-web --image $IMAGE:$TAG
gcloud run jobs update kev-scout-ingest --image $IMAGE:$TAG
gcloud run jobs update kev-scout-backfill --image $IMAGE:$TAG
```

Check:

```bash
gcloud run services describe kev-scout-web --format='value(spec.template.spec.containers[0].image)'
gcloud run jobs describe kev-scout-ingest --format='value(spec.template.spec.template.spec.containers[0].image)'
gcloud run jobs describe kev-scout-backfill --format='value(spec.template.spec.template.spec.containers[0].image)'
```

## 3. The daily ingest job

What one run must do, in this order (each step needs the one before it):

1. `./scripts/fetch-data.sh`: today's KEV, EPSS and ATT&CK snapshots
2. `python scripts/ingest.py`: schema (`CREATE ... IF NOT EXISTS`, so new tables appear on their own), KEV, today's EPSS day, ATT&CK, the digest's `kev_seen`
3. `python scripts/ingest.py --epss-movers`: top risers and fallers
4. `python scripts/ingest.py --index`: the risk indexes (feature #20), recomputed over every loaded day
5. `python scripts/embed.py`: embeds new KEV and ATT&CK text

Set the job's command to that chain. `--index` holds every loaded day in memory and rebuilds all of them, so give the job more than the 512 MiB and 10 minutes the web app needs:

```bash
gcloud run jobs update kev-scout-ingest \
  --command sh \
  --args="-c,./scripts/fetch-data.sh && python scripts/ingest.py && python scripts/ingest.py --epss-movers && python scripts/ingest.py --index && python scripts/embed.py" \
  --memory 2Gi --task-timeout 30m
```

`--args` is split on commas, so the shell line itself must not contain a comma.

Run it by hand and wait for the result:

```bash
gcloud run jobs execute kev-scout-ingest --wait
```

Watch for, in the logs (step 7):

- `kev changes: N new, M delisted (run R)`. The **first** run after the digest was added prints `kev_seen: ... recorded as the baseline` instead and reports nothing as new; that is expected.
- `epss_history: N rows for <date>`
- `index: ... daily rows, ... events`

The scheduler runs the same job every day at 16:00 Toronto time. To stop the daily runs (e.g. while fixing something):

```bash
gcloud scheduler jobs pause kev-scout-ingest-scheduler-trigger --location $REGION
gcloud scheduler jobs resume kev-scout-ingest-scheduler-trigger --location $REGION
```

## 4. One-off steps with the same job

`gcloud run jobs execute --args` replaces the job's arguments for one run; the command stays `sh`, so pass `-c` and one shell line. Always fetch first: a job starts with an empty `data/raw/`.

Movers or the index only:

```bash
gcloud run jobs execute kev-scout-ingest --wait --args="-c,python scripts/ingest.py --epss-movers"
gcloud run jobs execute kev-scout-ingest --wait --args="-c,python scripts/ingest.py --index"
```

These two read only the database, so they need no fetch.

### Backfill missing EPSS days

The daily run loads only today. Days it missed (a failed run, the scheduler paused) need the backfill job: it downloads the last N days, loads the ones not loaded yet, and skips the rest.

```bash
gcloud run jobs execute kev-scout-backfill --wait \
  --args="-c,EPSS_HISTORY_DAYS=14 ./scripts/fetch-data.sh && python scripts/ingest.py && python scripts/ingest.py --epss-backfill --delete-loaded && python scripts/ingest.py --epss-movers && python scripts/ingest.py --index && python scripts/embed.py"
```

Its stored command uses `EPSS_HISTORY_DAYS=30` and has no `--index`; update it the same way as step 3 if you use it often.

### Thin old history (30 days daily, Mondays before that)

Only worth it once the history is longer than 30 days (step 6 shows how long it is). Preview, then thin:

```bash
gcloud run jobs execute kev-scout-ingest --wait --args="-c,python scripts/ingest.py --epss-thin --dry-run"
gcloud run jobs execute kev-scout-ingest --wait --args="-c,python scripts/ingest.py --epss-thin"
gcloud run jobs execute kev-scout-ingest --wait --args="-c,python scripts/ingest.py --index"
```

Re-run `--index` after thinning: the index is computed from the unthinned days only. Daily summary stats (`/epss`) are kept for every day either way.

After a first large thin, reclaim the disk from a `psql` session (step 6): `VACUUM FULL epss_history;`. It locks the table for a few minutes. Later thins are small and need no `VACUUM FULL`.

### The index analyst (optional)

`scripts/index_report.py` calls the chat model, so it needs `CHAT_MODEL`, which the ingest job does not set:

```bash
gcloud run jobs execute kev-scout-ingest --wait \
  --update-env-vars CHAT_MODEL=<model> \
  --args="-c,python scripts/index_report.py --day <YYYY-MM-DD>"
```

## 5. Backups

Automatic backups are off on the instance. Take one before a deploy that changes the schema or before thinning:

```bash
gcloud sql backups create --instance $INSTANCE
gcloud sql backups list --instance $INSTANCE
```

## 6. Looking at the database

From your laptop, `gcloud sql connect` opens `psql` and asks for the `postgres` user's password:

```bash
gcloud sql connect $INSTANCE --user postgres --database postgres
```

Useful checks:

```sql
-- How much per-CVE history there is (decides whether to thin)
SELECT count(*) AS full_days, min(score_date), max(score_date)
FROM epss_history_days WHERE thinned_at IS NULL AND row_count > 0;

-- Table sizes
SELECT relname, pg_size_pretty(pg_total_relation_size(oid))
FROM pg_class WHERE relname IN ('epss_history', 'epss', 'documents', 'index_daily') ;

-- The last ingest runs (digest)
SELECT id, started_at, finished_at, epss_score_date FROM ingest_runs ORDER BY id DESC LIMIT 5;
```

## 7. Logs

```bash
gcloud run jobs executions list --job kev-scout-ingest --limit 5
gcloud logging read 'resource.type="cloud_run_job" AND resource.labels.job_name="kev-scout-ingest"' \
  --limit 50 --order asc --format='value(textPayload)' --freshness 1d
gcloud logging read 'resource.type="cloud_run_revision" AND resource.labels.service_name="kev-scout-web"' \
  --limit 50 --format='value(textPayload)' --freshness 1h
```

A job that fails in `fetch-data.sh` is a download problem (the source was down or changed), not the database. A failure with `connection refused` or `password authentication failed` is the `kev-scout-database-url` secret or the job's Cloud SQL connection.

## 8. Rollback

Point the service and the jobs back at the previous tag (`gcloud container images list-tags $IMAGE` lists them):

```bash
gcloud run services update kev-scout-web --image $IMAGE:<previous-tag>
gcloud run jobs update kev-scout-ingest --image $IMAGE:<previous-tag>
gcloud run jobs update kev-scout-backfill --image $IMAGE:<previous-tag>
```

Schema changes are additive (`IF NOT EXISTS`), so older code runs against a newer database; it ignores the tables it does not know. Data deleted by `--epss-thin` only comes back from a backup (step 5).

## Notes on EPSS storage

The history is one row per CVE per loaded day in `epss_history` (the change-only storage of #6 option 3 was reverted; see `.github/feature-ideas.md` #6). At about 100 bytes a row with its index, a full day is about 43 MB; 30 days daily plus weekly for a year is about 3.3 GB.
