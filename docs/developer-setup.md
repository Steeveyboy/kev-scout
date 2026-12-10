# Developer setup

Every command needed to run kev-scout, in three ways. Run all commands from the repo root.

| Way | Use it for | Needs |
| --- | --- | --- |
| [A. Local Python](#a-local-python) | Editing code, running tests | Postgres container, Ollama on the host |
| [B. Docker Compose](#b-docker-compose) | Running the whole stack in one command | Docker (NVIDIA runtime optional) |
| [C. minikube + Helm](#c-minikube--helm) | Practising the Kubernetes deploy | minikube, kubectl, helm |

## Prerequisites

| Tool | Check |
| --- | --- |
| Docker | `docker version` |
| uv | `uv --version` |
| Ollama (way A only) | `ollama --version` |
| minikube, kubectl, helm (way C only) | `minikube version`, `kubectl version --client`, `helm version` |

Tab completion for the Kubernetes tools (bash):

```bash
echo 'source <(kubectl completion bash)' >> ~/.bashrc
echo 'source <(helm completion bash)' >> ~/.bashrc
echo 'source <(minikube completion bash)' >> ~/.bashrc
source ~/.bashrc     # if Tab does nothing: sudo apt install bash-completion
```

## Common first steps

```bash
cp .env.example .env          # then set the passwords in .env
./scripts/fetch-data.sh       # KEV, EPSS, ATT&CK snapshots into data/raw/ (needs internet)
```

`.env` settings:

| Variable | Used by | Notes |
| --- | --- | --- |
| `DATABASE_URL` | Way A | Points at the `pgv` container on port 5433 |
| `LLM_API_ENDPOINT` | A, B | OpenAI-compatible base URL for chat; default is the host Ollama's `/v1` |
| `LLM_API_KEY` | A, B | Only for an external chat API |
| `CHAT_MODEL` | All | Default `qwen3.5:4b`; must support tool calls |
| `EMBED_API_ENDPOINT`, `EMBED_API_KEY` | Way A | OpenAI-compatible base URL for embeddings; empty = same as chat |
| `EMBED_MODEL`, `EMBED_DIM` | Way A | Default `nomic-embed-text`, 768. After a change, run `embed.py --rebuild` |
| `POSTGRES_PASSWORD` | Way B | Fixed once the compose database volume exists |
| `LANGSMITH_TRACING`, `LANGSMITH_API_KEY` | Way A | Optional, local development only: traces and `evals.run --langsmith` |

---

## A. Local Python

### One-time setup

```bash
# Postgres with pgvector, on port 5433 (password must match DATABASE_URL in .env)
docker run -d --name pgv -e POSTGRES_PASSWORD=CHANGEME -p 5433:5432 pgvector/pgvector:pg17

# Models in the host Ollama
ollama pull nomic-embed-text
ollama pull qwen3.5:4b

# Python dependencies, including dev tools
uv sync
```

### Daily use

```bash
docker start pgv                                    # if it is stopped

uv run --env-file .env scripts/ingest.py            # load snapshots (replaces tables)
uv run --env-file .env scripts/embed.py             # embed new or changed text only

uv run --env-file .env pytest -q                    # tests (need Postgres + the model APIs)

uv run --env-file .env python -m app.agent "What should I patch first for Fortinet?"
uv run --env-file .env uvicorn app.main:app --reload    # UI at http://localhost:8000, API docs at /docs
```

The Ask page at `/` shows the tool calls behind each answer, CVE hover cards and an in-browser answer check. It was developed as `/ask/lab` (which now redirects to `/`); see [ask-experiments.md](ask-experiments.md) for what was tried and why.

The `Makefile` wraps these: `make help` lists the targets.

### What changed (the digest)

The panel at the top of `/dashboard` and `GET /api/digest` list what the latest ingest changed: new KEV entries, delisted ones, the day's biggest EPSS risers, and KEV due dates in the next 14 days (plus how many are overdue).

Every `ingest.py` run records itself in `ingest_runs` and each KEV ID's first sighting in `kev_seen`. The first run on a database records the whole catalog as the baseline, so it lists nothing as new; from the next run on, the digest shows what appeared since the run before. Re-running ingest with the same KEV file reports nothing new.

```bash
make ingest                                         # prints "kev changes: N new, M delisted (run K)"
make movers                                         # fills the EPSS jumps; without it they are missing or stale
curl -s localhost:8000/api/digest | python -m json.tool
```

The digest shows the latest run that changed anything, so a second `make ingest` (or a CronJob retry) with the same catalog does not hide what the run before found; `last_run` says when the newest run was. `today=YYYY-MM-DD` is the caller's date, which due dates and the EPSS data's age count from (default: the server's; the dashboard sends the browser's). `epss_data` says how old the newest EPSS day is; more than a day behind, the panel warns and `make data && make ingest && make movers` brings it up to date. At most 100 new entries are listed; `new_kev_total` has the full count. A bad `today` answers 400.

If a KEV download comes back empty or more than 10% smaller than the last run's, ingest prints a warning and records no delistings for that run (`ingest_runs.delistings_skipped`).

```sql
SELECT id, started_at, kev_count, new_kev_count, delisted_count, baseline FROM ingest_runs ORDER BY id DESC LIMIT 5;
```

### EPSS history (optional)

Every `ingest.py` run adds that day's EPSS scores to the history, `epss_changes`. It stores only what changed since the day before: a row for each CVE whose score moved (about 1% a day), plus every CVE on a baseline day (the first day, and the day a new EPSS model ships). Read it through `app/epss_history.py`. To also load past days:

```bash
make backfill                          # last 90 days: download, then load
EPSS_HISTORY_DAYS=30 make backfill     # fewer days
make backfill EPSS_HISTORY_WEEKS=13    # one day a week: the 13 most recent Mondays
```

Downloads go to `data/raw/epss/history/` (~2.8 MB a day) and are skipped if already there. The load skips days already in the database and commits one day at a time, so it is safe to stop and re-run. A day older than days already loaded is fine: the day after it is rewritten as a full copy (a baseline), so it and every later day read back exactly as before. It needs no internet: only `fetch-data.sh` does.

To free the disk as it goes, delete each file once its day is in the database:

```bash
make backfill DELETE_LOADED=1
uv run --env-file .env scripts/ingest.py --epss-backfill --delete-loaded   # files already downloaded
```

Files are deleted only after their day commits; a day that fails to load keeps its file. The next `make backfill` downloads deleted days again (fetch cannot see the database), and the load skips and deletes them, so leave `DELETE_LOADED` off if you re-run often.

Size: a baseline day is ~400k rows; an ordinary day stores ~4-8k rows (a week apart, ~25-45k). Measured on 2026 (125 scored days, 47M CVE-days): 3.85M rows, 459 MB with its index, where the old one-row-per-CVE-per-day table took 11 GB.

Each ingest and backfill also writes one row of summary numbers per day to `epss_history_stats`, which the EPSS trends page (`/epss`) reads.

The page's biggest risers and fallers come from `epss_movers`, which a separate step fills. Run it daily, after the ingest (about 5 seconds):

```bash
make movers        # or: uv run --env-file .env scripts/ingest.py --epss-movers
```

#### Moving an existing database to change-only history

A database loaded before this change keeps its history in `epss_history`, one row per CVE per day. Until it is moved, `make ingest`, `make backfill` and `make movers` stop with a message asking for `make compact` (the ingest still creates the new, empty tables first). The web pages keep working meanwhile: `app/epss_history.py` reads `epss_history` until every day is in `epss_changes`.

**Compact before upgrading a deployment.** A daily ingest job (Compose or the Kubernetes CronJob) running the new code fails every run until the database is compacted. Run `make compact VERIFY=1` against that database first, or right after the upgrade, before the next scheduled ingest. Move it once:

```bash
make compact DRY_RUN=1        # how many days and rows would be copied; writes nothing
make compact VERIFY=1         # copy day by day (resumable), then check every day against epss_history
```

`make compact` copies oldest day first, one transaction per day, and skips days already copied, so it can be stopped and re-run. It only reads `epss_history`. `VERIFY=1` rebuilds every day from `epss_changes` and compares it with `epss_history`: the same CVEs and identical EPSS scores, or it exits with an error naming the day. On the thinned 2026 copy (125 scored days) compacting took 5 minutes and verifying 2-3 minutes; a database with every day of the year loaded has about 2.7 times as many scored days, so expect roughly 15 and 8 minutes.

The percentile is the one exception: it is a rank, and shifts slightly for nearly every CVE every day, so a row is stored for it only once it has moved 0.01 or more since the CVE's last stored row. Between stored rows the percentile is within 0.01 of the published one; verify checks that too.

When verify reports every day passing, drop the old table to give the space back:

```sql
DROP TABLE epss_history;   -- psql on your database; epss_history_days.row_count then refers to nothing
```

Measure with:

```sql
SELECT pg_size_pretty(pg_total_relation_size('epss_changes'));
SELECT model_version, count(*) FILTER (WHERE cves_scored > 0) AS days_scored, count(*) FILTER (WHERE is_baseline) AS baselines,
       sum(changes_stored) AS rows_stored, sum(cves_scored) AS cve_days, min(score_date), max(score_date)
FROM epss_history_days GROUP BY 1 ORDER BY 6;
```

`make thin` (keep only Mondays for old days) is gone: with only changes stored, a year is small, and thinning would only lose detail. Days thinned before stay listed without scores; questions about them are answered from the scored day before.

With Docker Compose, fetch on the host, then `docker compose run --rm ingest python scripts/ingest.py --epss-backfill`. Compose mounts `data/raw` read-only, so `--delete-loaded` keeps the files there; delete them on the host. On Kubernetes the daily CronJob appends history on its own, but the backfill is not wired into the chart yet.

### Cyber risk index (`/index`)

The risk index page (feature #20, `.github/risk-index-plan.md`) reads three tables that a separate step computes from the loaded EPSS history and KEV. Run it daily after the ingest (and after a backfill or thinning); it recomputes every index over every loaded day and replaces the tables in one transaction (about 3 minutes for a year, most of it reading the Broad Market's ~150k CVEs per day):

```bash
make index         # or: uv run --env-file .env scripts/ingest.py --index
```

Then open http://localhost:8000/index. The JSON behind it: `/api/index/overview` (every series, events, sizes), `/api/index/report?day=YYYY-MM-DD` (the templated market report, default the latest day) and `/api/index/attribution?day=YYYY-MM-DD&index=kev` (each constituent's contribution to that day's move; they add up to the move).

Only unthinned days are computed, so where history was thinned to Mondays the index is weekly. Check it with:

```sql
SELECT index_id, count(*), min(level), max(level) FROM index_daily GROUP BY 1 ORDER BY 1;
SELECT * FROM index_events WHERE index_id = 'kev' AND kind <> 'addition' ORDER BY event_date;
```

`tests/test_index.py` checks the KEV Blue Chip against `tests/oracle.py` (normal, split and addition days, the halt, attribution sums). The idempotence test runs `--index` twice, so it is opt-in: `RUN_SLOW=1 uv run --env-file .env pytest tests/test_index.py`.

#### Analyst notes ("Why did the index move?", feature #22)

On days the KEV Blue Chip moves more than usual (more than 2 standard deviations of the previous 30 computed days' moves, each divided by the square root of the days it spans, so weekly points compare per day) or has an event (split, first day after a halt, 10 or more IPOs, rebalance), an LLM agent (`app/analyst.py`) explains the move from deterministic tools (`app/index_tools.py`) and the note is checked in code (`app/check.py`: every CVE ID and number must be in the tool results). It calls the chat model, so it is a separate script, not part of `ingest.py`; run it after `make index`:

```bash
uv run --env-file .env scripts/index_report.py --dry-run                 # which days, and why; no model calls
uv run --env-file .env scripts/index_report.py --since 2026-11-01        # write notes for the picked days since then
uv run --env-file .env scripts/index_report.py --day 2026-06-15 --day 2026-12-01   # specific days, picked or not
uv run --env-file .env scripts/index_report.py --limit 5                 # the 5 most recent picked days
uv run --env-file .env python -m app.analyst 2026-12-01                  # one note, printed, not stored
```

Notes go to `index_reports` (one row per index and day; re-running a day replaces it). `/index` shows the note under the templated report as "Analyst note" with a badge: **numbers checked** (the first draft passed), **numbers checked after a rewrite** (it failed, was rewritten once, and passed) or **numbers unverified** (the rewrite failed too; failed items are marked `[unverified]` in the text). The check reads each number as a kind of claim (EPSS score, index points, percent, count of listings or days) and matches it against tool-result fields of that kind; it does not check the wording. A day where the model gives no text in either pass is not stored. `/api/index/report?day=...` returns it as `analyst` (null when there is none), and `/index?day=YYYY-MM-DD` opens that day.

```sql
SELECT score_date, check_result->>'status', revised, model, reasons FROM index_reports ORDER BY score_date;
```

### Tests and evals

Two kinds of check, both against the local database:

```bash
make test                          # pytest (alias: make tests)
make verify                        # agent evals, 3 runs per question, then opens the report
make verify REPEATS=1              # quicker pass

uv run --env-file .env python -m evals.run --case patch-first-top5 --repeats 5   # one case
uv run python -m evals.report evals/results/<file>.json                           # redraw an old run's report

uv run --env-file .env python -m evals.run_analyst                 # index analyst evals (#22), once per case
uv run --env-file .env python -m evals.run_analyst --repeats 3 --case split-2026-06-15
```

The **analyst suite** (`evals/analyst_cases.jsonl`, `evals/analyst_graders.py`) runs the index analyst on chosen 2026 days and scores each note: `top3_cves` and `leading_sector` (expected from `index_attribution`), `grounded_numbers` (the app's grounding check passed), `first_draft_grounded` (no revision needed), the trap days (`split_day`: says split / model change, not rally or crash; `halt_day`: says halt / data issue, not crash; `addition_day`: says the divisor absorbed the IPOs) and `no_false_events` (does not blame a split, halt, monthly re-scoring or multi-day span the day does not have). It needs `make index`; results go to `evals/results/<time>-analyst-<model>.json` (no HTML report yet). `tests/test_check.py` (planted errors) and `tests/test_analyst_graders.py` need neither database nor model.

| | `make test` | `make verify` |
| --- | --- | --- |
| Checks | The tools (`filter_kev`, `prioritize`), which are deterministic | The agent, which is not: the same question can get a different answer each run |
| Against | `tests/oracle.py`: the same question answered in plain Python over every KEV row | The tools' own results, which `make test` has already checked |
| Scores | Pass/fail: exact count and every CVE ID, in order | Per run: `correct`, `right_tool`, `recall`, `precision`, `top_pick` and `order` (ranking), `epss_value` and `kev_status` (lookups), `admits_unknown` (traps), `grounded`, time |
| Report | `data/reports/tool-tests.html`: tool rows beside expected rows, mismatches in red | `evals/results/<time>-<model>.html`: one dot per run, a card per run with its tool calls and CVE chips (found, missing, unexpected) |
| Needs | Postgres with data loaded | Postgres plus the chat model |

Eval questions live in `evals/cases.jsonl`, one JSON object per line. The `kind` decides how the expected answer is built (`evals/graders.py`):

| `kind` | Fields | Expected answer |
| --- | --- | --- |
| `recent` (default) | `window_days`, optional `vendor` | SQL for "added in the last N days", with a one-day margin |
| `filter` | `filter`: `filter_kev` arguments | Every CVE `filter_kev(**filter)` returns |
| `prioritize` | `filter`, `top` | The first `top` CVEs of `prioritize(**filter)`, in order |
| `lookup` | `cve_id` | The CVE's EPSS score and KEV status from `epss_score` |

A **hallucination trap** is any case whose true answer is empty: a `lookup` of a CVE ID that does not exist, or a `filter`/`prioritize` for a vendor not in KEV. `admits_unknown` then requires a "not found" answer with no score, and `precision` and `grounded` catch any invented CVE ID. Check that a trap ID really is absent before adding it.

For a `filter` case, pick filters that match a short list (about 15 or fewer), or recall scores the model for not reading out a long one.

Expected answers come from the live data, so compare runs made on the same day and data snapshot.

---

## B. Docker Compose

Runs Postgres (host port 5434), Ollama (GPU if available, not exposed to the host), the ingest job, and the app (port 8080).

```bash
docker compose up --build           # first run downloads the Ollama image and ~3.6 GB of models
docker compose up -d                # later runs, in the background
docker compose ps                   # app shows (healthy) when ready
docker compose logs -f app          # follow one service's logs
docker compose run --rm ingest      # re-run ingest + embed
docker compose down                 # stop, keep data
docker compose down -v              # stop and DELETE the database and models
```

Build only the app image (tagged `kev-scout:local`, shared by `app` and `ingest`):

```bash
docker compose build
```

Run the tests against the compose database instead of `pgv`:

```bash
set -a; . ./.env; set +a
DATABASE_URL="postgresql://postgres:${POSTGRES_PASSWORD}@localhost:5434/postgres" uv run pytest -q
```

---

## C. minikube + Helm

Names used below: profile `kev-scout`, Helm release `kev-scout`, chart `charts/kev-scout`.

### 1. Create the cluster

```bash
minikube start -p kev-scout --cpus=6 --memory=12g   # size is fixed at creation
minikube profile kev-scout                          # default profile for minikube commands
kubectl config current-context                      # must print kev-scout before any deploy
kubectl get nodes                                   # STATUS Ready
minikube -p kev-scout addons enable metrics-server  # for kubectl top
```

> Delete a cluster with `minikube delete -p kev-scout`, never by removing its container in Docker Desktop. That leaves minikube's saved state behind, and the next `start` fails with `apiserver process never appeared`.

### 2. Build and load the images

The chart uses four images. With `values-dev.yaml` the app image has `pullPolicy: Never`, so it must be built inside minikube. The other three can be downloaded by the cluster, but loading them from the host is much faster (Ollama's image is ~5 GB).

```bash
# App image (used by the app Deployment and the ingest CronJob)
minikube -p kev-scout image build -t kev-scout-app:dev .

# Third-party images: pull once on the host, then copy into minikube
docker pull ollama/ollama:0.30.8
docker pull pgvector/pgvector:pg17
docker pull curlimages/curl:8.11.1
minikube -p kev-scout image load ollama/ollama:0.30.8
minikube -p kev-scout image load pgvector/pgvector:pg17
minikube -p kev-scout image load curlimages/curl:8.11.1

minikube -p kev-scout image ls | grep -E 'kev-scout|ollama|pgvector|curl'   # check all four
```

After changing app code, rebuild and restart. The tag stays `dev`, so Kubernetes will not notice the new image on its own:

```bash
minikube -p kev-scout image build -t kev-scout-app:dev .
kubectl rollout restart deployment/kev-scout
```

### 3. Check, install, upgrade, roll back

```bash
helm lint charts/kev-scout -f charts/kev-scout/values-dev.yaml
helm template kev-scout charts/kev-scout -f charts/kev-scout/values-dev.yaml | less
helm template kev-scout charts/kev-scout -f charts/kev-scout/values-dev.yaml \
  | kubectl apply --dry-run=server -f -          # let the cluster validate it, changes nothing

helm install kev-scout charts/kev-scout -f charts/kev-scout/values-dev.yaml
helm upgrade kev-scout charts/kev-scout -f charts/kev-scout/values-dev.yaml   # after chart changes

helm list
helm history kev-scout
helm rollback kev-scout <REVISION>               # e.g. helm rollback kev-scout 1
```

Override the database password without editing a file:

```bash
helm upgrade --install kev-scout charts/kev-scout -f charts/kev-scout/values-dev.yaml \
  --set postgresPassword='something-else'
```

The password only applies when Postgres first creates its volume. Changing it later breaks the app's login until the PVC is deleted.

### 4. Watch the rollout

First install order: `postgres-0` → `ollama` (image) → `ollama-pull` (models, ~3.6 GB, a few restarts while Ollama starts are normal) → `kev-scout` becomes `1/1`.

```bash
kubectl get pods -w
kubectl get events -w                                   # what is happening right now
kubectl describe pod <POD>                              # read Events at the bottom when a pod is stuck

kubectl logs -f job/ollama-pull                         # model download progress
kubectl exec deploy/ollama -- du -sh /root/.ollama/models   # ~3.6 GB when done
kubectl get job ollama-pull                             # COMPLETIONS 1/1 = done

# While a pod is still ContainerCreating (image downloading), only the node shows progress:
minikube -p kev-scout ssh -- sudo du -sh /var/lib/containerd/io.containerd.content.v1.content/ingest
```

### 5. Load the data

The ingest CronJob runs daily at 03:00 UTC. After an install the database is empty, so run it now (wait for `ollama-pull` to finish first):

```bash
kubectl create job --from=cronjob/ingest ingest-now
kubectl logs -f job/ingest-now -c fetch-data      # downloads
kubectl logs -f job/ingest-now -c ingest          # load + embed; ends with the inserted/updated/unchanged table
kubectl get job ingest-now                        # 1/1 = done
kubectl delete job ingest-now                     # before running it again (names must be unique)
```

### 6. Use it

```bash
kubectl port-forward svc/kev-scout 8080:8080      # UI at http://localhost:8080, API docs at /docs
curl localhost:8080/readyz
```

Database shell, or a port for pgAdmin:

```bash
kubectl exec -it postgres-0 -- psql -U postgres
kubectl port-forward pod/postgres-0 5435:5432     # then connect pgAdmin to localhost:5435
```

Resource use (to tune the numbers under `resources:` in `values.yaml`):

```bash
kubectl top pods
kubectl describe pod <POD> | grep -A2 -E 'QoS|Last State'   # OOMKilled shows here
```

### 7. Tear down

```bash
helm uninstall kev-scout                 # removes the release; the Postgres PVC stays (StatefulSet PVCs are kept)
kubectl get pvc                          # data-postgres-0 is still listed
kubectl delete pvc data-postgres-0       # only if you want the data gone

minikube stop -p kev-scout               # pause the cluster, keeps everything
minikube delete -p kev-scout             # delete the cluster and all its images and data
```

---

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| Pod stuck in `ContainerCreating` | Image still downloading (kubelet pulls one image at a time) | `kubectl describe pod <POD>`; load images from the host (step C2) |
| `ErrImageNeverPull` on the app | `kev-scout-app:dev` is not in this minikube profile | `minikube -p kev-scout image build -t kev-scout-app:dev .` |
| App `0/1`, readiness 503 | Postgres or a model is missing | `curl localhost:8080/readyz` (via port-forward) shows which |
| `/ask` answers "I don't know" to everything | Database is empty | Run the ingest job (step C5) |
| `kubectl logs` / `exec` says the container is waiting or not found | Container has not started yet | Use `kubectl describe pod` until it is `Running` |
| `OOMKilled` | Memory limit too low | Raise it in `values.yaml`, then `helm upgrade` |
| `apiserver process never appeared` on `minikube start` | Node container was deleted outside minikube | `minikube delete -p kev-scout`, then start again |
| `kubernetes cluster unreachable` | kubectl points at a stopped cluster | `kubectl config current-context`; `minikube start -p kev-scout` |
| Compose: `pull access denied for kev-scout` | Local image missing | `docker compose up --build` |
| Compose: `POSTGRES_PASSWORD is missing a value` | Not set in `.env` | Add it (see `.env.example`) |
