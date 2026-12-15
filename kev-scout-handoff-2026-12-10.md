# kev-scout handoff: 2026-12-10

The night of 2026-12-09 built five things in worktrees and merged them into one branch, which is ready for a PR:

- #6 option 3, change-only EPSS history
- #7, the "What changed" digest
- #20, the risk index
- #22, the index analyst
- the new Ask page

| What | Where |
| --- | --- |
| PR branch | `feat/risk-index-and-epss-changes`, in worktree `.claude/worktrees/integration`. Not pushed yet. |
| PR description | `~/kev-scout-pr-body.md` |
| Database the branch is tested on | `kev_opt3`: a compacted copy of your data, with the risk index and all 125 analyst notes |
| Other database copy | `kev_night`: uncompacted, used by the index and digest agents |
| Your own database | `postgres` on `pgv`. Not touched. Still the old storage. |
| Last test run | 177 passed, 1 skipped (the opt-in 6-minute `RUN_SLOW` test) |

---

## Part 1: test before merging

Run everything from the integration worktree. Its `.env` points at `kev_opt3`.

```bash
cd ~/github/kev-scout/.claude/worktrees/integration
docker start pgv
```

### 1.1 One decision first: the Ask screenshots

`docs/ask-experiments/*.png` is 11 files, 1.7 MB. The images are out of date: they show the "lab" badge and the old page. They are referenced only by the gallery on lines 14–23 of `docs/ask-experiments.md`.

- **Remove them** (recommended): `git rm -r docs/ask-experiments/`, then replace the gallery with a line like "run the app and open `/`".
- **Keep them:** add a line above the gallery saying they show the page during the experiments.

### 1.2 Automated checks

```bash
make test                                                   # expect 177 passed, 1 skipped
RUN_SLOW=1 uv run --env-file .env pytest tests/test_index.py -k idempotent   # optional, ~6 min
make verify REPEATS=3                                       # /ask eval suite (expect 12–13/13 per run)
uv run --env-file .env python -m evals.run_analyst          # analyst evals (last run: 6/8; see the PR)
```

What to watch for:

- **A connection error** means `pgv` isn't running or `.env` is wrong. It is not a code failure.
- **The /ask evals:** `trap-fake-vendor` flipped between runs last night. That was the model varying, not the code.
- **The analyst evals:** a model-endpoint HTTP 500 shows up as a failed case. Re-run that case alone: `python -m evals.run_analyst --case <id>`, if supported; otherwise re-run the suite.

### 1.3 Click-through

Start the app with `make run PORT=8005`, then work through this list.

| URL | Check |
| --- | --- |
| `/` | The new Ask page. Ask "What should I patch first among Fortinet KEVs?". You should see the show-your-work timeline, CVE hover cards and the patch-order chart. |
| `/ask/lab` | Redirects to `/`. |
| `/dashboard` | "What changed" panel. EPSS age reads "5+ days old" and is styled as a warning, because the data is from 12-04. |
| `/epss` | Storage note under "Show the daily numbers": rows stored vs CVE-days. |
| `/cve/CVE-2024-3400` | Step chart with change dots, and "changed N times". |
| `/cve/CVE-2019-25685` | The line ends with "not scored since 2026-04-20". |
| `/cve/CVE-2023-0028` | Not in KEV; EPSS chart still drawn. |
| `/index` | Tiles, the chart with the split line on 06-15 and halt shading 11-25..30, sector cards. |
| `/index?day=2026-06-15` | Split day: headline names both model versions; the analyst note says 6 IPOs. |
| `/index?day=2026-12-01` | Post-halt day: headline and note name CVE-2026-63030 (WordPress). |
| `/index?day=2026-09-24` | Monthly re-scoring headline (Linux Kernel CVE-2026-31431). |
| Click "Edge & VPN" | Components panel. Sort by contribution and by EPSS. Try Broad Market for "Top 100 of 147,131". |

Toggle dark mode on each page.

### 1.4 Read the PR in this order

1. `app/epss_history.py`, the shared read interface
2. `scripts/ingest.py` (compact, append, movers, index, `kev_seen`)
3. `app/risk_index.py`
4. `app/check.py`, `app/analyst.py`, `app/index_tools.py`
5. pages

`app/static/index.html` is a full rewrite, not an edit.

### 1.5 Push and open the PR

```bash
git push -u origin feat/risk-index-and-epss-changes
gh pr create --base main --title "Change-only EPSS history, risk index and analyst, What changed digest, Ask page" \
  --body-file ~/kev-scout-pr-body.md
```

---

## Part 2: after merging, your local database

> **Superseded on 2026-12-15:** change-only storage was reverted (branch `revert/epss-changes-only`), so there is no compaction step. Skip the `make compact` steps here and in Part 3; ingest runs on the old table as before. To thin to 30 days + weekly: back up, `make index`, then `make thin DRY_RUN=1`, `make thin`, `VACUUM FULL epss_history`.

From now on, ingest refuses to run until the history is compacted. Back up first: it takes 2–3 minutes and needs about 11 GB of disk.

```bash
cd ~/github/kev-scout
git switch main && git pull
uv sync
docker exec pgv psql -U postgres -d template1 -c "CREATE DATABASE postgres_backup TEMPLATE postgres"   # stop make run first

make compact DRY_RUN=1          # what would be copied
make compact VERIFY=1           # ~5 min, then verify ~3 min; exits 1 if any day differs
make ingest                     # first run records the KEV baseline in kev_seen
make movers
make index                      # ~3 min (8.5 min was seen on a busy machine)
uv run --env-file .env scripts/index_report.py --all   # optional: analyst notes, ~25 min of model calls
make test
make run
```

- **To fetch fresh data first** (today is past 12-04): run `make data` before `make ingest`.
- **Once verify is clean** and you no longer need notebooks 01 and 02, you can drop the old table to reclaim about 11 GB: `docker exec pgv psql -U postgres -c "DROP TABLE epss_history"`.
- **Drop the backup** once you're happy: `DROP DATABASE postgres_backup`.

---

## Part 3: redeploy (chart work is yours)

### 3.1 Chart changes to make before deploying

- **`charts/kev-scout/templates/ingest-cronjob.yaml`**, line 65.
  - Current command: `python scripts/ingest.py && python scripts/embed.py`.
  - Add movers and index: `python scripts/ingest.py && python scripts/ingest.py --epss-movers && python scripts/ingest.py --index && python scripts/embed.py`.
  - Movers were never run in the cluster before, so the digest's EPSS jumps would be empty without this.
- **Optional: the analyst.** `scripts/index_report.py` calls the model, so give it its own CronJob or step after the index. Default selection is notable days only; `--all` covers every day.
- **Postgres volume** (`templates/postgres-statefulset.yaml`): 1Gi.
  - Change-only history fits about 2 years in that.
  - Compaction needs both tables at once, so check usage before compacting: `kubectl exec postgres-0 -- df -h /var/lib/postgresql/data`.
  - The cluster has only loaded one EPSS day per CronJob run, so its history is probably small. Check with `kubectl exec postgres-0 -- psql -U postgres -c "select count(*) from epss_history_days"`.

Check the chart before touching the cluster:

```bash
helm lint charts/kev-scout -f charts/kev-scout/values-dev.yaml
helm template kev-scout charts/kev-scout -f charts/kev-scout/values-dev.yaml | grep -A3 'ingest.py'
```

### 3.2 minikube

```bash
minikube profile kev-scout && kubectl config current-context     # must print kev-scout
minikube -p kev-scout image build -t kev-scout-app:dev .
helm upgrade kev-scout charts/kev-scout -f charts/kev-scout/values-dev.yaml
kubectl rollout restart deployment/kev-scout
# migrate the cluster DB (the app pod has scripts/ and DATABASE_URL):
kubectl exec deploy/kev-scout -- python scripts/ingest.py --epss-compact --verify
kubectl create job --from=cronjob/ingest ingest-now               # first ingest: baseline, movers, index
kubectl logs -f job/ingest-now
kubectl port-forward svc/kev-scout 8080:8080                      # open http://localhost:8080/
```

Watch for:

- The ingest job failing with "run make compact": the compact step didn't run or didn't finish.
- `/readyz` 503.
- `kubectl get pods`: everything should be Running or Completed.

### 3.3 GKE

Same flow; see `docs/gke-deploy.md` steps 3–5.

```bash
TAG=$(git rev-parse --short HEAD)
gcloud builds submit --tag $REGION-docker.pkg.dev/$PROJECT_ID/kev-scout/kev-scout-app:$TAG .
helm upgrade --install kev-scout charts/kev-scout -f charts/kev-scout/values-gke.yaml --set image.tag=$TAG ...   # same flags as step 4
kubectl exec deploy/kev-scout -- python scripts/ingest.py --epss-compact --verify
kubectl create job --from=cronjob/ingest ingest-now
```

To roll back: `helm rollback kev-scout`. Compaction never modifies `epss_history`, so the old image can still read the old table.

---

## Part 4: cleanup, once merged and happy

```bash
cd ~/github/kev-scout
cp .claude/worktrees/risk-index/evals/results/2026120* evals/results/   # keep last night's eval runs for #11
git worktree remove .claude/worktrees/epss-changes
git worktree remove .claude/worktrees/whats-changed
git worktree remove .claude/worktrees/risk-index
git worktree remove .claude/worktrees/ask-ui
git worktree remove .claude/worktrees/integration
git branch -d night/base night/integration feat/epss-changes-only feat/whats-changed feat/risk-index feat/ask-experiments
docker exec pgv psql -U postgres -d template1 -c "DROP DATABASE kev_opt3" -c "DROP DATABASE kev_night"
```

Before removing the integration worktree, make sure nothing is running from it (`make run` or tests).

---

## Part 5: what to build next

Ranked by what last night showed.

1. **Analyst wording graders.** Each of these has an exact answer in `index_events`, and the number check misses them:
   - halt length is misstated on halt days;
   - "re-scoring" is mentioned outside the window;
   - 64 notes show raw markdown on the page (fix: render a small markdown subset, or ask for plain text);
   - the 5 "unverified" notes are false alarms ("three CVEs drove the move"); tune `app/check.py`.
2. **#8 prompt injection.** The index analyst is now the most exposed agent: it reads KEV text and publishes. Build the seeded-database suite and include `scripts/index_report.py`.
3. **Release the DB connection during model calls.** `/ask/stream` holds 1 of 4 pool connections for the whole question, so 4 concurrent questions block everything. This was seen live.
4. **#21 server-side answer check for `/ask`.** `app/check.py` exists now. Add a `check` stream event, one rewrite, and the page's badges read from it.
5. **Real token streaming and per-step model events.** Gives token counts, which feeds #11 (model comparison).
6. **`get_cve` in the /ask tool list (#3)**, so answers can state required actions and due dates.
7. **#23 toggle between index level and expected exploitations.** Plan is in `.github/risk-index-plan.md`; `price_sum` is already stored.
8. **Port notebooks 01 and 02** to `app/epss_history.py`, then drop `epss_history` everywhere.

The full Ask-page wish list ("Missing pieces", 12 items) is in `docs/ask-experiments.md`.

### How last night worked, if you want to run it again

- **Shared groundwork first.** Before any agents started, a shared interface was committed on a base branch: the one module every branch reads EPSS history through. This is what made the merge mechanical.
- **Isolated data.** Each worktree got its own `.env` and database copy, made with `CREATE DATABASE … TEMPLATE`.
- **Review loop.** A fresh, read-only reviewer read each branch, and its findings went back to the builder as tests that must fail. Every branch came back "ship after fixes" with real bugs its own tests had missed.
- **Watch grader edits.** Any change to a grader or check followed by a higher score deserves a second look.
