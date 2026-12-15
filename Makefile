# Run kev-scout locally (way A in docs/developer-setup.md).
#   make setup     once: Python deps + data snapshots
#   make run       Postgres up, then the web app at http://localhost:8000 (PORT=8001 for another)
#   make test      tool tests, with an HTML report of the oracle checks
#   make verify    run the agent on the eval questions, open the HTML report
#
# Needs a .env (cp .env.example .env). Chat and embeddings go to the
# endpoints in .env: a host Ollama by default, or any OpenAI-compatible API.
#
#   make cloud-db  tunnel to the GKE database (docs/gke-deploy.md, step 6)

# Must match the password in DATABASE_URL in .env.
PG_PASSWORD ?= CHANGEME
UV := uv run --env-file .env

# Port for make run. Set it to run several checkouts (worktrees) side by side.
PORT ?= 8000

.PHONY: help setup db data ingest backfill movers compact index thin run test tests verify cloud-db

help:   ## list targets
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  make %-8s %s\n", $$1, $$2}'

setup: .env data   ## install Python deps and download data snapshots
	uv sync

db:     ## start the Postgres container (creates it the first time)
	@docker start pgv >/dev/null 2>&1 || docker run -d --name pgv -e POSTGRES_PASSWORD=$(PG_PASSWORD) -p 5433:5432 pgvector/pgvector:pg17
	@until docker exec pgv pg_isready -U postgres >/dev/null 2>&1; do sleep 1; done
	@echo "postgres ready on localhost:5433"

data:   ## download KEV, EPSS, ATT&CK snapshots into data/raw/
	./scripts/fetch-data.sh

ingest: .env db   ## load the snapshots into Postgres and embed new text
	$(UV) scripts/ingest.py
	$(UV) scripts/embed.py

# EPSS_HISTORY_WEEKS=N samples one day a week (Mondays) and overrides EPSS_HISTORY_DAYS.
# DELETE_LOADED=1 deletes each history file once its day is in the database.
EPSS_HISTORY_DAYS ?= 90
EPSS_HISTORY_WEEKS ?= 0
DELETE_LOADED ?= 0
backfill: .env db   ## download + load EPSS history (EPSS_HISTORY_DAYS=90 or EPSS_HISTORY_WEEKS=N, DELETE_LOADED=0)
	EPSS_HISTORY_DAYS=$(if $(filter-out 0,$(EPSS_HISTORY_WEEKS)),0,$(EPSS_HISTORY_DAYS)) \
	EPSS_HISTORY_WEEKS=$(EPSS_HISTORY_WEEKS) ./scripts/fetch-data.sh
	$(UV) scripts/ingest.py --epss-backfill $(if $(filter 1,$(DELETE_LOADED)),--delete-loaded)

movers: .env db   ## store the top EPSS risers and fallers (1, 7, 30 days) for the latest day; run daily after ingest
	$(UV) scripts/ingest.py --epss-movers

index: .env db   ## recompute the cyber risk indexes over all loaded days; run daily after ingest
	$(UV) scripts/ingest.py --index

# Feature #6 option 3: copy the old epss_history table into epss_changes (only changed
# scores), one day at a time, resumable. DRY_RUN=1 shows what would be copied;
# VERIFY=1 then rebuilds every day from epss_changes and compares it with epss_history.
DRY_RUN ?= 0
VERIFY ?= 0
compact: .env db   ## move EPSS history to change-only storage (DRY_RUN=1 to preview, VERIFY=1 to check every day)
	$(UV) scripts/ingest.py --epss-compact $(if $(filter 1,$(DRY_RUN)),--dry-run) $(if $(filter 1,$(VERIFY)),--verify)

thin:   # obsolete: kept so an old habit gets an answer instead of "no rule"
	@echo "make thin is gone: EPSS history now stores only changed scores (epss_changes, make compact),"
	@echo "so a full year is a few hundred MB and thinning to Mondays would only lose detail."
	@echo "See .github/feature-ideas.md #6 and docs/developer-setup.md."

run: .env db   ## start the web app with auto-reload (http://localhost:8000, PORT=N to change)
	$(UV) uvicorn app.main:app --reload --port $(PORT)

test: .env db   ## run the tests; tool checks drawn in data/reports/tool-tests.html
	@$(UV) pytest; status=$$?; echo "tool report: data/reports/tool-tests.html"; exit $$status

tests: test   # alias; .PHONY so the tests/ directory doesn't make it look up to date

REPEATS ?= 3
verify: .env db   ## run the agent on evals/cases.jsonl (REPEATS=3), open the HTML report
	$(UV) python -m evals.run --repeats $(REPEATS)
	@command -v explorer.exe >/dev/null && explorer.exe "$$(wslpath -w "$$(cat evals/results/latest.txt)")" || true

.env:
	@echo "No .env: run 'cp .env.example .env' and set the passwords"; exit 1
