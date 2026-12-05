# Run kev-scout locally (way A in docs/developer-setup.md).
#   make setup     once: Python deps + data snapshots
#   make run       Postgres up, then the web app at http://localhost:8080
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

.PHONY: help setup db data ingest backfill run test tests verify cloud-db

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

EPSS_HISTORY_DAYS ?= 90
DELETE_LOADED ?= 0   # 1: delete each history file once its day is in the database
backfill: .env db   ## download + load EPSS history (EPSS_HISTORY_DAYS=90, DELETE_LOADED=0)
	EPSS_HISTORY_DAYS=$(EPSS_HISTORY_DAYS) ./scripts/fetch-data.sh
	$(UV) scripts/ingest.py --epss-backfill $(if $(filter 1,$(DELETE_LOADED)),--delete-loaded)

run: .env db   ## start the web app with auto-reload (http://localhost:8080)
	$(UV) uvicorn app.main:app --reload

test: .env db   ## run the tests; tool checks drawn in data/reports/tool-tests.html
	@$(UV) pytest; status=$$?; echo "tool report: data/reports/tool-tests.html"; exit $$status

tests: test   # alias; .PHONY so the tests/ directory doesn't make it look up to date

REPEATS ?= 3
verify: .env db   ## run the agent on evals/cases.jsonl (REPEATS=3), open the HTML report
	$(UV) python -m evals.run --repeats $(REPEATS)
	@command -v explorer.exe >/dev/null && explorer.exe "$$(wslpath -w "$$(cat evals/results/latest.txt)")" || true

.env:
	@echo "No .env: run 'cp .env.example .env' and set the passwords"; exit 1
