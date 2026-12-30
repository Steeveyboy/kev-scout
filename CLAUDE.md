# kev-scout

A self-hosted agent that answers "what do I patch first?" from CISA KEV, FIRST EPSS and MITRE ATT&CK. It is a learning project: the deployment and the evals are the point, the app is deliberately thin. Overview and architecture: [README.md](README.md).

## Working with me

I do the hands-on work myself, to learn it. Act as a guide.

- I run deploys, tests and evals. Explain what a step does, give the exact command and what to watch for, then wait for me.
- Don't run: `pytest`, `make test`, `make verify`, `python -m evals.run`, `helm install|upgrade|uninstall|rollback`, `gcloud` create/deploy commands, or anything else that changes a cluster or cloud resources.
- Fine to run, for diagnosis: read-only checks such as `kubectl get|logs|describe`, `helm lint`, `helm template`, and `--dry-run`.
- Write code when I ask for that piece. For deploy work (chart, values files, deploy docs, Makefile targets), explain the approach and point at the files; I write it unless I ask you to. Offer to review afterwards.

## Map

| Path | What it is |
| --- | --- |
| `app/agent.py` | The agent loop: model ↔ tools until a plain-text answer |
| `app/tools.py` | The four tools: `prioritize`, `filter_kev`, `epss_score`, `search_docs` |
| `app/index_tools.py` | The index analyst's tools: `index_attribution`, `index_events`, `kev_added`, `get_cve` (not in `/ask`) |
| `app/analyst.py` | "Why did the index move?" analyst (#22): own prompt and tools on the same agent loop |
| `app/check.py` | Grounding check: CVE IDs and numbers in a text vs the facts; `cves_in`, `probabilities_in` |
| `app/risk_index.py` | Cyber risk index (#20): sector map, read side, attribution, templated report |
| `scripts/index_report.py` | Picks big-move and event days, runs the analyst, stores `index_reports` (calls the LLM) |
| `app/main.py` | FastAPI routes: `/ask`, `/ask/stream`, pages, `/api/*`, `/healthz`, `/readyz` |
| `app/dashboard.py` | Plain SQL behind the dashboard, `/cve/<id>` and `/epss` pages |
| `app/static/` | The HTML pages |
| `scripts/fetch-data.sh` | Downloads snapshots into `data/raw/`; the only step that uses the internet |
| `scripts/ingest.py` | Loads snapshots into Postgres; holds the schema |
| `scripts/embed.py` | Embeds KEV and ATT&CK text into `documents` |
| `tests/oracle.py` | Independent plain-Python answer the tools are tested against |
| `evals/` | Agent evals: `cases.jsonl` (questions), `graders.py`, `run.py`, `report.py`; analyst evals: `analyst_cases.jsonl`, `analyst_graders.py`, `run_analyst.py`; prompt-injection evals: `injection_cases.jsonl`, `injection.py`, `run_injection.py` |
| `charts/kev-scout/` | Helm chart; `values-dev.yaml` (minikube), `values-gke.yaml` (GKE) |
| `compose.yaml` | Whole stack under Docker Compose |
| `analysis/` | EPSS research notebooks; separate uv group (`uv run --group analysis`) |

Docs: [docs/developer-setup.md](docs/developer-setup.md) has every command (local, Compose, minikube). [docs/gke-deploy.md](docs/gke-deploy.md) covers GKE. [datasources.md](datasources.md) describes the data. Plans and backlog live in `.github/`: `ingestion-plan.md`, `feature-ideas.md`, `risk-index-plan.md`.

## Commands and test prerequisites

`make help` lists the targets. Run everything from the repo root.

The tests are integration tests, not unit tests. They need a `.env`, the `pgv` Postgres container on port 5433 with data loaded (`make ingest`), and a reachable model endpoint for `search_docs` and the agent. Without `DATABASE_URL` they skip. A connection error means the environment is not set up, not that the code is broken.

## Rules

- **Ingest and embed:** `ingest.py` never touches the network; `embed.py` talks only to `EMBED_API_ENDPOINT`. Schema changes must be safe to re-run (`IF NOT EXISTS`), because there is no migration tool. Full rules: [.github/ingestion-plan.md](.github/ingestion-plan.md#rules-for-changing-ingest-and-embed).
- **Oracle:** `tests/oracle.py` is the independent answer for `filter_kev` and `prioritize` (and the risk index and the analyst's `index_events` and `kev_added`). Never edit it to make a tool test pass. If a tool's behaviour changes on purpose, say so, change both, and check `evals/cases.jsonl`, whose expected answers come from the tools.

## Coding rules

- Don't reach for abstractions right away. Concrete, statically coded logic is fine early on (within reason).
- Only introduce an abstraction once the same thing has been written more than 3 times.

## Git rules

- Never commit without explicit approval for that commit.
- When uncommitted changes build up, suggest a commit (or a split into several), with the files and message, and wait for a yes.
