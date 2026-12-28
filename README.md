# kev-scout
 
A self-hosted AI agent that answers the question defenders ask every week: **what do I patch first?**
 
Ask in plain English. kev-scout combines three public sources and answers with the CVE and ATT&CK technique IDs it used, so every claim can be checked.
 
> **Status:** work in progress. See [Roadmap](#roadmap) for what exists today.
 
## Motivation
 
Two goals:
 
1. **Learn to ship an AI application the way it is deployed in restricted environments.** Everything runs inside one Kubernetes cluster (model, embeddings, database, app) with no outside API calls, so it can be installed air-gapped from a single bundle.
2. **Build an agent that can be measured.** KEV and EPSS are structured data, so many questions have one exactly computable right answer. That makes this a good testbed for evaluating answer correctness, tool use, grounding, and resistance to indirect prompt injection.
The app is deliberately thin. The deployment and the evaluation are the point.
 
## Architecture
 
```mermaid
flowchart LR
    U[User] -->|question| API[FastAPI app<br/>agent loop]
    API -->|chat + embeddings| OL[Ollama<br/>local LLM]
    API -->|SQL + vector search| PG[(Postgres<br/>+ pgvector)]
    ING[Ingest Job] -->|load + embed| PG
    ING -.->|embeddings| OL
    D[KEV / EPSS / ATT&CK<br/>snapshots] --> ING
```
 
| Component | Role |
| --- | --- |
| **FastAPI app** | `/ask` (and `/ask/stream`) runs a single LLM loop with four tools; `/` is the chat page, showing the tool calls and checks behind each answer ([docs/ask-experiments.md](docs/ask-experiments.md)); `/dashboard` lists KEV; `/cve/<id>` shows one CVE's KEV entry, EPSS, and EPSS over time; `/epss` shows EPSS trends across all CVEs; `/index` is the cyber risk index, a satirical "stock market" of EPSS scores; `/api/*` serves the JSON behind those pages; `/healthz` and `/readyz` for probes |
| **Ollama** | Serves a small chat model and `nomic-embed-text`, in-cluster. Any OpenAI-compatible API can replace it (the GKE deploy does) |
| **Postgres + pgvector** | Holds KEV and EPSS as tables and ATT&CK/KEV text as embeddings |
| **Ingest Job** | Idempotent load and embed of the data snapshots: a daily CronJob in the Helm chart, a one-off service in Docker Compose |
 
Agent tools:
 
- `prioritize`: ranks KEV entries by what to patch first (ransomware use, then EPSS, then earliest due date) and returns the facts behind each rank
- `filter_kev`: structured filter by vendor, product, date added, ransomware use, CISA due date, and CWE
- `epss_score`: exploit-probability lookup by CVE ID
- `search_docs`: semantic search over KEV descriptions and ATT&CK techniques

## Testing and evaluation

Two layers, each checked against something independent:

| Layer | Command | What it checks | Report |
| --- | --- | --- | --- |
| **Tools** (deterministic) | `make test` | `filter_kev` and `prioritize` give exactly the count and CVE order that plain Python computes over every row (`tests/oracle.py`) | `data/reports/tool-tests.html` |
| **Agent** (non-deterministic) | `make verify` | Each question in `evals/cases.jsonl`, run several times: right tool, correct answer, top pick and order, hallucination traps, grounding, response time | `evals/results/<time>-<model>.html` |

Because the tools are proven against the oracle, the evals can use the tools as the expected answer: they grade the agent, not the SQL.

## Data sources
 
| Source | What it provides |
| --- | --- |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Vulnerabilities confirmed exploited in the wild |
| [FIRST EPSS](https://www.first.org/epss/) | Daily probability a CVE is exploited in the next 30 days |
| [MITRE ATT&CK](https://attack.mitre.org/) | Adversary tactics and techniques (Enterprise, STIX 2.1) |
 
Snapshots are not committed. `scripts/fetch-data.sh` downloads them into `data/raw/`.
 
## Running it

See [docs/developer-setup.md](docs/developer-setup.md) for every command: local Python, Docker Compose, and minikube with Helm.

To deploy to Google Cloud (GKE Autopilot, chat through an external OpenAI-compatible API), see [docs/gke-deploy.md](docs/gke-deploy.md).
 
## Roadmap
 
- [x] App and ingest running under `docker compose`
- [x] Helm chart, installable on minikube
- [ ] CI/CD on GitHub Actions with keyless auth to GCP
- [ ] Air-gapped profile: install bundle, images by digest, default-deny NetworkPolicy
- [x] Same chart on GKE Autopilot (chat and embeddings through an external OpenAI-compatible API, not in-cluster Ollama)
- [ ] Evaluation suite, including indirect prompt-injection tests (in progress: tool choice, ranking, grounding and hallucination traps done; prompt-injection suite built, first run pending)

## Limitations
 
A learning project, not a production tool. It uses small local models and point-in-time data snapshots. Do not base patching decisions on its output.
 
## License and attribution
 
Code is MIT licensed. This project uses data from the CISA KEV catalog and FIRST EPSS, and MITRE ATT&CK®. ATT&CK is a registered trademark of The MITRE Corporation; see each source for its terms of use.