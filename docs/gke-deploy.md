# Deploy to GKE Autopilot (models via an external API)

The same Helm chart as minikube (see [developer-setup.md](developer-setup.md#c-minikube--helm)), with `values-gke.yaml` on top:

| Piece | Where it runs |
| --- | --- |
| App + daily ingest CronJob | GKE Autopilot, image from Artifact Registry |
| Postgres + pgvector | StatefulSet in the cluster, 1 Gi persistent disk. Built by the ingest job, reachable from your laptop over `kubectl port-forward` |
| Chat completions | External OpenAI-compatible API (e.g. CARouter), `llm.endpoint` |
| Embeddings | External OpenAI-compatible API, `embed.endpoint` (empty = same as chat) |

No Ollama runs in the cluster (`ollama.enabled: false`). To bring it back later (e.g. for an enclave), set `ollama.enabled: true` and empty the endpoints. No code changes are needed, but switching the embedding model means re-embedding (step 6).

Autopilot creates nodes from the pods' resource requests, so there is no node pool to size.

## 0. Prerequisites (once)

```bash
gcloud version                                    # Google Cloud CLI
gcloud components install gke-gcloud-auth-plugin  # or: sudo apt install google-cloud-cli-gke-gcloud-auth-plugin
gcloud auth login
```

Shell variables used below. Keep secrets outside the repo, e.g. in `~/.config/kev-scout/gke.env`, and `source` it in each new shell:

```bash
export PROJECT_ID=<your-project-id>
export REGION=us-central1
export PG_PASSWORD=<openssl rand -hex 16, generated ONCE and kept>   # fixed once the database disk exists
export LLM_API_ENDPOINT=<base URL, without /chat/completions>        # e.g. https://<host>/v1
export LLM_API_KEY=<your API key>
export CHAT_MODEL=qwen3.6-35b-a3b                                    # CARouter, supports tool calls
export EMBED_MODEL=embeddinggemma-2                                  # CARouter, 768 dims
```

## 1. Check the model API before deploying

Chat, with a tool, so a model without tool support fails here and not in the cluster:

```bash
curl -s "$LLM_API_ENDPOINT/chat/completions" \
  -H "Authorization: Bearer $LLM_API_KEY" -H 'Content-Type: application/json' \
  -d '{"model":"'"$CHAT_MODEL"'","messages":[{"role":"user","content":"EPSS for CVE-2021-44228?"}],
       "tools":[{"type":"function","function":{"name":"epss_score","parameters":{"type":"object","properties":{"cve_id":{"type":"string"}}}}}]}' \
  | python3 -m json.tool
# Expect choices[0].message.tool_calls with epss_score
```

Embeddings. This prints the vector length, which goes into `embed.dim`:

```bash
curl -s "$LLM_API_ENDPOINT/embeddings" \
  -H "Authorization: Bearer $LLM_API_KEY" -H 'Content-Type: application/json' \
  -d '{"model":"'"$EMBED_MODEL"'","input":["hello"]}' \
  | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["data"][0]["embedding"]))'
# e.g. 768 or 1536. Must be <= 2000 (pgvector index limit).
```

If the chat provider has no `/embeddings`, use another OpenAI-compatible provider for embeddings: set `embed.endpoint` in the values file and pass its key as `embedApiKey` in step 4.

Then fill in `charts/kev-scout/values-gke.yaml`: your project ID in `image.repository`, `llm.endpoint`, `chatModel`, `embed.model`, and `embed.dim`. Keys never go in this file.

Optional: run the app locally against the same API first by putting the same values in `.env` (`make ingest`, `make run`).

## 2. Project, registry, cluster (once)

```bash
gcloud config set project $PROJECT_ID
gcloud services enable container.googleapis.com artifactregistry.googleapis.com cloudbuild.googleapis.com

gcloud artifacts repositories create kev-scout --repository-format=docker --location=$REGION

gcloud container clusters create-auto kev-scout --region=$REGION     # ~5-10 min
gcloud container clusters get-credentials kev-scout --region=$REGION
kubectl config current-context        # must show gke_..._kev-scout before any helm command
```

## 3. Build and push the image

Cloud Build builds in Google Cloud (amd64, like the nodes) and pushes to Artifact Registry. No local Docker is needed. Commit first, so the tag matches the code:

```bash
export TAG=$(git rev-parse --short HEAD)
gcloud builds submit --tag $REGION-docker.pkg.dev/$PROJECT_ID/kev-scout/kev-scout-app:$TAG .
```

## 4. Install / upgrade

```bash
helm lint charts/kev-scout -f charts/kev-scout/values-gke.yaml --set postgresPassword=x

helm upgrade --install kev-scout charts/kev-scout -f charts/kev-scout/values-gke.yaml \
  --set image.tag=$TAG \
  --set postgresPassword="$PG_PASSWORD" \
  --set llmApiKey="$LLM_API_KEY"
  # add --set embedApiKey=... if embeddings use a different provider

kubectl get pods -w     # first pods take a few minutes: Autopilot is adding nodes
```

Expect `postgres-0` and `kev-scout-...` only (no `ollama` pods). Every upgrade must pass the same `postgresPassword` and keys, because Helm re-renders the Secrets from values each time.

## 5. Build the database in the cloud

The ingest CronJob downloads KEV, EPSS, and ATT&CK, loads them into Postgres, and embeds the text through the embeddings API. Run it once now:

```bash
kubectl create job --from=cronjob/ingest ingest-now
kubectl logs -f job/ingest-now -c ingest          # ~10 min the first time (2,464 texts via the API); ends with the inserted/updated/unchanged table
kubectl delete job ingest-now                     # before running it again
```

After that the CronJob refreshes the data daily at 03:00 UTC, and only re-embeds rows whose text changed.

## 6. Use the database from your laptop

The database has no public IP. `kubectl port-forward` tunnels it to your laptop through the Kubernetes API, authenticated by your `gcloud` login:

```bash
make cloud-db        # = kubectl port-forward pod/postgres-0 5435:5432, leave it running
```

Port 5435 avoids the local `pgv` container (5433) and compose (5434). In another terminal:

```bash
# psql, or any GUI client (DBeaver, pgAdmin) at localhost:5435, user postgres, password $PG_PASSWORD
psql "postgresql://postgres:$PG_PASSWORD@localhost:5435/postgres" -c 'SELECT count(*) FROM kev'

# No psql installed? Use the one inside the pod (no tunnel needed):
kubectl exec -it postgres-0 -- psql -U postgres
```

You can also run the scripts and agent from your laptop against the cloud database by overriding `DATABASE_URL`:

```bash
export CLOUD_DB="postgresql://postgres:$PG_PASSWORD@localhost:5435/postgres"
DATABASE_URL=$CLOUD_DB uv run --env-file .env scripts/ingest.py    # load from local data/raw/
DATABASE_URL=$CLOUD_DB uv run --env-file .env scripts/embed.py     # same EMBED_* settings as the cluster!
DATABASE_URL=$CLOUD_DB uv run --env-file .env python -m app.agent "Which Ivanti CVEs were added to KEV in 2026?"
```

(A variable on the command line wins over `--env-file`.) Embed only with the model the cluster uses, otherwise the stored vectors and the app's query vectors come from different models and search returns nonsense.

**Changing the embedding model:** update `embed.model`/`embed.dim`, `helm upgrade` (step 4), then rebuild the vectors once:

```bash
DATABASE_URL=$CLOUD_DB EMBED_MODEL=<new> EMBED_DIM=<n> uv run --env-file .env scripts/embed.py --rebuild
```

## 7. Use the app

```bash
kubectl port-forward svc/kev-scout 8080:8080      # UI at http://localhost:8080
curl -s localhost:8080/ask -H 'Content-Type: application/json' \
  -d '{"question":"What is the EPSS score for CVE-2021-44228?"}' | python3 -m json.tool
```

`/readyz` checks only the database. It does not call the model APIs (that would spend money on every probe). A bad key, endpoint, or model shows up as a 502 from `/ask`, with the URL and the API's error message.

**Public URL (to show it off):** `--set service.type=LoadBalancer` on the step 4 command gives an external IP after a minute or two (`kubectl get svc kev-scout`). `/ask` has no authentication, so anyone who finds the IP spends your API credit. Switch back to `ClusterIP` after the demo, or put auth in front of it (e.g. IAP).

## 8. Cost and tear down

Autopilot bills the pods' resource requests (well under 1 vCPU and 1 GiB here, after Autopilot's per-pod minimums), plus the disk. The cluster management fee is covered by GKE's free tier for one cluster. The model API is billed by the provider. Check current prices in the Google Cloud pricing calculator.

```bash
helm uninstall kev-scout
kubectl delete pvc --all                          # deletes the database disk; otherwise it outlives the cluster
gcloud container clusters delete kev-scout --region=$REGION
gcloud artifacts repositories delete kev-scout --location=$REGION   # optional: the images
```

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| `gke-gcloud-auth-plugin not found` | kubectl auth plugin missing | Step 0 |
| helm: `llm.endpoint is required when ollama.enabled is false` | Endpoint not filled in | Edit `values-gke.yaml` (step 1) |
| `gcloud builds submit` permission denied pushing | Build service account cannot write to Artifact Registry | Grant it `roles/artifactregistry.writer` on the repo |
| App `ImagePullBackOff` | Wrong `image.repository`/`TAG`, or the node service account cannot read the registry | `kubectl describe pod`; grant `roles/artifactregistry.reader` to the node service account |
| Pods `Pending` for minutes on first install | Autopilot is creating nodes | Normal; `kubectl get events -w` shows `TriggeredScaleUp` |
| Ingest: `embedding API error 404` | Provider has no `/embeddings`, or wrong model id | Step 1 embeddings check; use another provider via `embed.endpoint` |
| Ingest: `returns N-dimension vectors, but EMBED_DIM is M` | `embed.dim` does not match the model | Set `embed.dim: N`, upgrade, run `embed.py --rebuild` (step 6) |
| `/ask` 502 `model API error 401 from .../chat/completions` | Bad or missing key | Re-run step 4 with the right `llmApiKey` |
| `/ask` 502 `... 400/404` | Wrong model id or endpoint path | Re-check step 1 with the same values |
| `/ask` answers without calling tools | Model does not support tool calls well | Try another `chatModel` |
| `make cloud-db`: `address already in use` | Something else on 5435 | `kubectl port-forward pod/postgres-0 <free-port>:5432` |
| Database login fails after a reinstall | `PG_PASSWORD` differs from the one the disk was created with | Use the original, or delete PVC `data-postgres-0` (loses data) |
