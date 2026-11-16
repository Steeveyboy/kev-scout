# Deploy to GKE Autopilot (chat via an external API)

The same Helm chart as minikube (see [developer-setup.md](developer-setup.md#c-minikube--helm)), with `values-gke.yaml` on top:

| Piece | Where it runs |
| --- | --- |
| App + ingest CronJob | GKE Autopilot, image from Artifact Registry |
| Postgres + pgvector | StatefulSet in the cluster, 1 Gi persistent disk |
| Embeddings (`nomic-embed-text`) | Ollama in the cluster, CPU only (the stored vectors come from this model) |
| Chat completions | External OpenAI-compatible API (CARouter), set by `llm.endpoint` |

Autopilot creates nodes from the pods' resource requests, so there is no node pool to size.

To move chat back to the in-cluster Ollama later, empty `llm.endpoint`, set `chatModel: qwen3.5:4b`, and raise `resources.ollama` (see `values.yaml`). No code changes are needed.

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
export LLM_API_KEY=<your CARouter key>
export LLM_API_ENDPOINT=<CARouter base URL, without /chat/completions>
export CHAT_MODEL=<a CARouter model id that supports tool calls>
```

## 1. Check the chat API before deploying

A tool-calling request, so a model without tool support fails here and not in the cluster:

```bash
curl -s "$LLM_API_ENDPOINT/chat/completions" \
  -H "Authorization: Bearer $LLM_API_KEY" -H 'Content-Type: application/json' \
  -d '{"model":"'"$CHAT_MODEL"'","messages":[{"role":"user","content":"EPSS for CVE-2021-44228?"}],
       "tools":[{"type":"function","function":{"name":"epss_score","parameters":{"type":"object","properties":{"cve_id":{"type":"string"}}}}}]}' \
  | python3 -m json.tool
# Expect choices[0].message.tool_calls with epss_score
```

Optional: run the app locally against it first (way A in developer-setup.md) by setting `LLM_API_ENDPOINT`, `LLM_API_KEY`, and `CHAT_MODEL` in `.env`.

Then put the endpoint and model (not the key) into `charts/kev-scout/values-gke.yaml`, along with your project ID in `image.repository`.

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

kubectl get pods -w     # first pods take a few minutes: Autopilot is adding nodes
```

Every upgrade must pass the same `postgresPassword` and `llmApiKey`, because Helm re-renders the Secrets from values each time.

## 5. Load the data

```bash
kubectl get job ollama-pull                       # wait for 1/1 (embedding model only, ~300 MB)
kubectl create job --from=cronjob/ingest ingest-now
kubectl logs -f job/ingest-now -c ingest
kubectl delete job ingest-now                     # before running it again
```

After that the CronJob refreshes the data daily at 03:00 UTC.

## 6. Use it

```bash
kubectl port-forward svc/kev-scout 8000:8000      # UI at http://localhost:8000
curl localhost:8000/readyz                        # database + embedding model
curl -s localhost:8000/ask -H 'Content-Type: application/json' \
  -d '{"question":"What is the EPSS score for CVE-2021-44228?"}' | python3 -m json.tool
```

`/readyz` does not call the chat API (it would spend money on every probe). A bad key, endpoint, or model shows up as a 502 from `/ask`, with the API's error message.

**Public URL:** `--set service.type=LoadBalancer` gives an external IP (`kubectl get svc kev-scout`). `/ask` has no authentication, so anyone who finds the IP spends your CARouter credit. Keep it on port-forward until auth is in front of it (e.g. IAP).

## 7. Cost and tear down

Autopilot bills the pods' resource requests (about 1.5 vCPU and 2.5 GiB here, after Autopilot's per-pod minimums), plus disks. The cluster management fee is covered by GKE's free tier for one cluster. Check current prices in the Google Cloud pricing calculator.

```bash
helm uninstall kev-scout
kubectl delete pvc --all                          # deletes the disks; otherwise they outlive the cluster
gcloud container clusters delete kev-scout --region=$REGION
gcloud artifacts repositories delete kev-scout --location=$REGION   # optional: the images
```

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| `gke-gcloud-auth-plugin not found` | kubectl auth plugin missing | Step 0 |
| `gcloud builds submit` permission denied pushing | Build service account cannot write to Artifact Registry | Grant it `roles/artifactregistry.writer` on the repo |
| App `ImagePullBackOff` | Wrong `image.repository`/`TAG`, or the node service account cannot read the registry | `kubectl describe pod`; grant `roles/artifactregistry.reader` to the node service account |
| Pods `Pending` for minutes on first install | Autopilot is creating nodes | Normal; `kubectl get events -w` shows `TriggeredScaleUp` |
| `/ask` 502 `chat API error 401` | Bad or missing key | Re-run step 4 with the right `llmApiKey` |
| `/ask` 502 `chat API error 400/404` | Wrong model id or endpoint path | Re-check step 1 with the same values |
| `/ask` answers without calling tools | Model does not support tool calls well | Try another `chatModel` |
| Database login fails after a reinstall | `PG_PASSWORD` differs from the one the disk was created with | Use the original, or delete PVC `data-postgres-0` (loses data) |
