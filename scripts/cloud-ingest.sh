#!/usr/bin/env bash
# Build or refresh the database in the GKE cluster now: run the ingest CronJob once,
# follow its logs, and say whether it worked (docs/gke-deploy.md, step 5).
#
#   make cloud-ingest            or   ./scripts/cloud-ingest.sh
#
# Runs whatever image the Helm release uses: after changing ingest code, build and
# upgrade first (steps 3 and 4). Needs kubectl pointed at the kev-scout GKE cluster.
set -euo pipefail

# kubectl acts on whatever cluster is current (minikube too). Refuse anything but GKE kev-scout.
context=$(kubectl config current-context 2>/dev/null || true)
case "$context" in
  gke_*_kev-scout) ;;
  *)
    echo "kubectl points at '${context:-nothing}', not the GKE kev-scout cluster. Switch with:" >&2
    echo "  gcloud container clusters get-credentials kev-scout --region=\$REGION" >&2
    exit 1
    ;;
esac

# A new name each run, so there is no old job to delete first.
job="ingest-manual-$(date -u +%Y%m%d-%H%M%S)"
kubectl create job --from=cronjob/ingest "$job"

# The pod first runs its init containers (wait for Postgres, download the data);
# `kubectl logs` fails until the ingest container has started, so retry.
echo "waiting for $job to start (Autopilot may add a node first, a few minutes)..."
for attempt in $(seq 1 120); do           # 120 x 5 s = 10 minutes
  if kubectl logs -f "job/$job" -c ingest 2>/dev/null; then
    break
  fi
  if (( attempt % 6 == 0 )); then          # every 30 s, show where the pod is
    kubectl get pods -l "job-name=$job" --no-headers 2>/dev/null || true
  fi
  sleep 5
done

# The logs end when the container exits; the job's status says whether it succeeded.
if kubectl wait --for=condition=complete "job/$job" --timeout=60s >/dev/null 2>&1; then
  kubectl delete job "$job" >/dev/null
  echo "ingest finished: $job succeeded (and was deleted)"
else
  echo "$job has not completed. It may be retrying (backoffLimit 6), or it failed. Look with:" >&2
  echo "  kubectl get pods -l job-name=$job" >&2
  echo "  kubectl logs job/$job --all-containers" >&2
  echo "  kubectl delete job $job     # when done" >&2
  exit 1
fi
