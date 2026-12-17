#!/usr/bin/env bash
# The commands for the Cloud Run jobs. Both jobs use the app image and differ only in the argument:
#
#   bash scripts/cloud-run.sh daily      # every night: refresh, thin, movers, index, embed
#   bash scripts/cloud-run.sh backfill   # once, by hand: a year of EPSS (Mondays) + the last 30 days daily
#
# Needs DATABASE_URL. daily also needs the EMBED_* variables; backfill does not embed.
# Both are safe to re-run.
set -euo pipefail

mode="${1:-}"
if [[ "$mode" != "daily" && "$mode" != "backfill" ]]; then
    echo "usage: $0 daily|backfill" >&2
    exit 2
fi

cd "$(dirname "$0")/.."

# Strips \r in memory, so it works if the image was built from a CRLF checkout.
fetch() { bash -c "$(tr -d '\r' < scripts/fetch-data.sh)" scripts/fetch-data.sh; }
step() { echo; echo "=== $*"; }

if [[ "$mode" == "daily" ]]; then
    step "download KEV, EPSS, ATT&CK"
    fetch
    step "ingest"
    python scripts/ingest.py
else
    step "download KEV, EPSS, ATT&CK and 52 Mondays of EPSS"
    EPSS_HISTORY_WEEKS=52 fetch
    step "ingest"
    python scripts/ingest.py
    step "load the Mondays"
    python scripts/ingest.py --epss-backfill --delete-loaded

    step "download the last 30 days of EPSS"
    EPSS_HISTORY_DAYS=30 fetch
    step "load the last 30 days"
    python scripts/ingest.py --epss-backfill --delete-loaded
fi

step "delete non-Mondays older than 30 days"
python scripts/ingest.py --epss-thin --keep-daily 30

step "EPSS movers"
python scripts/ingest.py --epss-movers

step "risk index"
python scripts/ingest.py --index

# Last, so an embeddings API outage doesn't hold up the data above.
if [[ "$mode" == "daily" ]]; then
    step "embed new or changed text"
    python scripts/embed.py
fi

step "$mode finished"
