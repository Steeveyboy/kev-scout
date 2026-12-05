#!/usr/bin/env bash
# Download the current KEV, EPSS, and ATT&CK snapshots into data/raw/.
#
# Optional EPSS history (off by default): also download the daily EPSS files
# for the N days before today into data/raw/epss/history/ (~2.8 MB each).
# Days already downloaded are skipped. Load them with `ingest.py --epss-backfill`.
#
#   EPSS_HISTORY_DAYS=90 ./scripts/fetch-data.sh
set -euo pipefail

EPSS_HISTORY_DAYS="${EPSS_HISTORY_DAYS:-0}"

cd "$(dirname "$0")/.."

fetch() {
    echo "fetching $2"
    curl --fail --silent --show-error --location --output "$2" "$1"
}

fetch https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json \
    data/raw/kev/known_exploited_vulnerabilities.json
fetch https://epss.empiricalsecurity.com/epss_scores-current.csv.gz \
    data/raw/epss/epss_scores-current.csv.gz
fetch https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json \
    data/raw/mitre/enterprise-attack.json

ls -lh data/raw/*/*.json* data/raw/*/*.csv*

if [ "$EPSS_HISTORY_DAYS" -gt 0 ]; then
    mkdir -p data/raw/epss/history
    echo "fetching EPSS history: the $EPSS_HISTORY_DAYS days before today"
    got=0; had=0; missing=0
    for i in $(seq 1 "$EPSS_HISTORY_DAYS"); do
        day=$(date -u -d "-$i day" +%F)
        out="data/raw/epss/history/epss_scores-$day.csv.gz"
        if [ -s "$out" ]; then had=$((had + 1)); continue; fi
        # Download to a temp name so a failed or interrupted fetch never leaves a half file.
        if curl --fail --silent --show-error --location --output "$out.part" \
            "https://epss.empiricalsecurity.com/epss_scores-$day.csv.gz"; then
            mv "$out.part" "$out"; got=$((got + 1))
        else
            rm -f "$out.part"; missing=$((missing + 1))
            echo "  no file for $day, skipped"
        fi
    done
    echo "EPSS history: $got downloaded, $had already here, $missing not available"
    du -sh data/raw/epss/history
fi
