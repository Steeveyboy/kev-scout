#!/usr/bin/env bash
# Download the current KEV, EPSS, and ATT&CK snapshots into data/raw/.
set -euo pipefail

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
