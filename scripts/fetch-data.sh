#!/usr/bin/env bash
# Download the current KEV, EPSS, and ATT&CK snapshots into data/raw/.
#
# Optional EPSS history (off by default): also download past daily EPSS files
# into data/raw/epss/history/ (~2.8 MB each). Pick one:
#
#   EPSS_HISTORY_DAYS=90 ./scripts/fetch-data.sh    # every day, the 90 days before today
#   EPSS_HISTORY_WEEKS=13 ./scripts/fetch-data.sh   # one day a week: the 13 most recent Mondays
#
# Weekly keeps ~1/7 of the rows: about 98% of scores are unchanged from one day
# to the next. It always samples Mondays, so runs on different days pick the
# same dates and never mix spacings. Dates are UTC. Files already downloaded
# are skipped. Load them with `ingest.py --epss-backfill`.
set -euo pipefail

EPSS_HISTORY_DAYS="${EPSS_HISTORY_DAYS:-0}"
EPSS_HISTORY_WEEKS="${EPSS_HISTORY_WEEKS:-0}"
if [ "$EPSS_HISTORY_DAYS" -gt 0 ] && [ "$EPSS_HISTORY_WEEKS" -gt 0 ]; then
    echo "set EPSS_HISTORY_DAYS or EPSS_HISTORY_WEEKS, not both" >&2
    exit 1
fi

# The history dates to fetch, newest first. Worked out before any download,
# so a bad setting fails fast.
history_dates=()
if [ "$EPSS_HISTORY_DAYS" -gt 0 ]; then
    for i in $(seq 1 "$EPSS_HISTORY_DAYS"); do
        history_dates+=("$(date -u -d "-$i day" +%F)")
    done
    history_label="the $EPSS_HISTORY_DAYS days before today"
elif [ "$EPSS_HISTORY_WEEKS" -gt 0 ]; then
    # Latest Monday before today: step back from yesterday by its weekday (%u: Mon=1 .. Sun=7).
    yesterday=$(date -u -d "-1 day" +%F)
    monday=$(date -u -d "$yesterday -$(( $(date -u -d "$yesterday" +%u) - 1 )) day" +%F)
    for w in $(seq 0 $(( EPSS_HISTORY_WEEKS - 1 ))); do
        history_dates+=("$(date -u -d "$monday -$(( 7 * w )) day" +%F)")
    done
    history_label="$EPSS_HISTORY_WEEKS Mondays, ${history_dates[-1]} to ${history_dates[0]}"
fi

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

if [ "${#history_dates[@]}" -gt 0 ]; then
    mkdir -p data/raw/epss/history
    echo "fetching EPSS history: $history_label"
    got=0; had=0; missing=0
    for day in "${history_dates[@]}"; do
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
