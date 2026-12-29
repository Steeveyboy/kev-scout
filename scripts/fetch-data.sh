#!/usr/bin/env bash
# Download the current KEV, EPSS, ATT&CK and NVD CVE snapshots into data/raw/.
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
#
# NVD CVE feeds (CVEs and their CPEs) go into data/raw/nvd/, each with NVD's .meta
# file beside it. Load them with `ingest.py --nvd`.
#
#   ./scripts/fetch-data.sh              # modified + recent (~7 MB); the yearly files only if missing (~261 MB)
#   NVD_FULL=1 ./scripts/fetch-data.sh   # also refresh every yearly file that changed
#   NVD=0 ./scripts/fetch-data.sh        # no NVD at all
#
# The modified feed holds only the last 8 days of changes, so an air-gapped copy that
# is updated less often than that needs NVD_FULL=1 (ingest.py --nvd warns when it is).
# Every file is checked against the sha256 in its .meta before it is kept.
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

# One NVD feed ($1: a year, modified or recent): its .meta, then the file if the .meta
# changed. The .meta's sha256 is of the uncompressed JSON. NVD rewrites modified every
# two hours, so a mismatch is retried once with a fresh .meta before giving up.
nvd_fetch() {
    local url="https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-$1"
    local out="data/raw/nvd/nvdcve-2.0-$1"
    local want got
    for attempt in 1 2; do
        curl -fsSL -A "kev-scout-fetch" -o "$out.meta.part" "$url.meta"
        if [ -s "$out.json.gz" ] && [ -s "$out.meta" ] && cmp -s "$out.meta" "$out.meta.part"; then
            rm -f "$out.meta.part"
            echo "  $1: unchanged"
            return 0
        fi
        want=$(sed -n 's/^sha256://p' "$out.meta.part" | tr -d '\r' | tr 'A-F' 'a-f')
        curl -fsSL -A "kev-scout-fetch" -o "$out.json.gz.part" "$url.json.gz"
        got=$(gunzip -c "$out.json.gz.part" | sha256sum | cut -d' ' -f1) || got=""
        if [ -n "$want" ] && [ "$got" = "$want" ]; then
            mv "$out.json.gz.part" "$out.json.gz"
            mv "$out.meta.part" "$out.meta"
            echo "  $1: downloaded, sha256 OK"
            return 0
        fi
        echo "  $1: sha256 does not match its .meta (attempt $attempt)"
    done
    rm -f "$out.json.gz.part" "$out.meta.part"
    echo "  $1: not saved, sha256 still does not match" >&2
    return 1
}

if [ "${NVD:-1}" != 0 ]; then
    mkdir -p data/raw/nvd
    echo "fetching NVD CVE feeds"
    for year in $(seq 2002 "$(date -u +%Y)"); do
        if [ "${NVD_FULL:-0}" = 1 ] || [ ! -s "data/raw/nvd/nvdcve-2.0-$year.json.gz" ]; then
            nvd_fetch "$year"
        fi
    done
    nvd_fetch modified
    nvd_fetch recent
    du -sh data/raw/nvd
fi
