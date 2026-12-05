# Data sources

kev-scout uses three public sources. `scripts/fetch-data.sh` downloads them into `data/raw/` (the only step that needs internet); `scripts/ingest.py` loads them offline. Sizes and counts were measured on the 2026-12-04 snapshots.

None of the downloaded files are committed, including the EPSS history archive in `data/raw/epss/history/`: `.gitignore` excludes everything under `data/raw/`. Each copy of the repo fetches its own, and the air-gapped bundle has to carry them.

| Source | Download | Local file | Updates | Size | Loaded into | Terms |
| --- | --- | --- | --- | --- | --- | --- |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | [JSON feed](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json) | `kev/known_exploited_vulnerabilities.json` | No fixed schedule: entries are added when CISA confirms exploitation, often several times a week | ~1.9 MB, 1,814 entries | `kev` | [Catalog page](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) |
| [FIRST EPSS](https://www.first.org/epss/) | [Current scores](https://epss.empiricalsecurity.com/epss_scores-current.csv.gz) | `epss/epss_scores-current.csv.gz` | Daily, around 12:00 UTC | ~2.9 MB gzip, ~419k rows (+~600 a day) | `epss`, `epss_history` | [Free to use, attribution requested](https://www.first.org/epss/faq) |
| FIRST EPSS archive (optional) | `https://epss.empiricalsecurity.com/epss_scores-YYYY-MM-DD.csv.gz` | `epss/history/epss_scores-YYYY-MM-DD.csv.gz` | One file per day, back to 2021-04-14. Fetched every day or weekly (Mondays) | ~2.8 MB gzip a day | `epss_history` (backfill) | As above |
| [MITRE ATT&CK](https://attack.mitre.org/) Enterprise | [STIX 2.1 bundle](https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json) | `mitre/enterprise-attack.json` | Versioned releases, a few times a year (snapshot is v20.1) | ~55 MB, 26,699 objects | `attack_techniques` | [Terms of use](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/) |

## Format quirks

**CISA KEV**
- `dueDate` is the deadline for US federal agencies, about three weeks after `dateAdded`. Nearly every entry (1,803 of 1,805 when checked) is past it, so "overdue" mostly means "older than a few weeks".
- `knownRansomwareCampaignUse` is the string `"Known"` or `"Unknown"`, not a boolean.
- `cwes` can be empty (175 entries).
- `catalogVersion` and `dateReleased` (UTC) at the top say which snapshot you have.

**FIRST EPSS**
- The first line is metadata, not CSV: `#model_version:v2026.06.15,score_date:2026-12-04T12:00:22Z`.
- Files from before 2022 have no metadata line and no `percentile` column. The backfill skips them.
- Scores are comparable only within one `model_version`. When a new model ships, thousands of scores move on the same day without any change in real-world exploitation.
- Dates are UTC. Before ~12:00 UTC, "current" is still yesterday's scores, and in the evening in North America the UTC date is already tomorrow.
- The FIRST EPSS API (`https://api.first.org/data/v1/epss?cve=...`) also serves history (`&date=` for one day, `&scope=time-series` for the last 30). It is not used because it needs the network when a question is asked.

**MITRE ATT&CK**
- A STIX 2.1 bundle: techniques are `attack-pattern` objects among many other types. Only those are loaded.
- The technique ID (`T1003`, `T1003.001`) is not a field of its own; it is in `external_references` where `source_name` is `mitre-attack`.
- Revoked and deprecated techniques are still in the file (161 of 867 when checked) and are skipped.
- `master` follows the latest release, so a new download can change technique text. Pin a versioned file from the same folder (`enterprise-attack-<version>.json`) for a reproducible bundle.
