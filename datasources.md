# Data sources

kev-scout uses four public sources. `scripts/fetch-data.sh` downloads them into `data/raw/` (the only step that needs internet); `scripts/ingest.py` loads them offline. Sizes and counts were measured on the 2026-12-04 snapshots (NVD: 2026-12-29).

None of the downloaded files are committed, including the EPSS history archive in `data/raw/epss/history/` and the NVD feeds in `data/raw/nvd/`: `.gitignore` excludes everything under `data/raw/`. Each copy of the repo fetches its own, and the air-gapped bundle has to carry them.

| Source | Download | Local file | Updates | Size | Loaded into | Terms |
| --- | --- | --- | --- | --- | --- | --- |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | [JSON feed](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json) | `kev/known_exploited_vulnerabilities.json` | No fixed schedule: entries are added when CISA confirms exploitation, often several times a week | ~1.9 MB, 1,814 entries | `kev` | [Catalog page](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) |
| [FIRST EPSS](https://www.first.org/epss/) | [Current scores](https://epss.empiricalsecurity.com/epss_scores-current.csv.gz) | `epss/epss_scores-current.csv.gz` | Daily, around 12:00 UTC | ~2.9 MB gzip, ~419k rows (+~600 a day) | `epss`, `epss_history` | [Free to use, attribution requested](https://www.first.org/epss/faq) |
| FIRST EPSS archive (optional) | `https://epss.empiricalsecurity.com/epss_scores-YYYY-MM-DD.csv.gz` | `epss/history/epss_scores-YYYY-MM-DD.csv.gz` | One file per day, back to 2021-04-14. Fetched every day or weekly (Mondays) | ~2.8 MB gzip a day | `epss_history` (backfill) | As above |
| [NIST NVD](https://nvd.nist.gov/) CVE feeds | [JSON 2.0 feeds](https://nvd.nist.gov/vuln/data-feeds): `https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-<YYYY\|modified\|recent>.json.gz`, each with a `.meta` | `nvd/nvdcve-2.0-*.json.gz` and `nvd/nvdcve-2.0-*.meta` | Yearly files (2002 to now) are rewritten daily; `modified` and `recent` (last 8 days) every 2 hours. Fetched: yearly files once (or with `NVD_FULL=1`), `modified` and `recent` each run | ~256 MB gzip in all (3.1 GB of JSON), 455,719 CVEs; `modified` ~4.6 MB, `recent` ~2.2 MB | `cve`, `cve_cpe`, `nvd_files` (`ingest.py --nvd`) | [NVD terms of use](https://nvd.nist.gov/developers/terms-of-use); CVE records under the [CVE Program terms of use](https://www.cve.org/Legal/TermsOfUse) (see [Provenance](#nvd-provenance)) |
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

**NIST NVD**
- A feed is one JSON object with `vulnerabilities[]`; each item's `cve` is one record. The 2026 file alone is 705 MB of JSON (120k CVEs), so `ingest.py` reads it one record at a time rather than with `json.load`.
- Each feed has a `.meta` file (`lastModifiedDate`, `size`, `gzSize`, `sha256`). The `sha256` is of the **uncompressed** JSON, in upper case. `fetch-data.sh` checks it before keeping a download, and `ingest.py --nvd` checks it again before loading, so a damaged carried-in copy fails instead of loading part of a file.
- Yearly files are grouped by the year in the CVE ID, and any edit to an old CVE rewrites its year's file, so they change every day. Only `modified` is meant to be fetched daily. It holds just the last 8 days: an air-gapped copy refreshed less often than that has to carry the yearly files again (`NVD_FULL=1`); `--nvd` warns when the gap is too long.
- CVE IDs now have up to six digits (`CVE-2026-152070`).
- `vulnStatus` shows NVD's backlog: Received, Awaiting Analysis, Undergoing Analysis and Deferred records have no NVD CPEs or NVD CVSS yet (Deferred: probably never). On 2026-12-25, 73% of all CVEs had NVD configurations, but only 57% of 2025's and 1.3% of the last 8 days'. Every KEV CVE had them, apart from entries a few days old: NVD analyses KEV CVEs first.
- CPEs live in `configurations[].nodes[].cpeMatch[]`: `criteria` (a CPE 2.3 string), `vulnerable`, `matchCriteriaId`, and optional `versionStartIncluding`, `versionStartExcluding`, `versionEndIncluding`, `versionEndExcluding`. A `criteria` with version `*` plus a range is the usual form, and the same `criteria` can appear several times with different ranges.
- `vulnerable: false` rows are platforms the vulnerable product runs on, inside AND configurations (TP-Link firmware `o:` vulnerable, the router `h:` not). Counting by product must filter `vulnerable`.
- CPE 2.3 fields escape special characters with a backslash (`\:`, `\&`). They are stored as written, escapes kept, so they match NVD's strings.
- A record also carries the CVE record's `affected[]` blocks (`source` + `affectedData[]`: vendor, product, versions, sometimes `cpes`). Some CNAs, Red Hat for one, write those `cpes` as old CPE 2.2 URIs (`cpe:/o:redhat:enterprise_linux:6`): about 30% of them in the 2024, 2025 and `recent` feeds.
- Times have no zone (`2026-12-17T15:24:42.450`); they are UTC.
- The separate CPE dictionary (`nvdcpe-2.0.tar.gz`, 86 MB, 1.9M names with titles) and CPE match feed (`nvdcpematch-2.0.tar.gz`, 946 MB, ranges expanded to concrete CPE names) are **not** fetched: product-level pivoting needs neither.

## NVD provenance

NVD is a re-publisher with its own analysis on top, so a row in `cve` or `cve_cpe` can come from one of several organisations. kev-scout downloads only NVD's feeds; it never contacts cve.org or the CNAs.

**The chain.** A CVE Numbering Authority (CNA: a vendor PSIRT such as Fortinet or Red Hat, or a coordinator such as MITRE or GitHub) writes the CVE record and publishes it to the [CVE List](https://github.com/CVEProject/cvelistV5), run by the CVE Program. Authorized Data Publishers (ADPs) can add containers to it; the one that matters here is CISA's ([Vulnrichment](https://github.com/cisagov/vulnrichment)), which adds CVSS, CWE, SSVC and CPEs to records whose CNA left them out. NIST's NVD takes in the CVE List, adds its own analysis (CPE configurations, its own CVSS scores, status), and publishes the result as the JSON 2.0 feeds. kev-scout loads those feeds.

**Who produced each column:**

| Data | Produced by | How to tell |
| --- | --- | --- |
| `cve.cve_id`, `published`, `description`, `cwes` | The CVE record (the CNA), as carried by NVD. NVD may add CWEs of its own | `cwes` does not record which source named each CWE |
| `cve.vuln_status`, `last_modified` | NVD | |
| `cve.cvss_v3`, `cvss_v40`, `cvss_v2` | Per version: NVD's own score (`nvd@nist.gov`) if it has one, else the one marked Primary (often the CNA's), else the first listed | `cvss_source` names the scorer of the first of v3, v4.0, v2 that is set. The scorers of the other two columns are not stored |
| `cve_cpe` rows with `source = 'nvd'` | NVD's analysts (the record's `configurations`) | Version ranges are NVD's |
| `cve_cpe` rows with `source = 'cna'` | The CNA's `affected` block, copied as written. NVD has not checked it, and it may be a CPE 2.2 URI | Loaded only for CVEs with no NVD configurations |
| `cve_cpe` rows with `source = 'adp'` | CISA's ADP (Vulnrichment), source id `134c704f-9b21-4f2e-91b3-4a467353bcc0` | Loaded only for CVEs with no NVD configurations |
| `cve.first_seen`, `cpe_first_seen` | **kev-scout**: the time of the ingest run that first loaded the CVE, or first saw a vulnerable CPE for it | Not an NVD date; use `published` for that |
| `nvd_files` | **kev-scout**: one row per feed file loaded: file name, `sha256` (equal to NVD's `.meta`), `feed_timestamp` (the `.meta`'s `lastModifiedDate`), CVEs in it, CVEs it changed | The audit trail for what was loaded and when |

**Tracing a row back.** A `cve` row equals the NVD record with that `last_modified`, because a feed only replaces a row with a newer record. `nvd_files` lists the exact snapshots (by sha256) loaded, so the same files reproduce the same tables. Which file a particular row came from is not stored.

**Terms and attribution.** [NVD's terms of use](https://nvd.nist.gov/developers/terms-of-use) allow naming NVD as the source of its data, but not using its name to imply endorsement, and not attributing to NVD content you have modified. Their notice requirement is written for API users and kev-scout uses the bulk feeds, but any page or tool that shows NVD data should carry it anyway (none does yet): *"This product uses the NVD API but is not endorsed or certified by the NVD"*. The CVE record content inside the feeds (IDs, descriptions, CNA `affected` blocks) falls under the [CVE Program terms of use](https://www.cve.org/Legal/TermsOfUse), a copyright license from MITRE (SPDX: [`cve-tou`](https://spdx.org/licenses/cve-tou.html)); CVE is a MITRE trademark. Derived tables (`cve_cpe`, and anything computed from them) are kev-scout's processing of NVD data, not NVD's, and should be labelled that way.
