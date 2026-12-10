# Cyber risk index plan

A daily "stock market" for vulnerability risk: a headline index, sector sub-indexes, a severity indicator by device type, and a somewhat satirical market report. It is built on the EPSS trends page (`/epss`) and the per-day aggregates ingest already computes. Every market term on the page has a "what this really means" note, so the satire also teaches how EPSS, CVSS, KEV and CPE work.

Status: build-order steps 1–3 done (v1 price-weighted, sectors, Broad Market, breadth, fear gauge, templated report): `/index`, computed by `make index`. Step 6 (the LLM-written report, feature #22) done for the KEV Blue Chip: see [As built (step 6)](#as-built-step-6-the-analyst). Steps 4, 5 and 7 not started. Feature #20 in `.github/feature-ideas.md`. What was built and the decisions taken are under [As built (steps 1–3)](#as-built-steps-13).

**Goals**

- A page anyone can read in a minute to see where vulnerability risk is heading, and why.
- Every number traceable to public data, and checked against an independent oracle like the agent tools are.
- Teach real concepts: probability vs severity, index construction, sampling bias, data revisions.

**Not goals**

- Advice. Every page says "Not security advice", as a joke on "Not financial advice", and it is also simply true.
- Parodying real index brands. Names below are original; real indexes are mentioned only to explain the method.

## Core idea: price × shares

A stock index sums **price × shares** over a fixed list of companies and divides by a **divisor**. Map each part:

| Market | Cyber risk index | Source | Moves daily? |
| --- | --- | --- | --- |
| Stock | A CVE | KEV, EPSS, NVD | |
| Price | EPSS score (chance of exploitation in the next 30 days) | `epss_history` | yes |
| Shares outstanding | CVSS base score / 10 (how bad it is if exploited) | NVD (new) | almost never |
| Free float | Internet-exposed instances | Shodan or Censys (later) | weekly |
| Index constituents | A fixed basket of CVEs | new table | on rebalance and KEV additions |
| Divisor | A constant that keeps the index level continuous across basket changes and EPSS model changes | new table | only on events |

Risk is usually defined as likelihood × impact. EPSS is the likelihood and CVSS is the impact, so EPSS × CVSS is the "market cap" of a vulnerability.

**Why CVSS is the weight and not the price:** a CVE's CVSS barely changes after publication, so it cannot drive daily movement. Daily moves come from EPSS; CVSS decides how much each move counts. CVSS does move as a *flow*, the new CVEs published each day, which is the rolling indicator below.

## Three versions, matching the history of real indexes

Each version is a real step in index history, which makes it a lesson in itself:

1. **Price-weighted, like the Dow (1896).** `level = Σ epss / divisor` over the KEV basket. Needs only data that already exists, and can be backfilled over the loaded history now (2026-01-01 onward; weekly points before the last 90 days if history was thinned). Its flaw is the lesson: a CVE with a high EPSS score dominates whether it matters or not.
2. **Cap-weighted, like the S&P 500 (1957).** `level = Σ epss × cvss/10 / divisor`. Needs CVSS from NVD. Severity now matters.
3. **Float-adjusted, like the S&P since 2005.** `level = Σ epss × cvss/10 × exposure_weight / divisor`. A critical bug in software nobody exposes to the internet shouldn't move the index. Needs Shodan or Censys.

Keep v1 on the page after v2 ships. Two lines side by side show why index design matters.

**Base:** level 100 on the first loaded day, so the starting divisor is that day's `Σ` divided by 100.

## Indexes

- **KEV Blue Chip:** every KEV CVE. Known exploited, the "large caps".
- **Broad Market:** every CVE with EPSS ≥ 1% at the last rebalance, the "total market". Needs only EPSS for v1. `epss_history_stats.ge_01` already gives the basket size per day.
- **Sector indexes:** baskets of vendors and products (below).
- **Fear gauge:** the standard deviation of daily EPSS changes across the Broad Market basket, like the VIX. High when scores are moving a lot. Skips split and halt days.

### Sectors

KEV has 1,814 entries across 305 vendors (snapshot of 2026-12-08). Map `(vendor_project, product)` → sector in one statically coded dict. No abstraction until it hurts.

| Sector | Example members |
| --- | --- |
| Edge & VPN | Fortinet, Ivanti, Citrix, Palo Alto Networks, SonicWall, Zyxel, Cisco ASA |
| Operating systems | Microsoft Windows, Linux kernel, Apple macOS and iOS, Android |
| Browsers | Chrome, Firefox, Safari, Edge |
| Collaboration & email | Exchange, SharePoint, Confluence, Roundcube, Zimbra (Synacor) |
| Virtualization | VMware ESXi and vCenter |
| Network devices & IoT | D-Link, QNAP, TP-Link, routers and NAS |
| Enterprise apps | Oracle, SAP, SolarWinds, Adobe |

Anything unmapped goes to "Other", and the page shows how big "Other" is.

Market concentration is a real story here. Microsoft is 392 of 1,814 KEV entries (22%), far more than any single company's weight in the S&P 500. That deserves its own "Magnificent One" tile.

Sectors outside KEV use vendor/product from NVD CPEs (see "Device type from CPEs").

## More market metaphors

Each one is a real, computable metric:

| Market term | Cyber meaning | How to compute |
| --- | --- | --- |
| Advancers / decliners (breadth) | CVEs whose EPSS rose vs fell today | count from the day pair, as `epss_movers` does |
| 52-week high / low | CVE at its highest or lowest EPSS in the history | max/min per CVE in `epss_history` |
| IPO | New KEV addition | `kev.date_added = today` |
| IPO pop | EPSS jump in the 30 days after a KEV listing | `epss_history` around `kev.date_added` |
| Delisting | Removed from KEV (rare) or fell out of the basket at rebalance | diff of constituents |
| Stock split | EPSS model version change: every price moves at once, and the divisor absorbs it | `model_version` change in `epss_history_days` |
| Trading halt | Feed anomaly, e.g. 2026-11-25 → 12-01 | flagged days list |
| Earnings season | Patch Tuesday (second Tuesday of the month) | calendar |
| Monthly options expiry | EPSS "material moves" cluster around the 24th since the June model change (found by `analysis/03_case_studies.ipynb`) | calendar plus a note |
| Bull / bear market | Index up / down 20% from its last trough / peak | from the index series |
| Analyst rating | CISA due date and required action | `kev.due_date`, `kev.required_action` |
| Insider trading | Exploited at or before disclosure (zero-day) | added to KEV within a few days of NVD `published` (needs NVD) |
| Volume | Severity-weighted new CVEs | rolling CVSS (below) |
| Golden / death cross | Short-term new-CVE severity crossing the longer-term average | 7-day vs 30-day rolling CVSS |
| Economic data revision | NVD adding CVSS and CPEs after publication | as-known vs revised series (below) |
| Market cap leaderboard | Top 10 CVEs by EPSS × CVSS | from the constituents |

## Rolling CVSS indicator (volume)

CVSS per CVE is static, but the **flow** of newly published CVEs is not. Aggregate CVSS over a rolling window, per device type, and it moves daily:

- **Severity-weighted volume** per device type: `Σ cvss` of CVEs published in the last N days (7, 30 and 90), with count and mean beside it.
- **Price and volume:** EPSS level is *price*; rolling CVSS is *volume*. An EPSS rise in a device type that is also getting many new critical CVEs means more than one on thin volume.
- **Crossovers:** the 7-day average crossing above the 30-day average is a "golden cross": severe bugs are coming in faster than the recent norm. Crossing below is a "death cross".

### Device type from CPEs

A CPE 2.3 string is `cpe:2.3:part:vendor:product:version:...`.

- `part` gives a coarse type for free: `h` hardware, `o` operating system, `a` application.
- Finer device types (firewall/VPN, router, NAS, hypervisor, browser, mail server, ICS) need a static `(vendor, product) → device_type` dict, like the sectors. Start with the top vendors by CVE count and an "Other" bucket; report the share left in "Other".
- A firmware CVE often lists both `o:` (firmware) and `h:` (device) CPEs. Count the CVE once per device type, not once per CPE.
- One CVE can hit several device types (a library used everywhere). Count it in each, and say so on the page: device types don't add up to the total.
- Only CPEs marked `vulnerable: true` count. NVD configurations also list platforms a CVE merely runs on.

### Pitfall: revisions, like economic data

NVD adds CVSS and CPEs days to months after publication, and has had an analysis backlog since early 2024. Last week's rolling CVSS keeps going up as enrichment catches up: the jobs report being revised. Show it the same way:

- Store the date ingest **first saw** each CVE's CVSS and CPEs, not just NVD's `published` date.
- Compute each day's value *as known that day* (first seen ≤ that day) and never change it. Show the recomputed value as a separate "revised" line. Rewriting history instead would give the indicator lookahead bias: a backfill would know things nobody knew that day.
- Report coverage per window: the share of CVEs published in the window that have CVSS and CPEs yet. A low-coverage week is "preliminary".
- The yearly feeds can't recover first-seen dates. Treat everything before the first NVD ingest as final, and build the as-known series forward from there.

## Data

| Need | Source | Notes |
| --- | --- | --- |
| EPSS daily | already loaded | `epss_history`, `epss_history_stats` |
| KEV, sectors for KEV | already loaded | `kev.vendor_project`, `kev.product` |
| CVSS, CPEs, published date for all CVEs | [NVD 2.0 JSON feeds](https://nvd.nist.gov/vuln/data-feeds): `nvdcve-2.0-YYYY.json.gz` (2002 onward) and `nvdcve-2.0-modified.json.gz` | Yearly files refresh daily, `modified` every 2 hours. The legacy 1.1 feeds were removed on 2025-08-20. |
| Vendor/product and CVSS where NVD has none yet | [CVEProject/cvelistV5](https://github.com/CVEProject/cvelistV5) bulk release zip | Fallback for NVD's backlog: CNA `affected[]` vendor/product, CNA and CISA ADP ("Vulnrichment") CVSS. |
| Exposure | Shodan or Censys | Later. Breaks the air gap, so fetch outside and carry the counts in, as with EPSS. Check each provider's terms on republishing counts. |

CVSS rules to settle:

- **Version:** prefer v3.1, then v4.0, then v2 (CVEs before about 2016 have only v2). Record which was used. v3.1 first because most of the history has it; switch the preference when v4.0 coverage overtakes it.
- **Source:** NVD "Primary" score first, then the CNA's. Record which.
- **Missing CVSS:** use a neutral default weight (5.0) rather than 0, which would silently drop the CVE, and show how much of the basket uses the default.

## NVD ingest

Same shape as the existing ingest: `fetch-data.sh` downloads, `ingest.py` loads offline.

- **Fetch:** the yearly gz files once (2002 → now), then `nvdcve-2.0-modified.json.gz` daily. Each file has a `.meta` file with its sha256 and last-modified date, so fetch can skip unchanged files.
- **Load:** upsert by `cve_id` from the yearly files, then apply `modified`. Set `first_seen` and `cvss_first_seen` only when they are still empty.
- **Size:** about 300k CVEs. CPE match criteria live inside each CVE's `configurations`, so the separate CPE dictionary is not needed for part, vendor and product.
- **Check:** an oracle in `tests/oracle.py` that counts CVEs and sums CVSS for one device type and window straight from a gz file in plain Python, compared with the SQL.

## News ticker (later)

A scrolling ticker of events, each linked to its source:

- **From data already planned:** KEV additions ("IPO"), EPSS risers from `epss_movers`, new critical CVEs from the NVD ingest, index events (split, halt, rebalance).
- **Later:** CISA cybersecurity and ICS advisories (RSS), vendor PSIRT feeds, GitHub Security Advisories.
- **Air gap:** feeds are fetched outside and carried in, like everything else. The ticker shows when it last updated.
- **Risk:** advisory text is third-party content. If an LLM ever summarises it for the ticker or the report, that is the same indirect prompt-injection path as `search_docs` (feature #8), which makes the ticker a natural target for the injection evals.

## The daily report

A page in the style of a market close report:

> **Cyber markets close higher as Edge & VPN rallies.** The KEV Blue Chip rose 1.8% to 112.4, led by a 0.31 jump in CVE-2026-XXXX (Fortinet). Breadth was positive, with 612 advancers to 201 decliners. Two IPOs today; Browsers traded flat ahead of Patch Tuesday.

Two ways to write it:

- **Templated:** sentences filled in from the numbers. Deterministic and always correct, but repetitive.
- **LLM-written from the computed facts:** livelier. A grader checks that every number and CVE ID in the report appears in that day's computed facts, reusing the eval machinery. That makes grounded generation, which this project is about, a visible product feature.

Start templated; add the LLM version as a second mode with the grounding check.

## Storage

Computed at ingest like `epss_history_stats`, never on page load:

| Table | Key | Columns |
| --- | --- | --- |
| `cve` | `cve_id` | `published`, `last_modified`, `vuln_status`, `description`, `cvss_v2`, `cvss_v31`, `cvss_v40`, `cvss_source`, `first_seen`, `cvss_first_seen` |
| `cve_cpe` | `(cve_id, cpe)` | `part`, `vendor`, `product`, `vulnerable`, `first_seen` |
| `cvss_rolling` | `(device_type, window_days, score_date)` | as known that day, never updated: `cves`, `cvss_sum`, `cvss_mean`, `coverage`; recomputed each ingest: `revised_cves`, `revised_cvss_sum`, `revised_coverage` |
| `index_constituents` | `(index_id, cve_id, effective_from)` | `effective_to`, `weight` |
| `index_daily` | `(index_id, score_date)` | `level`, `divisor`, `constituents`, `advancers`, `decliners`, `unchanged`, `volatility`, `halted` |
| `index_events` | `(index_id, event_date, kind)` | `kind` is rebalance, addition, split or halt; `old_divisor`, `new_divisor`, `note` |

`device_type` and `sector` come from the static dicts when the rows are computed; they are not stored per CVE.

The per-day index query drives primary-key lookups on `epss_history (score_date, cve_id)` from the constituent list, as the CVE detail page does. Never filter `epss_history` by `cve_id` alone: that reads the whole table.

## As built (steps 1–3)

- **Code.** `scripts/ingest.py --index` (`make index`) computes; `app/risk_index.py` holds the index list, the sector map (`SECTOR_BY_PRODUCT` rules first, then `SECTOR_BY_VENDOR`), `HALT_DAYS`, and the read side (`overview`, `report`, `attribution`). The page is `app/static/risk-index.html` (`/index`; `index.html` is the Ask page).
- **Indexes.** `kev` (KEV Blue Chip), `broad` (Broad Market), `microsoft` (Magnificent One), and `sector-<slug>` for edge-vpn, os, browsers, collab, virt, network, enterprise, other. All v1 price-weighted, base 100 on the first loaded day that has scores (2026-01-05 here: 2026-01-01 was thinned).
- **Days.** Only loaded, unthinned days are computed, so the series is weekly (Mondays) where history was thinned and daily after. Each `index_daily` row records `prev_date`, the point its move is measured from.
- **Recompute, not append.** Every run recomputes all days from scratch and replaces the three tables in one transaction (about 3 minutes for a year). Simple and idempotent; append-only can come later if it gets slow.
- **Storage, as built** (columns beyond the plan's table): `index_constituents.effective_to` is exclusive (the day it left); `index_daily` adds `prev_date`, `price_sum` (Σ epss at the close; for `kev` the expected number of KEV CVEs exploited in 30 days), `carried`, `split`; `index_events` adds `cves` (the new members of an addition) and kind `base`; there is one `halt` event per halted day per index.
- **Divisor rule.** On day d: `level = Σ_{members at prev close} epss(d) / divisor(prev)`; on a split the level is held instead. Then members join or leave at d's close and, if the basket changed or it was a split, `divisor = Σ_{members now} epss(d) / level`.
- **Attribution (for #22).** `contribution_i = weight_i × (epss_i(d) − epss_i(prev_date)) / divisor(prev_date)` over the members at the end of `prev_date`; they add up exactly to `level(d) − level(prev_date)`. `attribution(conn, index_id, day)` returns them by CVE and by sector; tested in `tests/test_index.py`.
- **Thinning revises history.** Each run recomputes from the stored history, so `make thin` changes past values (daily points become weekly, and their levels can shift). Accepted for now; the change-only storage (feature #6 option 3) removes thinning, which ends it. The page says so.
- **Monthly re-scoring.** Since the June model change, EPSS re-scores many CVEs around the 24th: the 2026-09-24 (−2.77%) and 2026-10-25 (+2.77%) KEV moves are that, not a feed glitch (whole-feed mean flat). Not a halt; noted on the page.
- **Attribution pricing.** A member with no score on a day is priced at its latest earlier score on a computed, unhalted day (`prices_as_of`), exactly as ingest prices it, so contributions sum to the move even when a carried member returns at a different score. by_sector puts Broad Market members outside KEV in "Not in KEV", so it sums to the move for every index.
- **Decisions.** Quarterly rebalance (first computed day of each calendar quarter); Broad Market threshold 1%; no short-interest metaphor. A KEV entry joins at the close of the first computed day on or after `date_added` on which EPSS scores it. A member with no score on a day keeps its last score (`carried`; in the 2026 data 3 KEV member-days and 245 Broad Market member-days; attribution prices them the same way). The halt days are a static list (`HALT_DAYS`); the first day after is compared with the last day before. Removals from KEV are not tracked (the index uses today's KEV list). Satire stays in headlines and tiles; the "What this really means" notes are plain.

## As built (step 6): the analyst

- **What.** On picked days an LLM agent writes an "Analyst note" beside the templated report. Picked: |move| / sqrt(days spanned) > 2σ of the previous 30 computed days' moves, scaled the same way (at least 10 of them; split and halted days left out), or an event (split, first day after a halt, 10+ IPOs, rebalance). On the 2026 KEV Blue Chip that is 15 of 125 days (`scripts/index_report.py --dry-run`).
- **Code.** `app/analyst.py` (prompt, tool list, one revision), `app/index_tools.py` (`index_attribution` wraps `attribution()` and adds the percent move, previous level and each CVE's EPSS change, so the model never computes; `index_events`, `kev_added`, `get_cve`), `app/check.py` (grounding check), `scripts/index_report.py` (picks days, stores `index_reports`; it calls the model, so it is not in `ingest.py`, which only has the table's DDL).
- **Storage.** `index_reports (index_id, score_date)`: `text`, `reasons`, `facts` (what the analyst was given plus every tool result), `tool_calls`, `model`, `check_result` (named so because `check` is an SQL keyword; includes `status`), `revised`, `created_at`.
- **Check.** Every CVE ID and number in the note must be in the facts, as the same kind of number: the words around it say whether it is an EPSS score, a percentile, index points, a percent or a count of listings / CVEs / days (spelled-out counts too), and it must match a tool-result field of that kind. A number on a line with one CVE must be one of that CVE's fields (or a day-level field). The badge says "numbers checked": wording is not checked. The rewrite prompt repeats only the facts' numbers and the tools' own IDs, between `<tool-data>` delimiters stated as data.
- **Joining vs added.** `kev_added` marks each entry with `joins_index_on`: an entry joins on the first computed day EPSS scores it, so CVE-2026-20262, added 2026-06-15, joined 2026-06-22. The IPO count is `index_events`'. `index_events` also gives `move_spans_days` and a plain `move_meaning` (a weekly point, the day after the halt, or one day). Fails → one rewrite with the problems and the facts; fails again → stored with the failed items marked `[unverified]`, badge "unverified".
- **Two "leading sectors".** The templated report's "Best sector" is the sector *index* with the biggest percent change; the analyst's leading sector is the sector that *contributed* most points to the KEV Blue Chip's move. On 2026-12-01 they differ (Edge & VPN +4.24% vs Enterprise apps, 0.76 of 2.31 points). Both are right; the analyst's prompt asks for the contributing one (first in `by_sector`).

## Future: toggle between the index and the real exploit probability

Not built. A switch on the /index charts between the index level (the market metaphor) and the quantity underneath it: the sum of the basket's EPSS scores, which is the expected number of constituents exploited in the next 30 days (if EPSS is calibrated). For the KEV Blue Chip that is about 834 on 2026-01-05 and 959 on 2026-12-04; per sector it says how many of that sector's KEV CVEs are expected to be exploited.

- **Shows:** the same charts (headline, sectors, Magnificent One) with the y axis in "expected CVEs exploited in 30 days" instead of points, and the tiles likewise. The glossary entry "Index level" already explains the link.
- **Data:** `index_daily.price_sum` is already stored for every index and day (Σ epss of the members at the close); nothing new to compute. The toggle only changes which column the page plots.
- **Pitfalls:**
  - Basket growth: the sum rises whenever KEV adds CVEs (and jumps at each Broad Market rebalance), which the index level hides by design. The page must mark additions and rebalances on this view, or show "expected exploited per constituent" (price_sum / constituents) beside it.
  - Split day: on 2026-06-15 every score moved because the EPSS model changed. The index holds its level; the raw sum does not, so this view shows a jump that is the model, not the world. Mark it, and never compare sums across the split as if they were the same scale.
  - Halt days carry the last sum; shade them as now.
  - Calibration: "expected number" holds only if EPSS is calibrated for KEV CVEs, which are by definition already exploited. Say so in the note.

## Methodology pitfalls (the educational content)

- **Growth bias.** Over 40k CVEs are published a year. An index of "all CVEs" goes up just because more exist. Hence a fixed basket, rebalanced quarterly, with the divisor keeping the level continuous. This is exactly why real indexes have divisors.
- **Additions between rebalances.** KEV adds CVEs most weeks. A new constituent enters with a divisor adjustment, as when a company joins a real index, so its arrival doesn't move the level by itself. The "IPO" shows up in the report, not as a jump in the chart.
- **The model-change "split".** On 2026-06-15 every EPSS score moved because the model changed. On that day, set the new divisor so the level is unchanged, and mark the event on the chart.
- **The feed anomaly.** Mark 2026-11-25 → 12-01 as a trading halt: carry the last level forward and shade the period. Don't report a crash.
- **EPSS is a probability, not a price.** Summing probabilities gives the *expected number* of CVEs exploited in the next 30 days. Under the joke, the v1 level (before the divisor) is a real quantity, and the page can say so.
- **Revisions.** See "Pitfall: revisions, like economic data".

## Suggested build order

1. v1 KEV Blue Chip, price-weighted, backfilled over loaded history, on a new `/index` page reusing the `/epss` SVG chart. Includes split, halt and addition handling.
2. Sector indexes from the KEV vendor dict, Broad Market (EPSS only), breadth, IPOs, fear gauge.
3. Templated daily report.
4. NVD ingest (`cve`, `cve_cpe`) → v2 cap-weighted, rolling CVSS by device type, insider-trading tile.
5. News ticker from data already loaded.
6. LLM-written report with a grounding grader: the "Why did the index move?" analyst (feature #22), checked by the answer check (#21).
7. Exposure layer → v3 float-adjusted.

Each step gets a check against an independent oracle, as `tests/oracle.py` does for the tools. For the index: recompute one day's level in plain Python from that day's raw EPSS CSV (keep one test day's file) and compare with `index_daily`.

## Open questions

- **Rebalance schedule:** quarterly like most indexes, or monthly to keep up with the faster pace of CVE publication?
- **Broad Market threshold:** EPSS ≥ 1% is a guess; check the basket size and how much it changes between rebalances.
- **Short interest:** no metaphor chosen yet. Candidates: share of KEV CVEs with no fix available, or overdue CISA due dates.
- **Exposure provider:** Shodan or Censys, decided by cost and terms on republishing aggregate counts.
- **Report voice:** how satirical. Should the jokes stay in headlines and tiles, with explanations kept plain?
