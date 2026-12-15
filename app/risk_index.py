"""The cyber risk index (feature #20): sector map, constants, and the read side.

The indexes are computed by scripts/ingest.py --index (make index) into
index_constituents, index_daily and index_events; this module only reads them.
Plan and methodology: .github/risk-index-plan.md.

v1 is price-weighted, like the Dow: level = sum(epss) / divisor over a basket of
CVEs. The divisor changes only on events (KEV additions, the quarterly Broad
Market rebalance, an EPSS model change), so those never move the level by
themselves.

Each function takes an open psycopg connection, like app/tools.py.
"""

import heapq
import math
from datetime import date, timedelta

from app.epss_history import loaded_days, scores_on

# --- What the indexes are ---------------------------------------------------------

# index_id -> display name. Sector indexes are "sector-<slug>".
SECTORS = {
    "edge-vpn": "Edge & VPN",
    "os": "Operating systems",
    "browsers": "Browsers",
    "collab": "Collaboration & email",
    "virt": "Virtualization",
    "network": "Network devices & IoT",
    "enterprise": "Enterprise apps",
    "other": "Other",
}
INDEXES = {
    "kev": "KEV Blue Chip",
    "broad": "Broad Market",
    "microsoft": "Magnificent One (Microsoft)",
    **{f"sector-{slug}": name for slug, name in SECTORS.items()},
}

# Broad Market: every CVE scoring at least this at the last (quarterly) rebalance.
BROAD_THRESHOLD = 0.01

# The EPSS feed anomaly: FIRST's files for these days have lower scores across most
# CVEs, recovering on 2026-12-01 with the same model version. A "trading halt": the
# index carries the last level forward and the days are flagged, not computed.
HALT_DAYS = frozenset(date(2026, 11, 25) + timedelta(days=i) for i in range(6))  # 11-25 .. 11-30

# Since the June 2026 model change EPSS re-scores many CVEs around the 24th of the month
# (analysis/03_case_studies.ipynb; risk-index-plan.md "Monthly re-scoring"). Days of the month.
RESCORING_DAYS = range(22, 27)

# --- Sector map: KEV (vendor_project, product) -> sector slug -----------------------
# Statically coded, as the plan asks. A product rule (vendor, words in the product
# name) is checked first, in order; then the vendor's default; anything else is
# "other". Matching is case-insensitive on a substring of the product.

SECTOR_BY_PRODUCT = [
    # Microsoft: Windows is the default; these products are not Windows.
    ("Microsoft", "Internet Key Exchange", "os"),  # before "Exchange"
    ("Microsoft", "Internet Explorer", "browsers"),
    ("Microsoft", "Edge", "browsers"),
    ("Microsoft", "MSHTML", "browsers"),
    ("Microsoft", "Scripting Engine", "browsers"),
    ("Microsoft", "Silverlight", "browsers"),
    ("Microsoft", "Exchange", "collab"),
    ("Microsoft", "SharePoint", "collab"),
    ("Microsoft", "Outlook", "collab"),
    ("Microsoft", "Office", "collab"),
    ("Microsoft", "Word", "collab"),  # Word and WordPad
    ("Microsoft", "Excel", "collab"),
    ("Microsoft", "PowerPoint", "collab"),
    ("Microsoft", "Publisher", "collab"),
    ("Microsoft", "Project", "collab"),
    ("Microsoft", "Skype", "collab"),
    ("Microsoft", "Visual Basic", "collab"),
    ("Microsoft", "Hyper-V", "virt"),
    ("Microsoft", "Forefront", "edge-vpn"),
    ("Microsoft", "SQL Server", "enterprise"),
    ("Microsoft", ".NET", "enterprise"),
    ("Microsoft", "Configuration Manager", "enterprise"),
    ("Microsoft", "Azure", "enterprise"),
    ("Microsoft", "Partner Center", "enterprise"),
    ("Microsoft", "Power Pages", "enterprise"),
    ("Microsoft", "Open Management Infrastructure", "enterprise"),
    # Google: Chrome is the default.
    ("Google", "Pixel", "os"),
    ("Google", "Android", "os"),
    ("Google", "Brotli", "other"),
    # Apple: iOS and macOS are the default.
    ("Apple", "Safari", "browsers"),
    ("Apple", "WebKit", "browsers"),
    # Cisco: network gear is the default; firewalls and VPN are edge.
    ("Cisco", "Adaptive Security", "edge-vpn"),
    ("Cisco", "Firepower", "edge-vpn"),
    ("Cisco", "Secure Firewall", "edge-vpn"),
    ("Cisco", "AnyConnect", "edge-vpn"),
    ("Cisco", "VPN", "edge-vpn"),
    ("Cisco", "Email", "collab"),
    ("Cisco", "Unified Communications", "collab"),
    ("Cisco", "BroadWorks", "collab"),
    ("Cisco", "Expressway", "collab"),
    ("Cisco", "Identity Services", "enterprise"),
    ("Cisco", "Access Control", "enterprise"),
    ("Cisco", "Smart Licensing", "enterprise"),
    ("Cisco", "Data Center Network Manager", "enterprise"),
    # Oracle: business software is the default.
    ("Oracle", "VirtualBox", "virt"),
    ("Oracle", "Solaris", "os"),
    # Ivanti: Connect Secure and friends are the default.
    ("Ivanti", "Endpoint Manager", "enterprise"),
    ("Ivanti", "EPM", "enterprise"),
    # Citrix: NetScaler is the default.
    ("Citrix", "ShareFile", "collab"),
    ("Citrix", "Content Collaboration", "collab"),
    ("Citrix", "Workspace", "virt"),
    ("Citrix", "StoreFront", "virt"),
    ("Citrix", "Session Recording", "virt"),
    # VMware: ESXi and vCenter are the default.
    ("VMware", "Spring", "enterprise"),
    ("VMware", "Workspace ONE", "enterprise"),
    ("VMware", "Aria", "enterprise"),
    ("VMware", "vRealize", "enterprise"),
    ("VMware", "SD-WAN", "edge-vpn"),
    ("Broadcom", "Brocade", "network"),
    ("SonicWall", "Email", "collab"),
    ("Samsung", "MagicINFO", "enterprise"),
    ("Mozilla", "Thunderbird", "browsers"),  # shipped with Firefox in the same entries
    ("Red Hat", "JBoss", "enterprise"),
    ("Zyxel", "Firewall", "edge-vpn"),
    ("Juniper", "Junos", "network"),
    ("Progress", "LoadMaster", "edge-vpn"),
    ("Atlassian", "Jira", "enterprise"),
    ("Atlassian", "Bitbucket", "enterprise"),
    ("Atlassian", "Crowd", "enterprise"),
]

SECTOR_BY_VENDOR = {
    "Microsoft": "os",
    "Linux": "os", "Android": "os", "Apple": "os", "Red Hat": "os", "GNU": "os", "Samsung": "os",
    "Sudo": "os", "OpenBSD": "os", "Arm": "os",
    "Google": "browsers", "Mozilla": "browsers", "WebKitGTK": "browsers", "ChakraCore": "browsers",
    "Fortinet": "edge-vpn", "Ivanti": "edge-vpn", "Pulse Secure": "edge-vpn", "Citrix": "edge-vpn",
    "Palo Alto Networks": "edge-vpn", "SonicWall": "edge-vpn", "F5": "edge-vpn", "Sophos": "edge-vpn",
    "Check Point": "edge-vpn", "Juniper": "edge-vpn", "Array Networks": "edge-vpn", "FatPipe": "edge-vpn",
    "Aviatrix": "edge-vpn", "Versa": "edge-vpn",
    "Synacor": "collab", "Roundcube": "collab", "Atlassian": "collab", "Mitel": "collab", "Exim": "collab",
    "Sangoma": "collab", "SmarterTools": "collab", "Barracuda Networks": "collab", "Gladinet": "collab",
    "MDaemon": "collab", "Zimbra": "collab", "Libraesva": "collab", "Symantec": "collab",
    "TeleMessage": "collab", "Meta Platforms": "collab", "Collabora": "collab", "ONLYOFFICE": "collab",
    "ownCloud": "collab", "TrueConf": "collab", "Ignite Realtime": "collab", "Srimax": "collab",
    "VMware": "virt", "Broadcom": "virt", "Vates": "virt",
    "Cisco": "network", "D-Link": "network", "Zyxel": "network", "QNAP": "network", "NETGEAR": "network",
    "TP-Link": "network", "MikroTik": "network", "DrayTek": "network", "Ubiquiti": "network",
    "Arista": "network", "Tenda": "network", "ASUS": "network", "Realtek": "network", "Dahua": "network",
    "Hikvision": "network", "Dasan": "network", "GeoVision": "network", "NUUO": "network", "Reolink": "network",
    "Synology": "network", "TerraMaster": "network", "LG": "network", "Netis": "network", "DD-WRT": "network",
    "Ruckus Wireless": "network", "Sierra Wireless": "network", "Edimax": "network", "Amcrest": "network",
    "TVT": "network", "PTZOptics": "network", "Unraid": "network", "Qualcomm": "network", "MediaTek": "network",
    "Oracle": "enterprise", "SAP": "enterprise", "SolarWinds": "enterprise", "Adobe": "enterprise",
    "Apache": "enterprise", "Trend Micro": "enterprise", "Progress": "enterprise", "IBM": "enterprise",
    "Zoho": "enterprise", "WordPress": "enterprise", "Drupal": "enterprise", "Jenkins": "enterprise",
    "N-able": "enterprise", "GitLab": "enterprise", "Langflow": "enterprise", "BeyondTrust": "enterprise",
    "BerriAI": "enterprise", "Kentico": "enterprise", "Veeam": "enterprise", "JetBrains": "enterprise",
    "JFrog": "enterprise", "Craft CMS": "enterprise", "ConnectWise": "enterprise", "Nagios": "enterprise",
    "SimpleHelp": "enterprise", "Fortra": "enterprise", "PaperCut": "enterprise", "Kaseya": "enterprise",
    "SysAid": "enterprise", "Elastic": "enterprise", "Quest": "enterprise", "ServiceNow": "enterprise",
    "Commvault": "enterprise", "Veritas": "enterprise", "Acronis": "enterprise", "CrushFTP": "enterprise",
    "Cleo": "enterprise", "Telerik": "enterprise", "VMware Tanzu": "enterprise", "Grafana Labs": "enterprise",
    "Metabase": "enterprise", "Splunk": "enterprise", "Zabbix": "enterprise", "Paessler": "enterprise",
    "TeamViewer": "enterprise", "Wing FTP Server": "enterprise",
}


def sector_of(vendor_project, product):
    """The sector slug for one KEV entry; "other" if the map has no rule for it."""
    p = product.lower()
    for vendor, words, sector in SECTOR_BY_PRODUCT:
        if vendor == vendor_project and words.lower() in p:
            return sector
    return SECTOR_BY_VENDOR.get(vendor_project, "other")


def kev_indexes_of(vendor_project, product):
    """The KEV-based indexes one KEV entry belongs to (the Broad Market is chosen by score, not here)."""
    ids = ["kev", f"sector-{sector_of(vendor_project, product)}"]
    if vendor_project == "Microsoft":
        ids.append("microsoft")
    return ids


# --- Reading the computed indexes ----------------------------------------------------

DAILY_COLUMNS = ["index_id", "score_date", "level", "prev_date", "divisor", "price_sum", "constituents",
                 "advancers", "decliners", "unchanged", "carried", "volatility", "halted", "split"]


def _iso(v):
    return v.isoformat() if isinstance(v, date) else v


def _daily(conn, where="", params=()):
    rows = conn.execute(
        f"SELECT {', '.join(DAILY_COLUMNS)} FROM index_daily {where} ORDER BY index_id, score_date", params
    ).fetchall()
    return [{k: _iso(v) for k, v in zip(DAILY_COLUMNS, r)} for r in rows]


def _events(conn, where="", params=()):
    rows = conn.execute(
        f"""
        SELECT index_id, event_date, kind, old_divisor, new_divisor, cves, note
        FROM index_events {where} ORDER BY event_date, index_id, kind
        """,
        params,
    ).fetchall()
    return [
        {"index_id": i, "date": d.isoformat(), "kind": k, "old_divisor": o, "new_divisor": n,
         "cves": c, "note": note}
        for i, d, k, o, n, c, note in rows
    ]


def overview(conn):
    """Everything the /index page draws: the daily series of every index, the events,
    the sector sizes and the latest day's tiles. Empty series until make index has run."""
    daily = _daily(conn)
    series = {}
    for r in daily:
        series.setdefault(r["index_id"], []).append(r)

    # KEV events only, for the chart (splits, halts, IPO days); sector events repeat them.
    events = _events(conn, "WHERE index_id IN ('kev', 'broad')")

    # Sector sizes now, from the open constituent rows.
    sizes = dict(conn.execute(
        "SELECT index_id, count(*) FROM index_constituents WHERE effective_to IS NULL GROUP BY index_id"
    ).fetchall())
    kev_total = conn.execute("SELECT count(*) FROM kev").fetchone()[0]

    first_daily = None  # the first day of the unthinned (daily) stretch
    kev_rows = series.get("kev", [])
    for a, b in zip(kev_rows, kev_rows[1:]):
        if date.fromisoformat(b["score_date"]) - date.fromisoformat(a["score_date"]) == timedelta(days=1):
            first_daily = a["score_date"]
            break

    return {
        "indexes": [{"index_id": k, "name": v, "constituents": sizes.get(k, 0)} for k, v in INDEXES.items()],
        "series": series,
        "events": events,
        "kev_entries": kev_total,
        "first_daily": first_daily,
        "halt_days": sorted(d.isoformat() for d in HALT_DAYS),
        "broad_threshold": BROAD_THRESHOLD,
    }


def _row(conn, index_id, day):
    rows = _daily(conn, "WHERE index_id = %s AND score_date = %s", (index_id, day))
    return rows[0] if rows else None


NOT_IN_KEV = "Not in KEV"  # the by_sector bucket for Broad Market members that are not KEV entries


def prices_as_of(day, ids, computed_days, lookup):
    """Each CVE's price on `day` exactly as make index priced it: its score that day, or
    else its score on the latest earlier computed day that has one (a "carried" price).

    computed_days: the days ingest computes (loaded, unthinned, not halted), any order.
    lookup(d, ids) -> {cve_id: epss} for the CVEs scored on d. Halt days are never
    looked at, as in ingest. A CVE never scored on or before `day` is left out.
    Pure, so it can be tested without a database.
    """
    prices = lookup(day, ids)
    missing = set(ids) - set(prices)
    for d in sorted((d for d in computed_days if d < day), reverse=True):
        if not missing:
            break
        found = lookup(d, sorted(missing))
        prices.update(found)
        missing -= set(found)
    return prices


def contributions(members, now, then, divisor, sector_of_member, limit=None):
    """The pure part of attribution(). members: [(cve_id, weight)]; now/then: prices on
    the day and on prev_date (both from prices_as_of). Returns (top, by_sector, total,
    count): the `limit` biggest contributions by size (all if None) as
    (contribution, cve_id, was, now) tuples, the sum per sector, the exact sum of all
    contributions, and how many are non-zero. Only the top ones are kept in a list,
    so the 147k Broad Market members cost one pass and no per-member dicts.
    """
    sectors, parts, count = {}, [], 0

    def each():
        nonlocal count
        for cve, weight in members:
            c = weight * (now[cve] - then[cve]) / divisor
            sector = sector_of_member(cve)
            sectors.setdefault(sector, []).append(c)
            parts.append(c)
            if c:
                count += 1
                yield (c, cve, then[cve], now[cve])

    key = lambda t: (abs(t[0]), t[1])
    top = sorted(each(), key=key, reverse=True) if limit is None else heapq.nlargest(limit, each(), key=key)
    by_sector = {s: math.fsum(v) for s, v in sectors.items()}
    return top, by_sector, math.fsum(parts), count


def _computed_days(conn):
    return [d["score_date"] for d in loaded_days(conn) if not d["thinned"] and d["score_date"] not in HALT_DAYS]


def attribution(conn, index_id, day, limit=None):
    """Each constituent's contribution to the index's move on `day`.

    The move is measured from prev_date (the last day the index was computed and not
    halted) with the basket and divisor in effect at the end of prev_date:

        contribution = weight * (price on day - price on prev_date) / divisor(prev_date)

    where a price is the CVE's EPSS score, or its last earlier score if it has none
    that day (as make index prices it). The contributions add up to
    level(day) - level(prev_date), and so do the by_sector sums: every member is in
    exactly one bucket, its KEV sector or "Not in KEV" (Broad Market members outside
    KEV). On a split day the divisor absorbs every change, so the move is 0 by
    construction; a halted day is not computed. Both return an empty list with the reason.

    limit: keep only the biggest `limit` contributions (None: all). `total` is always
    the sum over every member. KEV-based indexes take well under a second; the Broad
    Market reads two days of ~150k scores and takes a few seconds.

    Returns None if the index has no row for `day`.
    """
    row = _row(conn, index_id, day)
    if row is None:
        return None
    out = {"index_id": index_id, "date": row["score_date"], "prev_date": row["prev_date"],
           "level": row["level"], "move": None, "total": None, "contributors": 0,
           "contributions": [], "by_sector": [], "reason": None}
    if row["prev_date"] is None:
        out["reason"] = "base day: the index starts here at 100"
        return out
    if row["halted"]:
        out["reason"] = "trading halt: the EPSS feed is flagged as anomalous, the last level is carried"
        return out
    prev = _row(conn, index_id, row["prev_date"])
    out["move"] = row["level"] - prev["level"]
    if row["split"]:
        out["reason"] = "split: the EPSS model changed, the divisor absorbed every price change"
        return out

    members = conn.execute(
        """
        SELECT c.cve_id, c.weight, k.vendor_project, k.product
        FROM index_constituents c LEFT JOIN kev k USING (cve_id)
        WHERE c.index_id = %(i)s AND c.effective_from <= %(p)s
          AND (c.effective_to IS NULL OR c.effective_to > %(p)s)
        """,
        {"i": index_id, "p": row["prev_date"]},
    ).fetchall()
    ids = [m[0] for m in members]
    kev_info = {c: (v, p) for c, _, v, p in members if v is not None}
    days = _computed_days(conn)
    lookup = lambda d, wanted: {c: e for c, (e, _) in scores_on(conn, d, wanted)[1].items()}
    now = prices_as_of(date.fromisoformat(row["score_date"]), ids, days, lookup)
    then = prices_as_of(date.fromisoformat(row["prev_date"]), ids, days, lookup)

    def sector_of_member(cve):
        info = kev_info.get(cve)
        return SECTORS[sector_of(*info)] if info else NOT_IN_KEV

    top, by_sector, total, count = contributions(
        [(c, w) for c, w, _, _ in members], now, then, prev["divisor"], sector_of_member, limit)
    out["total"] = total
    out["contributors"] = count
    out["contributions"] = [
        {"cve_id": cve, "was": was, "now": nw, "contribution": c,
         "vendor_project": kev_info.get(cve, (None, None))[0], "product": kev_info.get(cve, (None, None))[1],
         "sector": sector_of_member(cve)}
        for c, cve, was, nw in top
    ]
    out["by_sector"] = sorted(({"sector": s, "contribution": c} for s, c in by_sector.items()),
                              key=lambda x: -abs(x["contribution"]))
    return out


COMPONENT_SORTS = ("contribution", "epss")


def components(conn, index_id, day, sort="contribution", limit=50):
    """The members of an index at the close of `day`, for the drill-down on /index.

    Each member: its EPSS on the day (priced as make index prices it), its score at
    prev_date ("was"), its contribution to the day's move (as in attribution(); None for
    a member that joined at this close, and for every member on a base, split or halted
    day, where the move has no per-member split), the day it joined, its KEV vendor,
    product and sector, and whether KEV says it is used by ransomware.

    sort: "contribution" (biggest first by size) or "epss" (highest first). Only the
    first `limit` are returned; "constituents" is the full count. The Broad Market
    (~150k members) takes a few seconds: it reads two days of scores.
    Returns None if the index has no row for `day`.
    """
    row = _row(conn, index_id, day)
    if row is None:
        return None
    d = date.fromisoformat(row["score_date"])
    members = conn.execute(
        """
        SELECT c.cve_id, c.weight, c.effective_from, k.vendor_project, k.product, k.ransomware_use = 'Known'
        FROM index_constituents c LEFT JOIN kev k USING (cve_id)
        WHERE c.index_id = %(i)s AND c.effective_from <= %(d)s
          AND (c.effective_to IS NULL OR c.effective_to > %(d)s)
        """,
        {"i": index_id, "d": d},
    ).fetchall()
    days = _computed_days(conn)
    lookup = lambda x, wanted: {c: e for c, (e, _) in scores_on(conn, x, wanted)[1].items()}
    ids = [m[0] for m in members]
    priced_on = date.fromisoformat(row["prev_date"]) if row["halted"] else d  # a halt carries the last prices
    now = prices_as_of(priced_on, ids, days, lookup)

    reason, then, divisor = None, {}, None
    if row["prev_date"] is None:
        reason = "base day: no move to split up"
    elif row["halted"]:
        reason = "trading halt: prices carried from the last day before it"
    elif row["split"]:
        reason = "split: the divisor absorbed every price change"
    else:
        prev = _row(conn, index_id, row["prev_date"])
        divisor = prev["divisor"]
        p = date.fromisoformat(row["prev_date"])
        old = [m[0] for m in members if m[2] <= p]  # members at the previous close
        then = prices_as_of(p, old, days, lookup)

    def contribution(m):
        cve, weight = m[0], m[1]
        if divisor is None or cve not in then:
            return None
        return weight * (now[cve] - then[cve]) / divisor

    if divisor is None:
        sort = "epss"  # no per-member contributions on this day

    def key(m):
        if sort == "epss":
            return (now.get(m[0], -1.0), m[0])
        c = contribution(m)
        return (abs(c) if c is not None else -1.0, m[0])

    top = heapq.nlargest(limit, members, key=key)
    return {
        "index_id": index_id, "name": INDEXES[index_id], "date": row["score_date"], "prev_date": row["prev_date"],
        "level": row["level"], "constituents": len(members), "sort": sort, "reason": reason,
        "members": [
            {"cve_id": cve, "vendor_project": v, "product": pr,
             "sector": SECTORS[sector_of(v, pr)] if v else NOT_IN_KEV, "in_kev": v is not None,
             "epss": now.get(cve), "was": then.get(cve), "contribution": contribution(m),
             "joined": joined.isoformat(), "ransomware": bool(rw)}
            for m in top for cve, _, joined, v, pr, rw in [m]
        ],
    }


# --- The daily report: templated, from the numbers ------------------------------------

def _pct(new, old):
    return (new / old - 1) * 100 if old else 0.0


def _moved(name, pct, level):
    """"The KEV Blue Chip rose 1.20% to 112.40", in words that match the size of the move."""
    if abs(pct) < 0.005:
        return f"{name} was unchanged at {level:.2f}"
    verb = ("surged" if pct >= 2 else "rose" if pct >= 0.25 else "edged up" if pct > 0
            else "edged down" if pct > -0.25 else "fell" if pct > -2 else "tumbled")
    return f"{name} {verb} {abs(pct):.2f}% to {level:.2f}"


def _n(count, word):
    return f"{count} {word}{'' if count == 1 else 's'}"


def _cve_name(c):
    """"Fortinet FortiOS CVE-2018-13379": vendor, product and ID, from an attribution row."""
    vendor, product = c.get("vendor_project") or "", c.get("product") or ""
    who = product if product.startswith(vendor) else f"{vendor} {product}".strip()  # not "Microsoft Microsoft"
    return f"{who} {c['cve_id']}" if who else c["cve_id"]


def report(conn, day=None):
    """The market close report for `day` (default: the latest computed day), built from
    index_daily, index_events and the KEV attribution. Deterministic: same numbers, same words.

    Every headline names something from that day's facts: the move, the top contributing
    CVE (vendor, product), the leading sector by contribution, an event (split, halt,
    rebalance, IPOs with one named) or the monthly re-scoring window. Market phrasing is
    fine; a cause the data does not show is not. The facts used are returned in "facts".
    Returns None if nothing has been computed for that day."""
    if day is None:
        day = conn.execute("SELECT max(score_date) FROM index_daily WHERE index_id = 'kev'").fetchone()[0]
        if day is None:
            return None
    rows = {r["index_id"]: r for r in _daily(conn, "WHERE score_date = %s", (day,))}
    kev = rows.get("kev")
    if kev is None:
        return None
    day_s = kev["score_date"]
    d = date.fromisoformat(day_s)
    events = _events(conn, "WHERE event_date = %s", (day,))
    kinds = sorted({e["kind"] for e in events if e["index_id"] in ("kev", "broad")})
    ipos = sorted({c for e in events if e["index_id"] == "kev" and e["kind"] == "addition" for c in (e["cves"] or [])})
    rebalance = next((e for e in events if e["index_id"] == "broad" and e["kind"] == "rebalance"), None)
    first_split = conn.execute("SELECT min(event_date) FROM index_events WHERE kind = 'split'").fetchone()[0]
    rescoring = bool(first_split and d > first_split and d.day in RESCORING_DAYS and not kev["halted"])

    prev = {r["index_id"]: r for r in _daily(conn, "WHERE score_date = %s", (kev["prev_date"],))} if kev["prev_date"] else {}
    change = {i: _pct(r["level"], prev[i]["level"]) for i, r in rows.items() if i in prev}
    sectors = sorted(((SECTORS[i.removeprefix("sector-")], change[i]) for i in rows
                      if i.startswith("sector-") and i in change and i != "sector-other"),
                     key=lambda x: -x[1])
    gap = (d - date.fromisoformat(kev["prev_date"])).days if kev["prev_date"] else 0
    resumed = kev["prev_date"] is not None and any(
        date.fromisoformat(kev["prev_date"]) < h < d for h in HALT_DAYS)
    if resumed:
        since = f" since {kev['prev_date']}, the last day before the halt"
    elif gap > 1:
        since = (f" in the week to {day_s} (a weekly move, from {kev['prev_date']}: history before the last "
                 "90 days is kept weekly)")
    else:
        since = ""
    facts = {"date": day_s, "prev_date": kev["prev_date"], "kev_level": kev["level"], "kev_change_pct": change.get("kev"),
             "broad_level": rows.get("broad", {}).get("level"), "broad_change_pct": change.get("broad"),
             "advancers": kev["advancers"], "decliners": kev["decliners"], "unchanged": kev["unchanged"],
             "fear_gauge": rows.get("broad", {}).get("volatility"), "ipos": ipos,
             "expected_exploited": kev["price_sum"], "halted": kev["halted"], "split": kev["split"],
             "interval_days": gap or None, "weekly": gap > 1 and not resumed, "resumed_after_halt": resumed,
             "events": kinds, "monthly_rescoring_window": rescoring,
             "top_contributor": None, "lead_sector": None, "ipo_named": None}
    paragraphs = []

    # A named IPO for the headline: the first listing with its vendor and product.
    ipo_tag = ""
    if ipos:
        v, p = conn.execute("SELECT vendor_project, product FROM kev WHERE cve_id = %s", (ipos[0],)).fetchone()
        facts["ipo_named"] = {"cve_id": ipos[0], "vendor_project": v, "product": p}
        more = f" and {len(ipos) - 1} more" if len(ipos) > 1 else ""
        ipo_tag = f"; {_n(len(ipos), 'IPO')}: {_cve_name({'cve_id': ipos[0], 'vendor_project': v, 'product': p})}{more}"

    if kev["prev_date"] is None:
        headline = f"Opening bell: KEV Blue Chip lists at 100 with {kev['constituents']:,} KEV CVEs (base day)."
        paragraphs.append(f"The index starts on {day_s} with {kev['constituents']} constituents, every KEV entry "
                          "scored by EPSS that day. Every later level is relative to this day.")
    elif kev["halted"]:
        headline = (f"Trading halt: EPSS feed anomaly ({min(HALT_DAYS)} to {max(HALT_DAYS)}); "
                    f"KEV Blue Chip held at {kev['level']:.2f} from {kev['prev_date']}.")
        paragraphs.append(f"FIRST's scores for {day_s} are part of a known anomaly ({min(HALT_DAYS)} to {max(HALT_DAYS)}: "
                          f"lower scores across most CVEs, recovering the day after). The KEV Blue Chip is held at "
                          f"{kev['level']:.2f}, its level on {kev['prev_date']}. No crash happened; the data did.")
    elif kev["split"]:
        models = dict(conn.execute(
            "SELECT score_date, model_version FROM epss_history_days WHERE score_date IN (%s, %s)",
            (kev["prev_date"], day_s)).fetchall())
        old_m, new_m = models.get(date.fromisoformat(kev["prev_date"])), models.get(d)
        headline = (f"Split: new EPSS model {new_m} replaces {old_m}; KEV Blue Chip held at {kev['level']:.2f} "
                    f"as {kev['advancers']:,} constituents re-price up and {kev['decliners']:,} down.")
        paragraphs.append(f"A new EPSS model shipped on {day_s}, so every score changed at once. That says more about "
                          f"the model than about attackers, so the divisor was reset (from {prev['kev']['divisor']:.4f} to "
                          f"{kev['divisor']:.4f}) and the KEV Blue Chip stays at {kev['level']:.2f}. Under the new model "
                          f"{kev['advancers']} constituents scored higher and {kev['decliners']} lower.")
    else:
        pct = change["kev"]
        mood = ("higher" if pct >= 0.25 else "lower" if pct <= -0.25 else "flat")
        att = attribution(conn, "kev", d)
        want_up = pct >= 0
        top = lead = None
        if att and att["contributions"]:
            top = next((c for c in att["contributions"] if (c["contribution"] > 0) == want_up), None)
            if mood == "flat":
                top = att["contributions"][0]  # the biggest mover either way
        if att and att["by_sector"]:
            lead = next((s for s in att["by_sector"] if (s["contribution"] > 0) == want_up and s["contribution"]), None)
        if top:
            facts["top_contributor"] = {k: top[k] for k in ("cve_id", "vendor_project", "product", "was", "now", "contribution")}
        if lead:
            facts["lead_sector"] = lead

        move = (top["now"] - top["was"]) * 100 if top else 0
        mover = (f"{_cve_name(top)} {'jumps' if move > 0 else 'drops'} {abs(move):.1f} pts" if top else None)
        if mood == "flat":
            flat = "±0.00%" if abs(pct) < 0.005 else f"{pct:+.2f}%"
            headline = (f"KEV Blue Chip flat at {kev['level']:.2f} ({flat}); biggest mover {mover}" if mover
                        else f"KEV Blue Chip unchanged at {kev['level']:.2f}: no constituent's score moved")
            headline += f", breadth {kev['advancers']} up / {kev['decliners']} down"
        else:
            direction = "higher" if mood == "higher" else "lower"
            verb = ("leads" if mood == "higher" else "drags")
            head = (f"{lead['sector']} {verb} KEV Blue Chip {abs(pct):.2f}% {direction}" if lead
                    else f"KEV Blue Chip {abs(pct):.2f}% {direction}")
            headline = head + (f" as {mover}" if mover else "")
        if facts["weekly"]:
            headline = f"Week to {day_s}: {headline}"
        if resumed:
            headline = (f"Trading resumes after the halt: KEV Blue Chip {pct:+.2f}% since {kev['prev_date']}"
                        + (f", led by {_cve_name(top)}" if top else ""))
        if rescoring:
            headline = f"Monthly re-scoring window: {headline}"
        if rebalance:
            headline += "; Broad Market rebalanced"
        headline += ipo_tag + "."

        sent = _moved("The KEV Blue Chip", pct, kev["level"]) + since
        if top:
            sent += (f"{'; the biggest single move was' if mood == 'flat' else ', led by'} "
                     f"{'a jump' if move > 0 else 'a drop'} of {abs(move):.1f} EPSS points in {top['cve_id']} "
                     f"({top['vendor_project']} {top['product']})")
        paragraphs.append(sent + ".")
        if lead:
            paragraphs.append(f"By contribution to the move, {lead['sector']} led ({lead['contribution']:+.3f} index points).")
        tone = "positive" if kev["advancers"] > kev["decliners"] else "negative" if kev["advancers"] < kev["decliners"] else "even"
        paragraphs.append(f"Breadth was {tone}, with {_n(kev['advancers'], 'advancer')} to "
                          f"{_n(kev['decliners'], 'decliner')} and {kev['unchanged']:,} unchanged.")
        if "broad" in change:
            paragraphs.append(_moved("The Broad Market", change["broad"], rows["broad"]["level"]) + ".")
        if sectors:
            best, worst = sectors[0], sectors[-1]
            paragraphs.append(f"Best sector index: {best[0]} ({best[1]:+.2f}%). Worst: {worst[0]} ({worst[1]:+.2f}%).")
        if resumed:
            paragraphs.append("Trading resumed after the halt. The move covers every day of it, so expect it to look bigger than a normal day's.")
        if rescoring:
            paragraphs.append("Since the June model change, EPSS re-scores many CVEs around the 24th of each month, "
                              "so large moves in this window are usually the model's schedule.")
        if rebalance:
            paragraphs.append(f"The Broad Market was rebalanced: {rebalance['note']}. The divisor absorbed it.")

    if ipos:
        names = ", ".join(ipos[:5]) + (f" and {len(ipos) - 5} more" if len(ipos) > 5 else "")
        paragraphs.append(f"{len(ipos)} IPO{'s' if len(ipos) != 1 else ''} (new KEV listing{'s' if len(ipos) != 1 else ''}): "
                          f"{names}. The divisor absorbed {'them' if len(ipos) != 1 else 'it'}, so the listing itself did not move the index.")
    if rows.get("broad", {}).get("volatility") is not None:
        paragraphs.append(f"The fear gauge reads {rows['broad']['volatility'] * 100:.2f} points.")
    paragraphs.append(f"Underneath the joke: the KEV basket's EPSS scores add up to {kev['price_sum']:.0f}, "
                      "the expected number of these CVEs exploited in the next 30 days, if EPSS is right.")
    return {"date": day_s, "headline": headline, "paragraphs": paragraphs, "facts": facts,
            "disclaimer": "Not security advice."}


# --- The analyst's note (feature #22) ---------------------------------------------------------

def analyst_note(conn, index_id, day):
    """The stored analyst note for one day (written by scripts/index_report.py), or None:
    no note for that day, or the index_reports table not created yet."""
    if not conn.execute("SELECT to_regclass('index_reports') IS NOT NULL").fetchone()[0]:
        return None
    row = conn.execute(
        """
        SELECT text, reasons, check_result, revised, model, created_at, tool_calls
        FROM index_reports WHERE index_id = %s AND score_date = %s
        """,
        (index_id, day),
    ).fetchone()
    if row is None:
        return None
    text, reasons, check, revised, model, created_at, calls = row
    return {
        "text": text, "reasons": reasons, "status": check.get("status"), "revised": revised,
        "check": {k: check.get(k) for k in ("ok", "unknown_cves", "mismatched", "unpaired", "numbers_checked", "first_draft")},
        "model": model, "created_at": created_at.isoformat(),
        "tools": [c["tool"] for c in calls],
    }
