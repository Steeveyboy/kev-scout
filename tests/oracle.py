"""The independent answer that filter_kev and prioritize are checked against.

It does not reuse the tools' SQL: every KEV row (joined to EPSS) is loaded
once, then filtered and sorted in plain Python. If both agree, the SQL means
what we think it means. A property check ("every row returned is due before
X") cannot see rows the query wrongly left out; this can.
"""

from datetime import date


def load_rows(conn):
    rows = conn.execute(
        """
        SELECT k.cve_id, k.vendor_project, k.product, k.date_added, k.due_date,
               k.ransomware_use, k.cwes, e.epss
        FROM kev k LEFT JOIN epss e USING (cve_id)
        """
    ).fetchall()
    keys = ["cve_id", "vendor_project", "product", "date_added", "due_date", "ransomware_use", "cwes", "epss"]
    return [dict(zip(keys, r)) for r in rows]


def matches(row, vendor=None, product=None, added_since=None, ransomware_only=False, due_before=None, cwe=None):
    if cwe is not None:
        cwe = "CWE-" + cwe.strip().upper().removeprefix("CWE-")
    return (
        (vendor is None or vendor.lower() in row["vendor_project"].lower())
        and (product is None or product.lower() in row["product"].lower())
        and (added_since is None or row["date_added"] >= date.fromisoformat(added_since))
        and (not ransomware_only or row["ransomware_use"] == "Known")
        and (due_before is None or (row["due_date"] is not None and row["due_date"] < date.fromisoformat(due_before)))
        and (cwe is None or cwe in row["cwes"])
    )


def expected_filter(rows, limit, **filters):
    """(total count, first `limit` rows) in filter_kev's order: newest first, then CVE ID."""
    hits = [r for r in rows if matches(r, **filters)]
    hits.sort(key=lambda r: r["cve_id"])
    hits.sort(key=lambda r: r["date_added"], reverse=True)  # stable sort keeps CVE ID order within a day
    return len(hits), hits[:limit]


def expected_priority(rows, limit, **filters):
    """(total count, first `limit` rows) in prioritize's order."""
    hits = [r for r in rows if matches(r, **filters)]
    hits.sort(
        key=lambda r: (
            r["ransomware_use"] != "Known",                    # ransomware first
            r["epss"] is None, -(r["epss"] or 0),               # EPSS high to low, unscored last
            r["due_date"] is None, r["due_date"] or date.max,   # earliest due date
            r["cve_id"],
        )
    )
    return len(hits), hits[:limit]


def diff_kev(old_catalog, new_catalog):
    """(added, removed) CVE IDs between two KEV snapshots, each sorted.

    The catalogs are CISA's JSON (a dict with "vulnerabilities"). Checked against
    what scripts/ingest.py records in kev_seen, which compares the database's
    memory of earlier runs, not two files.
    """
    old = {v["cveID"] for v in old_catalog["vulnerabilities"]}
    new = {v["cveID"] for v in new_catalog["vulnerabilities"]}
    return sorted(new - old), sorted(old - new)
