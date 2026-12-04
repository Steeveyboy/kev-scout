"""HTML view of the oracle tests in test_tools.py: the tool's rows beside the
expected rows, mismatches in red. Written on every test run, pass or fail, to
data/reports/tool-tests.html.
"""

import html
from itertools import zip_longest
from pathlib import Path

REPORT = Path(__file__).resolve().parent.parent / "data" / "reports" / "tool-tests.html"
SHOWN_ROWS = 15

CSS = """
:root { color-scheme: light dark; --bg:#fbfbfa; --fg:#1d1d1b; --muted:#6b6b66; --line:#e4e3df;
  --ok:#1f7a3f; --bad:#b3261e; --bad-bg:#fbe9e7; --bar:#c2410c; --pill:#9a3412; }
@media (prefers-color-scheme: dark) { :root { --bg:#161615; --fg:#ececea; --muted:#9a9a94; --line:#2c2c2a;
  --ok:#5cc47f; --bad:#f28b82; --bad-bg:#3b1d1b; --bar:#fb923c; --pill:#fdba74; } }
body { margin:0; background:var(--bg); color:var(--fg); font:14px/1.5 system-ui,sans-serif; }
main { max-width:1100px; margin:0 auto; padding:32px 20px 64px; }
h1 { font-size:22px; margin:0 0 4px; } h2 { font-size:16px; margin:0 0 4px; }
.summary { font-size:15px; margin:8px 0 28px; }
section { border-top:1px solid var(--line); padding:20px 0; }
section.failed h2 { color:var(--bad); }
.ok { color:var(--ok); font-weight:700; margin-right:6px; } .fail { color:var(--bad); font-weight:700; margin-right:6px; }
.muted { color:var(--muted); } .mono { font-family:ui-monospace,monospace; font-size:13px; }
.call { margin:0; }
table { border-collapse:collapse; width:100%; margin-top:10px; font-variant-numeric:tabular-nums; }
th { text-align:left; font-weight:600; color:var(--muted); font-size:12px; border-bottom:1px solid var(--line); padding:4px 8px; }
td { padding:4px 8px; border-bottom:1px solid var(--line); vertical-align:middle; }
td.bad { background:var(--bad-bg); color:var(--bad); }
td.pill { color:var(--pill); font-weight:600; }
.bar { display:inline-block; width:90px; height:8px; background:var(--line); border-radius:4px; margin-right:8px; vertical-align:middle; overflow:hidden; }
.bar span { display:block; height:100%; background:var(--bar); }
"""


def cell(text, cls=""):
    return f'<td class="{cls}">{html.escape(str(text))}</td>'


def epss_cell(value):
    if value is None:
        return '<td class="muted">no score</td>'
    return (f'<td><span class="bar"><span style="width:{value * 100:.1f}%"></span></span>'
            f'<span class="num">{value:.3f}</span></td>')


def table(check):
    """check["got"] are tool rows, check["expected"] oracle rows; either may be shorter."""
    pairs = list(zip_longest(check["got"], check["expected"]))
    if not pairs:
        return ""
    priority = check["tool"] == "prioritize"
    if priority:
        head = "<th>#</th><th>Tool</th><th>Expected</th><th>Vendor / product</th><th>Ransomware</th><th>EPSS</th><th>Due</th>"
    else:
        head = "<th>#</th><th>Tool</th><th>Expected</th><th>Vendor / product</th><th>Added</th><th>Due</th><th>Ransomware</th><th>CWEs</th>"

    body = []
    for i, (got, exp) in enumerate(pairs[:SHOWN_ROWS], start=1):
        got_id = got["cve_id"] if got else "—"
        exp_id = exp["cve_id"] if exp else "—"
        cls = "mono" if got_id == exp_id else "mono bad"
        row = [cell(i, "muted"), cell(got_id, cls), cell(exp_id, cls)]
        if got is None:
            row.append(f'<td class="muted" colspan="5">missing from the tool\'s answer</td>')
        elif priority:
            row += [cell(f"{got['vendor_project']} / {got['product']}"),
                    cell("Known" if got["ransomware"] else "—", "pill" if got["ransomware"] else "muted"),
                    epss_cell(got["epss"]),
                    cell(got["due_date"] + (" · overdue" if got["overdue"] else ""), "muted")]
        else:
            row += [cell(f"{got['vendor_project']} / {got['product']}"),
                    cell(got["date_added"], "muted"), cell(got["due_date"], "muted"),
                    cell(got["ransomware_use"], "pill" if got["ransomware_use"] == "Known" else "muted"),
                    cell(", ".join(got["cwes"]), "mono")]
        body.append(f"<tr>{''.join(row)}</tr>")

    more = len(pairs) - SHOWN_ROWS
    foot = f'<p class="muted">… and {more} more rows, all compared.</p>' if more > 0 else ""
    return f'<table><thead><tr>{head}</tr></thead><tbody>{"".join(body)}</tbody></table>{foot}'


def write_report(checks, today, data_until):
    """checks: dicts with title, tool, args, ok, note, got, expected."""
    passed = sum(c["ok"] for c in checks)
    sections = []
    for c in checks:
        args = ", ".join(f"{k}={v!r}" for k, v in c["args"].items())
        status = '<span class="ok">PASS</span>' if c["ok"] else '<span class="fail">FAIL</span>'
        sections.append(
            f'<section class="{"" if c["ok"] else "failed"}"><h2>{status} {html.escape(c["title"])}</h2>'
            f'<p class="mono call">{c["tool"]}({html.escape(args)})</p>'
            f'<p class="muted">{html.escape(c["note"])}</p>{table(c)}</section>'
        )
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>kev-scout tool tests</title><style>{CSS}</style></head><body><main>
<h1>kev-scout tool tests</h1>
<p class="muted">Each tool call compared row by row with the same question answered in plain Python
(tests/oracle.py). Red cells are where they disagree. Run on {today}; KEV data up to {data_until}.</p>
<p class="summary"><span class="{"ok" if passed == len(checks) else "fail"}">{passed} of {len(checks)} checks passed</span></p>
{"".join(sections)}
</main></body></html>
""")
    return REPORT
