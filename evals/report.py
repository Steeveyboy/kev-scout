"""HTML view of one eval run: per case, every repeat side by side, so you can
see how much the agent varies between runs of the same question.

Written by evals/run.py next to its JSON. To redraw an older result:
    uv run python -m evals.report evals/results/<file>.json
"""

import html
import json
import sys
from pathlib import Path
from statistics import mean, median

CSS = """
:root { color-scheme: light dark; --bg:#fbfbfa; --fg:#1d1d1b; --muted:#6b6b66; --line:#e4e3df; --card:#ffffff;
  --ok:#1f7a3f; --ok-bg:#e3f4e8; --bad:#b3261e; --bad-bg:#fbe9e7; --warn:#8a5a00; --warn-bg:#fdf1d6; --bar:#5b6bd6; }
@media (prefers-color-scheme: dark) { :root { --bg:#161615; --fg:#ececea; --muted:#9a9a94; --line:#2c2c2a; --card:#1e1e1c;
  --ok:#5cc47f; --ok-bg:#173322; --bad:#f28b82; --bad-bg:#3b1d1b; --warn:#f5c26b; --warn-bg:#3a2c10; --bar:#8f9bf0; } }
body { margin:0; background:var(--bg); color:var(--fg); font:14px/1.5 system-ui,sans-serif; }
main { max-width:1150px; margin:0 auto; padding:32px 20px 64px; }
h1 { font-size:22px; margin:0 0 4px; } h2 { font-size:17px; margin:0 0 2px; } h3 { font-size:14px; margin:0; }
.muted { color:var(--muted); } .mono { font-family:ui-monospace,monospace; font-size:12.5px; }
table { border-collapse:collapse; width:100%; font-variant-numeric:tabular-nums; margin:12px 0 32px; }
th { text-align:left; font-weight:600; color:var(--muted); font-size:12px; border-bottom:1px solid var(--line); padding:6px 8px; }
td { padding:6px 8px; border-bottom:1px solid var(--line); vertical-align:middle; }
.dots span { display:inline-block; width:12px; height:12px; border-radius:50%; margin-right:3px; vertical-align:-1px; }
.dot-ok { background:var(--ok); } .dot-bad { background:var(--bad); }
.case { border-top:1px solid var(--line); padding:24px 0; }
.q { font-size:15px; margin:6px 0; }
.runs { display:grid; grid-template-columns:repeat(auto-fit, minmax(330px, 1fr)); gap:12px; margin-top:12px; }
.run { background:var(--card); border:1px solid var(--line); border-radius:8px; padding:12px; }
.run.failed { border-color:var(--bad); }
.scores { display:flex; flex-wrap:wrap; gap:4px; margin:8px 0; }
.score { font-size:12px; padding:1px 7px; border-radius:10px; }
.s-ok { background:var(--ok-bg); color:var(--ok); } .s-bad { background:var(--bad-bg); color:var(--bad); }
.s-part { background:var(--warn-bg); color:var(--warn); }
.chips { display:flex; flex-wrap:wrap; gap:4px; margin:6px 0; }
.chip { font-family:ui-monospace,monospace; font-size:12px; padding:1px 6px; border-radius:4px; border:1px solid transparent; }
.c-hit { background:var(--ok-bg); color:var(--ok); }
.c-miss { border-color:var(--bad); color:var(--bad); text-decoration:line-through; }
.c-extra { background:var(--warn-bg); color:var(--warn); }
.calls { margin:6px 0; padding-left:18px; }
.time { display:flex; align-items:center; gap:8px; }
.bar { display:inline-block; height:8px; background:var(--bar); border-radius:4px; }
details summary { cursor:pointer; color:var(--muted); font-size:13px; }
details pre { white-space:pre-wrap; font:13px/1.5 system-ui,sans-serif; margin:8px 0 0; }
.legend { font-size:12px; }
"""

SCORE_LABELS = {
    "correct": "correct", "right_tool": "right tool", "tool_call_date": "date arg", "recall": "recall",
    "precision": "precision", "top_pick": "top pick", "order": "order", "epss_value": "EPSS value",
    "kev_status": "in KEV?", "admits_unknown": "admits unknown", "grounded": "grounded",
    "flags_stale_data": "flags stale", "technique": "technique",
}


def esc(x):
    return html.escape(str(x))


def score_pill(name, value):
    if value is None:
        return ""
    cls = "s-ok" if value == 1 else "s-bad" if value == 0 else "s-part"
    shown = f"{value:.0%}" if 0 < value < 1 else ("✓" if value == 1 else "✗")
    return f'<span class="score {cls}">{SCORE_LABELS.get(name, name)} {shown}</span>'


def cve_chips(answer_cves, ref):
    """Expected CVEs: found (green) or missing (struck out). Then extras the answer added."""
    required = ref.get("required", [])
    allowed = set(ref.get("allowed", required))
    chips = [f'<span class="chip {"c-hit" if c in answer_cves else "c-miss"}">{c}</span>' for c in required]
    chips += [f'<span class="chip c-extra" title="not expected">{c}</span>'
              for c in sorted(answer_cves - allowed)]
    chips += [f'<span class="chip c-hit" title="allowed, not required">{c}</span>'
              for c in sorted((answer_cves & allowed) - set(required))]
    return f'<div class="chips">{"".join(chips)}</div>' if chips else '<p class="muted">no CVEs expected or named</p>'


def expectation(ref):
    """One line on what a right answer looks like."""
    if ref.get("kind") == "lookup":
        if not ref.get("found"):
            return "<b>trap</b>: this CVE does not exist; the answer should say so and give no score"
        return f"EPSS {ref['epss']:.3f}, {'in' if ref['in_kev'] else 'not in'} KEV"
    if ref.get("kind") in ("filter", "prioritize") and not ref.get("required"):
        return "<b>trap</b>: nothing matches; the answer should say so and name no CVEs"
    if ref.get("kind") == "search":
        return f"ATT&amp;CK technique {esc(', '.join(ref['techniques']))}"
    n = len(ref.get("required", []))
    return f"{n} CVEs expected{' in this order' if ref.get('kind') == 'prioritize' else ''}"


def mean_of(runs, name):
    values = [r["scores"].get(name) for r in runs if r["scores"].get(name) is not None]
    return f"{mean(values):.2f}" if values else "—"


def run_card(r, title, slowest):
    """One agent run: scores, tool calls, CVE chips and the answer. slowest sets the time bar's scale."""
    from evals.graders import cves_in  # local import: keeps `python -m evals.report` light

    out = r["outputs"]
    pills = "".join(score_pill(n, v) for n, v in r["scores"].items())
    calls = "".join(f'<li class="mono">{esc(c["tool"])}({esc(json.dumps(c["arguments"]))})</li>'
                    for c in out["tool_calls"]) or '<li class="muted">no tool calls</li>'
    secs = out.get("seconds", 0)
    tokens = f' · {out["tokens"]:,} tokens' if out.get("tokens") else ""
    error = f'<p class="s-bad score">error: {esc(out["error"])}</p>' if out.get("error") else ""
    return (
        f'<div class="run {"" if r["scores"]["correct"] == 1 else "failed"}">'
        f'<div class="time"><h3>{esc(title)}</h3>'
        f'<span class="bar" style="width:{max(4, 140 * secs / slowest):.0f}px"></span>'
        f'<span class="muted">{secs}s{tokens}</span></div>'
        f'<div class="scores">{pills}</div>{error}'
        f'<ol class="calls">{calls}</ol>'
        f'{cve_chips(cves_in(out["answer"]), r["ref"])}'
        f'<details><summary>answer</summary><pre>{esc(out["answer"])}</pre></details></div>'
    )


def render(model, runs):
    by_case = {}
    for r in runs:
        by_case.setdefault(r["case"], []).append(r)
    slowest = max((r["outputs"].get("seconds", 0) for r in runs), default=1) or 1
    first_ref = runs[0]["ref"] if runs else {}

    # Summary: one row per case.
    rows = []
    for case_id, case_runs in by_case.items():
        dots = "".join(f'<span class="{"dot-ok" if r["scores"]["correct"] == 1 else "dot-bad"}" title="run {r["repeat"] + 1}"></span>'
                       for r in case_runs)
        secs = [r["outputs"].get("seconds", 0) for r in case_runs]
        ncalls = [len(r["outputs"]["tool_calls"]) for r in case_runs]
        rows.append(
            f'<tr><td><a href="#{esc(case_id)}">{esc(case_id)}</a></td>'
            f'<td class="mono">{esc(case_runs[0]["ref"].get("expect_tool", "—"))}</td>'
            f'<td class="dots">{dots}</td><td>{mean_of(case_runs, "right_tool")}</td>'
            f'<td>{mean_of(case_runs, "recall")}</td><td>{mean_of(case_runs, "precision")}</td>'
            f'<td>{mean_of(case_runs, "grounded")}</td>'
            f'<td>{median(secs):.1f}s <span class="muted">({min(secs):.0f}–{max(secs):.0f})</span></td>'
            f'<td>{median(ncalls):g}</td></tr>'
        )
    total_ok = sum(r["scores"]["correct"] == 1 for r in runs)

    # Detail: one card per run.
    sections = []
    for case_id, case_runs in by_case.items():
        ref = case_runs[0]["ref"]
        cards = [run_card(r, f"Run {r['repeat'] + 1}", slowest) for r in case_runs]
        question = case_runs[0].get("question", "")
        sections.append(
            f'<section class="case" id="{esc(case_id)}"><h2>{esc(case_id)}</h2>'
            f'{f"<p class=q>{esc(question)}</p>" if question else ""}'
            f'<p class="muted">expects <span class="mono">{esc(ref.get("expect_tool", "—"))}</span>'
            f' · {expectation(ref)}</p>'
            f'<div class="runs">{"".join(cards)}</div></section>'
        )

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>kev-scout agent eval · {esc(model)}</title><style>{CSS}</style></head><body><main>
<h1>Agent eval · <span class="mono">{esc(model)}</span></h1>
<p class="muted">Run on {esc(first_ref.get("today", "?"))}; KEV data up to {esc(first_ref.get("data_until", "?"))}.
{total_ok} of {len(runs)} runs fully correct. Each dot is one run of the same question.</p>
<table><thead><tr><th>Case</th><th>Expected tool</th><th>Correct per run</th><th>Right tool</th><th>Recall</th>
<th>Precision</th><th>Grounded</th><th>Time (median, range)</th><th>Tool calls</th></tr></thead>
<tbody>{"".join(rows)}</tbody></table>
<p class="legend muted">CVE chips: <span class="chip c-hit">found</span> <span class="chip c-miss">missing</span>
<span class="chip c-extra">not expected</span></p>
{"".join(sections)}
</main></body></html>
"""


def write(path, model, runs):
    path = Path(path)
    path.write_text(render(model, runs))
    return path


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: python -m evals.report evals/results/<file>.json")
    src = Path(sys.argv[1])
    data = json.loads(src.read_text())
    print(write(src.with_suffix(".html"), data["model"], data["runs"]))


if __name__ == "__main__":
    main()
