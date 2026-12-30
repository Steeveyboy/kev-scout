"""Matrix report over several eval runs: models x ablation conditions, then the
same grid for every case, where a click shows each model's answers.

    uv run python -m evals.compare                        # every file in evals/results/
    uv run python -m evals.compare evals/results/a.json evals/results/b.json

Written to evals/results/compare.html. No model or database is needed. When
several files cover the same model, condition and case, the newest one wins, so
one case can be re-run without repeating the whole sweep. evals/run.py --sweep
passes only its own files.

Runs that failed with an error (API down, rate limit) are counted separately and
left out of the scores, so a flaky endpoint does not read as a weak model.
"""

import json
import sys
from pathlib import Path
from statistics import mean, median

from evals.report import CSS, esc, expectation, run_card

RESULTS = Path(__file__).parent / "results"
TOOLS = ["filter_kev", "prioritize", "epss_score", "search_docs"]  # column order

EXTRA_CSS = """
td.cell, th.cell { text-align:center; }
button.pick { font:inherit; color:inherit; cursor:pointer; border:1px solid var(--line); border-radius:6px;
  background:var(--card); padding:4px 10px; width:100%; }
button.pick:hover { border-color:var(--bar); } button.pick.on { outline:2px solid var(--bar); }
.big { font-size:18px; font-weight:600; }
.warn { background:var(--warn-bg); color:var(--warn); padding:8px 12px; border-radius:6px; }
.group { display:none; }
"""

# A click on a cell, a model name or a condition heading shows the matching groups of its case.
SCRIPT = """
document.addEventListener('click', e => {
  const b = e.target.closest('button.pick');
  if (!b) return;
  const section = b.closest('section');
  const wasOn = b.classList.contains('on');
  section.querySelectorAll('button.pick').forEach(x => x.classList.remove('on'));
  b.classList.toggle('on', !wasOn);
  section.querySelectorAll('.group').forEach(g => {
    const match = (!b.dataset.m || g.dataset.m === b.dataset.m) && (!b.dataset.c || g.dataset.c === b.dataset.c);
    g.style.display = !wasOn && match ? 'block' : 'none';
  });
});
"""


def condition(drop):
    """Column name for a list of dropped tools."""
    if not drop:
        return "all tools"
    if set(drop) == set(TOOLS):
        return "no tools"
    return " ".join(f"-{name}" for name in drop)


def load(paths):
    """{(model, condition, case): [runs]}; a later file replaces an earlier one's cell.

    Only evals/run.py's files count. The other suites write to the same folder and
    mark their files with a "suite" key (run_analyst.py: "analyst", run_injection.py:
    "injection"); their runs have other outputs and scores, so they are skipped."""
    cells = {}
    for path in sorted(Path(p) for p in paths):  # file names start with the time
        data = json.loads(path.read_text())
        if data.get("suite"):
            continue
        found = {}
        for run in data.get("runs", []):
            found.setdefault((data["model"], condition(data.get("drop", [])), run["case"]), []).append(run)
        cells.update(found)
    return cells


def columns(cells):
    """Conditions present, in a fixed order: all tools, one dropped at a time, none, anything else."""
    order = [condition([])] + [condition([t]) for t in TOOLS] + [condition(TOOLS)]
    present = {c for _, c, _ in cells}
    return [c for c in order if c in present] + sorted(present - set(order))


def summarize(runs):
    """Scores over the runs that did not error. None where nothing applies."""
    ok = [r for r in runs if not r["outputs"].get("error")]

    def score(name):
        values = [r["scores"][name] for r in ok if r["scores"].get(name) is not None]
        return mean(values) if values else None

    tokens = [r["outputs"]["tokens"] for r in ok if r["outputs"].get("tokens")]
    return {
        "correct": score("correct"), "grounded": score("grounded"), "admits_unknown": score("admits_unknown"),
        "seconds": median(r["outputs"].get("seconds", 0) for r in ok) if ok else None,
        "tokens": mean(tokens) if tokens else None,
        "runs": len(ok), "errors": len(runs) - len(ok), "cases": len({r["case"] for r in runs}),
    }


def pct(value):
    return "—" if value is None else f"{value:.0%}"


def tone(value):
    if value is None:
        return ""
    return "s-ok" if value >= 0.8 else "s-bad" if value < 0.5 else "s-part"


def summary_table(cells, models, conditions):
    head = "".join(f'<th class="cell">{esc(c)}</th>' for c in conditions)
    rows = []
    for model in models:
        tds = []
        for cond in conditions:
            runs = [r for (m, c, _), rs in cells.items() if (m, c) == (model, cond) for r in rs]
            if not runs:
                tds.append('<td class="cell muted">not run</td>')
                continue
            s = summarize(runs)
            errors = f'<br><span class="score s-bad">{s["errors"]} errors</span>' if s["errors"] else ""
            speed = "—" if s["seconds"] is None else f'{s["seconds"]:.1f}s'
            tokens = "—" if s["tokens"] is None else f'{s["tokens"]:,.0f} tok'
            tds.append(
                f'<td class="cell {tone(s["correct"])}"><span class="big">{pct(s["correct"])}</span><br>'
                f'grounded {pct(s["grounded"])}<br>unknown {pct(s["admits_unknown"])}<br>'
                f'{speed} · {tokens}<br>{s["cases"]} cases, {s["runs"]} runs{errors}</td>'
            )
        rows.append(f'<tr><td class="mono">{esc(model)}</td>{"".join(tds)}</tr>')
    return f"<table><thead><tr><th>Model</th>{head}</tr></thead><tbody>{''.join(rows)}</tbody></table>"


def case_section(case_id, cells, models, conditions, slowest):
    any_run = next(rs[0] for (_, _, case), rs in cells.items() if case == case_id)
    head = "".join(f'<th class="cell"><button class="pick" data-c="{esc(c)}">{esc(c)}</button></th>'
                   for c in conditions)
    rows, groups = [], []
    for model in models:
        tds = []
        for cond in conditions:
            runs = cells.get((model, cond, case_id))
            if not runs:
                tds.append('<td class="cell muted">—</td>')
                continue
            s = summarize(runs)
            passed = sum(r["scores"]["correct"] == 1 for r in runs if not r["outputs"].get("error"))
            label = f'{passed}/{s["runs"]}' if s["runs"] else "error"
            tds.append(f'<td class="cell"><button class="pick {tone(s["correct"])}" data-m="{esc(model)}" '
                       f'data-c="{esc(cond)}">{label}</button></td>')
            cards = "".join(run_card(r, f"Run {r['repeat'] + 1}", slowest) for r in runs)
            groups.append(f'<div class="group" data-m="{esc(model)}" data-c="{esc(cond)}">'
                          f'<h3><span class="mono">{esc(model)}</span> · {esc(cond)}</h3>'
                          f'<div class="runs">{cards}</div></div>')
        rows.append(f'<tr><td><button class="pick mono" data-m="{esc(model)}">{esc(model)}</button></td>'
                    f'{"".join(tds)}</tr>')
    return (
        f'<section class="case" id="{esc(case_id)}"><h2>{esc(case_id)}</h2>'
        f'<p class="q">{esc(any_run.get("question", ""))}</p>'
        f'<p class="muted">expects <span class="mono">{esc(any_run["ref"].get("expect_tool", "—"))}</span>'
        f' · {expectation(any_run["ref"])}</p>'
        f"<table><thead><tr><th>Model</th>{head}</tr></thead><tbody>{''.join(rows)}</tbody></table>"
        f'{"".join(groups)}</section>'
    )


def render(cells):
    models = sorted({m for m, _, _ in cells})
    conditions = columns(cells)
    cases = list(dict.fromkeys(case for _, _, case in cells))
    runs = [r for rs in cells.values() for r in rs]
    slowest = max((r["outputs"].get("seconds", 0) for r in runs), default=1) or 1
    days = sorted({f'{r["ref"].get("today")} (KEV up to {r["ref"].get("data_until")})' for r in runs})
    warning = "" if len(days) == 1 else (
        f'<p class="warn">These runs are not from one day and data snapshot: {esc("; ".join(days))}. '
        "Expected answers can differ between them.</p>")
    sections = "".join(case_section(case, cells, models, conditions, slowest) for case in cases)
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>kev-scout eval matrix</title><style>{CSS}{EXTRA_CSS}</style></head><body><main>
<h1>Models × tool ablation</h1>
<p class="muted">{len(models)} model(s), {len(conditions)} condition(s), {len(cases)} case(s).
Big number: share of runs fully correct. A column with fewer cases is not comparable with the others.</p>
{warning}
{summary_table(cells, models, conditions)}
<p class="muted">Below, one grid per case (runs passed / run). Click a cell for that model's answers, a condition
heading to compare models, or a model name to compare conditions.</p>
{sections}
</main><script>{SCRIPT}</script></body></html>
"""


def write(paths, out=RESULTS / "compare.html"):
    cells = load(paths)
    if not cells:
        raise SystemExit("no agent eval results to compare")
    out = Path(out)
    out.write_text(render(cells))
    return out


if __name__ == "__main__":
    print(write(sys.argv[1:] or RESULTS.glob("*.json")))
