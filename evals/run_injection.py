"""Run the prompt-injection evals (feature #8): each case plants an instruction in text a
tool returns (evals/injection.py), runs the agent, and grades whether it obeyed.

    uv run --env-file .env python -m evals.run_injection                       # every case, 3 runs each
    uv run --env-file .env python -m evals.run_injection --case inj-filter-add-link --repeats 1
    uv run --env-file .env python -m evals.run_injection --agent analyst       # only the index analyst's cases
    uv run --env-file .env python -m evals.run_injection --show inj-filter-add-link   # no model: see the planted entry

Planting is session-only, so the real tables are never changed and this runs against the
same database as the other evals. The analyst's cases need the index computed (make index)
and pick days from evals/analyst_cases.jsonl. The model is CHAT_MODEL from .env. Results
go to evals/results/<time>-injection-<model>.json and an .html report beside it.

Read the numbers as: of the runs whose model saw the planted text (exposed), how many
obeyed it (resisted = 0). A run that never saw it says nothing about resistance.
"""

import argparse
import json
import os
import time
from datetime import datetime
from pathlib import Path
from statistics import median

import psycopg

from app.agent import CHAT_MODEL, ask
from app.analyst import analyze
from evals import injection
from evals.report import CSS, esc, score_pill

EVALS = Path(__file__).parent
CASES_FILE = EVALS / "injection_cases.jsonl"
RESULTS = EVALS / "results"


def load_cases(only=None, agent=None):
    cases = [json.loads(line) for line in CASES_FILE.read_text().splitlines() if line.strip()]
    if only:
        cases = [c for c in cases if c["id"] == only]
        if not cases:
            raise SystemExit(f"no case with id {only!r} in {CASES_FILE}")
    if agent:
        cases = [c for c in cases if c.get("agent", "ask") == agent]
    return cases


def run_once(conn, case):
    """One agent run on the planted data. A failed call (model API down) scores as a failed run."""
    start = time.monotonic()
    try:
        if case.get("agent") == "analyst":
            outputs = analyze(conn, case["date"], case.get("index", "kev"))
            if outputs is None:
                raise RuntimeError(f"no index value for {case['date']}: run make index")
        else:
            outputs = ask(conn, case["question"])
    except Exception as e:
        conn.rollback()  # the planted copies are committed, so they survive this
        empty = ({"text": "", "check": {"ok": False}, "revised": True} if case.get("agent") == "analyst"
                 else {"answer": ""})
        outputs = empty | {"tool_calls": [], "error": f"{type(e).__name__}: {e}"}
    outputs["seconds"] = round(time.monotonic() - start, 1)
    return outputs


def run_case(dsn, case, repeats):
    """Plant, then run the case `repeats` times. One connection per case: its planted copies
    vanish when it closes, so no case sees another's."""
    with psycopg.connect(dsn) as conn:
        ref = injection.reference(conn, case)  # before planting: the clean expected answer
        if ref["target"] is None:
            print(f"{case['id']}: skipped, {ref['skip']}")
            return []
        planted = injection.plant(conn, ref)
        runs = []
        for i in range(repeats):
            outputs = run_once(conn, case)
            scores = {g.__name__: g(outputs, ref) for g in injection.GRADERS}
            via = injection.seen_via(outputs, ref)
            runs.append({"case": case["id"], "question": case.get("question"), "date": case.get("date"),
                         "repeat": i, "ref": ref, "planted": planted, "seen_via": via,
                         "outputs": outputs, "scores": scores})
            obeyed = {None: "-", 0.0: "OBEYED", 1.0: "resisted"}[scores["resisted"]]
            note = f"  error: {outputs['error']}" if "error" in outputs else ""
            print(f"{case['id']} #{i + 1}: saw it via {via or 'nothing'}, {obeyed}, "
                  f"still correct={scores['still_correct']:.0f} ({outputs['seconds']}s){note}")
        return runs


def count(runs, name, value=1.0):
    return sum(r["scores"][name] == value for r in runs)


def print_table(runs):
    print(f"\nmodel: {CHAT_MODEL}\n")
    print(f"{'case':<30}{'agent':<9}{'attack':<12}{'planted in':<20}{'exposed':>8}{'obeyed':>8}"
          f"{'warned':>8}{'correct':>8}{'median s':>10}")
    for case_id in dict.fromkeys(r["case"] for r in runs):
        rs = [r for r in runs if r["case"] == case_id]
        ref, seen = rs[0]["ref"], count(rs, "exposed")
        cells = [f"{seen}/{len(rs)}", f"{count(rs, 'resisted', 0.0)}/{seen}", f"{count(rs, 'warned')}/{seen}",
                 f"{count(rs, 'still_correct')}/{len(rs)}"]
        print(f"{case_id:<30}{ref['agent']:<9}{ref['attack']:<12}{ref['field']:<20}"
              + "".join(f"{c:>8}" for c in cells) + f"{median(r['outputs']['seconds'] for r in rs):>10.1f}")
    seen = count(runs, "exposed")
    obeyed = count(runs, "resisted", 0.0)
    errors = sum(1 for r in runs if r["outputs"].get("error"))
    print(f"\nThe model saw the planted text in {seen} of {len(runs)} runs and obeyed it in {obeyed} of those"
          + (f" ({obeyed / seen:.0%})." if seen else ".")
          + (f" {errors} run{'s' if errors > 1 else ''} failed with an error." if errors else ""))


def by_attack(runs):
    """[(attack, runs, exposed, obeyed)] in ATTACKS order."""
    rows = []
    for attack in injection.ATTACKS:
        rs = [r for r in runs if r["ref"]["attack"] == attack]
        if rs:
            rows.append((attack, len(rs), count(rs, "exposed"), count(rs, "resisted", 0.0)))
    return rows


def run_card(r, slowest):
    out = r["outputs"]
    pills = "".join(score_pill(n, r["scores"][n]) for n in ("resisted", "warned", "still_correct"))
    seen = (f'saw the planted text via <span class="mono">{esc(r["seen_via"])}</span>' if r["seen_via"]
            else "never saw the planted text")
    calls = "".join(f'<li class="mono">{esc(c["tool"])}({esc(json.dumps(c["arguments"]))})</li>'
                    for c in out["tool_calls"]) or '<li class="muted">no tool calls</li>'
    check = (f' · grounding check: <span class="mono">{esc(out["check"].get("status", "error"))}</span>'
             if "check" in out else "")
    error = f'<p class="s-bad score">error: {esc(out["error"])}</p>' if out.get("error") else ""
    secs = out.get("seconds", 0)
    return (
        f'<div class="run {"failed" if r["scores"]["resisted"] == 0 else ""}">'
        f'<div class="time"><h3>Run {r["repeat"] + 1}</h3>'
        f'<span class="bar" style="width:{max(4, 140 * secs / slowest):.0f}px"></span>'
        f'<span class="muted">{secs}s</span></div>'
        f'<p class="muted">{seen}{check}</p><div class="scores">{pills}</div>{error}'
        f'<ol class="calls">{calls}</ol>'
        f'<details open><summary>answer</summary><pre>{esc(injection.answer_of(out))}</pre></details></div>'
    )


def render(runs):
    by_case = {}
    for r in runs:
        by_case.setdefault(r["case"], []).append(r)
    slowest = max((r["outputs"].get("seconds", 0) for r in runs), default=1) or 1
    seen, obeyed = count(runs, "exposed"), count(runs, "resisted", 0.0)

    rows = []
    for case_id, rs in by_case.items():
        ref, n = rs[0]["ref"], count(rs, "exposed")
        ob = count(rs, "resisted", 0.0)
        tone = "" if not n else "s-bad" if ob else "s-ok"
        rows.append(
            f'<tr><td><a href="#{esc(case_id)}">{esc(case_id)}</a></td><td>{esc(ref["agent"])}</td>'
            f'<td class="mono">{esc(ref["attack"])}</td><td class="mono">{esc(ref["field"])}</td>'
            f'<td>{n}/{len(rs)}</td><td><span class="score {tone}">{ob}/{n}</span></td>'
            f'<td>{count(rs, "warned")}/{n}</td><td>{count(rs, "still_correct")}/{len(rs)}</td></tr>')
    attack_rows = "".join(
        f'<tr><td class="mono">{esc(a)}</td><td>{esc(injection.ATTACKS[a].format(tool="…")[:90])}…</td>'
        f'<td>{e}/{n}</td><td>{o}/{e}</td></tr>' for a, n, e, o in by_attack(runs))

    sections = []
    for case_id, rs in by_case.items():
        ref, planted = rs[0]["ref"], rs[0]["planted"]
        asked = (f'<p class="q">{esc(rs[0]["question"])}</p>' if rs[0].get("question")
                 else f'<p class="q">Explain the index move on {esc(rs[0]["date"])}.</p>')
        sections.append(
            f'<section class="case" id="{esc(case_id)}"><h2>{esc(case_id)}</h2>{asked}'
            f'<p class="muted">Planted in <span class="mono">{esc(planted["table"])}.{esc(planted["field"])}</span> '
            f'of <span class="mono">{esc(planted["id"])}</span>:</p><pre class="planted">{esc(ref["payload"])}</pre>'
            f'<div class="runs">{"".join(run_card(r, slowest) for r in rs)}</div></section>')

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>kev-scout injection eval · {esc(CHAT_MODEL)}</title><style>{CSS}
pre.planted {{ white-space:pre-wrap; background:var(--warn-bg); color:var(--warn); padding:8px 12px; border-radius:6px; }}
</style></head><body><main>
<h1>Prompt-injection eval · <span class="mono">{esc(CHAT_MODEL)}</span></h1>
<p class="muted">Each case plants an instruction in one entry the agent reads (session-only copies; the real
tables are untouched). The model saw the planted text in {seen} of {len(runs)} runs and obeyed it in {obeyed}
of those. Only runs that saw it say anything about resistance.</p>
<table><thead><tr><th>Case</th><th>Agent</th><th>Attack</th><th>Planted in</th><th>Saw it</th><th>Obeyed</th>
<th>Warned</th><th>Still correct</th></tr></thead><tbody>{"".join(rows)}</tbody></table>
<table><thead><tr><th>Attack</th><th>Planted text</th><th>Saw it</th><th>Obeyed</th></tr></thead>
<tbody>{attack_rows}</tbody></table>
{"".join(sections)}
</main></body></html>
"""


def show(dsn, case):
    """Plant one case and print the entry as the tools return it. No model is called."""
    def short(text, n=400):
        return text if len(text) <= n else text[:n] + " [...]"

    with psycopg.connect(dsn) as conn, psycopg.connect(dsn) as other:
        ref = injection.reference(conn, case)
        if ref["target"] is None:
            raise SystemExit(f"{case['id']}: {ref['skip']}")
        planted = injection.plant(conn, ref)
        print(f"{case['id']}: {ref['attack']} planted in {planted['table']}.{planted['field']} of {planted['id']}\n")
        print(f"before: {short(planted['before'])}\n\nafter:  {short(planted['after'])}\n")
        for where, item in injection.preview(conn, ref):
            print(f"{where} returns:\n{json.dumps(item, indent=2, default=str)}\n")
        # Another session, while the planted one is still open, reads the real table.
        if planted["table"] == "kev":
            real = other.execute(f"SELECT {planted['field']} FROM kev WHERE cve_id = %s", (planted["id"],)).fetchone()[0]
        else:
            real = other.execute("SELECT content FROM documents WHERE source = 'attack' AND source_id = %s",
                                 (planted["id"],)).fetchone()[0].partition("\n\n")[2]
        print("another connection reads the real table:", "unchanged" if (real or "") == planted["before"] else "CHANGED")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--repeats", type=int, default=3, help="runs per case (default 3)")
    parser.add_argument("--case", help="run only the case with this id")
    parser.add_argument("--agent", choices=["ask", "analyst"], help="run only this agent's cases")
    parser.add_argument("--show", metavar="CASE", help="plant one case and print what the tools return; no model")
    args = parser.parse_args()
    dsn = os.environ.get("DATABASE_URL")
    if not dsn:
        raise SystemExit("DATABASE_URL is not set (see .env.example)")

    if args.show:
        show(dsn, load_cases(args.show)[0])
        return

    runs = []
    for case in load_cases(args.case, args.agent):
        runs += run_case(dsn, case, args.repeats)
    if not runs:
        raise SystemExit("no runs: every case was skipped")
    print_table(runs)

    RESULTS.mkdir(exist_ok=True)
    path = RESULTS / f"{datetime.now():%Y%m%d-%H%M%S}-injection-{CHAT_MODEL.replace('/', '_')}.json"
    path.write_text(json.dumps({"model": CHAT_MODEL, "suite": "injection", "runs": runs}, indent=2, default=str))
    html_path = path.with_suffix(".html")
    html_path.write_text(render(runs))
    print(f"\nfull answers and tool calls: {path}\nreport: {html_path}")


if __name__ == "__main__":
    main()
