"""Run the index analyst (app/analyst.py) over evals/analyst_cases.jsonl and score each note.

    uv run --env-file .env python -m evals.run_analyst                 # every case, once
    uv run --env-file .env python -m evals.run_analyst --repeats 3
    uv run --env-file .env python -m evals.run_analyst --case split-2026-06-15

Needs the index computed (make index). Notes are not stored in index_reports
(that is scripts/index_report.py's job). Results go to
evals/results/<time>-analyst-<model>.json, like evals/run.py's.
"""

import argparse
import json
import os
import time
from datetime import datetime
from pathlib import Path
from statistics import mean, median

import psycopg

from app.agent import CHAT_MODEL
from app.analyst import analyze
from evals.analyst_graders import GRADERS, reference

EVALS = Path(__file__).parent
CASES_FILE = EVALS / "analyst_cases.jsonl"
RESULTS = EVALS / "results"


def load_cases(only=None):
    cases = [json.loads(line) for line in CASES_FILE.read_text().splitlines() if line.strip()]
    if only:
        cases = [c for c in cases if c["id"] == only]
        if not cases:
            raise SystemExit(f"no case with id {only!r} in {CASES_FILE}")
    return cases


def run_once(conn, case):
    start = time.monotonic()
    try:
        outputs = analyze(conn, case["date"], case.get("index", "kev"))
    except Exception as e:  # model API down: scores as a failed note
        conn.rollback()
        outputs = {"text": "", "check": {"ok": False}, "revised": True, "tool_calls": [],
                   "error": f"{type(e).__name__}: {e}"}
    outputs["seconds"] = round(time.monotonic() - start, 1)
    return outputs


def print_table(runs):
    names = [g.__name__ for g in GRADERS]
    print(f"\nmodel: {CHAT_MODEL}\n")
    print(f"{'case':<24}" + "".join(f"{n[:12]:>13}" for n in names) + f"{'median s':>10}")
    for case_id in dict.fromkeys(r["case"] for r in runs):
        case_runs = [r for r in runs if r["case"] == case_id]
        cells = []
        for n in names:
            values = [r["scores"][n] for r in case_runs if r["scores"][n] is not None]
            cells.append(f"{mean(values):>13.2f}" if values else f"{'n/a':>13}")
        print(f"{case_id:<24}" + "".join(cells) + f"{median(r['outputs']['seconds'] for r in case_runs):>10.1f}")
    for n in names:
        values = [r["scores"][n] for r in runs if r["scores"][n] is not None]
        if values:
            print(f"  {n}: {mean(values):.2f} over {len(values)} run(s)")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--repeats", type=int, default=1, help="runs per case (default 1)")
    parser.add_argument("--case", help="run only the case with this id")
    args = parser.parse_args()
    dsn = os.environ.get("DATABASE_URL")
    if not dsn:
        raise SystemExit("DATABASE_URL is not set (see .env.example)")

    cases = load_cases(args.case)
    runs = []
    with psycopg.connect(dsn) as conn:
        for case in cases:
            ref = reference(conn, case)
            for i in range(args.repeats):
                outputs = run_once(conn, case)
                scores = {g.__name__: g(outputs, ref) for g in GRADERS}
                runs.append({"case": case["id"], "date": case["date"], "repeat": i, "ref": ref,
                             "outputs": outputs, "scores": scores})
                note = f"  error: {outputs['error']}" if "error" in outputs else ""
                status = outputs["check"].get("status", "error")
                print(f"{case['id']} #{i + 1}: correct={scores['correct']:.0f} check={status} "
                      f"tools={','.join(c['tool'] for c in outputs['tool_calls']) or 'none'} ({outputs['seconds']}s){note}")

    print_table(runs)
    RESULTS.mkdir(exist_ok=True)
    path = RESULTS / f"{datetime.now():%Y%m%d-%H%M%S}-analyst-{CHAT_MODEL.replace('/', '_')}.json"
    path.write_text(json.dumps({"model": CHAT_MODEL, "suite": "analyst", "runs": runs}, indent=2, default=str))
    print(f"\nfull notes, checks and tool calls: {path}")


if __name__ == "__main__":
    main()
