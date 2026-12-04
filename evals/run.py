"""Run the agent over evals/cases.jsonl and score each answer.

    uv run --env-file .env python -m evals.run                  # plain loop, prints a table
    uv run --env-file .env python -m evals.run --langsmith      # same, as a LangSmith experiment
    uv run --env-file .env python -m evals.run --case kev-last-week --repeats 1
    make verify                                                  # plain loop, then open the HTML report

Each run is scored on tool choice (right_tool), the answer (correct, recall,
precision, top_pick, order), grounding, and time. Results go to
evals/results/<time>-<model>.json and an .html report beside it.

The model is whatever CHAT_MODEL / LLM_API_ENDPOINT in .env point at, so to
compare models, change .env and run again. --langsmith needs LANGSMITH_API_KEY
(and LANGSMITH_TRACING=true to also get the nested trace of each run).
"""

import argparse
import hashlib
import json
import os
import time
from datetime import datetime
from pathlib import Path
from statistics import mean, median

import psycopg

from app.agent import CHAT_MODEL, ask
from evals import report
from evals.graders import GRADERS, reference

EVALS = Path(__file__).parent
CASES_FILE = EVALS / "cases.jsonl"
RESULTS = EVALS / "results"
LATEST = RESULTS / "latest.txt"  # path of the newest HTML report


def load_cases(only=None):
    cases = [json.loads(line) for line in CASES_FILE.read_text().splitlines() if line.strip()]
    if only:
        cases = [c for c in cases if c["id"] == only]
        if not cases:
            raise SystemExit(f"no case with id {only!r} in {CASES_FILE}")
    return cases


def run_once(conn, question):
    """One agent run. A failed call (model API down, bad key) scores as a wrong answer."""
    start = time.monotonic()
    try:
        outputs = ask(conn, question)
    except Exception as e:
        outputs = {"answer": "", "tool_calls": [], "error": f"{type(e).__name__}: {e}"}
    outputs["seconds"] = round(time.monotonic() - start, 1)
    return outputs


def run_plain(conn, cases, refs, args):
    """Run every case args.repeats times, print mean scores, save every run to evals/results/."""
    runs = []
    for case, ref in zip(cases, refs):
        for i in range(args.repeats):
            outputs = run_once(conn, case["question"])
            scores = {g.__name__: g(outputs, ref) for g in GRADERS}
            runs.append({"case": case["id"], "question": case["question"], "repeat": i,
                         "ref": ref, "outputs": outputs, "scores": scores})
            tools = ",".join(c["tool"] for c in outputs["tool_calls"]) or "none"
            note = f"  error: {outputs['error']}" if "error" in outputs else ""
            print(f"{case['id']} #{i + 1}: correct={scores['correct']:.0f} tools={tools} ({outputs['seconds']}s){note}")

    print_table(runs)

    RESULTS.mkdir(exist_ok=True)
    path = RESULTS / f"{datetime.now():%Y%m%d-%H%M%S}-{CHAT_MODEL.replace('/', '_')}.json"
    path.write_text(json.dumps({"model": CHAT_MODEL, "runs": runs}, indent=2, default=str))
    html_path = report.write(path.with_suffix(".html"), CHAT_MODEL, runs)
    print(f"\nfull answers and tool calls: {path}")
    print(f"report: {html_path}")
    LATEST.write_text(str(html_path.resolve()))  # for `make verify` to open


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
        secs = median(r["outputs"]["seconds"] for r in case_runs)
        print(f"{case_id:<24}" + "".join(cells) + f"{secs:>10.1f}")


def run_langsmith(cases, refs, args):
    """Upload the cases as a dataset and run them as one LangSmith experiment."""
    from langsmith import Client  # dev dependency, only needed here

    client = Client()
    examples = [
        {"inputs": {"case": c["id"], "question": c["question"]}, "outputs": r}
        for c, r in zip(cases, refs)
    ]
    # One dataset per version of the cases and their expected answers, so a
    # data refresh or an edited case never mixes with older experiments.
    digest = hashlib.sha256(json.dumps(examples, sort_keys=True).encode()).hexdigest()[:8]
    dataset = f"kev-scout-{digest}"
    if not client.has_dataset(dataset_name=dataset):
        client.create_dataset(dataset, description=f"kev-scout evals from {CASES_FILE.name}, data until {refs[0]['data_until']}")
        client.create_examples(dataset_name=dataset, examples=examples)

    dsn = os.environ["DATABASE_URL"]

    def target(inputs):
        with psycopg.connect(dsn) as conn:
            return run_once(conn, inputs["question"])

    def as_evaluator(grader):
        def evaluator(inputs, outputs, reference_outputs):
            return {"key": grader.__name__, "score": grader(outputs, reference_outputs)}

        evaluator.__name__ = grader.__name__
        return evaluator

    client.evaluate(
        target,
        data=dataset,
        evaluators=[as_evaluator(g) for g in GRADERS],
        experiment_prefix=CHAT_MODEL,
        metadata={"model": CHAT_MODEL},
        num_repetitions=args.repeats,
        max_concurrency=1,  # one at a time: a local model or a rate-limited API
    )
    print(f"done: open the '{dataset}' dataset in LangSmith to compare experiments")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--repeats", type=int, default=3, help="runs per case (default 3)")
    parser.add_argument("--case", help="run only the case with this id")
    parser.add_argument("--langsmith", action="store_true", help="run as a LangSmith experiment")
    args = parser.parse_args()

    dsn = os.environ.get("DATABASE_URL")
    if not dsn:
        raise SystemExit("DATABASE_URL is not set (see .env.example)")

    cases = load_cases(args.case)
    with psycopg.connect(dsn) as conn:
        refs = [reference(conn, c) for c in cases]
        if args.langsmith:
            run_langsmith(cases, refs, args)
        else:
            run_plain(conn, cases, refs, args)


if __name__ == "__main__":
    main()
