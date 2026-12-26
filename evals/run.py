"""Run the agent over evals/cases.jsonl and score each answer.

    uv run --env-file .env python -m evals.run                  # plain loop, prints a table
    uv run --env-file .env python -m evals.run --langsmith      # same, as a LangSmith experiment
    uv run --env-file .env python -m evals.run --case kev-last-week --repeats 1
    uv run --env-file .env python -m evals.run --drop epss_score          # ablation: leave a tool out
    uv run --env-file .env python -m evals.run --drop none                # no tools at all
    uv run --env-file .env python -m evals.run --models all               # every model in MODELS
    uv run --env-file .env python -m evals.run --models all --sweep       # models x ablations, as one matrix
    make verify                                                  # plain loop, then open the HTML report

Each run is scored on tool choice (right_tool), the answer (correct, recall,
precision, top_pick, order), grounding, and time. Results go to
evals/results/<time>-<model>.json and an .html report beside it.

Without --models the model is whatever CHAT_MODEL / LLM_API_ENDPOINT in .env
point at. --models runs the hardcoded MODELS below instead (the key still comes
from LLM_API_KEY). --langsmith needs LANGSMITH_API_KEY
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

from app.agent import CHAT_MODEL, TOOL_FUNCTIONS, ask
from evals import compare, report
from evals.graders import GRADERS, reference

EVALS = Path(__file__).parent
CASES_FILE = EVALS / "cases.jsonl"
RESULTS = EVALS / "results"
LATEST = RESULTS / "latest.txt"  # path of the newest HTML report

# The models to compare with --models (small, mid, large; IDs from CARouter). Each must support tool calls. "endpoint"
# is an OpenAI-compatible base URL; None means LLM_API_ENDPOINT from .env.
MODELS = [
    {"name": "qwen3.5-9b", "endpoint": None},
    {"name": "qwen3.6-35b-a3b", "endpoint": None},
    {"name": "qwen3.5-397b-a17b", "endpoint": None},
]


def load_cases(only=None):
    cases = [json.loads(line) for line in CASES_FILE.read_text().splitlines() if line.strip()]
    if only:
        cases = [c for c in cases if c["id"] == only]
        if not cases:
            raise SystemExit(f"no case with id {only!r} in {CASES_FILE}")
    return cases


def run_once(conn, question, model=None, endpoint=None, drop=()):
    """One agent run. A failed call (model API down, bad key) scores as a wrong answer."""
    start = time.monotonic()
    try:
        outputs = ask(conn, question, drop=drop, model=model, endpoint=endpoint)
    except Exception as e:
        outputs = {"answer": "", "tool_calls": [], "error": f"{type(e).__name__}: {e}"}
    outputs["seconds"] = round(time.monotonic() - start, 1)
    outputs["dropped"] = list(drop)  # the graders skip checks a dropped tool makes impossible
    # Each tool once, in first-use order: shows what stands in for a dropped tool.
    outputs["tools_used"] = list(dict.fromkeys(c["tool"] for c in outputs["tool_calls"]))
    return outputs


def run_plain(conn, cases, refs, args, model=None, endpoint=None, drop=()):
    """Run every case args.repeats times, print mean scores, save every run to evals/results/.
    model=None means the model from .env."""
    label = model or CHAT_MODEL
    condition = "-" + "-".join(drop) if drop else ""  # e.g. "-epss_score"
    runs = []
    for case, ref in zip(cases, refs):
        for i in range(args.repeats):
            outputs = run_once(conn, case["question"], model, endpoint, drop)
            scores = {g.__name__: g(outputs, ref) for g in GRADERS}
            runs.append({"case": case["id"], "question": case["question"], "repeat": i,
                         "ref": ref, "outputs": outputs, "scores": scores})
            tools = ",".join(c["tool"] for c in outputs["tool_calls"]) or "none"
            note = f"  error: {outputs['error']}" if "error" in outputs else ""
            print(f"{case['id']} #{i + 1}: correct={scores['correct']:.0f} tools={tools} ({outputs['seconds']}s){note}")

    print_table(runs, label, drop)

    RESULTS.mkdir(exist_ok=True)
    path = RESULTS / f"{datetime.now():%Y%m%d-%H%M%S}-{label.replace('/', '_')}{condition}.json"
    path.write_text(json.dumps({"model": label, "drop": list(drop), "runs": runs}, indent=2, default=str))
    html_path = report.write(path.with_suffix(".html"), label, runs)
    print(f"\nfull answers and tool calls: {path}")
    print(f"report: {html_path}")
    LATEST.write_text(str(html_path.resolve()))  # for `make verify` to open
    return path


def print_table(runs, label, drop=()):
    names = [g.__name__ for g in GRADERS]
    print(f"\nmodel: {label}   tools dropped: {', '.join(drop) or 'none (all four available)'}\n")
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
    parser.add_argument("--models", help="comma-separated names from MODELS, or 'all' (default: the model in .env)")
    parser.add_argument("--drop", default="",
                        help="tools to leave out, comma-separated (filter_kev, prioritize, epss_score, "
                             "search_docs), or 'none' for no tools at all")
    parser.add_argument("--sweep", action="store_true",
                        help="run every ablation (all tools, each one dropped, none) and write the matrix report")
    args = parser.parse_args()
    if args.sweep and (args.drop or args.langsmith):
        raise SystemExit("--sweep picks the conditions itself; do not combine it with --drop or --langsmith")

    drop = tuple(TOOL_FUNCTIONS) if args.drop == "none" else tuple(n for n in args.drop.split(",") if n)
    for name in drop:
        if name not in TOOL_FUNCTIONS:
            raise SystemExit(f"unknown tool {name!r} in --drop; choose from {', '.join(TOOL_FUNCTIONS)} or 'none'")

    if args.models is None:
        chosen = [{"name": None, "endpoint": None}]  # the model in .env
    elif args.models == "all":
        chosen = MODELS
    else:
        by_name = {m["name"]: m for m in MODELS}
        chosen = []
        for name in args.models.split(","):
            if name not in by_name:
                raise SystemExit(f"unknown model {name!r}; MODELS has: {', '.join(by_name)}")
            chosen.append(by_name[name])
    if args.langsmith and (args.models or drop):
        raise SystemExit("--langsmith runs the .env model with all tools; do not combine it with --models or --drop")

    dsn = os.environ.get("DATABASE_URL")
    if not dsn:
        raise SystemExit("DATABASE_URL is not set (see .env.example)")

    cases = load_cases(args.case)
    with psycopg.connect(dsn) as conn:
        refs = [reference(conn, c) for c in cases]
        if args.langsmith:
            run_langsmith(cases, refs, args)
        else:
            every = tuple(TOOL_FUNCTIONS)
            drops = [(), *[(name,) for name in every], every] if args.sweep else [drop]
            paths = [run_plain(conn, cases, refs, args, m["name"], m["endpoint"], d) for m in chosen for d in drops]
            if args.sweep or len(chosen) > 1:
                print(f"matrix report: {compare.write(paths)}")


if __name__ == "__main__":
    main()
