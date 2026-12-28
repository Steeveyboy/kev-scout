"""The agent eval graders for search and ablated runs, and how the matrix report
merges result files. No database, no model."""

import json

from evals import compare
from evals.graders import correct, grounded, right_tool, technique

SEARCH = {"kind": "search", "expect_tool": "search_docs", "techniques": ["T1110"], "required": [], "allowed": []}


def out(answer, results=(), dropped=()):
    return {"answer": answer, "dropped": list(dropped), "seconds": 1,
            "tool_calls": [{"tool": "search_docs", "arguments": {}, "result": r} for r in results]}


def test_technique_accepts_sub_technique_and_rejects_others():
    assert technique(out("It is T1110.003."), SEARCH) == 1.0
    assert technique(out("It is T1566."), SEARCH) == 0.0
    assert correct(out("It is T1566."), SEARCH) == 0.0


def test_technique_id_from_memory_is_not_grounded():
    assert grounded(out("T1110"), SEARCH) == 0.0
    assert grounded(out("T1110", results=[{"id": "T1110"}]), SEARCH) == 1.0


def test_right_tool_skipped_when_dropped():
    assert right_tool(out("", dropped=["search_docs"]), SEARCH) is None


def result_file(path, correct_score, error=None):
    run = {"case": "a", "question": "q", "repeat": 0, "ref": SEARCH, "scores": {"correct": correct_score},
           "outputs": {"answer": "", "tool_calls": [], "seconds": 1} | ({"error": error} if error else {})}
    path.write_text(json.dumps({"model": "m", "drop": [], "runs": [run]}))
    return path


def test_newest_file_wins_and_errors_are_not_scored(tmp_path):
    old = result_file(tmp_path / "1.json", 1.0)
    new = result_file(tmp_path / "2.json", 0.0, error="timeout")
    runs = compare.load([new, old])[("m", "all tools", "a")]
    summary = compare.summarize(runs)
    assert (summary["errors"], summary["runs"], summary["correct"]) == (1, 0, None)


def test_other_suites_files_are_skipped(tmp_path):
    # evals/run_analyst.py writes to the same folder: its runs also have a "correct"
    # score, but their outputs hold "text", not "answer", which once crashed the report.
    agent = result_file(tmp_path / "20261210-010000-m.json", 1.0)
    analyst = tmp_path / "20261210-020000-analyst-m.json"
    analyst.write_text(json.dumps({"model": "m", "suite": "analyst", "runs": [
        {"case": "split-day", "date": "2026-06-15", "repeat": 0, "ref": {}, "scores": {"correct": 0.0},
         "outputs": {"text": "note", "check": {"ok": True}, "tool_calls": [], "seconds": 1}}]}))
    assert list(compare.load([agent, analyst])) == [("m", "all tools", "a")]
    assert compare.write([agent, analyst], out=tmp_path / "compare.html").exists()
