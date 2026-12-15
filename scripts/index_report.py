"""Write analyst notes for the days a risk index moved more than usual (feature #22).

Picks the days worth explaining, runs the analyst (app/analyst.py, which calls the
LLM) on each, and stores the note with its facts, tool calls and check result in
index_reports. Run it after make index. It calls the model, so it is not part of
scripts/ingest.py; ingest only creates the table.

A day is picked when:
  - |move| is more than 2 standard deviations of the previous 30 computed days' moves
    (needs at least 10 of them; split and halted days are left out of the 30), or
    Every move is first divided by sqrt(days it spans): a weekly point (thinned history)
    or the day after the halt is several days of change, and is compared per day.
  - it has an event: a split, the first day after a halt, many IPOs (MANY_IPOS or more
    KEV listings joining), or a rebalance.
Quiet days keep the templated report.

    uv run --env-file .env scripts/index_report.py --dry-run           # list the days only
    uv run --env-file .env scripts/index_report.py --day 2026-12-01    # one day, picked or not
    uv run --env-file .env scripts/index_report.py --since 2026-11-01 --limit 5
    uv run --env-file .env scripts/index_report.py --index sector-edge-vpn --dry-run
    uv run --env-file .env scripts/index_report.py --all --dry-run       # every computed day without a note

--all takes every computed day of the index that has no note yet, picked or not
(quiet days included), instead of the picked days. A day whose model call fails
with an HTTP or connection error is retried once, then skipped; the skipped days
are listed at the end.

Re-running a day replaces its note. Each day commits on its own, so it can be stopped.
"""

import argparse
import json
import math
import os
import statistics
import sys
import time
import urllib.error
from datetime import date

import psycopg

from app.analyst import analyze
from app.risk_index import INDEXES
from ingest import INDEX_REPORTS_SCHEMA  # scripts/ is on sys.path when this file runs

WINDOW = 30      # computed days the move is compared with
SIGMAS = 2
MIN_WINDOW = 10  # fewer earlier days than this: no "unusual move" test yet
MANY_IPOS = 10


def candidate_days(conn, index):
    """[(day, move_pct, reasons)] for every computed day of `index` that is worth a note."""
    rows = conn.execute(
        """
        SELECT d.score_date, d.level, p.level, d.halted, d.split, d.score_date - d.prev_date
        FROM index_daily d LEFT JOIN index_daily p ON p.index_id = d.index_id AND p.score_date = d.prev_date
        WHERE d.index_id = %s ORDER BY d.score_date
        """,
        (index,),
    ).fetchall()
    events = {}
    for day, kind, n in conn.execute(
        "SELECT event_date, kind, coalesce(cardinality(cves), 0) FROM index_events WHERE index_id = %s", (index,)
    ).fetchall():
        events.setdefault(day, {})[kind] = n

    picked, history, prev_halted = [], [], False
    for day, level, prev_level, halted, split, span in rows:
        if halted:
            prev_halted = True
            continue
        move = (level / prev_level - 1) * 100 if prev_level else None
        scaled = move / math.sqrt(span) if move is not None and span else None  # per-day-equivalent move
        reasons = []
        if scaled is not None and not split and len(history) >= MIN_WINDOW:
            sigma = statistics.pstdev(history[-WINDOW:])
            if sigma and abs(scaled) > SIGMAS * sigma:
                per = f" over {span} days ({scaled:+.2f}%/sqrt(day))" if span > 1 else ""
                reasons.append(f"move {move:+.2f}%{per} > {SIGMAS} sigma ({sigma:.2f}%)")
        ev = events.get(day, {})
        if split:
            reasons.append("split")
        if prev_halted:
            reasons.append("halt end")
        if ev.get("addition", 0) >= MANY_IPOS:
            reasons.append(f"{ev['addition']} IPOs")
        if "rebalance" in ev:
            reasons.append("rebalance")
        if reasons:
            picked.append((day, move, reasons))
        if scaled is not None and not split:
            history.append(scaled)
        prev_halted = False
    return picked


def store(conn, result, reasons):
    conn.execute(
        """
        INSERT INTO index_reports (index_id, score_date, text, reasons, facts, tool_calls, model, check_result, revised)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
        ON CONFLICT (index_id, score_date) DO UPDATE SET
            text = EXCLUDED.text, reasons = EXCLUDED.reasons, facts = EXCLUDED.facts,
            tool_calls = EXCLUDED.tool_calls, model = EXCLUDED.model, check_result = EXCLUDED.check_result,
            revised = EXCLUDED.revised, created_at = now()
        """,
        (result["index"], result["date"], result["text"], reasons,
         json.dumps(result["facts"], default=str), json.dumps(result["tool_calls"], default=str),
         result["model"], json.dumps(result["check"], default=str), result["revised"]),
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--index", default="kev", help="index id (default kev)")
    parser.add_argument("--day", type=date.fromisoformat, action="append",
                        help="write a note for this day even if it is not picked (repeatable)")
    parser.add_argument("--since", type=date.fromisoformat, help="only picked days on or after this date")
    parser.add_argument("--limit", type=int, help="at most this many days, the most recent first")
    parser.add_argument("--all", action="store_true",
                        help="every computed day without a note yet, not only the picked ones")
    parser.add_argument("--dry-run", action="store_true", help="list the picked days and why; no model calls")
    args = parser.parse_args()
    if args.index not in INDEXES:
        parser.error(f"--index must be one of: {', '.join(INDEXES)}")

    dsn = os.environ.get("DATABASE_URL")
    if not dsn:
        sys.exit("DATABASE_URL is not set (see .env.example)")

    with psycopg.connect(dsn, autocommit=True, connect_timeout=30) as conn:
        conn.execute(INDEX_REPORTS_SCHEMA)
        picked = candidate_days(conn, args.index)
        if args.day:
            why = {d: r for d, _, r in picked}
            days = [(d, why.get(d, ["asked for"])) for d in sorted(set(args.day))]
        elif args.all:
            why = {d: r for d, _, r in picked}
            have = {d for (d,) in conn.execute(
                "SELECT score_date FROM index_reports WHERE index_id = %s", (args.index,)).fetchall()}
            every = [d for (d,) in conn.execute(
                "SELECT score_date FROM index_daily WHERE index_id = %s ORDER BY score_date", (args.index,)).fetchall()]
            days = [(d, why.get(d, ["all days"])) for d in every
                    if d not in have and (args.since is None or d >= args.since)]
        else:
            days = [(d, r) for d, _, r in picked if args.since is None or d >= args.since]
        days.sort(reverse=True)
        if args.limit:
            days = days[:args.limit]

        if args.dry_run:
            moves = {d: m for d, m, _ in picked}
            for d, reasons in days:
                move = f"{moves[d]:+.2f}%" if moves.get(d) is not None else ""
                print(f"{d}  {move:>8}  {'; '.join(reasons)}")
            print(f"{len(days)} day(s) for {args.index}")
            return

        skipped, statuses = [], {}
        for d, reasons in days:
            t = time.monotonic()
            result = None
            for attempt in (1, 2):
                try:
                    result = analyze(conn, d, args.index)
                    break
                except urllib.error.URLError as e:  # includes HTTPError: retry once, then skip the day
                    print(f"{d}  attempt {attempt} failed: {type(e).__name__}: {e}")
                    if attempt == 2:
                        skipped.append((d, f"{type(e).__name__}: {e}"))
                except Exception as e:  # anything else: report it, go on with the next day
                    print(f"{d}  failed: {type(e).__name__}: {e}")
                    skipped.append((d, f"{type(e).__name__}: {e}"))
                    break
            if result is None and skipped and skipped[-1][0] == d:
                continue
            if result is None:
                print(f"{d}  no index value for that day")
                continue
            c = result["check"]
            if c["status"] == "empty":
                statuses["empty (not stored)"] = statuses.get("empty (not stored)", 0) + 1
                print(f"{d}  no note: the model gave no text in either pass (nothing stored)")
                continue
            store(conn, result, reasons)
            statuses[c["status"]] = statuses.get(c["status"], 0) + 1
            print(f"{d}  {c['status']:<10} {len(result['tool_calls'])} tool calls, "
                  f"{c['numbers_checked']} numbers checked, {time.monotonic() - t:.0f}s  ({'; '.join(reasons)})")
        print(f"done: {len(days)} day(s); stored by status: {statuses or 'none'}")
        if skipped:
            print(f"skipped {len(skipped)} day(s):")
            for d, why in skipped:
                print(f"  {d}  {why}")


if __name__ == "__main__":
    main()
