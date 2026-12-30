"""HTTP API around the agent.

    uv run --env-file .env uvicorn app.main:app --reload
"""

import json
import os
import re
import urllib.error
from contextlib import asynccontextmanager
from datetime import date
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, RedirectResponse, StreamingResponse
from psycopg_pool import ConnectionPool
from pydantic import BaseModel, Field

from app import ask_api, dashboard, risk_index
from app.agent import CHAT_MODEL, ask, ask_events
from app.tools import CVE_PATTERN

# autocommit: the app only reads, and each statement is its own transaction. Without it,
# a question's first query opens a transaction that stays open through every model call
# (minutes), holding a lock on kev that makes ingest's TRUNCATE kev hit its lock_timeout.
pool = ConnectionPool(os.environ.get("DATABASE_URL", ""), min_size=1, max_size=4, open=False,
                      kwargs={"autocommit": True})


@asynccontextmanager
async def lifespan(app):
    if not os.environ.get("DATABASE_URL"):
        raise RuntimeError("DATABASE_URL is not set (see .env.example)")
    # wait=False: start even if Postgres is down; /readyz reports it.
    pool.open(wait=False)
    yield
    pool.close()


app = FastAPI(title="kev-scout", lifespan=lifespan)


class AskRequest(BaseModel):
    question: str = Field(min_length=1, max_length=2000)


class ToolCall(BaseModel):
    tool: str
    arguments: dict
    result: dict


class AskResponse(BaseModel):
    answer: str
    tool_calls: list[ToolCall]


# Plain `def` endpoints: FastAPI runs them in a thread pool, which suits the
# blocking database and model API calls.


@app.post("/ask")
def ask_endpoint(request: AskRequest) -> AskResponse:
    try:
        with pool.connection(timeout=10) as conn:
            return ask(conn, request.question)
    except urllib.error.URLError as e:  # includes HTTPError: bad key, model, quota, or API down
        raise HTTPException(502, api_error_message(e))


def api_error_message(e):
    if isinstance(e, urllib.error.HTTPError):  # the chat or embedding API answered with an error
        return f"model API error {e.code} from {e.url}: {e.read()[:300].decode(errors='replace')}"
    if isinstance(e, urllib.error.URLError):
        return f"model server unavailable: {e.reason}"
    return f"{type(e).__name__}: {e}"


@app.post("/ask/stream")
def ask_stream_endpoint(request: AskRequest):
    """Same as /ask, as server-sent events: tool_call, tool_result, token, done, or error."""

    def events():
        try:
            with pool.connection(timeout=10) as conn:
                for event, data in ask_events(conn, request.question):
                    yield f"event: {event}\ndata: {json.dumps(data, default=str)}\n\n"
        except Exception as e:  # the 200 status is already sent, so report errors as an event
            yield f"event: error\ndata: {json.dumps({'message': api_error_message(e)})}\n\n"

    # A sync generator: Starlette runs it in a thread pool, like the plain-def endpoints.
    return StreamingResponse(events(), media_type="text/event-stream")


STATIC = Path(__file__).parent / "static"
INDEX_HTML = STATIC / "index.html"


@app.get("/", include_in_schema=False)
def index():
    return FileResponse(INDEX_HTML)


@app.get("/ask/lab", include_in_schema=False)
def ask_lab_page():
    """The Ask page was tried out here (docs/ask-experiments.md) before it replaced /."""
    return RedirectResponse("/", status_code=301)


@app.get("/api/ask/meta")
def ask_meta():
    """Data freshness, headline numbers, model name and starter questions for the Ask lab page."""
    with pool.connection(timeout=10) as conn:
        body = ask_api.meta(conn)
    body["model"] = CHAT_MODEL
    return body


@app.get("/api/ask/cves")
def ask_cves(ids: str = Query(..., max_length=2000)):
    """Short facts and an EPSS sparkline for up to 25 CVEs (comma-separated), for the
    chips and hover cards on the Ask lab page. Unknown IDs come back with found=false."""
    wanted = []
    for raw in ids.split(","):
        cve_id = raw.strip().upper()
        if not cve_id:
            continue
        if not CVE_PATTERN.match(cve_id):
            raise HTTPException(400, f"not a CVE ID: {cve_id[:40]!r}, expected CVE-YYYY-NNNN")
        if cve_id not in wanted:
            wanted.append(cve_id)
    if not wanted or len(wanted) > 25:
        raise HTTPException(400, "give 1 to 25 CVE IDs, comma-separated")
    with pool.connection(timeout=10) as conn:
        return ask_api.cve_cards(conn, wanted)


@app.get("/dashboard", include_in_schema=False)
def dashboard_page():
    return FileResponse(STATIC / "dashboard.html")


@app.get("/api/kev")
def kev_list(
    q: str | None = Query(None, max_length=100),
    ransomware: bool = False,
    offset: int = Query(0, ge=0),
    limit: int = Query(60, ge=1, le=200),
):
    """KEV entries newest first, with EPSS. Feeds the dashboard cards."""
    with pool.connection(timeout=10) as conn:
        return dashboard.kev_page(conn, q, ransomware, offset, limit)


@app.get("/api/stats")
def kev_stats():
    """Headline numbers and horoscope data for the dashboard."""
    with pool.connection(timeout=10) as conn:
        return dashboard.stats(conn)


def parse_day(value, name):
    """A YYYY-MM-DD query parameter as a date, or 400. fromisoformat alone also takes
    "20261201" and week dates; ask for one plain format."""
    try:
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
            raise ValueError
        return date.fromisoformat(value)
    except ValueError:
        raise HTTPException(400, f"{name} must be a date, YYYY-MM-DD")


@app.get("/api/digest")
def digest(today: str | None = None):
    """What changed: new and delisted KEV entries from the latest ingest run that changed
    anything, the latest 1-day EPSS risers and how old the EPSS data is, and KEV due dates
    coming up. `today` (YYYY-MM-DD) is the caller's date, which due dates and the EPSS age
    count from; by default the server's. The dashboard sends the browser's."""
    server_today = date.today()
    today_date = server_today
    if today is not None:
        today_date = parse_day(today, "today")
        # Time zones put a caller at most a day either side of the server.
        if abs((today_date - server_today).days) > 1:
            raise HTTPException(400, "today is more than a day away from the server's date")
    with pool.connection(timeout=10) as conn:
        return dashboard.digest(conn, today_date)


@app.get("/epss", include_in_schema=False)
def epss_page():
    return FileResponse(STATIC / "epss.html")


@app.get("/api/epss/trends")
def epss_trends(days: int = 7):
    """EPSS across all CVEs: daily summary numbers, model changes, and the biggest movers over
    `days` (1, 7 or 30: the windows ingest.py --epss-movers precomputes)."""
    # Checked here, not with a Literal[1, 7, 30] type: a query string arrives as text ("7"),
    # and a Literal of ints rejects it instead of converting it.
    if days not in (1, 7, 30):
        raise HTTPException(422, "days must be 1, 7 or 30")
    with pool.connection(timeout=10) as conn:
        return dashboard.epss_trends(conn, days)


@app.get("/index", include_in_schema=False)
def index_page():
    """The cyber risk index page. Not /index.html: that name is the Ask page's file."""
    return FileResponse(STATIC / "risk-index.html")


@app.get("/api/index/overview")
def index_overview():
    """Every risk index's daily series, the events (splits, halts, IPOs, rebalances) and sizes.
    Computed by make index (scripts/ingest.py --index); this only reads the stored rows."""
    with pool.connection(timeout=10) as conn:
        return risk_index.overview(conn)


@app.get("/api/index/report")
def index_report(day: date | None = None):
    """The templated market report for `day` (default: the latest computed day), and
    the analyst's note beside it when scripts/index_report.py wrote one for that day
    ("analyst": null otherwise), with its grounding-check result."""
    with pool.connection(timeout=10) as conn:
        body = risk_index.report(conn, day)
        if body is not None:
            body["analyst"] = risk_index.analyst_note(conn, "kev", body["date"])
    if body is None:
        raise HTTPException(404, "no index computed for that day (run make index)")
    return body


@app.get("/api/index/attribution")
def index_attribution(day: date, index: str = "kev", limit: int = Query(25, ge=1, le=1000)):
    """Each constituent's contribution to an index's move on `day`: the `limit` biggest,
    plus `total` (the sum over every member, equal to `move`) and by_sector (also summing
    to `move`; Broad Market members outside KEV are "Not in KEV"). Well under a second
    for KEV-based indexes; a few seconds for broad, which reads two days of ~150k scores."""
    if index not in risk_index.INDEXES:
        raise HTTPException(422, f"index must be one of: {', '.join(risk_index.INDEXES)}")
    with pool.connection(timeout=10) as conn:
        body = risk_index.attribution(conn, index, day, limit=limit)
    if body is None:
        raise HTTPException(404, f"{index} has no row for {day} (run make index)")
    return body


@app.get("/api/index/components")
def index_components(index: str = "kev", day: str | None = None, sort: str = "contribution", limit: str = "50"):
    """The members of an index at the close of `day` (default: the latest computed day):
    EPSS, contribution to the day's move, date joined, ransomware flag. sort is
    contribution or epss; limit 1 to 2000 ("constituents" is the full count). 400 on a bad
    parameter, 404 if the index has no row for that day. A few seconds for broad."""
    if index not in risk_index.INDEXES:
        raise HTTPException(400, f"index must be one of: {', '.join(risk_index.INDEXES)}")
    if sort not in risk_index.COMPONENT_SORTS:
        raise HTTPException(400, f"sort must be one of: {', '.join(risk_index.COMPONENT_SORTS)}")
    if not limit.isdigit() or not 1 <= int(limit) <= 2000:
        raise HTTPException(400, "limit must be a whole number from 1 to 2000")
    try:
        when = date.fromisoformat(day) if day else None
    except ValueError:
        raise HTTPException(400, "day must be YYYY-MM-DD")
    with pool.connection(timeout=10) as conn:
        if when is None:
            when = conn.execute("SELECT max(score_date) FROM index_daily WHERE index_id = %s", (index,)).fetchone()[0]
        body = risk_index.components(conn, index, when, sort, int(limit)) if when else None
    if body is None:
        raise HTTPException(404, f"{index} has no row for {day} (run make index)")
    return body


@app.get("/cve/{cve_id}", include_in_schema=False)
def cve_page(cve_id: str):
    """The CVE detail page. It reads the ID from its own URL and calls /api/cve/{cve_id}."""
    return FileResponse(STATIC / "cve.html")


@app.get("/api/cve/{cve_id}")
def cve_api(cve_id: str):
    """One CVE: its KEV entry, current EPSS, and EPSS history, with the days the EPSS model changed."""
    cve_id = cve_id.strip().upper()
    if not CVE_PATTERN.match(cve_id):
        raise HTTPException(400, "not a CVE ID, expected CVE-YYYY-NNNN")
    with pool.connection(timeout=10) as conn:
        detail = dashboard.cve_detail(conn, cve_id)
    if detail is None:
        raise HTTPException(404, f"{cve_id} is not in KEV or EPSS")
    return detail


@app.get("/healthz")
def healthz():
    """Liveness: the process is up. Checks nothing else."""
    return {"status": "ok"}


@app.get("/readyz")
def readyz():
    """Readiness: Postgres answers.

    The chat and embedding APIs are not checked: they may be paid external
    services, and a probe every few seconds would spend money and hit rate
    limits. /ask returns 502 if either is down.
    """
    checks = {}

    try:
        with pool.connection(timeout=2) as conn:
            conn.execute("SELECT 1")
        checks["database"] = "ok"
    except Exception as e:
        checks["database"] = f"error: {type(e).__name__}"

    if any(v != "ok" for v in checks.values()):
        raise HTTPException(503, checks)
    return {"status": "ready", "checks": checks}
