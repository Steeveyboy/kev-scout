"""HTTP API around the agent.

    uv run --env-file .env uvicorn app.main:app --reload
"""

import os
import urllib.error
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from psycopg_pool import ConnectionPool
from pydantic import BaseModel, Field

from app.agent import ask

pool = ConnectionPool(os.environ.get("DATABASE_URL", ""), min_size=1, max_size=4, open=False)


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
    except urllib.error.HTTPError as e:  # the chat or embedding API answered with an error (bad key, model, quota)
        raise HTTPException(502, f"model API error {e.code} from {e.url}: {e.read()[:300].decode(errors='replace')}")
    except urllib.error.URLError as e:
        raise HTTPException(502, f"model server unavailable: {e.reason}")


INDEX_HTML = Path(__file__).parent / "static" / "index.html"


@app.get("/", include_in_schema=False)
def index():
    return FileResponse(INDEX_HTML)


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
