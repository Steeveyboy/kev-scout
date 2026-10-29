"""HTTP API around the agent.

    uv run --env-file .env uvicorn app.main:app --reload
"""

import json
import os
import urllib.error
import urllib.request
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from psycopg_pool import ConnectionPool
from pydantic import BaseModel, Field

from app.agent import CHAT_MODEL, OLLAMA_URL, ask
from app.tools import EMBED_MODEL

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
# blocking database and Ollama calls.


@app.post("/ask")
def ask_endpoint(request: AskRequest) -> AskResponse:
    try:
        with pool.connection(timeout=10) as conn:
            return ask(conn, request.question)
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
    """Readiness: Postgres answers and Ollama has both models."""
    checks = {}

    try:
        with pool.connection(timeout=2) as conn:
            conn.execute("SELECT 1")
        checks["database"] = "ok"
    except Exception as e:
        checks["database"] = f"error: {type(e).__name__}"

    try:
        with urllib.request.urlopen(f"{OLLAMA_URL}/api/tags", timeout=2) as resp:
            names = {m["name"] for m in json.load(resp)["models"]}
        for model in (CHAT_MODEL, EMBED_MODEL):
            # Ollama lists untagged models as "<name>:latest".
            found = model in names or f"{model}:latest" in names
            checks[model] = "ok" if found else "missing"
    except Exception as e:
        checks["ollama"] = f"error: {type(e).__name__}"

    if any(v != "ok" for v in checks.values()):
        raise HTTPException(503, checks)
    return {"status": "ready", "checks": checks}
