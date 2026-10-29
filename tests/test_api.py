"""API tests against the local database and Ollama.

    uv run --env-file .env pytest
"""

import os

import pytest
from fastapi.testclient import TestClient

from app.main import app

pytestmark = pytest.mark.skipif(
    not os.environ.get("DATABASE_URL"), reason="DATABASE_URL is not set"
)


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:  # the with block runs startup and shutdown
        yield c


def test_healthz(client):
    assert client.get("/healthz").json() == {"status": "ok"}


def test_readyz(client):
    response = client.get("/readyz")
    assert response.status_code == 200, response.json()
    assert response.json()["status"] == "ready"


def test_ask_uses_epss_tool(client):
    response = client.post("/ask", json={"question": "What is the EPSS score for CVE-2021-44228?"})
    assert response.status_code == 200
    body = response.json()
    assert [c["tool"] for c in body["tool_calls"]] == ["epss_score"]
    assert "CVE-2021-44228" in body["answer"]


def test_ask_rejects_empty_question(client):
    assert client.post("/ask", json={"question": ""}).status_code == 422


def test_ask_rejects_missing_question(client):
    assert client.post("/ask", json={}).status_code == 422


def test_index_serves_page(client):
    response = client.get("/")
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    assert "kev-scout" in response.text
