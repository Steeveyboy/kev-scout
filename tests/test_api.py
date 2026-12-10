"""API tests against the local database and Ollama.

    uv run --env-file .env pytest
"""

import os
from datetime import date, timedelta

import pytest
from fastapi.testclient import TestClient

from app.epss_history import scores_on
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


# --- CVE detail page: /cve/{id} and /api/cve/{id} ------------------------------
# Expected values come from plain SQL on the source tables, not from cve_detail.

LOG4SHELL = "CVE-2021-44228"  # in KEV, and scored by EPSS every day
NOT_IN_KEV = "CVE-2023-0028"  # in EPSS only (also an eval case)


@pytest.fixture(scope="module")
def db():
    import psycopg

    with psycopg.connect(os.environ["DATABASE_URL"]) as c:
        yield c


def test_cve_page_serves_html(client):
    response = client.get(f"/cve/{LOG4SHELL}")
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    assert "/api/cve/" in response.text


def test_cve_api_kev_fields_match_the_kev_row(client, db):
    body = client.get(f"/api/cve/{LOG4SHELL}").json()
    vendor, product, name, added, due, ransomware, cwes = db.execute(
        "SELECT vendor_project, product, vulnerability_name, date_added, due_date, ransomware_use, cwes"
        " FROM kev WHERE cve_id = %s",
        (LOG4SHELL,),
    ).fetchone()
    kev = body["kev"]
    assert (kev["vendor_project"], kev["product"], kev["vulnerability_name"]) == (vendor, product, name)
    assert kev["date_added"] == added.isoformat()
    assert kev["due_date"] == (due.isoformat() if due else None)
    assert kev["ransomware"] == (ransomware == "Known")
    assert kev["cwes"] == cwes


def test_cve_api_epss_matches_the_epss_row(client, db):
    body = client.get(f"/api/cve/{LOG4SHELL}").json()
    epss, percentile, score_date = db.execute(
        "SELECT epss, percentile, score_date FROM epss WHERE cve_id = %s", (LOG4SHELL,)
    ).fetchone()
    assert body["epss"]["epss"] == pytest.approx(epss)
    assert body["epss"]["percentile"] == pytest.approx(percentile)
    assert body["epss"]["score_date"] == score_date.isoformat()


def test_cve_api_history_is_change_points(client, db):
    """History stores a point only when the score changed (feature #6 option 3): oldest
    first, one point per change (epss, or a percentile step of 0.01), a point on every
    baseline day (first day, model changes), and the last point is today's score. Values match the old daily table
    on the days of the points while it still exists."""
    history = client.get(f"/api/cve/{LOG4SHELL}").json()["history"]
    dates = [p["score_date"] for p in history]
    assert dates == sorted(set(dates))
    baselines = {d.isoformat() for (d,) in db.execute("SELECT score_date FROM epss_history_days WHERE is_baseline")}
    assert baselines <= set(dates)
    for a, b in zip(history, history[1:]):  # outside baselines, a change in epss or a percentile step
        assert b["score_date"] in baselines or b["epss"] != a["epss"] or abs(b["percentile"] - a["percentile"]) >= 0.0099
    epss = db.execute("SELECT epss FROM epss WHERE cve_id = %s", (LOG4SHELL,)).fetchone()[0]
    assert history[-1]["epss"] == pytest.approx(epss)
    if db.execute("SELECT to_regclass('epss_history')").fetchone()[0] is None:
        return
    # Spot-check the first and last points on days the old table holds (one key lookup each).
    in_old = {d.isoformat() for (d,) in db.execute("SELECT score_date FROM epss_history_days WHERE row_count > 0")}
    old_points = [p for p in history if p["score_date"] in in_old]
    for p in (old_points[0], old_points[-1]):
        epss, percentile = db.execute(
            "SELECT epss, percentile FROM epss_history WHERE score_date = %s AND cve_id = %s",
            (p["score_date"], LOG4SHELL),
        ).fetchone()
        assert (p["epss"], p["percentile"]) == (pytest.approx(epss), pytest.approx(percentile))


def test_cve_api_model_changes_match_the_days_table(client, db):
    changes = client.get(f"/api/cve/{LOG4SHELL}").json()["model_changes"]
    versions = db.execute("SELECT model_version FROM epss_history_days ORDER BY score_date").fetchall()
    switches = sum(1 for a, b in zip(versions, versions[1:]) if a != b)
    assert len(changes) == switches
    assert all(c["from"] != c["to"] for c in changes)


def test_cve_api_not_in_kev(client):
    response = client.get(f"/api/cve/{NOT_IN_KEV}")
    assert response.status_code == 200
    body = response.json()
    assert body["kev"] is None
    assert body["epss"] is not None


def test_cve_api_accepts_lowercase_id(client):
    response = client.get(f"/api/cve/{LOG4SHELL.lower()}")
    assert response.status_code == 200
    assert response.json()["cve_id"] == LOG4SHELL


@pytest.mark.parametrize("bad", ["not-a-cve", "CVE-2021", "CVE-21-44228", "CVE-2021-44228x"])
def test_cve_api_rejects_malformed_id(client, bad):
    assert client.get(f"/api/cve/{bad}").status_code == 400


def test_cve_api_unknown_id_is_404(client):
    response = client.get("/api/cve/CVE-2024-99731")  # well-formed, but in neither KEV nor EPSS
    assert response.status_code == 404


# --- EPSS trends page: /epss and /api/epss/trends ---------------------------------
# Needs epss_history_stats, which make ingest fills. Expected values come from scores rebuilt
# through app/epss_history.py (the change store), not from the stats or movers tables.


def test_epss_page_serves_html(client):
    response = client.get("/epss")
    assert response.status_code == 200
    assert "/api/epss/trends" in response.text


def test_epss_trends_series_matches_raw_rows(client, db):
    """The latest day's summary numbers, recomputed from that day's scores (rebuilt from the
    change store through app/epss_history.py)."""
    series = client.get("/api/epss/trends").json()["series"]
    assert series, "no epss_history_stats rows: run make ingest"
    last = series[-1]
    as_of, scores = scores_on(db, date.fromisoformat(last["score_date"]))
    assert as_of.isoformat() == last["score_date"]
    values = [e for e, _ in scores.values()]
    assert (last["cves"], last["ge_10"], last["ge_50"]) == (
        len(values), sum(v >= 0.1 for v in values), sum(v >= 0.5 for v in values))
    assert [p["score_date"] for p in series] == sorted(p["score_date"] for p in series)


def test_epss_trends_movers_match_raw_rows(client, db):
    """The stored 7-day movers (make movers) agree with the scores of their two days.
    While the old epss_history table exists, the scores come from it directly, so the
    check does not share DAY_STATE with the movers step; after it is dropped, from
    scores_on()."""
    movers = client.get("/api/epss/trends?days=7").json()["movers"]
    assert movers, "no epss_movers rows: run make movers"
    assert len(movers["risers"]) == len(movers["fallers"]) == 10
    changes = [r["change"] for r in movers["risers"]]
    assert changes == sorted(changes, reverse=True)
    in_old = db.execute(
        "SELECT to_regclass('epss_history') IS NOT NULL AND"
        " (SELECT count(*) FROM epss_history_days WHERE score_date IN (%s, %s) AND row_count > 0) = 2",
        (movers["from"], movers["to"]),
    ).fetchone()[0]
    if in_old:
        def epss(day, cve):
            return db.execute(
                "SELECT epss FROM epss_history WHERE score_date = %s AND cve_id = %s", (day, cve)
            ).fetchone()[0]
        for m in movers["risers"][:3] + movers["fallers"][:3]:
            assert (m["was"], m["now"]) == (
                pytest.approx(epss(movers["from"], m["cve_id"])), pytest.approx(epss(movers["to"], m["cve_id"])))
        biggest, smallest = db.execute(
            """
            SELECT max(a.epss - b.epss), min(a.epss - b.epss) FROM epss_history a
            JOIN epss_history b ON b.score_date = %s AND b.cve_id = a.cve_id
            WHERE a.score_date = %s
            """,
            (movers["from"], movers["to"]),
        ).fetchone()
    else:
        (_, was), (_, now) = (scores_on(db, date.fromisoformat(movers[k])) for k in ("from", "to"))
        top = movers["risers"][0]
        assert (top["was"], top["now"]) == (pytest.approx(was[top["cve_id"]][0]), pytest.approx(now[top["cve_id"]][0]))
        moves = [now[c][0] - was[c][0] for c in now.keys() & was.keys()]
        biggest, smallest = max(moves), min(moves)
    # Nothing rose more than the top riser, or fell more than the top faller.
    assert movers["risers"][0]["change"] == pytest.approx(biggest)
    assert movers["fallers"][0]["change"] == pytest.approx(smallest)


def test_cve_api_reports_when_scoring_stopped(client, db):
    """A CVE whose latest stored row is epss NULL (EPSS stopped scoring it) has
    history_scored_until set to that day; Log4Shell, still scored, has none."""
    assert client.get(f"/api/cve/{LOG4SHELL}").json()["history_scored_until"] is None
    row = db.execute(
        """
        SELECT cve_id, score_date FROM (
            SELECT DISTINCT ON (cve_id) cve_id, score_date, epss FROM epss_changes
            WHERE cve_id IN (SELECT cve_id FROM epss_changes WHERE epss IS NULL LIMIT 50)
            ORDER BY cve_id, score_date DESC
        ) t WHERE epss IS NULL LIMIT 1
        """
    ).fetchone()
    if row is None:
        pytest.skip("no CVE has stopped being scored")
    body = client.get(f"/api/cve/{row[0]}").json()
    assert body["history_scored_until"] == row[1].isoformat()
    assert all(p["score_date"] < row[1].isoformat() for p in body["history"])


def test_epss_trends_storage_counts_rows(client, db):
    """The storage note on /epss: rows actually in epss_changes, against the CVE-days they
    stand for. Change-only storage keeps a small share."""
    st = client.get("/api/epss/trends").json()["storage"]
    rows = db.execute("SELECT count(*) FROM epss_changes").fetchone()[0]
    cve_days = db.execute(
        "SELECT sum(cves_scored) FROM epss_history_days WHERE thinned_at IS NULL"
    ).fetchone()[0]
    assert (st["rows_stored"], st["cve_days"]) == (rows, cve_days)
    assert 0 < st["rows_stored"] < st["cve_days"]


@pytest.mark.parametrize("days", [0, 2, 365])  # only the stored windows: 1, 7, 30
def test_epss_trends_rejects_bad_days(client, days):
    assert client.get(f"/api/epss/trends?days={days}").status_code == 422


# --- /api/digest ----------------------------------------------------------------
# How ingest records changes, and digest() on top of it: tests/test_digest.py.


def test_digest_shape(client):
    response = client.get("/api/digest")
    assert response.status_code == 200
    body = response.json()
    assert set(body) == {"tracking", "run", "previous_run", "last_run", "new_kev", "new_kev_total",
                         "delisted", "epss_data", "epss_jumps", "due_soon"}
    assert body["new_kev_total"] >= len(body["new_kev"])
    assert set(body["due_soon"]) == {"today", "days", "entries", "overdue"}
    for r in body["new_kev"] + body["due_soon"]["entries"]:
        assert {"cve_id", "vendor_project", "product", "vulnerability_name", "ransomware", "epss", "due_date"} <= set(r)
    if body["epss_jumps"] is not None:
        assert set(body["epss_jumps"]) == {"from", "to", "same_model", "risers", "warnings"}
        changes = [r["change"] for r in body["epss_jumps"]["risers"]]
        assert changes == sorted(changes, reverse=True)


def test_digest_due_soon_matches_sql(client, db):
    # Due dates count from the caller's `today`, not the database's current_date.
    today = date.today() + timedelta(days=1)
    body = client.get(f"/api/digest?today={today}").json()["due_soon"]
    assert body["today"] == today.isoformat()
    expected, overdue = db.execute(
        """
        SELECT array_agg(cve_id ORDER BY due_date, cve_id) FILTER (WHERE due_date BETWEEN %(d)s AND %(d)s::date + 14),
               count(*) FILTER (WHERE due_date < %(d)s)
        FROM kev
        """,
        {"d": today},
    ).fetchone()
    assert [r["cve_id"] for r in body["entries"]] == (expected or [])
    assert body["overdue"] == overdue


def test_digest_epss_age(client, db):
    """How old the newest EPSS day is, counted from the caller's today."""
    latest = db.execute("SELECT max(score_date) FROM epss").fetchone()[0]
    for today in (date.today() - timedelta(days=1), date.today(), date.today() + timedelta(days=1)):
        e = client.get(f"/api/digest?today={today}").json()["epss_data"]
        age = (today - latest).days
        assert e == {"latest_day": latest.isoformat(), "age_days": age, "stale": age > 1}


@pytest.mark.parametrize("params", [
    {"today": t} for t in ["tomorrow", "2026-13-01", "2026-02-30", "20261201", "2026-1-1", "2020-01-01", "9999-01-01"]
])
def test_digest_rejects_bad_params(client, params):
    response = client.get("/api/digest", params=params)
    assert response.status_code == 400, response.text

# --- Ask page: /, /api/ask/meta, /api/ask/cves ------------------------------------
# Expected values come from plain SQL on the source tables, not from app/ask_api.py.


def test_ask_page_streams_from_ask_stream(client):
    response = client.get("/")
    assert response.status_code == 200
    assert "/ask/stream" in response.text


def test_old_lab_url_redirects_to_ask_page(client):
    response = client.get("/ask/lab", follow_redirects=False)
    assert response.status_code == 301
    assert response.headers["location"] == "/"


def test_ask_meta_matches_the_tables(client, db):
    body = client.get("/api/ask/meta").json()
    total, as_of = db.execute("SELECT count(*), max(date_added) FROM kev").fetchone()
    assert body["kev"]["total"] == total
    assert body["kev"]["as_of"] == as_of.isoformat()
    scored, score_date = db.execute("SELECT count(*), max(score_date) FROM epss").fetchone()
    assert body["epss"]["total"] == scored
    assert body["epss"]["as_of"] == score_date.isoformat()
    assert body["model"]
    assert len(body["starters"]) == 4 and all(s["question"] for s in body["starters"])


def test_ask_cves_matches_kev_and_epss_rows(client, db):
    body = client.get(f"/api/ask/cves?ids={LOG4SHELL},{NOT_IN_KEV.lower()}").json()
    assert set(body) == {LOG4SHELL, NOT_IN_KEV}
    log4shell = body[LOG4SHELL]
    vendor, ransomware = db.execute(
        "SELECT vendor_project, ransomware_use = 'Known' FROM kev WHERE cve_id = %s", (LOG4SHELL,)
    ).fetchone()
    epss = db.execute("SELECT epss FROM epss WHERE cve_id = %s", (LOG4SHELL,)).fetchone()[0]
    assert (log4shell["found"], log4shell["in_kev"]) == (True, True)
    assert log4shell["vendor_project"] == vendor
    assert log4shell["ransomware"] == ransomware
    assert log4shell["epss"] == pytest.approx(epss)
    assert 0 < len(log4shell["spark"]) <= 61
    dates = [d for d, _ in log4shell["spark"]]
    assert dates == sorted(dates)
    assert (body[NOT_IN_KEV]["found"], body[NOT_IN_KEV]["in_kev"]) == (True, False)


def test_ask_cves_unknown_id_is_not_found(client):
    body = client.get("/api/ask/cves?ids=CVE-2099-00001").json()
    assert body["CVE-2099-00001"]["found"] is False


@pytest.mark.parametrize("ids", ["", "not-a-cve", ",".join(f"CVE-2020-{n:05d}" for n in range(26))])
def test_ask_cves_rejects_bad_input(client, ids):
    assert client.get(f"/api/ask/cves?ids={ids}").status_code in (400, 422)


# --- Risk index page: /index and /api/index/* (needs make index) ----------------------


def test_index_page_served(client):
    response = client.get("/index")
    assert response.status_code == 200
    assert "/api/index/overview" in response.text
    assert "Not security advice" in response.text


def test_index_overview(client):
    body = client.get("/api/index/overview").json()
    if not body["series"]:
        pytest.skip("index_daily is empty: run make index")
    assert body["series"]["kev"][0]["level"] == 100.0
    assert {i["index_id"] for i in body["indexes"]} >= {"kev", "broad", "microsoft", "sector-other"}


def test_index_report_and_errors(client):
    if not client.get("/api/index/overview").json()["series"]:
        pytest.skip("index_daily is empty: run make index")
    assert client.get("/api/index/report").json()["disclaimer"] == "Not security advice."
    assert client.get("/api/index/report?day=1999-01-01").status_code == 404
    assert client.get("/api/index/attribution?day=2026-12-01&index=nope").status_code == 422


def test_index_report_carries_the_analyst_note(client):
    """"analyst" is always present: null, or the stored note with its check (scripts/index_report.py)."""
    if not client.get("/api/index/overview").json()["series"]:
        pytest.skip("index_daily is empty: run make index")
    body = client.get("/api/index/report").json()
    assert "analyst" in body
    note = client.get("/api/index/report?day=2026-12-01").json()["analyst"]
    if note is None:
        pytest.skip("no analyst note for 2026-12-01: run scripts/index_report.py --day 2026-12-01")
    assert note["status"] in ("checked", "revised", "unverified")
    assert note["text"] and note["model"] and isinstance(note["tools"], list)
    assert note["check"]["ok"] == (note["status"] != "unverified")


def test_index_components_api(client):
    if not client.get("/api/index/overview").json()["series"]:
        pytest.skip("index_daily is empty: run make index")
    body = client.get("/api/index/components?index=sector-browsers&sort=epss&limit=5").json()
    assert len(body["members"]) == 5 and body["constituents"] >= 5
    for bad in ("index=nope", "sort=price", "limit=0", "limit=abc", "limit=5000", "day=2026-13-01"):
        assert client.get(f"/api/index/components?{bad}").status_code == 400, bad
    assert client.get("/api/index/components?day=1999-01-01").status_code == 404
