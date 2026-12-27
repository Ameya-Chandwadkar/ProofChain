"""Web pages, JSON endpoints, error states and request protection."""

import pytest
from fastapi.testclient import TestClient
from test_audit import attack

from app import audit
from app.db import make_engine
from app.main import create_app


def test_health(client):
    response = client.get("/healthz")
    assert (response.status_code, response.json()) == (200, {"status": "ok", "database": True})


def test_create_then_view_verified_trail(client, form):
    response = client.post("/engagements", data=form)
    assert response.status_code == 200
    assert response.url.path.startswith("/engagements/")
    assert "Verified" in response.text
    assert "engagement.created" in response.text


def test_invalid_form_keeps_input_and_marks_the_field(client, form):
    before = client.get("/api/engagements").json()
    response = client.post("/engagements", data={**form, "period_end": "2020-01-01"})
    assert response.status_code == 422
    assert "Period end must be on or after period start" in response.text
    assert form["name"] in response.text
    assert client.get("/api/engagements").json() == before


def test_user_text_is_escaped(client, form):
    response = client.post("/engagements", data={**form, "client_name": "<script>alert(1)</script>"})
    assert "<script>" not in response.text
    assert "&lt;script&gt;" in response.text


def test_missing_pages(client):
    page = client.get("/engagements/none")
    assert page.status_code == 404
    assert "This engagement does not exist." in page.text
    assert client.get("/nowhere").headers["content-type"].startswith("text/html")
    api = client.get("/api/engagements/none/audit/verify")
    assert (api.status_code, api.json()) == (404, {"detail": "This engagement does not exist."})


def test_receipt_download_verifies(client, db, engagement):
    response = client.get(f"/engagements/{engagement.slug}/receipt")
    assert response.headers["content-disposition"].startswith("attachment")
    assert audit.verify_chain(db, engagement.id, response.json()).ok


def test_tampering_is_shown_and_blocks_receipts(client, owner_engine, engagement):
    attack(owner_engine, "DELETE FROM audit_events WHERE engagement_id = :e AND seq = 4", e=engagement.id)
    page = client.get(f"/engagements/{engagement.slug}")
    assert "Integrity check failed" in page.text
    assert "Download receipt" not in page.text
    assert client.get(f"/engagements/{engagement.slug}/receipt").status_code == 409
    verdict = client.get(f"/api/engagements/{engagement.slug}/audit/verify").json()
    assert (verdict["ok"], verdict["first_broken_seq"]) == (False, 4)


@pytest.mark.parametrize(
    "headers, allowed",
    [
        ({"Sec-Fetch-Site": "same-origin"}, True),
        ({"Origin": "http://127.0.0.1"}, True),
        ({"Sec-Fetch-Site": "cross-site"}, False),
        ({"Origin": "https://evil.example"}, False),
        ({"Origin": "null"}, False),
    ],
)
def test_other_sites_cannot_submit_forms(client, form, headers, allowed):
    response = client.post("/engagements", data=form, headers=headers)
    assert response.status_code == (200 if allowed else 403)


def test_unknown_host_is_refused_and_headers_are_set(client):
    assert client.get("/", headers={"Host": "evil.example"}).status_code == 400
    assert "default-src 'none'" in client.get("/").headers["content-security-policy"]


def test_database_outage_is_reported_without_leaking_details():
    engine = make_engine("mysql+pymysql://someone:hunter2@127.0.0.1:1/none")
    client = TestClient(create_app(engine), base_url="http://127.0.0.1", raise_server_exceptions=False)
    assert client.get("/healthz").status_code == 503
    page = client.get("/")
    assert page.status_code == 503
    assert "Database unavailable" in page.text
    assert "someone" not in page.text
    assert client.get("/api/engagements").status_code == 503
