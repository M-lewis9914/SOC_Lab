import json
import os

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
pytest.importorskip("pydantic_settings")

from conftest import ROOT
from app.core.security import hash_password, token_hash

TOKEN = "test-approver-token"
os.environ.update({
    "STORAGE": "memory", "WORKERS_ENABLED": "false", "AI_ENABLED": "false", "INGEST_TOKEN": "ingest-secret",
    "DEMO_MODE": "true",
    "SESSION_SECRET": "x" * 64, "SIGMA_RULES_PATH": str(ROOT / "sigma-rules"), "SCENARIOS_PATH": str(ROOT / "scenarios"),
    "REPORTS_PATH": "/tmp/soc-lab-test-reports", "ML_MODEL_PATH": "/nonexistent",
    "USERS_JSON": json.dumps({"ana": {"role": "analyst", "password_hash": hash_password("analyst-pass-123")},
                              "boss": {"role": "approver", "password_hash": hash_password("approver-pass-123")}}),
    "API_TOKENS_JSON": json.dumps({token_hash(TOKEN): {"user": "cli", "role": "approver"}}),
})

from fastapi.testclient import TestClient

from app.main import app


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


def drain(client):
    from app.services.worker import LANES

    runner = client.app.state.container.stack.runner
    kinds = [k for v in LANES.values() for k in v]
    for _ in range(200):
        if runner.run_due(kinds, limit=200) == 0:
            break


def login(client, user, pw):
    r = client.post("/api/v1/auth/login", json={"username": user, "password": pw})
    assert r.status_code == 200, r.text
    return r.json()["csrf"]


def test_health_is_public(client):
    h = client.get("/api/v1/health").json()
    assert h["database"] == "ok" and h["executors"]["opnsense"] == "dry-run" and h["sigma"]["loaded"] >= 10


def test_auth_required_and_ingest_token(client):
    assert client.get("/api/v1/incidents").status_code == 401
    assert client.post("/api/v1/ingest/wazuh", json={}).status_code == 401
    assert client.post("/api/v1/auth/login", json={"username": "ana", "password": "wrong"}).status_code == 401


def test_end_to_end_s4(client):
    alerts = json.loads((ROOT / "scenarios/S4/fixtures/synthetic.json").read_text())
    r = client.post("/api/v1/ingest/wazuh", json=alerts, headers={"X-Ingest-Token": "ingest-secret"})
    assert r.status_code == 202 and r.json()["accepted"] == len(alerts)
    again = client.post("/api/v1/ingest/wazuh", json=alerts, headers={"X-Ingest-Token": "ingest-secret"})
    assert again.json()["accepted"] == 0
    stack = client.app.state.container.stack
    drain(client)
    for inc in stack.repo.list_incidents():
        stack.pipeline.analyze_incident(inc.id)
    drain(client)

    csrf = login(client, "ana", "analyst-pass-123")
    incs = client.get("/api/v1/incidents").json()
    assert len(incs) == 1 and incs[0]["severity"] == "critical"
    detail = client.get(f"/api/v1/incidents/{incs[0]['id']}").json()
    block = next(a for a in detail["actions"] if a["action_id"] == "block_ip_perimeter")
    assert block["approval"]["role"] == "approver"

    assert client.post(f"/api/v1/actions/{block['id']}/approve", json={"reason": "x"}).status_code == 403
    r = client.post(f"/api/v1/actions/{block['id']}/approve", json={"reason": "attacker"}, headers={"X-CSRF-Token": csrf})
    assert r.status_code == 409 and "cannot approve" in r.json()["detail"]

    csrf = login(client, "boss", "approver-pass-123")
    r = client.post(f"/api/v1/actions/{block['id']}/approve", json={"reason": "confirmed attacker"},
                    headers={"X-CSRF-Token": csrf})
    assert r.status_code == 202 and r.json()["status"] == "approved"
    drain(client)
    a = client.get(f"/api/v1/actions/{block['id']}").json()
    assert a["status"] == "verified" and a["executor_mode"] == "dry-run"

    page = client.get(f"/ui/incidents/{incs[0]['id']}")
    assert page.status_code == 200 and "DRY RUN" in page.text and "Content-Security-Policy" in page.headers
    assert client.get("/ui/incidents?fragment=rows").status_code == 200
    report = client.get(f"/api/v1/incidents/{incs[0]['id']}/report")
    assert report.status_code == 200 and "Incident report" in report.text


def test_bearer_token_and_kill_switch(client):
    h = {"Authorization": f"Bearer {TOKEN}"}
    assert client.post("/api/v1/admin/kill-switch", json={"paused": True, "reason": "test"}, headers=h).json()["paused"]
    assert client.post("/api/v1/admin/kill-switch", json={"paused": False}, headers=h).json()["paused"] is False
    assert client.get("/api/v1/audit", headers=h).status_code == 200


def test_console_escapes_attacker_text(client):
    ev = [{"timestamp": "2026-11-29T18:00:00Z", "source": "windows", "channel": "sysmon", "event_id": "1",
           "host": "WIN-VICTIM01", "user": "jdoe", "process": "C:\\powershell.exe",
           "parent_process": "C:\\Windows\\System32\\wsmprovhost.exe",
           "command_line": "powershell -enc SQBFAFgA <script>alert(1)</script>"}]
    assert client.post("/api/v1/ingest/events", json=ev, headers={"X-Ingest-Token": "ingest-secret"}).status_code == 202
    drain(client)
    stack = client.app.state.container.stack
    inc = next(i for i in stack.repo.list_incidents() if "WIN-VICTIM01".lower() in i.entities.hosts and i.last_seen.hour == 18)
    login(client, "ana", "analyst-pass-123")
    html = client.get(f"/ui/incidents/{inc.id}").text
    assert "<script>alert(1)</script>" not in html and "&lt;script&gt;" in html


def test_demo_replay_labels_incidents(client):
    h = {"Authorization": f"Bearer {TOKEN}"}
    r = client.post("/api/v1/demo/replay/S2", headers=h)
    assert r.status_code == 202 and r.json()["replay"]
    drain(client)
    assert any(i.replay for i in client.app.state.container.stack.repo.list_incidents())


def test_non_ascii_tokens_are_rejected_not_crashed(client):
    r = client.post("/api/v1/ingest/wazuh", json={}, headers={"X-Ingest-Token": "tok\u00e9n".encode()})
    assert r.status_code == 401
    csrf = login(client, "ana", "analyst-pass-123")
    assert csrf
    r = client.post("/api/v1/incidents/inc-x/analyze", headers={"X-CSRF-Token": "\u00e9".encode()})
    assert r.status_code == 403


def test_failed_login_audit_keeps_attempted_name_out_of_actor(client):
    name = "x" * 64
    assert client.post("/api/v1/auth/login", json={"username": name, "password": "nope"}).status_code == 401
    entry = next(e for e in client.app.state.container.stack.repo.list_audit() if e.event == "login_failed")
    assert entry.actor == "anonymous" and entry.details["username"] == name


def test_demo_endpoints_off_by_default():
    from app.core.config import Settings

    assert Settings.model_fields["demo_mode"].default is False
