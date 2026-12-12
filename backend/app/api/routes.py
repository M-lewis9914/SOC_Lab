from __future__ import annotations

import hashlib
import json
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from fastapi import APIRouter, Body, Depends, Header, HTTPException, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field

from app.api.deps import current_user, get_container, require_approver, require_ingest
from app.api.views import action_view, incident_detail, incident_summary
from app.container import Container
from app.core.security import Principal, check_login
from app.ingest.wazuh import normalize_wazuh_alert
from app.models.schemas import (
    ApproveRequest,
    ExecutionCallback,
    IncidentStatus,
    IncidentStatusUpdate,
    KillSwitchRequest,
    RejectRequest,
    RollbackRequest,
    SecurityEvent,
)
from app.response.service import PolicyError
from app.services.reporting import render_report, write_report

router = APIRouter()


class LoginRequest(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=256)


@router.post("/auth/login", tags=["auth"])
def login(body: LoginRequest, request: Request, c: Container = Depends(get_container)):
    user, password = body.username, body.password
    ip = request.client.host if request.client else "?"
    if c.throttle.blocked(user, ip):
        raise HTTPException(429, "too many failed logins; wait 5 minutes")
    entry = c.settings.users().get(user) or {}
    if not check_login(password, entry.get("password_hash")):
        c.throttle.fail(user, ip)
        c.stack.auditor.log("anonymous", "login_failed", username=user, ip=ip)
        raise HTTPException(401, "invalid credentials")
    c.throttle.reset(user, ip)
    request.session.clear()
    request.session.update(user=user, role=entry["role"], csrf=secrets.token_urlsafe(24))
    c.stack.auditor.log(user, "login", role=entry["role"])
    return {"user": user, "role": entry["role"], "csrf": request.session["csrf"]}


@router.post("/auth/logout", tags=["auth"])
def logout(request: Request):
    request.session.clear()
    return {"ok": True}


@router.get("/auth/me", tags=["auth"])
def me(request: Request, p: Principal = Depends(current_user)):
    return {"user": p.user, "role": p.role, "via": p.via, "csrf": request.session.get("csrf")}


@router.post("/ingest/wazuh", status_code=202, tags=["ingest"], dependencies=[Depends(require_ingest)])
def ingest_wazuh(payload: Any = Body(...), c: Container = Depends(get_container)):
    alerts = payload if isinstance(payload, list) else [payload]
    accepted = 0
    for alert in alerts[:500]:
        if isinstance(alert, dict) and c.stack.pipeline.ingest(normalize_wazuh_alert(alert)):
            accepted += 1
    c.stack.repo.set_flag("last_ingest_at", datetime.now(timezone.utc).isoformat())
    return {"accepted": accepted, "received": len(alerts)}


@router.post("/ingest/events", status_code=202, tags=["ingest"], dependencies=[Depends(require_ingest)])
def ingest_events(events: list[SecurityEvent], c: Container = Depends(get_container)):
    accepted = 0
    for ev in events[:500]:
        if not ev.evidence_id:
            ev.evidence_id = "ev-" + hashlib.sha256(ev.model_dump_json().encode()).hexdigest()[:12]
        accepted += c.stack.pipeline.ingest(ev)
    return {"accepted": accepted, "received": len(events)}


@router.get("/incidents", tags=["incidents"])
def list_incidents(status: Optional[IncidentStatus] = None, limit: int = 100, c: Container = Depends(get_container),
                   _: Principal = Depends(current_user)):
    return [incident_summary(c, i) for i in c.stack.repo.list_incidents(status=status, limit=min(limit, 500))]


@router.get("/incidents/{incident_id}", tags=["incidents"])
def get_incident(incident_id: str, c: Container = Depends(get_container), _: Principal = Depends(current_user)):
    detail = incident_detail(c, incident_id)
    if detail is None:
        raise HTTPException(404, "incident not found")
    return detail


@router.post("/incidents/{incident_id}/analyze", status_code=202, tags=["incidents"])
def reanalyze(incident_id: str, c: Container = Depends(get_container), p: Principal = Depends(current_user)):
    if c.stack.repo.get_incident(incident_id) is None:
        raise HTTPException(404, "incident not found")
    c.stack.repo.schedule_job("analyze_incident", incident_id, datetime.now(timezone.utc))
    c.stack.auditor.log(p.user, "analysis_requested", incident_id)
    return {"queued": True}


@router.post("/incidents/{incident_id}/status", tags=["incidents"])
def set_status(incident_id: str, body: IncidentStatusUpdate, c: Container = Depends(get_container),
               p: Principal = Depends(current_user)):
    inc = c.stack.repo.get_incident(incident_id)
    if inc is None:
        raise HTTPException(404, "incident not found")
    old = inc.status
    inc.status = body.status
    c.stack.repo.save_incident(inc)
    c.stack.auditor.log(p.user, "incident_status", incident_id, None, old=old.value, new=body.status.value,
                        reason=body.reason)
    write_report(c.stack.repo, incident_id, c.settings.reports_path)
    return {"status": inc.status.value}


@router.get("/incidents/{incident_id}/report", response_class=PlainTextResponse, tags=["incidents"])
def report(incident_id: str, c: Container = Depends(get_container), _: Principal = Depends(current_user)):
    rendered = render_report(c.stack.repo, incident_id)
    if rendered is None:
        raise HTTPException(404, "incident not found")
    write_report(c.stack.repo, incident_id, c.settings.reports_path)
    return PlainTextResponse(rendered[0], media_type="text/markdown")


def _policy(fn):
    try:
        return fn()
    except PolicyError as exc:
        raise HTTPException(409, str(exc)) from exc


@router.get("/actions", tags=["actions"])
def list_actions(incident_id: Optional[str] = None, c: Container = Depends(get_container),
                 _: Principal = Depends(current_user)):
    return [action_view(c, a) for a in c.stack.repo.list_actions(incident_id=incident_id)]


@router.get("/actions/{action_ref}", tags=["actions"])
def get_action(action_ref: str, c: Container = Depends(get_container), _: Principal = Depends(current_user)):
    a = c.stack.repo.get_action(action_ref)
    if a is None:
        raise HTTPException(404, "action not found")
    return action_view(c, a)


@router.post("/actions/{action_ref}/approve", status_code=202, tags=["actions"])
def approve(action_ref: str, body: ApproveRequest, c: Container = Depends(get_container),
            p: Principal = Depends(current_user)):
    a = _policy(lambda: c.stack.response.approve(action_ref, p.user, p.role, body.reason, body.confirm_target))
    return action_view(c, a)


@router.post("/actions/{action_ref}/reject", tags=["actions"])
def reject(action_ref: str, body: RejectRequest, c: Container = Depends(get_container),
           p: Principal = Depends(current_user)):
    return action_view(c, _policy(lambda: c.stack.response.reject(action_ref, p.user, p.role, body.reason)))


@router.post("/actions/{action_ref}/rollback", tags=["actions"])
def rollback(action_ref: str, body: RollbackRequest, c: Container = Depends(get_container),
             p: Principal = Depends(require_approver)):
    return action_view(c, _policy(lambda: c.stack.response.rollback(action_ref, p.user, p.role, body.reason)))


@router.post("/executions/{execution_id}/callback", tags=["actions"])
def execution_callback(execution_id: str, body: ExecutionCallback, c: Container = Depends(get_container),
                       x_callback_token: str = Header(default="")):
    a = _policy(lambda: c.stack.response.callback(execution_id, x_callback_token, body.ok, body.summary, body.details))
    return {"action": a.id, "status": a.status.value}


@router.get("/admin/kill-switch", tags=["admin"])
def kill_switch_state(c: Container = Depends(get_container), _: Principal = Depends(current_user)):
    return {"paused": c.stack.response.paused()}


@router.post("/admin/kill-switch", tags=["admin"])
def kill_switch(body: KillSwitchRequest, c: Container = Depends(get_container), p: Principal = Depends(require_approver)):
    c.stack.response.set_paused(body.paused, p.user, body.reason)
    return {"paused": c.stack.response.paused()}


@router.get("/audit", tags=["admin"])
def audit(incident_id: Optional[str] = None, limit: int = 300, c: Container = Depends(get_container),
          _: Principal = Depends(current_user)):
    return [x.model_dump(mode="json") for x in c.stack.repo.list_audit(incident_id=incident_id, limit=min(limit, 2000))]


@router.get("/rules", tags=["admin"])
def rules(c: Container = Depends(get_container), _: Principal = Depends(current_user)):
    return c.stack.engine.rule_inventory()


@router.get("/health", tags=["admin"])
def health(c: Container = Depends(get_container)):
    last = c.stack.repo.get_flag("last_ingest_at")
    age = None
    if last:
        age = int((datetime.now(timezone.utc) - datetime.fromisoformat(last)).total_seconds())
    ollama = "disabled"
    if c.ollama:
        ollama = "ok" if c.ollama.healthy() else "down"
    return {
        "status": "ok",
        "version": c.settings.app_version,
        "database": "ok" if c.stack.repo.ping() else "down",
        "ollama": ollama,
        "model": c.settings.ollama_model if c.ollama else None,
        "telemetry_last_ingest_s": age,
        "executors": c.executor_modes,
        "virustotal": "configured" if c.stack.enricher and c.stack.enricher.client else "not configured",
        "workers": {w.name: w.is_alive() for w in c.workers},
        "execution_paused": c.stack.response.paused(),
        "sigma": {"loaded": len(c.stack.engine.sigma_report.loaded), "rejected": c.stack.engine.sigma_report.rejected},
        "ml": c.stack.engine.ml_scorer is not None,
        "demo_mode": c.settings.demo_mode,
    }


@router.post("/demo/replay/{scenario}", status_code=202, tags=["demo"])
def demo_replay(scenario: str, c: Container = Depends(get_container), p: Principal = Depends(require_approver)):
    if not c.settings.demo_mode:
        raise HTTPException(403, "DEMO_MODE is off")
    if not scenario.replace("-", "").isalnum():
        raise HTTPException(400, "bad scenario id")
    base = Path(c.settings.scenarios_path) / scenario / "fixtures"
    path = next((base / n for n in ("captured.json", "synthetic.json") if (base / n).exists()), None)
    if path is None:
        raise HTTPException(404, f"no fixtures for {scenario}")
    alerts = json.loads(path.read_text())
    events = sorted((normalize_wazuh_alert(a) for a in alerts), key=lambda e: e.timestamp)
    run = secrets.token_hex(3)
    shift = datetime.now(timezone.utc) - events[-1].timestamp
    for ev in events:
        ev.timestamp = ev.timestamp + shift
        ev.evidence_id = "ev-" + hashlib.sha256(f"{ev.evidence_id}|{run}".encode()).hexdigest()[:12]
        c.stack.pipeline.ingest(ev, replay=True)
    c.stack.auditor.log(p.user, "demo_replay", scenario=scenario, fixture=path.name, events=len(events))
    return {"scenario": scenario, "fixture": path.name, "events": len(events), "replay": True}


@router.post("/demo/reset", tags=["demo"])
def demo_reset(c: Container = Depends(get_container), p: Principal = Depends(require_approver)):
    if not c.settings.demo_mode:
        raise HTTPException(403, "DEMO_MODE is off")
    c.stack.repo.reset_demo()
    c.stack.engine.reset()
    c.stack.auditor.log(p.user, "demo_reset")
    return {"reset": True}
