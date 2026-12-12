from __future__ import annotations

from typing import TYPE_CHECKING, Optional

from app.core.mitre import format_techniques
from app.models.schemas import ActionStatus
from app.response.catalog import get_spec

if TYPE_CHECKING:
    from app.container import Container

OPEN_ACTION = {ActionStatus.proposed, ActionStatus.approved, ActionStatus.executing}


def action_view(c: "Container", a) -> dict:
    spec = get_spec(a.action_id)
    executions = c.stack.repo.list_executions(a.id)
    mode = c.executor_modes.get(spec.executor, "n/a") if spec else "n/a"
    if a.adapter:
        mode = {"dry-run": "dry-run", "log": "audit-log only", "none": "n/a"}.get(a.adapter, "live")
    return {
        **a.model_dump(mode="json"),
        "title": spec.title if spec else a.action_id,
        "description": spec.description if spec else "",
        "executor": spec.executor if spec else None,
        "executor_mode": mode,
        "reversible": spec.reversible if spec else None,
        "state_changing": spec.state_changing if spec else None,
        "approval": c.stack.policy.approval_requirements(spec) if spec else {},
        "executions": [e.model_dump(mode="json", exclude={"callback_token_hash"}) for e in executions],
    }


def incident_summary(c: "Container", inc) -> dict:
    actions = c.stack.repo.list_actions(incident_id=inc.id)
    return {
        "id": inc.id, "title": inc.title, "severity": inc.severity.value, "status": inc.status.value,
        "category": inc.category, "created_at": inc.created_at.isoformat(), "last_seen": inc.last_seen.isoformat(),
        "host": inc.host, "src_ip": inc.src_ip, "entities": inc.entities.model_dump(), "stages": len(inc.stages),
        "analysis_status": inc.analysis_status, "replay": inc.replay,
        "pending_approvals": sum(1 for a in actions if a.status == ActionStatus.proposed),
    }


def incident_detail(c: "Container", incident_id: str, max_events: int = 200) -> Optional[dict]:
    repo = c.stack.repo
    inc = repo.get_incident(incident_id)
    if inc is None:
        return None
    detections = repo.list_detections(incident_id)
    analysis = repo.get_analysis(inc.analysis_id) if inc.analysis_id else None
    events = repo.get_events(inc.evidence_ids[:max_events])
    actions = repo.list_actions(incident_id=incident_id)
    return {
        "incident": inc.model_dump(mode="json"),
        "techniques": format_techniques(inc.mitre_techniques),
        "detections": [d.model_dump(mode="json") for d in detections],
        "analysis": analysis.model_dump(mode="json") if analysis else None,
        "actions": [action_view(c, a) for a in actions],
        "events": [e.model_dump(mode="json", exclude={"raw"}) for e in events],
        "events_truncated": len(inc.evidence_ids) > max_events,
        "audit": [x.model_dump(mode="json") for x in repo.list_audit(incident_id=incident_id, limit=300)],
    }
