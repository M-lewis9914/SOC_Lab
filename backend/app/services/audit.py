from __future__ import annotations

from typing import Any, Optional

from app.core.util import Clock, new_id
from app.models.schemas import AuditEntry
from app.services.repository import Repository


class Auditor:
    def __init__(self, repo: Repository, clock: Clock):
        self.repo, self.clock = repo, clock

    def log(self, actor: str, event: str, incident_id: Optional[str] = None, action_ref: Optional[str] = None,
            **details: Any) -> AuditEntry:
        entry = AuditEntry(id=new_id("aud"), ts=self.clock.now(), actor=actor, event=event,
                           incident_id=incident_id, action_ref=action_ref, details=details)
        self.repo.append_audit(entry)
        return entry
