from __future__ import annotations

import threading
from datetime import datetime
from typing import Iterable, Optional, Protocol

from app.core.util import new_id
from app.models.schemas import (
    OPEN_STATUSES,
    Action,
    ActionStatus,
    AnalysisRecord,
    AuditEntry,
    DetectionRecord,
    EnrichmentResult,
    Execution,
    Incident,
    IncidentStatus,
    Job,
    SecurityEvent,
)


class Repository(Protocol):
    def save_event(self, ev: SecurityEvent) -> bool: ...
    def get_events(self, evidence_ids: Iterable[str]) -> list[SecurityEvent]: ...
    def save_incident(self, inc: Incident) -> None: ...
    def get_incident(self, incident_id: str) -> Optional[Incident]: ...
    def list_incidents(self, status: Optional[IncidentStatus] = None, limit: int = 200) -> list[Incident]: ...
    def open_incidents_since(self, since: datetime) -> list[Incident]: ...
    def save_detection(self, rec: DetectionRecord) -> None: ...
    def list_detections(self, incident_id: str) -> list[DetectionRecord]: ...
    def find_detection(self, incident_id: str, dedup_key: str) -> Optional[DetectionRecord]: ...
    def save_analysis(self, rec: AnalysisRecord) -> None: ...
    def get_analysis(self, analysis_id: str) -> Optional[AnalysisRecord]: ...
    def save_action(self, action: Action) -> None: ...
    def get_action(self, action_ref: str) -> Optional[Action]: ...
    def list_actions(self, incident_id: Optional[str] = None,
                     statuses: Optional[Iterable[ActionStatus]] = None) -> list[Action]: ...
    def find_action_by_hash(self, params_hash: str) -> Optional[Action]: ...
    def save_execution(self, ex: Execution) -> None: ...
    def get_execution(self, execution_id: str) -> Optional[Execution]: ...
    def list_executions(self, action_ref: str) -> list[Execution]: ...
    def append_audit(self, entry: AuditEntry) -> None: ...
    def list_audit(self, incident_id: Optional[str] = None, limit: int = 500) -> list[AuditEntry]: ...
    def get_cached_enrichment(self, indicator: str) -> Optional[EnrichmentResult]: ...
    def put_cached_enrichment(self, result: EnrichmentResult) -> None: ...
    def get_flag(self, name: str) -> Optional[str]: ...
    def set_flag(self, name: str, value: str) -> None: ...
    def schedule_job(self, kind: str, ref_id: str, due_at: datetime, payload: Optional[dict] = None,
                     replace: bool = True) -> Job: ...
    def claim_jobs(self, kinds: Iterable[str], now: datetime, limit: int = 10) -> list[Job]: ...
    def finish_job(self, job_id: str, ok: bool, error: Optional[str] = None,
                   retry_at: Optional[datetime] = None) -> None: ...
    def pending_jobs(self) -> list[Job]: ...
    def save_eval_rows(self, run_id: str, rows: list[dict]) -> None: ...
    def ping(self) -> bool: ...
    def reset_demo(self) -> None: ...


class MemoryRepository:

    def __init__(self):
        self._lock = threading.RLock()
        self.events: dict[str, SecurityEvent] = {}
        self.incidents: dict[str, Incident] = {}
        self.detections: dict[str, DetectionRecord] = {}
        self.analyses: dict[str, AnalysisRecord] = {}
        self.actions: dict[str, Action] = {}
        self.executions: dict[str, Execution] = {}
        self.audit: list[AuditEntry] = []
        self.enrichment: dict[str, EnrichmentResult] = {}
        self.flags: dict[str, str] = {}
        self.jobs: dict[str, Job] = {}
        self.eval_rows: list[dict] = []

    def save_event(self, ev: SecurityEvent) -> bool:
        with self._lock:
            if ev.evidence_id in self.events:
                return False
            self.events[ev.evidence_id] = ev.model_copy(deep=True)
            return True

    def get_events(self, evidence_ids: Iterable[str]) -> list[SecurityEvent]:
        with self._lock:
            out = [self.events[e] for e in dict.fromkeys(evidence_ids) if e in self.events]
        return sorted(out, key=lambda e: e.timestamp)

    def save_incident(self, inc: Incident) -> None:
        with self._lock:
            self.incidents[inc.id] = inc.model_copy(deep=True)

    def get_incident(self, incident_id: str) -> Optional[Incident]:
        with self._lock:
            inc = self.incidents.get(incident_id)
            return inc.model_copy(deep=True) if inc else None

    def list_incidents(self, status: Optional[IncidentStatus] = None, limit: int = 200) -> list[Incident]:
        with self._lock:
            items = [i.model_copy(deep=True) for i in self.incidents.values() if status is None or i.status == status]
        return sorted(items, key=lambda i: i.created_at, reverse=True)[:limit]

    def open_incidents_since(self, since: datetime) -> list[Incident]:
        with self._lock:
            return [i.model_copy(deep=True) for i in self.incidents.values()
                    if i.status in OPEN_STATUSES and i.last_seen >= since]

    def save_detection(self, rec: DetectionRecord) -> None:
        with self._lock:
            self.detections[rec.id] = rec.model_copy(deep=True)

    def list_detections(self, incident_id: str) -> list[DetectionRecord]:
        with self._lock:
            items = [d.model_copy(deep=True) for d in self.detections.values() if d.incident_id == incident_id]
        return sorted(items, key=lambda d: d.first_ts)

    def find_detection(self, incident_id: str, dedup_key: str) -> Optional[DetectionRecord]:
        with self._lock:
            for d in self.detections.values():
                if d.incident_id == incident_id and d.dedup_key == dedup_key:
                    return d.model_copy(deep=True)
        return None

    def save_analysis(self, rec: AnalysisRecord) -> None:
        with self._lock:
            self.analyses[rec.id] = rec.model_copy(deep=True)

    def get_analysis(self, analysis_id: str) -> Optional[AnalysisRecord]:
        with self._lock:
            rec = self.analyses.get(analysis_id)
            return rec.model_copy(deep=True) if rec else None

    def save_action(self, action: Action) -> None:
        with self._lock:
            self.actions[action.id] = action.model_copy(deep=True)

    def get_action(self, action_ref: str) -> Optional[Action]:
        with self._lock:
            a = self.actions.get(action_ref)
            return a.model_copy(deep=True) if a else None

    def list_actions(self, incident_id: Optional[str] = None,
                     statuses: Optional[Iterable[ActionStatus]] = None) -> list[Action]:
        st = set(statuses) if statuses else None
        with self._lock:
            items = [a.model_copy(deep=True) for a in self.actions.values()
                     if (incident_id is None or a.incident_id == incident_id) and (st is None or a.status in st)]
        return sorted(items, key=lambda a: (a.ai_rank or 99, a.proposed_at))

    def find_action_by_hash(self, params_hash: str) -> Optional[Action]:
        with self._lock:
            for a in self.actions.values():
                if a.params_hash == params_hash:
                    return a.model_copy(deep=True)
        return None

    def save_execution(self, ex: Execution) -> None:
        with self._lock:
            self.executions[ex.id] = ex.model_copy(deep=True)

    def get_execution(self, execution_id: str) -> Optional[Execution]:
        with self._lock:
            e = self.executions.get(execution_id)
            return e.model_copy(deep=True) if e else None

    def list_executions(self, action_ref: str) -> list[Execution]:
        with self._lock:
            items = [e.model_copy(deep=True) for e in self.executions.values() if e.action_ref == action_ref]
        return sorted(items, key=lambda e: e.started_at)

    def append_audit(self, entry: AuditEntry) -> None:
        with self._lock:
            self.audit.append(entry.model_copy(deep=True))

    def list_audit(self, incident_id: Optional[str] = None, limit: int = 500) -> list[AuditEntry]:
        with self._lock:
            items = [a for a in self.audit if incident_id is None or a.incident_id == incident_id]
        return list(reversed(items))[:limit]

    def get_cached_enrichment(self, indicator: str) -> Optional[EnrichmentResult]:
        with self._lock:
            r = self.enrichment.get(indicator)
            return r.model_copy() if r else None

    def put_cached_enrichment(self, result: EnrichmentResult) -> None:
        with self._lock:
            self.enrichment[result.indicator] = result.model_copy()

    def get_flag(self, name: str) -> Optional[str]:
        with self._lock:
            return self.flags.get(name)

    def set_flag(self, name: str, value: str) -> None:
        with self._lock:
            self.flags[name] = value

    def schedule_job(self, kind: str, ref_id: str, due_at: datetime, payload: Optional[dict] = None,
                     replace: bool = True) -> Job:
        with self._lock:
            if replace:
                for j in self.jobs.values():
                    if j.kind == kind and j.ref_id == ref_id and j.status == "queued":
                        j.due_at = due_at
                        j.payload = payload or j.payload
                        return j.model_copy()
            job = Job(id=new_id("job"), kind=kind, ref_id=ref_id, due_at=due_at, payload=payload or {})
            self.jobs[job.id] = job
            return job.model_copy()

    def claim_jobs(self, kinds: Iterable[str], now: datetime, limit: int = 10) -> list[Job]:
        ks = set(kinds)
        with self._lock:
            due = sorted((j for j in self.jobs.values() if j.status == "queued" and j.kind in ks and j.due_at <= now),
                         key=lambda j: j.due_at)[:limit]
            for j in due:
                j.status = "running"
                j.attempts += 1
            return [j.model_copy() for j in due]

    def finish_job(self, job_id: str, ok: bool, error: Optional[str] = None,
                   retry_at: Optional[datetime] = None) -> None:
        with self._lock:
            j = self.jobs.get(job_id)
            if not j:
                return
            j.last_error = error
            if ok:
                j.status = "done"
            elif retry_at is not None:
                j.status, j.due_at = "queued", retry_at
            else:
                j.status = "failed"

    def pending_jobs(self) -> list[Job]:
        with self._lock:
            return [j.model_copy() for j in self.jobs.values() if j.status in ("queued", "running")]

    def save_eval_rows(self, run_id: str, rows: list[dict]) -> None:
        with self._lock:
            self.eval_rows.extend(dict(r, run_id=run_id) for r in rows)

    def ping(self) -> bool:
        return True

    def reset_demo(self) -> None:
        with self._lock:
            for d in (self.events, self.incidents, self.detections, self.analyses, self.actions, self.executions,
                      self.jobs):
                d.clear()
