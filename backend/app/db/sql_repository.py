from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Iterable, Optional

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    Integer,
    String,
    Text,
    create_engine,
    delete,
    select,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker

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

JsonType = JSON().with_variant(JSONB(), "postgresql")
TS = DateTime(timezone=True)


class Base(DeclarativeBase):
    pass


class EventRow(Base):
    __tablename__ = "events"
    evidence_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    ts: Mapped[datetime] = mapped_column(TS, index=True)
    ingested_at: Mapped[Optional[datetime]] = mapped_column(TS, nullable=True)
    source: Mapped[str] = mapped_column(String(16))
    channel: Mapped[Optional[str]] = mapped_column(String(32), index=True, nullable=True)
    host: Mapped[str] = mapped_column(String(128), index=True)
    event_id: Mapped[Optional[str]] = mapped_column(String(32), index=True, nullable=True)
    user: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    src_ip: Mapped[Optional[str]] = mapped_column(String(64), index=True, nullable=True)
    process: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    signature: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    synthetic: Mapped[bool] = mapped_column(Boolean, default=False)
    doc: Mapped[dict] = mapped_column(JsonType)


class IncidentRow(Base):
    __tablename__ = "incidents"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    created_at: Mapped[datetime] = mapped_column(TS, index=True)
    updated_at: Mapped[datetime] = mapped_column(TS)
    first_seen: Mapped[datetime] = mapped_column(TS)
    last_seen: Mapped[datetime] = mapped_column(TS, index=True)
    status: Mapped[str] = mapped_column(String(24), index=True)
    severity: Mapped[str] = mapped_column(String(16), index=True)
    category: Mapped[str] = mapped_column(String(24))
    title: Mapped[str] = mapped_column(Text)
    host: Mapped[str] = mapped_column(String(128))
    src_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    stage_count: Mapped[int] = mapped_column(Integer, default=0)
    replay: Mapped[bool] = mapped_column(Boolean, default=False)
    analysis_status: Mapped[str] = mapped_column(String(16))
    doc: Mapped[dict] = mapped_column(JsonType)


class DetectionRow(Base):
    __tablename__ = "detections"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    incident_id: Mapped[str] = mapped_column(String(32), index=True)
    rule_id: Mapped[str] = mapped_column(String(48), index=True)
    engine: Mapped[str] = mapped_column(String(16))
    severity: Mapped[str] = mapped_column(String(16))
    dedup_key: Mapped[str] = mapped_column(String(256), index=True)
    first_ts: Mapped[datetime] = mapped_column(TS, index=True)
    last_ts: Mapped[datetime] = mapped_column(TS)
    hit_count: Mapped[int] = mapped_column(Integer, default=1)
    doc: Mapped[dict] = mapped_column(JsonType)


class AnalysisRow(Base):
    __tablename__ = "ai_analyses"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    incident_id: Mapped[str] = mapped_column(String(32), index=True)
    created_at: Mapped[datetime] = mapped_column(TS, index=True)
    status: Mapped[str] = mapped_column(String(16))
    model: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    prompt_version: Mapped[str] = mapped_column(String(32))
    latency_ms: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    retries: Mapped[int] = mapped_column(Integer, default=0)
    citation_valid_rate: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    claims_removed: Mapped[int] = mapped_column(Integer, default=0)
    blocked_recommendations: Mapped[int] = mapped_column(Integer, default=0)
    injection_flag: Mapped[bool] = mapped_column(Boolean, default=False)
    doc: Mapped[dict] = mapped_column(JsonType)


class ActionRow(Base):
    __tablename__ = "actions"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    incident_id: Mapped[str] = mapped_column(String(32), index=True)
    action_id: Mapped[str] = mapped_column(String(48))
    params: Mapped[dict] = mapped_column(JsonType)
    params_hash: Mapped[str] = mapped_column(String(64), unique=True)
    source: Mapped[str] = mapped_column(String(24))
    ai_rank: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    risk_tier: Mapped[str] = mapped_column(String(8))
    status: Mapped[str] = mapped_column(String(24), index=True)
    proposed_at: Mapped[datetime] = mapped_column(TS, index=True)
    decided_at: Mapped[Optional[datetime]] = mapped_column(TS, nullable=True)
    decided_by: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    executed_at: Mapped[Optional[datetime]] = mapped_column(TS, nullable=True)
    verified_at: Mapped[Optional[datetime]] = mapped_column(TS, nullable=True)
    adapter: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    doc: Mapped[dict] = mapped_column(JsonType)


class ExecutionRow(Base):
    __tablename__ = "executions"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    action_ref: Mapped[str] = mapped_column(String(32), index=True)
    kind: Mapped[str] = mapped_column(String(16))
    adapter: Mapped[str] = mapped_column(String(32))
    started_at: Mapped[datetime] = mapped_column(TS)
    finished_at: Mapped[Optional[datetime]] = mapped_column(TS, nullable=True)
    ok: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    pending: Mapped[bool] = mapped_column(Boolean, default=False)
    doc: Mapped[dict] = mapped_column(JsonType)


class AuditRow(Base):
    __tablename__ = "audit_log"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    ts: Mapped[datetime] = mapped_column(TS, index=True)
    actor: Mapped[str] = mapped_column(String(64))
    event: Mapped[str] = mapped_column(String(48), index=True)
    incident_id: Mapped[Optional[str]] = mapped_column(String(32), index=True, nullable=True)
    action_ref: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    details: Mapped[dict] = mapped_column(JsonType)


class EnrichmentRow(Base):
    __tablename__ = "enrichment_cache"
    indicator: Mapped[str] = mapped_column(String(256), primary_key=True)
    kind: Mapped[str] = mapped_column(String(16))
    malicious: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    fetched_at: Mapped[Optional[datetime]] = mapped_column(TS, nullable=True)
    doc: Mapped[dict] = mapped_column(JsonType)


class FlagRow(Base):
    __tablename__ = "flags"
    name: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(Text)


class JobRow(Base):
    __tablename__ = "jobs"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    kind: Mapped[str] = mapped_column(String(32), index=True)
    ref_id: Mapped[str] = mapped_column(String(64), index=True)
    due_at: Mapped[datetime] = mapped_column(TS, index=True)
    status: Mapped[str] = mapped_column(String(16), index=True)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    last_error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    payload: Mapped[dict] = mapped_column(JsonType)


class EvalRow(Base):
    __tablename__ = "eval_results"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    run_id: Mapped[str] = mapped_column(String(32), index=True)
    created_at: Mapped[datetime] = mapped_column(TS)
    git_sha: Mapped[Optional[str]] = mapped_column(String(40), nullable=True)
    mode: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    scenario: Mapped[Optional[str]] = mapped_column(String(16), nullable=True)
    kind: Mapped[Optional[str]] = mapped_column(String(16), nullable=True)
    passed: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    rule_id: Mapped[Optional[str]] = mapped_column(String(48), nullable=True)
    tp: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    fp: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    fn: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    doc: Mapped[dict] = mapped_column(JsonType)


AUDIT_TRIGGER_SQL = [
    """CREATE OR REPLACE FUNCTION audit_log_immutable() RETURNS trigger AS $$
       BEGIN RAISE EXCEPTION 'audit_log is append-only'; END; $$ LANGUAGE plpgsql""",
    """DO $$ BEGIN
         IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'audit_log_no_update') THEN
           CREATE TRIGGER audit_log_no_update BEFORE UPDATE OR DELETE ON audit_log
             FOR EACH ROW EXECUTE FUNCTION audit_log_immutable();
         END IF;
       END $$""",
]


def _dump(model) -> dict:
    return model.model_dump(mode="json")


def _clip(value: Optional[str], n: int) -> Optional[str]:
    if value is None:
        return None
    value = str(value)
    return value if len(value) <= n else value[: n - 1] + "…"


def _key(value: str, n: int = 256) -> str:
    if len(value) <= n:
        return value
    return value[: n - 17] + "#" + hashlib.sha256(value.encode()).hexdigest()[:16]


def _aware(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is not None and dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


class SqlRepository:
    def __init__(self, url: str, echo: bool = False):
        kwargs = {"pool_pre_ping": True}
        if url.startswith("sqlite"):
            kwargs = {"connect_args": {"check_same_thread": False}}
        self.engine = create_engine(url, echo=echo, **kwargs)
        self.Session = sessionmaker(self.engine, expire_on_commit=False)

    def init_schema(self) -> None:
        Base.metadata.create_all(self.engine)
        if self.engine.dialect.name == "postgresql":
            with self.engine.begin() as conn:
                for stmt in AUDIT_TRIGGER_SQL:
                    conn.execute(text(stmt))

    def save_event(self, ev: SecurityEvent) -> bool:
        with self.Session.begin() as s:
            if s.get(EventRow, ev.evidence_id) is not None:
                return False
            s.add(EventRow(evidence_id=ev.evidence_id, ts=ev.timestamp, ingested_at=ev.ingested_at, source=ev.source.value,
                           channel=_clip(ev.channel, 32), host=_clip(ev.host, 128), event_id=_clip(ev.event_id, 32),
                           user=_clip(ev.user, 128), src_ip=_clip(ev.src_ip, 64), process=ev.process,
                           signature=ev.signature, synthetic=ev.synthetic, doc=_dump(ev)))
            return True

    def get_events(self, evidence_ids: Iterable[str]) -> list[SecurityEvent]:
        ids = list(dict.fromkeys(evidence_ids))
        if not ids:
            return []
        with self.Session() as s:
            rows = s.scalars(select(EventRow).where(EventRow.evidence_id.in_(ids))).all()
        return sorted((SecurityEvent.model_validate(r.doc) for r in rows), key=lambda e: e.timestamp)

    def save_incident(self, inc: Incident) -> None:
        with self.Session.begin() as s:
            s.merge(IncidentRow(id=inc.id, created_at=inc.created_at, updated_at=inc.updated_at,
                                first_seen=inc.first_seen, last_seen=inc.last_seen, status=inc.status.value,
                                severity=inc.severity.value, category=inc.category, title=inc.title,
                                host=_clip(inc.host, 128), src_ip=_clip(inc.src_ip, 64), stage_count=len(inc.stages),
                                replay=inc.replay,
                                analysis_status=inc.analysis_status, doc=_dump(inc)))

    def get_incident(self, incident_id: str) -> Optional[Incident]:
        with self.Session() as s:
            row = s.get(IncidentRow, incident_id)
        return Incident.model_validate(row.doc) if row else None

    def list_incidents(self, status: Optional[IncidentStatus] = None, limit: int = 200) -> list[Incident]:
        q = select(IncidentRow).order_by(IncidentRow.created_at.desc()).limit(limit)
        if status:
            q = q.where(IncidentRow.status == status.value)
        with self.Session() as s:
            return [Incident.model_validate(r.doc) for r in s.scalars(q).all()]

    def open_incidents_since(self, since: datetime) -> list[Incident]:
        q = select(IncidentRow).where(IncidentRow.status.in_([x.value for x in OPEN_STATUSES]),
                                      IncidentRow.last_seen >= since)
        with self.Session() as s:
            return [Incident.model_validate(r.doc) for r in s.scalars(q).all()]

    def save_detection(self, rec: DetectionRecord) -> None:
        with self.Session.begin() as s:
            s.merge(DetectionRow(id=rec.id, incident_id=rec.incident_id, rule_id=_clip(rec.rule_id, 48), engine=rec.engine,
                                 severity=rec.severity.value, dedup_key=_key(rec.dedup_key), first_ts=rec.first_ts,
                                 last_ts=rec.last_ts, hit_count=rec.hit_count, doc=_dump(rec)))

    def list_detections(self, incident_id: str) -> list[DetectionRecord]:
        q = select(DetectionRow).where(DetectionRow.incident_id == incident_id).order_by(DetectionRow.first_ts)
        with self.Session() as s:
            return [DetectionRecord.model_validate(r.doc) for r in s.scalars(q).all()]

    def find_detection(self, incident_id: str, dedup_key: str) -> Optional[DetectionRecord]:
        q = select(DetectionRow).where(DetectionRow.incident_id == incident_id, DetectionRow.dedup_key == _key(dedup_key))
        with self.Session() as s:
            row = s.scalars(q).first()
        return DetectionRecord.model_validate(row.doc) if row else None

    def save_analysis(self, rec: AnalysisRecord) -> None:
        g = rec.guardrails or {}
        with self.Session.begin() as s:
            s.merge(AnalysisRow(id=rec.id, incident_id=rec.incident_id, created_at=rec.created_at, status=rec.status,
                                model=_clip(rec.model, 128), prompt_version=rec.prompt_version, latency_ms=rec.latency_ms,
                                retries=rec.retries, citation_valid_rate=g.get("citation_valid_rate"),
                                claims_removed=g.get("claims_removed", 0),
                                blocked_recommendations=len(g.get("rejected", [])),
                                injection_flag=bool((rec.analysis or {}).get("injection_suspected")), doc=_dump(rec)))

    def get_analysis(self, analysis_id: str) -> Optional[AnalysisRecord]:
        with self.Session() as s:
            row = s.get(AnalysisRow, analysis_id)
        return AnalysisRecord.model_validate(row.doc) if row else None

    def save_action(self, a: Action) -> None:
        with self.Session.begin() as s:
            s.merge(ActionRow(id=a.id, incident_id=a.incident_id, action_id=a.action_id, params=a.params,
                              params_hash=a.params_hash, source=a.source, ai_rank=a.ai_rank, risk_tier=a.risk_tier,
                              status=a.status.value, proposed_at=a.proposed_at, decided_at=a.decided_at,
                              decided_by=_clip(a.decided_by, 64), executed_at=a.executed_at, verified_at=a.verified_at,
                              adapter=a.adapter, doc=_dump(a)))

    def get_action(self, action_ref: str) -> Optional[Action]:
        with self.Session() as s:
            row = s.get(ActionRow, action_ref)
        return Action.model_validate(row.doc) if row else None

    def list_actions(self, incident_id: Optional[str] = None,
                     statuses: Optional[Iterable[ActionStatus]] = None) -> list[Action]:
        q = select(ActionRow)
        if incident_id:
            q = q.where(ActionRow.incident_id == incident_id)
        if statuses:
            q = q.where(ActionRow.status.in_([x.value for x in statuses]))
        with self.Session() as s:
            items = [Action.model_validate(r.doc) for r in s.scalars(q).all()]
        return sorted(items, key=lambda a: (a.ai_rank or 99, a.proposed_at))

    def find_action_by_hash(self, params_hash: str) -> Optional[Action]:
        with self.Session() as s:
            row = s.scalars(select(ActionRow).where(ActionRow.params_hash == params_hash)).first()
        return Action.model_validate(row.doc) if row else None

    def save_execution(self, ex: Execution) -> None:
        with self.Session.begin() as s:
            s.merge(ExecutionRow(id=ex.id, action_ref=ex.action_ref, kind=ex.kind, adapter=ex.adapter,
                                 started_at=ex.started_at, finished_at=ex.finished_at, ok=ex.ok, pending=ex.pending,
                                 doc=_dump(ex)))

    def get_execution(self, execution_id: str) -> Optional[Execution]:
        with self.Session() as s:
            row = s.get(ExecutionRow, execution_id)
        return Execution.model_validate(row.doc) if row else None

    def list_executions(self, action_ref: str) -> list[Execution]:
        q = select(ExecutionRow).where(ExecutionRow.action_ref == action_ref).order_by(ExecutionRow.started_at)
        with self.Session() as s:
            return [Execution.model_validate(r.doc) for r in s.scalars(q).all()]

    def append_audit(self, e: AuditEntry) -> None:
        with self.Session.begin() as s:
            s.add(AuditRow(id=e.id, ts=e.ts, actor=_clip(e.actor, 64), event=_clip(e.event, 48), incident_id=e.incident_id,
                           action_ref=e.action_ref, details=_dump(e)["details"]))

    def list_audit(self, incident_id: Optional[str] = None, limit: int = 500) -> list[AuditEntry]:
        q = select(AuditRow).order_by(AuditRow.ts.desc()).limit(limit)
        if incident_id:
            q = q.where(AuditRow.incident_id == incident_id)
        with self.Session() as s:
            return [AuditEntry(id=r.id, ts=_aware(r.ts), actor=r.actor, event=r.event, incident_id=r.incident_id,
                               action_ref=r.action_ref, details=r.details or {}) for r in s.scalars(q).all()]

    def get_cached_enrichment(self, indicator: str) -> Optional[EnrichmentResult]:
        with self.Session() as s:
            row = s.get(EnrichmentRow, _key(indicator))
        return EnrichmentResult.model_validate(row.doc) if row else None

    def put_cached_enrichment(self, r: EnrichmentResult) -> None:
        with self.Session.begin() as s:
            s.merge(EnrichmentRow(indicator=_key(r.indicator), kind=r.kind, malicious=r.malicious, fetched_at=r.fetched_at,
                                  doc=_dump(r)))

    def get_flag(self, name: str) -> Optional[str]:
        with self.Session() as s:
            row = s.get(FlagRow, name)
        return row.value if row else None

    def set_flag(self, name: str, value: str) -> None:
        with self.Session.begin() as s:
            s.merge(FlagRow(name=name, value=value))

    def schedule_job(self, kind: str, ref_id: str, due_at: datetime, payload: Optional[dict] = None,
                     replace: bool = True) -> Job:
        with self.Session.begin() as s:
            if replace:
                row = s.scalars(select(JobRow).where(JobRow.kind == kind, JobRow.ref_id == ref_id,
                                                     JobRow.status == "queued").with_for_update()).first()
                if row:
                    row.due_at = due_at
                    if payload:
                        row.payload = payload
                    return self._job(row)
            row = JobRow(id=new_id("job"), kind=kind, ref_id=ref_id, due_at=due_at, status="queued", attempts=0,
                         payload=payload or {})
            s.add(row)
            return self._job(row)

    def claim_jobs(self, kinds: Iterable[str], now: datetime, limit: int = 10) -> list[Job]:
        with self.Session.begin() as s:
            rows = s.scalars(select(JobRow).where(JobRow.status == "queued", JobRow.kind.in_(list(kinds)),
                                                  JobRow.due_at <= now)
                             .order_by(JobRow.due_at).limit(limit).with_for_update(skip_locked=True)).all()
            for r in rows:
                r.status = "running"
                r.attempts += 1
            return [self._job(r) for r in rows]

    def finish_job(self, job_id: str, ok: bool, error: Optional[str] = None,
                   retry_at: Optional[datetime] = None) -> None:
        with self.Session.begin() as s:
            row = s.get(JobRow, job_id)
            if not row:
                return
            row.last_error = error
            if ok:
                row.status = "done"
            elif retry_at is not None:
                row.status, row.due_at = "queued", retry_at
            else:
                row.status = "failed"

    def pending_jobs(self) -> list[Job]:
        with self.Session() as s:
            return [self._job(r) for r in s.scalars(select(JobRow).where(JobRow.status.in_(["queued", "running"]))).all()]

    @staticmethod
    def _job(r: JobRow) -> Job:
        return Job(id=r.id, kind=r.kind, ref_id=r.ref_id, due_at=_aware(r.due_at), status=r.status, attempts=r.attempts,
                   last_error=r.last_error, payload=r.payload or {})

    def save_eval_rows(self, run_id: str, rows: list[dict]) -> None:
        with self.Session.begin() as s:
            for r in rows:
                s.add(EvalRow(run_id=run_id, created_at=r["created_at"], git_sha=r.get("git_sha"), mode=r.get("mode"),
                              scenario=r.get("scenario"), kind=r.get("kind"), passed=r.get("passed"),
                              rule_id=r.get("rule_id"), tp=r.get("tp"), fp=r.get("fp"), fn=r.get("fn"),
                              doc=json.loads(json.dumps(r, default=str))))

    def ping(self) -> bool:
        try:
            with self.engine.connect() as c:
                c.execute(text("SELECT 1"))
            return True
        except Exception:
            return False

    def reset_demo(self) -> None:
        with self.Session.begin() as s:
            for model in (EventRow, IncidentRow, DetectionRow, AnalysisRow, ActionRow, ExecutionRow, JobRow):
                s.execute(delete(model))
