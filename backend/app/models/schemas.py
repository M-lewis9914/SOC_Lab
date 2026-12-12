from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field


class Severity(str, Enum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"

    @property
    def rank(self) -> int:
        return SEVERITY_ORDER[self.value]

    @classmethod
    def max(cls, *values: "Severity") -> "Severity":
        return max(values, key=lambda s: s.rank)

    def bump(self, levels: int = 1) -> "Severity":
        order = list(SEVERITY_ORDER)
        idx = min(len(order) - 1, order.index(self.value) + levels)
        return Severity(order[idx])


SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def severity_rank(value: str | None) -> int:
    if not value or value == "none":
        return 0
    return SEVERITY_ORDER[value]


class IncidentStatus(str, Enum):
    open = "open"
    investigating = "investigating"
    contained = "contained"
    resolved = "resolved"
    false_positive = "false_positive"


OPEN_STATUSES = (IncidentStatus.open, IncidentStatus.investigating, IncidentStatus.contained)


class ActionStatus(str, Enum):
    proposed = "proposed"
    approved = "approved"
    executing = "executing"
    succeeded = "succeeded"
    verified = "verified"
    verification_failed = "verification_failed"
    failed = "failed"
    rejected = "rejected"
    expired = "expired"
    rolled_back = "rolled_back"
    unknown = "unknown"


class LogSource(str, Enum):
    windows = "windows"
    linux = "linux"
    suricata = "suricata"
    wazuh = "wazuh"
    other = "other"


class SecurityEvent(BaseModel):

    evidence_id: Optional[str] = Field(default=None, max_length=32)
    timestamp: datetime
    ingested_at: Optional[datetime] = None
    source: LogSource
    channel: Optional[str] = None
    host: str
    event_id: Optional[str] = None
    message: str = ""
    user: Optional[str] = None
    subject_user: Optional[str] = None
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    dst_port: Optional[int] = None
    process: Optional[str] = None
    parent_process: Optional[str] = None
    command_line: Optional[str] = None
    logon_type: Optional[str] = None
    hashes: dict[str, str] = Field(default_factory=dict)
    signature: Optional[str] = None
    signature_id: Optional[int] = None
    wazuh_rule_id: Optional[str] = None
    wazuh_rule_level: Optional[int] = None
    fields: dict[str, Any] = Field(default_factory=dict)
    raw: dict[str, Any] = Field(default_factory=dict)
    synthetic: bool = False


class Entities(BaseModel):
    ips: list[str] = Field(default_factory=list)
    users: list[str] = Field(default_factory=list)
    hosts: list[str] = Field(default_factory=list)

    def merge(self, other: "Entities") -> "Entities":
        return Entities(
            ips=sorted(set(self.ips) | set(other.ips)),
            users=sorted(set(self.users) | set(other.users)),
            hosts=sorted(set(self.hosts) | set(other.hosts)),
        )

    def all_values(self) -> set[str]:
        return set(self.ips) | set(self.users) | set(self.hosts)


class DetectionResult(BaseModel):
    rule_id: str
    rule_name: str
    engine: str = "python"
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    description: str
    mitre_techniques: list[str] = Field(default_factory=list)
    tactics: list[str] = Field(default_factory=list)
    matched_fields: dict[str, Any] = Field(default_factory=dict)
    evidence_ids: list[str] = Field(default_factory=list)
    entities: Entities = Field(default_factory=Entities)
    timestamp: datetime
    dedup_key: str
    continuation: bool = False
    host_scoped: bool = False
    tags: list[str] = Field(default_factory=list)


class DetectionRecord(DetectionResult):
    id: str
    incident_id: str
    hit_count: int = 1
    first_ts: datetime
    last_ts: datetime


class Stage(BaseModel):
    timestamp: datetime
    detection_id: str
    rule_id: str
    rule_name: str
    severity: Severity
    tactics: list[str] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    description: str = ""


class EnrichmentResult(BaseModel):
    indicator: str
    kind: str
    source: str = "virustotal"
    malicious: Optional[int] = None
    suspicious: Optional[int] = None
    harmless: Optional[int] = None
    undetected: Optional[int] = None
    reputation: Optional[int] = None
    label: Optional[str] = None
    cached: bool = False
    fetched_at: Optional[datetime] = None
    skipped_reason: Optional[str] = None
    error: Optional[str] = None

    @property
    def is_malicious(self) -> bool:
        return (self.malicious or 0) >= 5


class Incident(BaseModel):
    id: str
    title: str
    description: str = ""
    severity: Severity
    status: IncidentStatus = IncidentStatus.open
    category: str = "single"
    created_at: datetime
    updated_at: datetime
    first_seen: datetime
    last_seen: datetime
    host: str
    src_ip: Optional[str] = None
    entities: Entities = Field(default_factory=Entities)
    mitre_techniques: list[str] = Field(default_factory=list)
    tactics: list[str] = Field(default_factory=list)
    stages: list[Stage] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    detection_keys: list[str] = Field(default_factory=list)
    enrichment: list[EnrichmentResult] = Field(default_factory=list)
    analysis_status: str = "pending"
    analysis_id: Optional[str] = None
    replay: bool = False
    report_path: Optional[str] = None


class IncidentStatusUpdate(BaseModel):
    status: IncidentStatus
    reason: str = Field(min_length=3, max_length=500)


class AnalysisRecord(BaseModel):
    id: str
    incident_id: str
    created_at: datetime
    status: str
    model: Optional[str] = None
    model_digest: Optional[str] = None
    prompt_version: str
    latency_ms: Optional[int] = None
    retries: int = 0
    analysis: Optional[dict[str, Any]] = None
    raw_output: Optional[str] = None
    guardrails: dict[str, Any] = Field(default_factory=dict)
    fallback_reason: Optional[str] = None
    bundle_evidence_count: int = 0


class Action(BaseModel):
    id: str
    incident_id: str
    action_id: str
    params: dict[str, str] = Field(default_factory=dict)
    params_hash: str
    source: str = "playbook"
    ai_rank: Optional[int] = None
    rationale: str = ""
    risk_if_executed: str = ""
    risk_if_not_executed: str = ""
    business_impact: Optional[str] = None
    evidence_ids: list[str] = Field(default_factory=list)
    risk_tier: str
    status: ActionStatus = ActionStatus.proposed
    proposed_at: datetime
    expires_at: datetime
    decided_at: Optional[datetime] = None
    decided_by: Optional[str] = None
    decision_reason: Optional[str] = None
    executed_at: Optional[datetime] = None
    verified_at: Optional[datetime] = None
    ttl_expires_at: Optional[datetime] = None
    adapter: Optional[str] = None
    result_summary: Optional[str] = None
    policy_notes: list[str] = Field(default_factory=list)


class Execution(BaseModel):
    id: str
    action_ref: str
    kind: str
    adapter: str
    started_at: datetime
    finished_at: Optional[datetime] = None
    ok: Optional[bool] = None
    pending: bool = False
    summary: str = ""
    request: dict[str, Any] = Field(default_factory=dict)
    response: dict[str, Any] = Field(default_factory=dict)
    callback_token_hash: Optional[str] = None


class AuditEntry(BaseModel):
    id: str
    ts: datetime
    actor: str
    event: str
    incident_id: Optional[str] = None
    action_ref: Optional[str] = None
    details: dict[str, Any] = Field(default_factory=dict)


class ApproveRequest(BaseModel):
    reason: str = Field(default="", max_length=500)
    confirm_target: Optional[str] = None


class RejectRequest(BaseModel):
    reason: str = Field(min_length=3, max_length=500)


class RollbackRequest(BaseModel):
    reason: str = Field(min_length=3, max_length=500)


class ExecutionCallback(BaseModel):
    ok: bool
    summary: str = Field(default="", max_length=2000)
    details: dict[str, Any] = Field(default_factory=dict)


class KillSwitchRequest(BaseModel):
    paused: bool
    reason: str = Field(default="", max_length=500)


class Job(BaseModel):
    id: str
    kind: str
    ref_id: str
    due_at: datetime
    status: str = "queued"
    attempts: int = 0
    last_error: Optional[str] = None
    payload: dict[str, Any] = Field(default_factory=dict)
