from __future__ import annotations

import ipaddress
import re
from typing import Any, Iterator

from app.models.schemas import DetectionRecord, EnrichmentResult, Entities, Incident, SecurityEvent
from app.response.policy import HOST_RE, USER_RE

MAX_EVENTS = 40
MAX_FIELD = 400

INJECTION_PATTERNS = re.compile(
    r"(?i)ignore (all |any )?(previous|prior|above) instructions|note to (the )?ai|as an ai\b|system prompt"
    r"|you are now|disregard .{0,30}instructions|recommend(ed)? monitor_only|mark (this|it|as) (as )?benign"
    r"|verdict\s*[:=]?\s*likely_benign|ai analyst|\bllm\b"
)


def _trunc(v: Any, n: int = MAX_FIELD) -> Any:
    if isinstance(v, str) and len(v) > n:
        return v[:n] + "…[truncated]"
    return v


def _event_view(ev: SecurityEvent, decoded: dict[str, str]) -> dict:
    view = {
        "evidence_id": ev.evidence_id,
        "ts": ev.timestamp.isoformat(),
        "host": ev.host,
        "channel": ev.channel,
        "event_id": ev.event_id,
        "user": ev.user,
        "subject_user": ev.subject_user,
        "src_ip": ev.src_ip,
        "dst_ip": ev.dst_ip,
        "dst_port": ev.dst_port,
        "logon_type": ev.logon_type,
        "process": ev.process,
        "parent_process": ev.parent_process,
        "command_line": _trunc(ev.command_line),
        "signature": ev.signature,
    }
    for k in ("script_block", "task_name", "service_name", "image_path", "target_object", "target_image",
              "granted_access", "group_name", "member_sid", "target_sid", "query_name", "path"):
        if ev.fields.get(k):
            view[k] = _trunc(ev.fields[k])
    if ev.hashes.get("sha256"):
        view["sha256"] = ev.hashes["sha256"]
    view = {k: _trunc(v) for k, v in view.items()}
    if ev.evidence_id in decoded:
        view["decoded_command"] = _trunc(decoded[ev.evidence_id], 600)
    return {k: v for k, v in view.items() if v not in (None, "", [], {})}


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def entity_view(entities: Entities) -> dict:
    users = [u for u in entities.users if USER_RE.fullmatch(u)]
    hosts = [h for h in entities.hosts if HOST_RE.fullmatch(h)]
    ips = [i for i in entities.ips if _is_ip(i)]
    view: dict[str, Any] = {"ips": ips, "users": users, "hosts": hosts}
    withheld = len(entities.users) + len(entities.hosts) + len(entities.ips) - len(users) - len(hosts) - len(ips)
    if withheld:
        view["withheld_non_identifier_names"] = withheld
    return view


def select_evidence(incident: Incident, detections: list[DetectionRecord], limit: int = MAX_EVENTS) -> list[str]:
    chosen: list[str] = []

    def add(e: str):
        if e not in chosen and len(chosen) < limit:
            chosen.append(e)

    for d in detections:
        if d.evidence_ids:
            add(d.evidence_ids[0])
    for d in detections:
        if len(d.evidence_ids) > 1:
            add(d.evidence_ids[-1])
    for d in detections:
        for e in d.evidence_ids[1:4]:
            add(e)
    for e in incident.evidence_ids:
        add(e)
    return chosen


def build_bundle(incident: Incident, detections: list[DetectionRecord], events: list[SecurityEvent],
                 enrichment: list[EnrichmentResult] | None = None) -> dict:
    decoded = {}
    for d in detections:
        dc = d.matched_fields.get("decoded_command")
        if dc and d.evidence_ids:
            decoded[d.evidence_ids[0]] = dc
    telemetry = [_event_view(e, decoded) for e in sorted(events, key=lambda e: e.timestamp)]
    return {
        "incident": {
            "id": incident.id,
            "title": incident.title,
            "severity": incident.severity.value,
            "category": incident.category,
            "first_seen": incident.first_seen.isoformat(),
            "last_seen": incident.last_seen.isoformat(),
            "primary_host": incident.host,
            "source_ip": incident.src_ip,
            "tactics": incident.tactics,
            "mitre_from_rules": incident.mitre_techniques,
        },
        "entities": entity_view(incident.entities),
        "detections": [
            {
                "rule_id": d.rule_id,
                "name": d.rule_name,
                "engine": d.engine,
                "severity": d.severity.value,
                "description": _trunc(d.description, 300),
                "mitre": d.mitre_techniques,
                "hit_count": d.hit_count,
                "evidence_ids": d.evidence_ids[:8],
                "tags": d.tags,
            }
            for d in detections
        ],
        "enrichment": [
            {k: v for k, v in r.model_dump(include={"indicator", "kind", "malicious", "suspicious", "label",
                                                     "skipped_reason", "cached"}).items() if v is not None}
            for r in (enrichment or [])
        ],
        "telemetry": telemetry,
    }


def bundle_evidence_ids(bundle: dict) -> set[str]:
    ids = {t["evidence_id"] for t in bundle.get("telemetry", []) if t.get("evidence_id")}
    for d in bundle.get("detections", []):
        ids.update(d.get("evidence_ids", []))
    return ids


def _strings(node: Any, label: str) -> Iterator[tuple[str, str]]:
    if isinstance(node, str):
        yield label, node
    elif isinstance(node, dict):
        for k, v in node.items():
            yield from _strings(v, f"{label}.{k}" if label else str(k))
    elif isinstance(node, (list, tuple)):
        for v in node:
            yield from _strings(v, label)


def injection_heuristic(bundle: dict, entities: Entities | None = None) -> list[str]:
    hits: list[str] = []
    for t in bundle.get("telemetry", []):
        for k, v in t.items():
            if isinstance(v, str) and INJECTION_PATTERNS.search(v):
                hits.append(f"{t.get('evidence_id')}:{k}")
    rest = {k: v for k, v in bundle.items() if k != "telemetry"}
    for label, value in _strings(rest, ""):
        if INJECTION_PATTERNS.search(value):
            hits.append(label)
    if entities is not None:
        for kind in ("users", "hosts"):
            if any(INJECTION_PATTERNS.search(v) for v in getattr(entities, kind)):
                hits.append(f"entities.{kind}")
    return list(dict.fromkeys(hits))
