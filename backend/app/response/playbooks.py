from __future__ import annotations

from typing import Callable

from app.models.schemas import DetectionRecord, Incident

Builder = Callable[[Incident, DetectionRecord], list[tuple[str, dict[str, str]]]]


def _src_ip(det: DetectionRecord) -> str | None:
    return det.entities.ips[0] if det.entities.ips else None


def _block(inc: Incident, det: DetectionRecord) -> list[tuple[str, dict[str, str]]]:
    ip = _src_ip(det) or inc.src_ip
    return [("block_ip_perimeter", {"ip": ip})] if ip else []


def _brute_success(inc: Incident, det: DetectionRecord):
    out = _block(inc, det)
    user = det.matched_fields.get("user")
    host = det.entities.hosts[0] if det.entities.hosts else inc.host
    if user:
        out.append(("disable_local_account", {"host": host, "user": str(user).lower()}))
    return out


def _new_admin(inc: Incident, det: DetectionRecord):
    user = det.matched_fields.get("new_user")
    host = det.entities.hosts[0] if det.entities.hosts else inc.host
    if not user:
        return []
    u = str(user).lower()
    return [("disable_local_account", {"host": host, "user": u}),
            ("remove_from_local_admins", {"host": host, "user": u})]


def _triage(inc: Incident, det: DetectionRecord):
    host = det.entities.hosts[0] if det.entities.hosts else inc.host
    return [("collect_triage", {"host": host})]


PLAYBOOKS: dict[str, Builder] = {
    "DET-AUTH-001": _block,
    "DET-AUTH-002": _block,
    "DET-AUTH-003": _brute_success,
    "DET-NET-002": _block,
    "DET-NET-003": _block,
    "DET-PERS-001": _new_admin,
    "DET-EXEC-001": _triage,
    "DET-EXEC-002": _triage,
    "DET-EXEC-003": _triage,
    "DET-EXEC-004": _triage,
    "DET-CRED-001": _triage,
    "DET-PERS-002": _triage,
    "DET-PERS-004": _triage,
    "DET-TI-001": _triage,
}

NOTIFY_MIN_SEVERITY = "high"


def proposals_for(inc: Incident, det: DetectionRecord) -> list[tuple[str, dict[str, str]]]:
    builder = PLAYBOOKS.get(det.rule_id)
    return builder(inc, det) if builder else []
