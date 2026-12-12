from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

from app.core.util import stable_hash
from app.models.schemas import Incident
from app.response.catalog import ActionSpec

HOST_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
USER_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
ROLE_RANK = {"analyst": 1, "approver": 2}


@dataclass
class ResponsePolicy:
    protected_cidrs: tuple[str, ...] = ("10.10.0.0/24",)
    protected_ips: tuple[str, ...] = ("10.20.0.1", "10.30.0.1")
    protected_hosts: tuple[str, ...] = ("wazuh-mgr", "control", "opnsense")
    protected_accounts: tuple[str, ...] = ("administrator", "ansible_svc", "krbtgt", "system", "guest")
    proposal_ttl_minutes: int = 30
    _nets: list = field(default_factory=list, repr=False)

    def __post_init__(self):
        self._nets = [ipaddress.ip_network(c, strict=False) for c in self.protected_cidrs]

    def ip_protected(self, ip: str) -> str | None:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return f"'{ip}' is not a valid IP address"
        if addr.version != 4:
            return "only IPv4 /32 targets are supported"
        if ip in self.protected_ips:
            return f"{ip} is a protected gateway"
        for net in self._nets:
            if addr in net:
                return f"{ip} is inside protected network {net}"
        if addr.is_loopback or addr.is_multicast or addr.is_unspecified:
            return f"{ip} is not a host address"
        return None

    def validate(self, spec: ActionSpec, params: dict[str, str], incident: Incident) -> list[str]:
        errors: list[str] = []
        extra = set(params) - set(spec.params)
        if extra:
            errors.append(f"unexpected parameters {sorted(extra)}")
        ents = incident.entities
        for p in spec.params:
            v = (params.get(p) or "").strip()
            if not v:
                errors.append(f"missing parameter '{p}'")
                continue
            if p == "ip":
                reason = self.ip_protected(v)
                if reason:
                    errors.append(reason)
                elif v not in ents.ips:
                    errors.append(f"{v} does not appear in this incident's evidence")
            elif p == "user":
                if not USER_RE.fullmatch(v):
                    errors.append(f"invalid account name '{v}'")
                elif v.lower() in self.protected_accounts:
                    errors.append(f"account '{v}' is protected")
                elif v.lower() not in {u.lower() for u in ents.users}:
                    errors.append(f"account '{v}' does not appear in this incident's evidence")
            elif p == "host":
                if not HOST_RE.fullmatch(v):
                    errors.append(f"invalid host name '{v}'")
                elif v.lower() in self.protected_hosts:
                    errors.append(f"host '{v}' is protected")
                elif v.lower() not in {h.lower() for h in ents.hosts}:
                    errors.append(f"host '{v}' does not appear in this incident's evidence")
        return errors

    @staticmethod
    def params_hash(incident_id: str, action_id: str, params: dict[str, str]) -> str:
        return stable_hash({"incident_id": incident_id, "action_id": action_id, "params": params})

    @staticmethod
    def can_approve(role: str, spec: ActionSpec) -> bool:
        needed = {"auto": "analyst", "analyst": "analyst", "approver": "approver"}[spec.approval]
        return ROLE_RANK.get(role, 0) >= ROLE_RANK[needed]

    @staticmethod
    def approval_requirements(spec: ActionSpec) -> dict:
        return {
            "role": "approver" if spec.approval == "approver" else "analyst",
            "reason_required": spec.risk_tier in ("medium", "high"),
            "typed_confirmation": spec.risk_tier == "high",
            "target_param": spec.target_param,
        }
