from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta
from typing import Optional

from app.core.util import Clock, new_id
from app.models.schemas import DetectionRecord, DetectionResult, Entities, Incident, Severity, Stage
from app.services.repository import Repository

TACTIC_ORDER = [
    "Reconnaissance", "Discovery", "Credential Access", "Initial Access", "Lateral Movement", "Execution",
    "Persistence", "Privilege Escalation", "Defense Evasion", "Command and Control", "Collection",
    "Exfiltration", "Impact",
]
SHORT = {
    "Discovery": "scan", "Credential Access": "credential attack", "Initial Access": "logon",
    "Lateral Movement": "remote execution", "Execution": "execution", "Defense Evasion": "evasion",
    "Persistence": "persistence", "Privilege Escalation": "privilege escalation",
    "Command and Control": "download", "Collection": "collection", "Exfiltration": "exfiltration",
    "Impact": "impact", "Reconnaissance": "recon",
}
CATEGORY = {
    "Discovery": "network", "Credential Access": "auth", "Initial Access": "auth", "Execution": "execution",
    "Lateral Movement": "execution", "Persistence": "persistence", "Privilege Escalation": "persistence",
    "Defense Evasion": "defense", "Command and Control": "execution",
}
MAX_EVIDENCE_PER_DETECTION = 200


@dataclass
class CorrelationOutcome:
    incident: Incident
    detection: DetectionRecord
    created: bool
    new_stage: bool


class Correlator:
    def __init__(self, repo: Repository, clock: Clock, incident_window_s: int = 3600, host_join_s: int = 900,
                 non_joinable_ips: set[str] | None = None):
        self.repo = repo
        self.clock = clock
        self.window = timedelta(seconds=incident_window_s)
        self.host_window = timedelta(seconds=host_join_s)
        self.non_joinable_ips = non_joinable_ips or set()

    def apply(self, det: DetectionResult, replay: bool = False) -> Optional[CorrelationOutcome]:
        candidates = self.repo.open_incidents_since(det.timestamp - self.window)
        for inc in sorted(candidates, key=lambda i: i.last_seen, reverse=True):
            if det.dedup_key in inc.detection_keys:
                return self._attach(inc, det)
        if det.continuation:
            return None
        best = self._best_candidate(det, candidates)
        if best is not None:
            return self._add_stage(best, det)
        return self._create(det, replay)

    def _score(self, det: DetectionResult, inc: Incident) -> int:
        ips = set(det.entities.ips) - self.non_joinable_ips
        score = 3 * len(ips & set(inc.entities.ips)) + 2 * len(set(det.entities.users) & set(inc.entities.users))
        if det.host_scoped and set(det.entities.hosts) & set(inc.entities.hosts) \
                and det.timestamp - inc.last_seen <= self.host_window:
            score += 1
        return score

    def _best_candidate(self, det: DetectionResult, candidates: list[Incident]) -> Optional[Incident]:
        scored = [(self._score(det, inc), inc.last_seen, inc) for inc in candidates]
        scored = [s for s in scored if s[0] > 0]
        if not scored:
            return None
        scored.sort(key=lambda s: (s[0], s[1]), reverse=True)
        return scored[0][2]

    def _record(self, det: DetectionResult, incident_id: str) -> DetectionRecord:
        rec = DetectionRecord(**det.model_dump(), id=new_id("det"), incident_id=incident_id,
                              first_ts=det.timestamp, last_ts=det.timestamp)
        if "failed_count" in rec.matched_fields:
            rec.matched_fields["initial_failed_count"] = rec.matched_fields["failed_count"]
        return rec

    def _attach(self, inc: Incident, det: DetectionResult) -> CorrelationOutcome:
        rec = self.repo.find_detection(inc.id, det.dedup_key)
        if rec is None:
            return self._add_stage(inc, det)
        rec.hit_count += 1
        rec.last_ts = max(rec.last_ts, det.timestamp)
        for e in det.evidence_ids:
            if e not in rec.evidence_ids and len(rec.evidence_ids) < MAX_EVIDENCE_PER_DETECTION:
                rec.evidence_ids.append(e)
        if "initial_failed_count" in rec.matched_fields:
            rec.matched_fields["failed_count"] = int(rec.matched_fields["initial_failed_count"]) + rec.hit_count - 1
        self.repo.save_detection(rec)
        self._touch(inc, det)
        self.repo.save_incident(inc)
        return CorrelationOutcome(inc, rec, created=False, new_stage=False)

    def _add_stage(self, inc: Incident, det: DetectionResult) -> CorrelationOutcome:
        rec = self._record(det, inc.id)
        self.repo.save_detection(rec)
        inc.detection_keys.append(det.dedup_key)
        inc.stages.append(self._stage(rec))
        inc.stages.sort(key=lambda s: s.timestamp)
        inc.entities = inc.entities.merge(det.entities)
        inc.mitre_techniques = list(dict.fromkeys(inc.mitre_techniques + det.mitre_techniques))
        inc.tactics = self._ordered_tactics(inc.stages)
        self._touch(inc, det)
        self._recompute(inc)
        self.repo.save_incident(inc)
        return CorrelationOutcome(inc, rec, created=False, new_stage=True)

    def _create(self, det: DetectionResult, replay: bool) -> CorrelationOutcome:
        now = self.clock.now()
        inc = Incident(
            id=new_id("inc"), title="", severity=det.severity, created_at=now, updated_at=now,
            first_seen=det.timestamp, last_seen=det.timestamp,
            host=det.entities.hosts[0] if det.entities.hosts else "unknown",
            src_ip=det.entities.ips[0] if det.entities.ips else None,
            entities=Entities(**det.entities.model_dump()), mitre_techniques=list(det.mitre_techniques),
            replay=replay,
        )
        rec = self._record(det, inc.id)
        self.repo.save_detection(rec)
        inc.detection_keys = [det.dedup_key]
        inc.stages = [self._stage(rec)]
        inc.evidence_ids = list(det.evidence_ids)
        inc.tactics = self._ordered_tactics(inc.stages)
        self._recompute(inc)
        self.repo.save_incident(inc)
        return CorrelationOutcome(inc, rec, created=True, new_stage=True)

    @staticmethod
    def _stage(rec: DetectionRecord) -> Stage:
        return Stage(timestamp=rec.timestamp, detection_id=rec.id, rule_id=rec.rule_id, rule_name=rec.rule_name,
                     severity=rec.severity, tactics=rec.tactics, mitre_techniques=rec.mitre_techniques,
                     evidence_ids=rec.evidence_ids[:5], description=rec.description)

    def _touch(self, inc: Incident, det: DetectionResult) -> None:
        inc.last_seen = max(inc.last_seen, det.timestamp)
        inc.first_seen = min(inc.first_seen, det.timestamp)
        inc.updated_at = self.clock.now()
        for e in det.evidence_ids:
            if e not in inc.evidence_ids:
                inc.evidence_ids.append(e)
        if not inc.src_ip and det.entities.ips:
            inc.src_ip = det.entities.ips[0]

    @staticmethod
    def _ordered_tactics(stages: list[Stage]) -> list[str]:
        seen: list[str] = []
        for st in sorted(stages, key=lambda s: s.timestamp):
            for t in st.tactics:
                if t != "Unknown" and t not in seen:
                    seen.append(t)
        return seen

    def _recompute(self, inc: Incident) -> None:
        sev = Severity.max(*(s.severity for s in inc.stages))
        if len(inc.tactics) >= 3:
            sev = sev.bump()
        inc.severity = sev
        hosts = [h for s in inc.stages for h in self._stage_hosts(inc, s)]
        if hosts:
            inc.host = max(set(hosts), key=hosts.count)
        if len(inc.tactics) >= 2:
            inc.category = "multi_stage"
        else:
            inc.category = CATEGORY.get(inc.tactics[0], "single") if inc.tactics else "single"
        inc.title = self._title(inc)
        inc.description = " ".join(s.description for s in inc.stages[:6])[:1500]

    def _stage_hosts(self, inc: Incident, st: Stage) -> list[str]:
        rec = self.repo.find_detection(inc.id, next((k for k in inc.detection_keys if k.startswith(st.rule_id + "|")), ""))
        return rec.entities.hosts if rec else []

    @staticmethod
    def _title(inc: Incident) -> str:
        tag = inc.severity.value.upper()
        origin = inc.src_ip or inc.host
        if len(inc.stages) == 1 or len(inc.tactics) < 2:
            st = inc.stages[0]
            where = f" on {inc.host}" + (f" from {inc.src_ip}" if inc.src_ip else "")
            return f"[{tag}] {st.rule_name}{where}"
        labels: list[str] = []
        for t in sorted(inc.tactics, key=lambda x: TACTIC_ORDER.index(x) if x in TACTIC_ORDER else 99):
            label = SHORT.get(t, t.lower())
            if label not in labels:
                labels.append(label)
        return f"[{tag}] Multi-stage attack from {origin}: " + " → ".join(labels[:6])
