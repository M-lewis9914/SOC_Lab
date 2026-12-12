from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import timedelta
from typing import Optional

from app.ai.analyzer import Analyzer
from app.core.util import Clock
from app.detection.correlate import CorrelationOutcome, Correlator
from app.detection.engine import DetectionEngine
from app.detection.rules import entities_for
from app.enrichment.virustotal import Enricher, RateLimited
from app.models.schemas import DetectionResult, SecurityEvent, Severity, severity_rank
from app.response import playbooks
from app.response.service import ResponseService
from app.services.audit import Auditor
from app.services.repository import Repository

log = logging.getLogger(__name__)


class Retry(Exception):

    def __init__(self, seconds: float, reason: str = ""):
        super().__init__(reason)
        self.seconds = seconds


@dataclass
class PipelineSettings:
    analysis_debounce_s: int = 20
    analysis_max_delay_s: int = 90
    enrichment_enabled: bool = True
    notify_min_severity: str = "high"


class Pipeline:
    def __init__(self, repo: Repository, clock: Clock, engine: DetectionEngine, correlator: Correlator,
                 response: ResponseService, auditor: Auditor, enricher: Optional[Enricher] = None,
                 analyzer: Optional[Analyzer] = None, settings: Optional[PipelineSettings] = None):
        self.repo, self.clock, self.engine, self.correlator = repo, clock, engine, correlator
        self.response, self.auditor, self.enricher, self.analyzer = response, auditor, enricher, analyzer
        self.settings = settings or PipelineSettings()
        self._first_analysis_request: dict[str, object] = {}

    def ingest(self, ev: SecurityEvent, replay: bool = False) -> bool:
        ev.ingested_at = self.clock.now()
        if not self.repo.save_event(ev):
            return False
        self.repo.schedule_job("process_event", ev.evidence_id, self.clock.now(), payload={"replay": replay},
                               replace=False)
        return True

    def process_event_id(self, evidence_id: str, replay: bool = False) -> list[CorrelationOutcome]:
        events = self.repo.get_events([evidence_id])
        return self.process(events[0], replay) if events else []

    def process(self, ev: SecurityEvent, replay: bool = False) -> list[CorrelationOutcome]:
        outcomes = []
        for det in self.engine.evaluate(ev):
            out = self.correlator.apply(det, replay=replay or ev.synthetic)
            if out is None:
                continue
            outcomes.append(out)
            if out.new_stage:
                self._after_new_stage(out)
        return outcomes

    def _after_new_stage(self, out: CorrelationOutcome) -> None:
        inc, rec = out.incident, out.detection
        if out.created:
            self.auditor.log("system:detection", "incident_created", inc.id, None, rule_id=rec.rule_id,
                             severity=inc.severity.value, title=inc.title)
        if "authorized_change" not in rec.tags:
            for action_id, params in playbooks.proposals_for(inc, rec):
                self.response.propose(inc, action_id, params, source="playbook", evidence_ids=rec.evidence_ids[:3])
        if severity_rank(inc.severity.value) >= severity_rank(self.settings.notify_min_severity):
            if not any(a.action_id == "notify_and_ticket" for a in self.repo.list_actions(incident_id=inc.id)):
                self.response.propose(inc, "notify_and_ticket", {}, source="playbook", evidence_ids=rec.evidence_ids[:3])
        now = self.clock.now()
        first = self._first_analysis_request.setdefault(inc.id, now)
        due = min(now + timedelta(seconds=self.settings.analysis_debounce_s),
                  first + timedelta(seconds=self.settings.analysis_max_delay_s))
        self.repo.schedule_job("analyze_incident", inc.id, due)
        if self.settings.enrichment_enabled and self.enricher:
            self.repo.schedule_job("enrich_incident", inc.id, now + timedelta(seconds=2))

    def enrich_incident(self, incident_id: str) -> None:
        inc = self.repo.get_incident(incident_id)
        if inc is None or self.enricher is None:
            return
        events = self.repo.get_events(inc.evidence_ids[:300])
        try:
            results = self.enricher.enrich(inc, events)
        except RateLimited as exc:
            raise Retry(20, str(exc)) from exc
        if not results:
            return
        inc = self.repo.get_incident(incident_id) or inc
        existing = {(r.indicator, r.kind): r for r in inc.enrichment}
        for r in results:
            existing[(r.indicator, r.kind)] = r
        inc.enrichment = list(existing.values())
        self.repo.save_incident(inc)
        for r in results:
            if r.is_malicious:
                self._ti_detection(inc.id, r, events)

    def _ti_detection(self, incident_id: str, r, events: list[SecurityEvent]) -> None:
        source = next((e for e in events if r.indicator in e.hashes.values()
                       or r.indicator == e.fields.get("query_name") or r.indicator == e.src_ip), None)
        if source is None:
            return
        det = DetectionResult(
            rule_id="DET-TI-001", rule_name="Known-malicious indicator (VirusTotal)", engine="ti",
            severity=Severity.high, confidence=0.9,
            description=f"{r.kind} {r.indicator} flagged by {r.malicious} VirusTotal engines"
                        + (f" ({r.label})" if r.label else "") + (" [cached result]" if r.cached else ""),
            mitre_techniques=["T1105"], tactics=["Command and Control"],
            matched_fields={"indicator": r.indicator, "kind": r.kind, "malicious": r.malicious, "label": r.label},
            evidence_ids=[source.evidence_id], entities=entities_for(source), timestamp=source.timestamp,
            dedup_key=f"DET-TI-001|{r.indicator}", host_scoped=True, tags=["virustotal"],
        )
        out = self.correlator.apply(det)
        if out and out.new_stage:
            self._after_new_stage(out)

    def analyze_incident(self, incident_id: str) -> None:
        self._first_analysis_request.pop(incident_id, None)
        if self.analyzer:
            self.analyzer.analyze(incident_id)
