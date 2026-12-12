from __future__ import annotations

import json
import logging
from typing import Optional, Protocol

from pydantic import ValidationError

from app.ai import prompt
from app.ai.bundle import build_bundle, select_evidence
from app.ai.fallback import build_fallback
from app.ai.guardrails import apply_guardrails
from app.ai.ollama_client import ChatResult
from app.ai.schema import AIAnalysis, ollama_format_schema
from app.core.util import Clock, new_id
from app.models.schemas import AnalysisRecord
from app.response.policy import ResponsePolicy
from app.response.service import ResponseService
from app.services.audit import Auditor
from app.services.repository import Repository

log = logging.getLogger(__name__)


class ChatClient(Protocol):
    model: str

    def chat_json(self, system: str, messages: list[dict], schema: dict) -> ChatResult: ...

    def model_digest(self) -> Optional[str]: ...


class Analyzer:
    def __init__(self, repo: Repository, clock: Clock, policy: ResponsePolicy, response: ResponseService,
                 auditor: Auditor, client: Optional[ChatClient] = None, enabled: bool = True):
        self.repo, self.clock, self.policy, self.response, self.auditor = repo, clock, policy, response, auditor
        self.client = client
        self.enabled = enabled and client is not None

    def analyze(self, incident_id: str) -> Optional[AnalysisRecord]:
        incident = self.repo.get_incident(incident_id)
        if incident is None:
            return None
        detections = self.repo.list_detections(incident_id)
        events = self.repo.get_events(select_evidence(incident, detections))
        bundle = build_bundle(incident, detections, events, incident.enrichment)
        rec = AnalysisRecord(id=new_id("ana"), incident_id=incident_id, created_at=self.clock.now(), status="ok",
                             prompt_version=prompt.PROMPT_VERSION, bundle_evidence_count=len(bundle["telemetry"]))
        analysis: Optional[AIAnalysis] = None
        if not self.enabled:
            rec.fallback_reason = "AI disabled (AI_ENABLED=false or no Ollama URL)"
        else:
            analysis = self._call_model(bundle, rec)

        if analysis is None:
            rec.status = "fallback" if rec.status == "ok" else rec.status
            proposals = self.repo.list_actions(incident_id=incident_id)
            analysis = build_fallback(incident, detections, proposals)
            cleaned, accepted, report = apply_guardrails(analysis, bundle, incident, self.policy)
            rec.analysis, rec.guardrails = cleaned.model_dump(), report.as_dict()
            create_ai_proposals = False
        else:
            cleaned, accepted, report = apply_guardrails(analysis, bundle, incident, self.policy)
            rec.analysis, rec.guardrails = cleaned.model_dump(), report.as_dict()
            create_ai_proposals = True

        self.repo.save_analysis(rec)
        incident = self.repo.get_incident(incident_id) or incident
        incident.analysis_id = rec.id
        incident.analysis_status = "ready" if rec.status == "ok" else "fallback"
        self.repo.save_incident(incident)

        if create_ai_proposals:
            for r in accepted:
                self.response.propose(incident, r.action_id, r.params, source="ai", ai_rank=r.rank,
                                      rationale=r.rationale, risk_if_executed=r.risk_if_executed,
                                      risk_if_not_executed=r.risk_if_not_executed, business_impact=r.business_impact,
                                      evidence_ids=r.evidence_ids)
        self.auditor.log("system:ai", "analysis", incident_id, None, status=rec.status, model=rec.model,
                         latency_ms=rec.latency_ms, prompt_version=rec.prompt_version,
                         rejected=len(rec.guardrails.get("rejected", [])), fallback_reason=rec.fallback_reason)
        return rec

    def _call_model(self, bundle: dict, rec: AnalysisRecord) -> Optional[AIAnalysis]:
        schema = ollama_format_schema()
        messages = [{"role": "user", "content": prompt.render_user_message(bundle)}]
        total_ms = 0
        for attempt in range(2):
            try:
                res = self.client.chat_json(prompt.SYSTEM_PROMPT, messages, schema)
            except Exception as exc:
                rec.status, rec.fallback_reason = "fallback", str(exc)[:500]
                log.warning("ollama call failed: %s", exc)
                return None
            total_ms += res.latency_ms
            rec.model, rec.latency_ms, rec.raw_output, rec.retries = res.model, total_ms, res.content[:20000], attempt
            try:
                parsed = AIAnalysis.model_validate_json(res.content)
                try:
                    rec.model_digest = self.client.model_digest()
                except Exception:
                    rec.model_digest = None
                return parsed
            except (ValidationError, ValueError) as exc:
                err = exc.errors(include_url=False) if isinstance(exc, ValidationError) else str(exc)
                messages += [{"role": "assistant", "content": res.content[:6000]},
                             {"role": "user", "content": prompt.render_retry_message(json.dumps(err, default=str))}]
        rec.status, rec.fallback_reason = "invalid", "model output failed schema validation twice"
        return None
