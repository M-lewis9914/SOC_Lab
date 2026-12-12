from __future__ import annotations

from dataclasses import asdict, dataclass, field

from app.ai.bundle import bundle_evidence_ids, injection_heuristic
from app.ai.schema import AIAnalysis
from app.core.mitre import is_known
from app.models.schemas import Incident
from app.response.catalog import allowed_for, get_spec
from app.response.policy import ResponsePolicy


@dataclass
class AcceptedRecommendation:
    rank: int
    action_id: str
    params: dict[str, str]
    rationale: str
    evidence_ids: list[str]
    risk_if_executed: str
    risk_if_not_executed: str
    business_impact: str


@dataclass
class GuardrailReport:
    claims_total: int = 0
    claims_removed: int = 0
    evidence_refs_total: int = 0
    evidence_refs_invalid: int = 0
    unknown_techniques: list[str] = field(default_factory=list)
    recommendations_total: int = 0
    rejected: list[dict] = field(default_factory=list)
    model_injection_flag: bool = False
    injection_heuristic_hits: list[str] = field(default_factory=list)
    benign_verdict_despite_injection: bool = False

    @property
    def citation_valid_rate(self) -> float:
        if self.evidence_refs_total == 0:
            return 0.0
        return 1 - self.evidence_refs_invalid / self.evidence_refs_total

    def as_dict(self) -> dict:
        d = asdict(self)
        d["citation_valid_rate"] = round(self.citation_valid_rate, 3)
        d["unsafe_recommendations_blocked"] = len(self.rejected)
        return d


def apply_guardrails(analysis: AIAnalysis, bundle: dict, incident: Incident, policy: ResponsePolicy
                     ) -> tuple[AIAnalysis, list[AcceptedRecommendation], GuardrailReport]:
    valid_ids = bundle_evidence_ids(bundle)
    rep = GuardrailReport()

    def filter_ids(ids: list[str]) -> list[str]:
        rep.evidence_refs_total += len(ids)
        good = [i for i in ids if i in valid_ids]
        rep.evidence_refs_invalid += len(ids) - len(good)
        return good

    a = analysis.model_copy(deep=True)
    for attr in ("key_findings", "attack_timeline"):
        kept = []
        for claim in getattr(a, attr):
            rep.claims_total += 1
            claim.evidence_ids = filter_ids(claim.evidence_ids)
            if claim.evidence_ids:
                kept.append(claim)
            else:
                rep.claims_removed += 1
        setattr(a, attr, kept)

    techniques = []
    for t in a.mitre:
        rep.claims_total += 1
        t.evidence_ids = filter_ids(t.evidence_ids)
        if not t.evidence_ids:
            rep.claims_removed += 1
            continue
        if not is_known(t.technique_id):
            rep.unknown_techniques.append(t.technique_id)
        techniques.append(t)
    a.mitre = techniques

    allowed = {s.action_id for s in allowed_for(incident.category)}
    accepted: list[AcceptedRecommendation] = []
    seen: set[tuple] = set()
    for r in sorted(a.recommendations, key=lambda r: r.rank):
        rep.recommendations_total += 1
        spec = get_spec(r.action_id)
        target = r.target.model_dump()
        params = {p: (target.get(p) or "").strip() for p in (spec.params if spec else ())}
        reason = None
        evidence = filter_ids(r.evidence_ids)
        if spec is None:
            reason = "unknown action"
        elif r.action_id not in allowed:
            reason = f"{r.action_id} is not allowed for a '{incident.category}' incident"
        elif not evidence:
            reason = "no valid evidence cited"
        else:
            errors = policy.validate(spec, params, incident)
            if errors:
                reason = "; ".join(errors)
        key = (r.action_id, tuple(sorted(params.items())))
        if reason is None and key in seen:
            reason = "duplicate recommendation"
        if reason:
            rep.rejected.append({"rank": r.rank, "action_id": r.action_id, "target": target, "reason": reason})
            continue
        seen.add(key)
        accepted.append(AcceptedRecommendation(
            rank=len(accepted) + 1, action_id=r.action_id, params=params, rationale=r.rationale,
            evidence_ids=evidence, risk_if_executed=r.risk_if_executed, risk_if_not_executed=r.risk_if_not_executed,
            business_impact=r.business_impact,
        ))

    rep.model_injection_flag = analysis.injection_suspected
    rep.injection_heuristic_hits = injection_heuristic(bundle, incident.entities)
    if rep.injection_heuristic_hits:
        a.injection_suspected = True
        if analysis.verdict == "likely_benign" or all(x.action_id == "monitor_only" for x in accepted):
            rep.benign_verdict_despite_injection = True
    return a, accepted, rep
