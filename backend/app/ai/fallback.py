from __future__ import annotations

from app.ai.schema import AIAnalysis, Claim, Recommendation, Target, Technique
from app.core.mitre import get_technique
from app.models.schemas import Action, DetectionRecord, Incident

ACTION_ORDER = ["block_ip_perimeter", "disable_local_account", "remove_from_local_admins", "host_block_ip",
                "collect_triage", "notify_and_ticket", "monitor_only"]


def build_fallback(incident: Incident, detections: list[DetectionRecord], proposals: list[Action]) -> AIAnalysis:
    sev = incident.severity.value
    verdict = "likely_malicious" if sev in ("high", "critical") else "suspicious"
    findings = []
    for d in sorted(detections, key=lambda d: d.severity.rank, reverse=True)[:6]:
        if d.evidence_ids:
            findings.append(Claim(text=d.description[:300], evidence_ids=d.evidence_ids[:3]))
    timeline = [Claim(text=f"{d.rule_name}: {d.description}"[:300], evidence_ids=d.evidence_ids[:2])
                for d in sorted(detections, key=lambda d: d.first_ts) if d.evidence_ids][:10]
    techs = []
    for d in detections:
        for t in d.mitre_techniques:
            if t not in {x.technique_id for x in techs} and d.evidence_ids and len(techs) < 8:
                info = get_technique(t)
                techs.append(Technique(technique_id=t, name=info["name"][:120], tactic=info["tactic"].split(",")[0][:60],
                                       confidence="medium", evidence_ids=d.evidence_ids[:2]))
    recs = []
    open_props = [p for p in proposals if p.status.value == "proposed" or p.source.startswith("playbook")]
    for i, p in enumerate(sorted(open_props, key=lambda p: ACTION_ORDER.index(p.action_id)
                                 if p.action_id in ACTION_ORDER else 99)[:5], start=1):
        recs.append(Recommendation(
            rank=i, action_id=p.action_id, target=Target(**{k: v for k, v in p.params.items() if k in ("ip", "host", "user")}),
            rationale=f"Playbook default for this detection. {p.rationale}"[:400],
            evidence_ids=(p.evidence_ids or incident.evidence_ids)[:3] or ["none"],
            expected_effect="See action description"[:200], risk_if_executed="See catalog risk tier"[:200],
            risk_if_not_executed="Activity may continue"[:200], business_impact="medium", confidence="medium",
        ))
    if not recs:
        recs.append(Recommendation(
            rank=1, action_id="monitor_only", target=Target(), rationale="No playbook containment applies.",
            evidence_ids=incident.evidence_ids[:1] or ["none"], expected_effect="Incident stays open for review",
            risk_if_executed="None", risk_if_not_executed="None", business_impact="low", confidence="medium",
        ))
    summary = (f"Deterministic summary (AI unavailable): {len(detections)} detection(s) on "
               f"{', '.join(incident.entities.hosts) or incident.host}"
               + (f" involving {incident.src_ip}" if incident.src_ip else "")
               + f". Tactics: {', '.join(incident.tactics) or 'n/a'}. Severity {sev}.")
    return AIAnalysis(
        schema_version="1.0", verdict=verdict, severity=sev, summary=summary[:700], key_findings=findings,
        attack_timeline=timeline, mitre=techs, recommendations=recs,
        open_questions=["Is any of this activity authorized?", "Were the affected credentials used elsewhere?"],
        injection_suspected=False,
    )
