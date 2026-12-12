from __future__ import annotations

import logging
from pathlib import Path
from typing import Callable, Optional

from app.detection import rules as py_rules
from app.detection.sigma import LoadReport, SigmaRule, load_rules
from app.detection.state import DetectionSettings, DetectionState
from app.models.schemas import DetectionResult, SecurityEvent, Severity

log = logging.getLogger(__name__)

MlScorer = Callable[[SecurityEvent], Optional[DetectionResult]]


class DetectionEngine:
    def __init__(self, settings: DetectionSettings | None = None, sigma_dir: str | Path | None = None,
                 ml_scorer: MlScorer | None = None):
        self.settings = settings or DetectionSettings()
        self.state = DetectionState(self.settings)
        self.sigma_rules: list[SigmaRule] = []
        self.sigma_report = LoadReport()
        if sigma_dir:
            self.sigma_rules, self.sigma_report = load_rules(sigma_dir)
            for name, reason in self.sigma_report.rejected:
                log.warning("sigma rule %s rejected: %s", name, reason)
        self.ml_scorer = ml_scorer

    def reset(self) -> None:
        self.state = DetectionState(self.settings)

    def evaluate(self, ev: SecurityEvent) -> list[DetectionResult]:
        out: list[DetectionResult] = []
        for rule in py_rules.ALL_RULES:
            try:
                out.extend(rule(ev, self.state, self.settings))
            except Exception:
                log.exception("python rule %s failed on %s", rule.__name__, ev.evidence_id)
        for srule in self.sigma_rules:
            try:
                if srule.matches(ev):
                    out.append(srule.to_detection(ev))
            except Exception:
                log.exception("sigma rule %s failed on %s", srule.rule_id, ev.evidence_id)
        if self.ml_scorer:
            try:
                hit = self.ml_scorer(ev)
                if hit:
                    out.append(hit)
            except Exception:
                log.exception("ML scorer failed on %s", ev.evidence_id)
        reason = py_rules.authorized_change(ev, self.settings)
        if reason:
            for d in out:
                d.severity = Severity.low
                d.tags.append("authorized_change")
                d.matched_fields["authorized_change"] = reason
        return out

    def rule_inventory(self) -> list[dict]:
        inv = [{"rule_id": f.__name__, "engine": "python"} for f in py_rules.ALL_RULES]
        inv += [{"rule_id": r.rule_id, "engine": "sigma", "title": r.title, "level": r.level} for r in self.sigma_rules]
        inv += [{"rule_id": n, "engine": "sigma", "rejected": reason} for n, reason in self.sigma_report.rejected]
        return inv
