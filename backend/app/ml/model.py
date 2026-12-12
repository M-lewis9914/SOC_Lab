from __future__ import annotations

import hashlib
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import numpy as np

from app.core.util import basename
from app.ml.features import FEATURE_NAMES, cmdline_features, pair_key
from app.models.schemas import DetectionResult, SecurityEvent, Severity

SCRIPT_HOSTS = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe",
                "rundll32.exe", "regsvr32.exe", "certutil.exe"}


def is_candidate(ev: SecurityEvent) -> bool:
    return ev.channel == "sysmon" and ev.event_id == "1" and basename(ev.process) in SCRIPT_HOSTS


@dataclass
class CmdlineAnomalyModel:
    contamination: float = 0.01
    threshold_percentile: float = 0.5
    random_state: int = 42
    pair_counts: dict[str, int] = field(default_factory=dict)
    total_pairs: int = 0
    mean: Optional[np.ndarray] = None
    std: Optional[np.ndarray] = None
    threshold: Optional[float] = None
    forest: object = None
    meta: dict = field(default_factory=dict)

    def _vec(self, cmd, parent, image) -> np.ndarray:
        return np.array(cmdline_features(cmd, parent, image, self.pair_counts, self.total_pairs), dtype=float)

    def fit(self, records: list[dict], data_label: str) -> "CmdlineAnomalyModel":
        from sklearn.ensemble import IsolationForest

        self.pair_counts = dict(Counter(pair_key(r.get("parent"), r.get("image")) for r in records))
        self.total_pairs = len(records)
        X = np.vstack([self._vec(r.get("cmd"), r.get("parent"), r.get("image")) for r in records])
        self.mean, self.std = X.mean(axis=0), X.std(axis=0) + 1e-6
        self.forest = IsolationForest(n_estimators=200, contamination=self.contamination,
                                      random_state=self.random_state).fit(X)
        scores = self.forest.decision_function(X)
        self.threshold = float(np.percentile(scores, self.threshold_percentile))
        self.meta = {
            "model": "IsolationForest", "rule_id": "ML-EXEC-001", "features": FEATURE_NAMES,
            "n_samples": len(records), "contamination": self.contamination, "threshold": self.threshold,
            "threshold_percentile": self.threshold_percentile, "trained_at": datetime.now(timezone.utc).isoformat(),
            "data_label": data_label,
        }
        return self

    def score(self, cmd, parent, image) -> tuple[float, bool, list[tuple[str, float]]]:
        x = self._vec(cmd, parent, image)
        s = float(self.forest.decision_function(x.reshape(1, -1))[0])
        z = (x - self.mean) / self.std
        top = sorted(zip(FEATURE_NAMES, z.tolist(), strict=True), key=lambda kv: abs(kv[1]), reverse=True)[:3]
        return s, s < self.threshold, [(k, round(v, 2)) for k, v in top]

    def save(self, path: str | Path) -> None:
        import joblib

        Path(path).parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self, path)

    @staticmethod
    def load(path: str | Path, expected_sha256: Optional[str] = None) -> "CmdlineAnomalyModel":
        import joblib

        if expected_sha256:
            actual = file_sha256(path)
            if actual != expected_sha256.strip().lower():
                raise ValueError(f"model file {path} has SHA-256 {actual}, expected {expected_sha256}")
        return joblib.load(path)


def file_sha256(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def make_scorer(model: CmdlineAnomalyModel):
    def score(ev: SecurityEvent) -> Optional[DetectionResult]:
        if not is_candidate(ev):
            return None
        s, anomalous, top = model.score(ev.command_line, ev.parent_process, ev.process)
        if not anomalous:
            return None
        margin = model.threshold - s
        sev = Severity.medium if margin > 0.08 else Severity.low
        from app.detection.rules import entities_for

        techniques = ["T1059"] + (["T1027"] if any(k in ("obfuscation_chars", "concat_quotes", "entropy")
                                                    for k, _ in top) else [])
        return DetectionResult(
            rule_id="ML-EXEC-001", rule_name="Anomalous script-host command line (ML)", engine="ml", severity=sev,
            confidence=0.6, description=f"IsolationForest score {s:.3f} below threshold {model.threshold:.3f}; "
                                        f"most unusual features: {', '.join(f'{k} (z={v})' for k, v in top)}.",
            mitre_techniques=techniques, tactics=["Execution"],
            matched_fields={"score": round(s, 4), "threshold": round(model.threshold, 4), "top_features": top,
                            "command_line": (ev.command_line or "")[:1000], "model_trained": model.meta.get("trained_at"),
                            "model_data": model.meta.get("data_label")},
            evidence_ids=[ev.evidence_id] if ev.evidence_id else [], entities=entities_for(ev),
            timestamp=ev.timestamp,
            dedup_key=f"ML-EXEC-001|host:{ev.host.lower()}|{hashlib.sha256((ev.command_line or '').encode()).hexdigest()[:12]}",
            host_scoped=True, tags=["ml"],
        )

    return score
