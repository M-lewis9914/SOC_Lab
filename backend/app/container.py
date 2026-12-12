from __future__ import annotations

import logging
import threading
from dataclasses import dataclass, field
from pathlib import Path

from app.ai.ollama_client import OllamaClient
from app.core.config import Settings
from app.core.security import LoginThrottle
from app.core.util import Clock
from app.detection.state import DetectionSettings
from app.enrichment.virustotal import VirusTotalClient
from app.response.policy import ResponsePolicy
from app.services.factory import Stack, build_stack
from app.services.pipeline import PipelineSettings
from app.services.repository import MemoryRepository
from app.services.worker import WorkerThread

log = logging.getLogger(__name__)


def _adapters(s: Settings) -> tuple[dict, dict[str, str]]:
    adapters, modes = {}, {}
    if s.opnsense_url and s.opnsense_api_key:
        from app.response.adapters.opnsense import OPNsenseAdapter

        ca = s.opnsense_ca_bundle or None
        if ca and not Path(ca).exists():
            log.warning("OPNSENSE_CA_BUNDLE %s not found: TLS to OPNsense will fail until you export its CA "
                        "to certs/opnsense-ca.pem", ca)
            ca = None
        adapters["opnsense"] = OPNsenseAdapter(s.opnsense_url, s.opnsense_api_key, s.opnsense_api_secret,
                                               s.opnsense_alias, ca)
    if s.responder_url and s.responder_token:
        from app.response.adapters.responder import ResponderAdapter

        adapters["responder"] = ResponderAdapter(s.responder_url, s.responder_token)
    if s.shuffle_webhook_url:
        from app.response.adapters.shuffle import ShuffleAdapter

        adapters["shuffle"] = ShuffleAdapter(s.shuffle_webhook_url, verify_tls=s.shuffle_verify_tls)
    if s.wazuh_api_url and s.wazuh_api_user:
        from app.response.adapters.wazuh_ar import WazuhARAdapter

        adapters["wazuh_ar"] = WazuhARAdapter(s.wazuh_api_url, s.wazuh_api_user, s.wazuh_api_password,
                                              s.wazuh_verify_tls, s.wazuh_agent_ids())
    for name in ("opnsense", "responder", "shuffle", "wazuh_ar"):
        modes[name] = "live" if name in adapters else ("log" if name == "shuffle" else "dry-run")
    return adapters, modes


@dataclass
class Container:
    settings: Settings
    stack: Stack
    ollama: OllamaClient | None
    executor_modes: dict[str, str]
    throttle: LoginThrottle = field(default_factory=LoginThrottle)
    workers: list[WorkerThread] = field(default_factory=list)

    @classmethod
    def build(cls, s: Settings) -> "Container":
        if s.storage == "memory":
            repo = MemoryRepository()
        else:
            from app.db.sql_repository import SqlRepository

            repo = SqlRepository(s.database_url)
            repo.init_schema()
        ollama = OllamaClient(s.ollama_url, s.ollama_model, timeout_s=s.ollama_timeout_s,
                              keep_alive=s.ollama_keep_alive) if s.ai_enabled and s.ollama_url else None
        vt = VirusTotalClient(s.virustotal_api_key) if s.virustotal_api_key else None
        adapters, modes = _adapters(s)
        ml_path = s.ml_model_path
        if ml_path and Path(ml_path).exists() and not s.ml_model_sha256:
            log.warning("ML model %s found but ML_MODEL_SHA256 is not set: not loading it (joblib files run code "
                        "on load). Copy the hash printed by app.ml.train into .env.", ml_path)
            ml_path = None
        policy = ResponsePolicy(protected_cidrs=s.csv("protected_cidrs"), protected_ips=s.csv("protected_ips"),
                                protected_hosts=s.csv("protected_hosts"),
                                protected_accounts=tuple(x.lower() for x in s.csv("protected_accounts")),
                                proposal_ttl_minutes=s.proposal_ttl_minutes)
        det = DetectionSettings(brute_force_threshold=s.brute_force_threshold, brute_force_window_s=s.brute_force_window_s,
                                authorized_change_accounts=s.csv("authorized_change_accounts"),
                                authorized_scanner_ips=s.csv("authorized_scanner_ips"))
        stack = build_stack(repo, Clock(), s.sigma_rules_path, adapters=adapters, ai_client=ollama,
                            ai_enabled=s.ai_enabled, vt_client=vt, ml_model_path=ml_path,
                            ml_model_sha256=s.ml_model_sha256 or None, policy=policy,
                            detection_settings=det,
                            pipeline_settings=PipelineSettings(analysis_debounce_s=s.analysis_debounce_s),
                            public_base_url=s.public_base_url)
        return cls(s, stack, ollama, modes)

    def start(self) -> None:
        self.stack.response.mark_unknown_after_restart()
        if self.settings.workers_enabled:
            self.workers = [
                WorkerThread(self.stack.runner, "pipeline"),
                WorkerThread(self.stack.runner, "ai", poll_s=1.0),
                WorkerThread(self.stack.runner, "response", periodic=self.stack.response.housekeeping),
            ]
            for w in self.workers:
                w.start()
        if self.ollama:
            threading.Thread(target=self.ollama.warm_up, name="ollama-warmup", daemon=True).start()
        loaded = self.stack.engine.sigma_report
        log.info("sigma rules loaded=%d rejected=%d; executors=%s", len(loaded.loaded), len(loaded.rejected),
                 self.executor_modes)

    def stop(self) -> None:
        for w in self.workers:
            w.stop()
