from __future__ import annotations

import json
from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


def _csv(value: str) -> tuple[str, ...]:
    return tuple(x.strip() for x in value.split(",") if x.strip())


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_name: str = "SOC_Lab"
    app_version: str = "2.0.0"
    public_base_url: str = "http://localhost:8000"
    log_level: str = "INFO"

    storage: str = "postgres"
    database_url: str = "postgresql+psycopg://soc:soc@postgres:5432/soc"

    session_secret: str = ""
    users_json: str = "{}"
    api_tokens_json: str = "{}"
    ingest_token: str = ""
    cors_origins: str = ""
    session_https_only: bool = False

    sigma_rules_path: str = "/app/sigma-rules"
    reports_path: str = "/app/data/reports"
    scenarios_path: str = "/app/scenarios"
    ml_model_path: str = "/app/models/ml_exec_001.joblib"
    ml_model_sha256: str = ""

    ai_enabled: bool = True
    ollama_url: str = "http://ollama:11434"
    ollama_model: str = "qwen2.5:7b"
    ollama_timeout_s: float = 180.0
    ollama_keep_alive: str = "24h"
    analysis_debounce_s: int = 20

    virustotal_api_key: str = ""

    opnsense_url: str = ""
    opnsense_api_key: str = ""
    opnsense_api_secret: str = ""
    opnsense_alias: str = "soc_blocklist"
    opnsense_ca_bundle: str = ""
    responder_url: str = ""
    responder_token: str = ""
    shuffle_webhook_url: str = ""
    shuffle_verify_tls: bool = True
    wazuh_api_url: str = ""
    wazuh_api_user: str = ""
    wazuh_api_password: str = ""
    wazuh_verify_tls: bool = True
    wazuh_agent_ids_json: str = "{}"

    protected_cidrs: str = "10.10.0.0/24"
    protected_ips: str = "10.20.0.1,10.30.0.1"
    protected_hosts: str = "wazuh-mgr,control,opnsense"
    protected_accounts: str = "administrator,ansible_svc,krbtgt,system,guest"
    proposal_ttl_minutes: int = 30

    brute_force_threshold: int = 5
    brute_force_window_s: int = 300
    authorized_change_accounts: str = "ansible_svc"
    authorized_scanner_ips: str = "10.10.0.50"

    workers_enabled: bool = True
    demo_mode: bool = False

    def users(self) -> dict:
        return json.loads(self.users_json or "{}")

    def api_tokens(self) -> dict:
        return json.loads(self.api_tokens_json or "{}")

    def wazuh_agent_ids(self) -> dict:
        return json.loads(self.wazuh_agent_ids_json or "{}")

    def csv(self, name: str) -> tuple[str, ...]:
        return _csv(getattr(self, name))


@lru_cache
def get_settings() -> Settings:
    return Settings()
