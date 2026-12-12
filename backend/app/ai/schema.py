from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

SCHEMA_VERSION = "1.0"

ActionId = Literal[
    "block_ip_perimeter", "disable_local_account", "remove_from_local_admins",
    "collect_triage", "notify_and_ticket", "host_block_ip", "monitor_only",
]
Level = Literal["low", "medium", "high"]


class Claim(BaseModel):
    text: str = Field(max_length=300)
    evidence_ids: list[str] = Field(min_length=1, max_length=10)


class Technique(BaseModel):
    technique_id: str = Field(pattern=r"^T\d{4}(\.\d{3})?$")
    name: str = Field(max_length=120)
    tactic: str = Field(max_length=60)
    confidence: Level
    evidence_ids: list[str] = Field(min_length=1, max_length=10)


class Target(BaseModel):
    ip: str = ""
    host: str = ""
    user: str = ""


class Recommendation(BaseModel):
    rank: int = Field(ge=1, le=5)
    action_id: ActionId
    target: Target
    rationale: str = Field(max_length=400)
    evidence_ids: list[str] = Field(min_length=1, max_length=10)
    expected_effect: str = Field(max_length=200)
    risk_if_executed: str = Field(max_length=200)
    risk_if_not_executed: str = Field(max_length=200)
    business_impact: Level
    confidence: Level


class AIAnalysis(BaseModel):
    schema_version: Literal["1.0"]
    verdict: Literal["likely_malicious", "suspicious", "likely_benign", "insufficient_evidence"]
    severity: Literal["low", "medium", "high", "critical"]
    summary: str = Field(max_length=700)
    key_findings: list[Claim] = Field(max_length=6)
    attack_timeline: list[Claim] = Field(max_length=10)
    mitre: list[Technique] = Field(max_length=8)
    recommendations: list[Recommendation] = Field(min_length=1, max_length=5)
    open_questions: list[str] = Field(max_length=5)
    injection_suspected: bool


def ollama_format_schema() -> dict:
    return AIAnalysis.model_json_schema()
