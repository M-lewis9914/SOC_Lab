from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from app.ai.analyzer import Analyzer, ChatClient
from app.core.util import Clock
from app.detection.correlate import Correlator
from app.detection.engine import DetectionEngine
from app.detection.state import DetectionSettings
from app.enrichment.virustotal import Enricher, VirusTotalClient
from app.models.schemas import Job
from app.response.adapters.base import Adapter, LogNotifyAdapter, NoneAdapter
from app.response.policy import ResponsePolicy
from app.response.service import ResponseService
from app.services.audit import Auditor
from app.services.pipeline import Pipeline, PipelineSettings
from app.services.repository import Repository
from app.services.worker import JobRunner


@dataclass
class Stack:
    repo: Repository
    clock: Clock
    engine: DetectionEngine
    correlator: Correlator
    policy: ResponsePolicy
    auditor: Auditor
    response: ResponseService
    analyzer: Analyzer
    enricher: Optional[Enricher]
    pipeline: Pipeline
    runner: JobRunner


def build_stack(repo: Repository, clock: Clock, sigma_dir: str | Path | None, *,
                adapters: Optional[dict[str, Adapter]] = None, ai_client: Optional[ChatClient] = None,
                ai_enabled: bool = True, vt_client: Optional[VirusTotalClient] = None,
                ml_model_path: Optional[str] = None, ml_model_sha256: Optional[str] = None,
                policy: Optional[ResponsePolicy] = None,
                detection_settings: Optional[DetectionSettings] = None,
                pipeline_settings: Optional[PipelineSettings] = None,
                public_base_url: str = "http://localhost:8000") -> Stack:
    policy = policy or ResponsePolicy()
    ml_scorer = None
    if ml_model_path and Path(ml_model_path).exists():
        from app.ml.model import CmdlineAnomalyModel, make_scorer

        ml_scorer = make_scorer(CmdlineAnomalyModel.load(ml_model_path, expected_sha256=ml_model_sha256))
    engine = DetectionEngine(detection_settings, sigma_dir, ml_scorer)
    non_joinable = set(policy.protected_ips)
    correlator = Correlator(repo, clock, non_joinable_ips=non_joinable)
    auditor = Auditor(repo, clock)
    all_adapters: dict[str, Adapter] = {"none": NoneAdapter(), "shuffle": LogNotifyAdapter()}
    all_adapters.update(adapters or {})
    response = ResponseService(repo, clock, policy, all_adapters, auditor, public_base_url)
    analyzer = Analyzer(repo, clock, policy, response, auditor, client=ai_client, enabled=ai_enabled)
    enricher = Enricher(repo, clock, vt_client)
    pipeline = Pipeline(repo, clock, engine, correlator, response, auditor, enricher, analyzer, pipeline_settings)

    def h_process(job: Job):
        pipeline.process_event_id(job.ref_id, replay=bool(job.payload.get("replay")))

    handlers = {
        "process_event": h_process,
        "enrich_incident": lambda job: pipeline.enrich_incident(job.ref_id),
        "analyze_incident": lambda job: pipeline.analyze_incident(job.ref_id),
        "execute_action": lambda job: response.execute(job.ref_id),
        "callback_timeout": lambda job: response.callback_timeout(job.ref_id),
    }
    runner = JobRunner(repo, clock, handlers)
    return Stack(repo, clock, engine, correlator, policy, auditor, response, analyzer, enricher, pipeline, runner)
