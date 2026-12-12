from __future__ import annotations

import secrets
from datetime import timedelta
from typing import Optional

from app.core.util import Clock, new_id, sha256_text
from app.models.schemas import Action, ActionStatus, Execution, Incident, IncidentStatus
from app.response.adapters.base import Adapter, AdapterResult, DryRunAdapter, ExecContext
from app.response.catalog import ActionSpec, get_spec
from app.response.policy import ResponsePolicy
from app.services.audit import Auditor
from app.services.repository import Repository

KILL_SWITCH = "execution_paused"
CALLBACK_TIMEOUT_S = 180
TTL_ROLLBACK_RETRY = timedelta(minutes=10)
CLOSED_STATUSES = (IncidentStatus.resolved, IncidentStatus.false_positive)


class PolicyError(Exception):
    pass


class ResponseService:
    def __init__(self, repo: Repository, clock: Clock, policy: ResponsePolicy, adapters: dict[str, Adapter],
                 auditor: Auditor, public_base_url: str = "http://localhost:8000"):
        self.repo, self.clock, self.policy, self.auditor = repo, clock, policy, auditor
        self.adapters = adapters
        self.dry_run = DryRunAdapter()
        self.public_base_url = public_base_url.rstrip("/")

    def propose(self, incident: Incident, action_id: str, params: dict[str, str], source: str,
                ai_rank: Optional[int] = None, rationale: str = "", risk_if_executed: str = "",
                risk_if_not_executed: str = "", business_impact: Optional[str] = None,
                evidence_ids: Optional[list[str]] = None) -> tuple[Optional[Action], list[str]]:
        spec = get_spec(action_id)
        if spec is None:
            return None, [f"unknown action '{action_id}'"]
        params = {k: (str(v).strip().lower() if k in ("host", "user") else str(v).strip())
                  for k, v in params.items() if k in spec.params and v not in (None, "")}
        errors = self.policy.validate(spec, params, incident)
        if errors:
            self.auditor.log(f"system:{source}", "proposal_blocked", incident.id, None, action_id=action_id,
                             params=params, reasons=errors)
            return None, errors
        h = self.policy.params_hash(incident.id, action_id, params)
        existing = self.repo.find_action_by_hash(h)
        if existing:
            if source == "ai" and existing.status == ActionStatus.proposed:
                existing.ai_rank = ai_rank
                existing.rationale = rationale or existing.rationale
                existing.risk_if_executed = risk_if_executed or existing.risk_if_executed
                existing.risk_if_not_executed = risk_if_not_executed or existing.risk_if_not_executed
                existing.business_impact = business_impact or existing.business_impact
                existing.evidence_ids = list(dict.fromkeys(existing.evidence_ids + (evidence_ids or [])))
                if "ai" not in existing.source:
                    existing.source = existing.source + "+ai"
                self.repo.save_action(existing)
            return existing, []
        now = self.clock.now()
        action = Action(
            id=new_id("act"), incident_id=incident.id, action_id=action_id, params=params, params_hash=h,
            source=source, ai_rank=ai_rank, rationale=rationale or spec.description,
            risk_if_executed=risk_if_executed, risk_if_not_executed=risk_if_not_executed,
            business_impact=business_impact, evidence_ids=evidence_ids or [], risk_tier=spec.risk_tier,
            proposed_at=now, expires_at=now + timedelta(minutes=self.policy.proposal_ttl_minutes),
            policy_notes=list(spec.notes),
        )
        self.repo.save_action(action)
        self.auditor.log(f"system:{source}", "proposed", incident.id, action.id, action_id=action_id, params=params,
                         ai_rank=ai_rank, risk_tier=spec.risk_tier)
        if spec.approval == "auto":
            self._approve(action, "system:auto-policy", "auto-approved: changes no systems")
        return action, []

    def approve(self, action_ref: str, user: str, role: str, reason: str = "",
                confirm_target: Optional[str] = None) -> Action:
        action, spec = self._load(action_ref)
        if action.status != ActionStatus.proposed:
            raise PolicyError(f"action is {action.status.value}, not proposed")
        if self.clock.now() > action.expires_at:
            self._expire(action)
            raise PolicyError("proposal expired; ask for a fresh analysis or re-propose")
        if not self.policy.can_approve(role, spec):
            raise PolicyError(f"role '{role}' cannot approve {spec.risk_tier}-risk action {spec.action_id}")
        req = self.policy.approval_requirements(spec)
        if req["reason_required"] and len((reason or "").strip()) < 3:
            raise PolicyError("a written reason is required for this action")
        if req["typed_confirmation"]:
            expected = action.params.get(spec.target_param or "", "")
            if (confirm_target or "").strip().lower() != expected.lower():
                raise PolicyError(f"type the target ({spec.target_param}) exactly to confirm")
        incident = self.repo.get_incident(action.incident_id)
        if incident and incident.status in CLOSED_STATUSES:
            raise PolicyError(f"incident is {incident.status.value}; reopen it before approving actions")
        errors = self.policy.validate(spec, action.params, incident) if incident else ["incident not found"]
        if errors:
            raise PolicyError("policy check failed: " + "; ".join(errors))
        return self._approve(action, user, reason)

    def _approve(self, action: Action, user: str, reason: str) -> Action:
        action.status = ActionStatus.approved
        action.decided_at = self.clock.now()
        action.decided_by = user
        action.decision_reason = reason
        self.repo.save_action(action)
        self.auditor.log(user, "approved", action.incident_id, action.id, action_id=action.action_id,
                         params=action.params, params_hash=action.params_hash, reason=reason)
        self.repo.schedule_job("execute_action", action.id, self.clock.now())
        incident = self.repo.get_incident(action.incident_id)
        if incident and incident.status == IncidentStatus.open and not user.startswith("system:"):
            incident.status = IncidentStatus.investigating
            self.repo.save_incident(incident)
        return action

    def reject(self, action_ref: str, user: str, role: str, reason: str) -> Action:
        action, _ = self._load(action_ref)
        if action.status != ActionStatus.proposed:
            raise PolicyError(f"action is {action.status.value}, not proposed")
        if len((reason or "").strip()) < 3:
            raise PolicyError("a reason is required to reject")
        action.status = ActionStatus.rejected
        action.decided_at, action.decided_by, action.decision_reason = self.clock.now(), user, reason
        self.repo.save_action(action)
        self.auditor.log(user, "rejected", action.incident_id, action.id, action_id=action.action_id,
                         params=action.params, reason=reason, role=role)
        return action

    def paused(self) -> bool:
        return self.repo.get_flag(KILL_SWITCH) == "1"

    def set_paused(self, paused: bool, user: str, reason: str = "") -> None:
        self.repo.set_flag(KILL_SWITCH, "1" if paused else "0")
        self.auditor.log(user, "kill_switch_on" if paused else "kill_switch_off", reason=reason)

    def adapter_for(self, spec: ActionSpec) -> Adapter:
        return self.adapters.get(spec.executor) or self.dry_run

    def execute(self, action_ref: str) -> Action:
        action, spec = self._load(action_ref)
        if action.status != ActionStatus.approved:
            return action
        if self.paused():
            self.repo.schedule_job("execute_action", action.id, self.clock.now() + timedelta(seconds=10))
            return action
        incident = self.repo.get_incident(action.incident_id)
        if incident is None:
            return self._fail(action, "incident not found")
        if incident.status in CLOSED_STATUSES:
            return self._fail(action, f"not executed: incident was closed as {incident.status.value} after approval")
        if self.policy.params_hash(action.incident_id, action.action_id, action.params) != action.params_hash:
            return self._fail(action, "integrity check failed: parameters changed after approval")
        errors = self.policy.validate(spec, action.params, incident)
        if errors:
            return self._fail(action, "policy re-check failed: " + "; ".join(errors))

        adapter = self.adapter_for(spec)
        action.status, action.adapter, action.executed_at = ActionStatus.executing, adapter.name, self.clock.now()
        self.repo.save_action(action)
        self.auditor.log("system:executor", "executing", action.incident_id, action.id, adapter=adapter.name)

        ex = Execution(id=new_id("exe"), action_ref=action.id, kind="execute", adapter=adapter.name,
                       started_at=self.clock.now())
        token = secrets.token_urlsafe(24)
        ctx = ExecContext(execution_id=ex.id, incident=incident,
                          callback_url=f"{self.public_base_url}/api/v1/executions/{ex.id}/callback", callback_token=token)
        result = self._safe(lambda: adapter.execute(action, spec, ctx))
        ex.ok, ex.summary, ex.request, ex.response = result.ok, result.summary, result.request, result.response
        ex.pending = result.pending
        ex.finished_at = None if result.pending else self.clock.now()
        if result.pending:
            ex.callback_token_hash = sha256_text(token)
        self.repo.save_execution(ex)

        if result.pending and result.ok:
            action.result_summary = result.summary
            self.repo.save_action(action)
            self.repo.schedule_job("callback_timeout", ex.id, self.clock.now() + timedelta(seconds=CALLBACK_TIMEOUT_S))
            return action
        if not result.ok:
            return self._fail(action, result.summary)
        action.status, action.result_summary = ActionStatus.succeeded, result.summary
        if spec.default_ttl_hours:
            action.ttl_expires_at = self.clock.now() + timedelta(hours=spec.default_ttl_hours)
        self.repo.save_action(action)
        self.auditor.log("system:executor", "succeeded", action.incident_id, action.id, summary=result.summary,
                         adapter=adapter.name)
        return self._verify(action, spec, adapter, ctx)

    def _verify(self, action: Action, spec: ActionSpec, adapter: Adapter, ctx: ExecContext) -> Action:
        ex = Execution(id=new_id("exe"), action_ref=action.id, kind="verify", adapter=adapter.name,
                       started_at=self.clock.now())
        result = self._safe(lambda: adapter.verify(action, spec, ctx))
        if result is None:
            ex.ok, ex.summary, ex.finished_at = None, "not verifiable by this adapter", self.clock.now()
            self.repo.save_execution(ex)
            return action
        ex.ok, ex.summary, ex.request, ex.response, ex.finished_at = (result.ok, result.summary, result.request,
                                                                      result.response, self.clock.now())
        self.repo.save_execution(ex)
        action.status = ActionStatus.verified if result.ok else ActionStatus.verification_failed
        action.verified_at = self.clock.now() if result.ok else None
        action.result_summary = result.summary
        self.repo.save_action(action)
        self.auditor.log("system:executor", action.status.value, action.incident_id, action.id, summary=result.summary)
        self._maybe_mark_contained(action)
        return action

    def callback(self, execution_id: str, token: str, ok: bool, summary: str, details: dict) -> Action:
        ex = self.repo.get_execution(execution_id)
        if ex is None or not ex.pending or not ex.callback_token_hash:
            raise PolicyError("unknown or already completed execution")
        if not secrets.compare_digest(sha256_text(token or ""), ex.callback_token_hash):
            raise PolicyError("invalid callback token")
        ex.pending, ex.ok, ex.finished_at = False, ok, self.clock.now()
        ex.summary = (summary or ("callback ok" if ok else "callback reported failure"))[:2000]
        ex.response = dict(ex.response, callback=details)
        ex.callback_token_hash = None
        self.repo.save_execution(ex)
        action = self.repo.get_action(ex.action_ref)
        if action is None:
            raise PolicyError("action not found")
        if ok:
            action.status, action.verified_at = ActionStatus.verified, self.clock.now()
            action.result_summary = f"confirmed by callback: {ex.summary}"
        else:
            action.status, action.result_summary = ActionStatus.failed, f"callback reported failure: {ex.summary}"
        self.repo.save_action(action)
        self.auditor.log("system:callback", action.status.value, action.incident_id, action.id, summary=ex.summary)
        self._maybe_mark_contained(action)
        return action

    def callback_timeout(self, execution_id: str) -> None:
        ex = self.repo.get_execution(execution_id)
        if ex is None or not ex.pending:
            return
        ex.pending, ex.ok, ex.finished_at, ex.summary = False, False, self.clock.now(), "no callback received"
        ex.callback_token_hash = None
        self.repo.save_execution(ex)
        action = self.repo.get_action(ex.action_ref)
        if action and action.status == ActionStatus.executing:
            self._fail(action, f"no callback within {CALLBACK_TIMEOUT_S} s")

    def rollback(self, action_ref: str, user: str, role: str, reason: str, system: bool = False) -> Action:
        action, spec = self._load(action_ref)
        if action.status not in (ActionStatus.succeeded, ActionStatus.verified, ActionStatus.verification_failed):
            raise PolicyError(f"cannot roll back an action in status {action.status.value}")
        if not system and role != "approver":
            raise PolicyError("only an approver can roll back")
        if len((reason or "").strip()) < 3:
            raise PolicyError("a reason is required")
        adapter = self.adapter_for(spec)
        incident = self.repo.get_incident(action.incident_id)
        ex = Execution(id=new_id("exe"), action_ref=action.id, kind="rollback", adapter=adapter.name,
                       started_at=self.clock.now())
        ctx = ExecContext(execution_id=ex.id, incident=incident) if incident else None
        result = self._safe(lambda: adapter.rollback(action, spec, ctx))
        ex.ok, ex.summary, ex.request, ex.response, ex.finished_at = (result.ok, result.summary, result.request,
                                                                      result.response, self.clock.now())
        self.repo.save_execution(ex)
        if not result.ok:
            self.auditor.log(user, "rollback_failed", action.incident_id, action.id, reason=reason,
                             summary=result.summary)
            raise PolicyError(f"rollback failed: {result.summary}")
        action.status, action.result_summary = ActionStatus.rolled_back, result.summary
        self.repo.save_action(action)
        self.auditor.log(user, "rolled_back", action.incident_id, action.id, reason=reason, summary=result.summary)
        return action

    def housekeeping(self) -> dict:
        now = self.clock.now()
        expired = expired_blocks = 0
        for a in self.repo.list_actions(statuses=[ActionStatus.proposed]):
            if now > a.expires_at:
                self._expire(a)
                expired += 1
        for a in self.repo.list_actions(statuses=[ActionStatus.succeeded, ActionStatus.verified]):
            if a.ttl_expires_at and now >= a.ttl_expires_at:
                try:
                    self.rollback(a.id, "system:ttl", "approver", "TTL expired (set at approval time)", system=True)
                    expired_blocks += 1
                except PolicyError:
                    retry = self.repo.get_action(a.id)
                    if retry:
                        retry.ttl_expires_at = now + TTL_ROLLBACK_RETRY
                        self.repo.save_action(retry)
        return {"expired_proposals": expired, "expired_blocks": expired_blocks}

    def mark_unknown_after_restart(self) -> int:
        n = 0
        for a in self.repo.list_actions(statuses=[ActionStatus.executing]):
            a.status, a.result_summary = ActionStatus.unknown, "platform restarted during execution: verify manually"
            self.repo.save_action(a)
            self.auditor.log("system:startup", "unknown", a.incident_id, a.id)
            n += 1
        return n

    def _load(self, action_ref: str) -> tuple[Action, ActionSpec]:
        action = self.repo.get_action(action_ref)
        if action is None:
            raise PolicyError("action not found")
        spec = get_spec(action.action_id)
        if spec is None:
            raise PolicyError(f"action '{action.action_id}' is no longer in the catalog")
        return action, spec

    def _expire(self, action: Action) -> None:
        action.status = ActionStatus.expired
        self.repo.save_action(action)
        self.auditor.log("system:ttl", "expired", action.incident_id, action.id)

    def _fail(self, action: Action, summary: str) -> Action:
        action.status, action.result_summary = ActionStatus.failed, summary[:2000]
        self.repo.save_action(action)
        self.auditor.log("system:executor", "failed", action.incident_id, action.id, summary=summary[:500])
        return action

    def _maybe_mark_contained(self, action: Action) -> None:
        spec = get_spec(action.action_id)
        if action.status != ActionStatus.verified or not spec or not spec.state_changing:
            return
        if action.adapter == self.dry_run.name:
            return
        incident = self.repo.get_incident(action.incident_id)
        if incident and incident.status in (IncidentStatus.open, IncidentStatus.investigating):
            incident.status = IncidentStatus.contained
            self.repo.save_incident(incident)
            self.auditor.log("system:executor", "incident_contained", incident.id, action.id)

    @staticmethod
    def _safe(fn) -> Optional[AdapterResult]:
        try:
            return fn()
        except Exception as exc:
            return AdapterResult(False, f"{type(exc).__name__}: {exc}"[:1000])
