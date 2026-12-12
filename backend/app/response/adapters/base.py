from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional, Protocol

from app.models.schemas import Action, Incident
from app.response.catalog import ActionSpec


@dataclass
class ExecContext:
    execution_id: str
    incident: Incident
    callback_url: Optional[str] = None
    callback_token: Optional[str] = None


@dataclass
class AdapterResult:
    ok: bool
    summary: str
    request: dict[str, Any] = field(default_factory=dict)
    response: dict[str, Any] = field(default_factory=dict)
    pending: bool = False


class Adapter(Protocol):
    name: str

    def execute(self, action: Action, spec: ActionSpec, ctx: ExecContext) -> AdapterResult: ...

    def verify(self, action: Action, spec: ActionSpec, ctx: ExecContext) -> Optional[AdapterResult]:
        pass

    def rollback(self, action: Action, spec: ActionSpec, ctx: ExecContext) -> AdapterResult: ...


class DryRunAdapter:

    name = "dry-run"

    def execute(self, action, spec, ctx):
        return AdapterResult(True, f"DRY RUN: would run {spec.action_id} with {action.params} via {spec.executor}",
                             request={"executor": spec.executor, "params": action.params})

    def verify(self, action, spec, ctx):
        return AdapterResult(True, "DRY RUN: verification simulated (no system was changed)")

    def rollback(self, action, spec, ctx):
        return AdapterResult(True, f"DRY RUN: would roll back {spec.action_id}")


class NoneAdapter:

    name = "none"

    def execute(self, action, spec, ctx):
        return AdapterResult(True, "No containment: incident kept under monitoring")

    def verify(self, action, spec, ctx):
        return None

    def rollback(self, action, spec, ctx):
        return AdapterResult(True, "Nothing to roll back")


class LogNotifyAdapter:

    name = "log"

    def execute(self, action, spec, ctx):
        inc = ctx.incident
        return AdapterResult(True, f"Notification recorded (Shuffle not configured): {inc.title}",
                             request={"incident_id": inc.id, "severity": inc.severity.value})

    def verify(self, action, spec, ctx):
        return None

    def rollback(self, action, spec, ctx):
        return AdapterResult(True, "Nothing to roll back")
