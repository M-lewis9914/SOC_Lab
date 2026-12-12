from __future__ import annotations

from app.response.adapters.base import AdapterResult


class ResponderAdapter:
    name = "responder"

    def __init__(self, base_url: str, token: str, timeout_s: float = 300.0):
        import httpx

        self.client = httpx.Client(base_url=base_url.rstrip("/"), timeout=timeout_s,
                                   headers={"Authorization": f"Bearer {token}"})

    def _run(self, playbook: str, action, ctx, purpose: str) -> AdapterResult:
        payload = {
            "playbook": playbook,
            "run_id": f"{ctx.execution_id}-{purpose}",
            "extravars": {"target_host": action.params.get("host", ""), "target_user": action.params.get("user", "")},
        }
        r = self.client.post("/run", json=payload)
        try:
            body = r.json()
        except ValueError:
            body = {"text": r.text[:1000]}
        ok = r.status_code == 200 and body.get("status") == "successful"
        return AdapterResult(ok, f"{playbook}: {body.get('status', r.status_code)} (rc={body.get('rc')})",
                             request=payload, response=body)

    def execute(self, action, spec, ctx):
        return self._run(spec.playbook, action, ctx, "exec")

    def verify(self, action, spec, ctx):
        if not spec.verify_playbook:
            return None
        return self._run(spec.verify_playbook, action, ctx, "verify")

    def rollback(self, action, spec, ctx):
        if not spec.rollback_playbook:
            return AdapterResult(False, f"{spec.action_id} has no automated rollback; undo it manually")
        return self._run(spec.rollback_playbook, action, ctx, "rollback")
