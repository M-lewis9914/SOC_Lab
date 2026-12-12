from __future__ import annotations

from app.response.adapters.base import AdapterResult


class ShuffleAdapter:
    name = "shuffle"

    def __init__(self, webhook_url: str, timeout_s: float = 15.0, verify_tls: bool | str = True):
        import httpx

        self.webhook_url = webhook_url
        self.client = httpx.Client(timeout=timeout_s, verify=verify_tls)

    def execute(self, action, spec, ctx):
        inc = ctx.incident
        payload = {
            "incident_id": inc.id,
            "execution_id": ctx.execution_id,
            "action_id": spec.action_id,
            "title": inc.title,
            "severity": inc.severity.value,
            "summary": inc.description[:1000],
            "iocs": {"ips": inc.entities.ips, "users": inc.entities.users, "hosts": inc.entities.hosts,
                     "hashes": [r.indicator for r in inc.enrichment if r.kind == "sha256"]},
            "callback_url": ctx.callback_url,
            "callback_token": ctx.callback_token,
        }
        r = self.client.post(self.webhook_url, json=payload)
        ok = 200 <= r.status_code < 300
        safe_payload = dict(payload, callback_token="***")
        return AdapterResult(ok, f"Shuffle webhook -> HTTP {r.status_code}; waiting for callback" if ok
                             else f"Shuffle webhook failed: HTTP {r.status_code}",
                             request=safe_payload, response={"status_code": r.status_code, "body": r.text[:500]},
                             pending=ok)

    def verify(self, action, spec, ctx):
        return None

    def rollback(self, action, spec, ctx):
        return AdapterResult(True, "Notification workflows change no systems; nothing to roll back")
