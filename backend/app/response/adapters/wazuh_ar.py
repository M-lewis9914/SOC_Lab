from __future__ import annotations

import time

from app.response.adapters.base import AdapterResult


class WazuhARAdapter:
    name = "wazuh_ar"

    def __init__(self, api_url: str, user: str, password: str, verify_tls: bool | str = True,
                 agent_ids: dict[str, str] | None = None, windows_command: str = "!netsh.exe",
                 linux_command: str = "!firewall-drop"):
        import httpx

        self.client = httpx.Client(base_url=api_url.rstrip("/"), verify=verify_tls, timeout=15.0)
        self.user, self.password = user, password
        self.agent_ids = {k.lower(): v for k, v in (agent_ids or {}).items()}
        self.windows_command, self.linux_command = windows_command, linux_command
        self._token, self._token_at = None, 0.0

    def _auth(self) -> dict:
        if not self._token or time.time() - self._token_at > 600:
            r = self.client.post("/security/user/authenticate", auth=(self.user, self.password))
            r.raise_for_status()
            self._token, self._token_at = r.json()["data"]["token"], time.time()
        return {"Authorization": f"Bearer {self._token}"}

    def execute(self, action, spec, ctx):
        host, ip = action.params["host"].lower(), action.params["ip"]
        agent = self.agent_ids.get(host)
        if not agent:
            return AdapterResult(False, f"no Wazuh agent id configured for host {host} (WAZUH_AGENT_IDS)")
        command = self.windows_command if host.startswith("win") else self.linux_command
        body = {"command": command, "alert": {"data": {"srcip": ip}}}
        r = self.client.put("/active-response", params={"agents_list": agent}, json=body, headers=self._auth())
        ok = r.status_code == 200 and r.json().get("error", 1) == 0
        return AdapterResult(ok, f"Wazuh AR {command} on agent {agent} for {ip} -> HTTP {r.status_code}",
                             request={"agents_list": agent, **body}, response={"status_code": r.status_code,
                                                                                "body": r.text[:800]})

    def verify(self, action, spec, ctx):
        return None

    def rollback(self, action, spec, ctx):
        return AdapterResult(False, "Wazuh AR blocks expire on the agent's own timeout; no API rollback")
