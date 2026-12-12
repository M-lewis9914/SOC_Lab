from __future__ import annotations

from typing import Optional

from app.response.adapters.base import AdapterResult


class OPNsenseAdapter:
    name = "opnsense"

    def __init__(self, base_url: str, api_key: str, api_secret: str, alias: str = "soc_blocklist",
                 ca_bundle: Optional[str] = None, timeout_s: float = 10.0):
        import httpx

        self.alias = alias
        self.client = httpx.Client(base_url=base_url.rstrip("/"), auth=(api_key, api_secret),
                                   verify=ca_bundle if ca_bundle else True, timeout=timeout_s)

    def _list(self) -> list[str]:
        r = self.client.get(f"/api/firewall/alias_util/list/{self.alias}")
        r.raise_for_status()
        data = r.json()
        rows = data.get("rows", data if isinstance(data, list) else [])
        out = []
        for row in rows:
            out.append((row.get("ip") or row.get("address")) if isinstance(row, dict) else str(row))
        return [x for x in out if x]

    def execute(self, action, spec, ctx):
        ip = action.params["ip"]
        r = self.client.post(f"/api/firewall/alias_util/add/{self.alias}", json={"address": ip})
        body = _json(r)
        return AdapterResult(r.status_code == 200, f"alias_util add {ip} -> HTTP {r.status_code} {body}",
                             request={"endpoint": f"alias_util/add/{self.alias}", "address": ip},
                             response={"status_code": r.status_code, "body": body})

    def verify(self, action, spec, ctx):
        ip = action.params["ip"]
        present = ip in self._list()
        return AdapterResult(present, f"{ip} {'is' if present else 'is NOT'} in alias {self.alias}",
                             request={"endpoint": f"alias_util/list/{self.alias}"}, response={"present": present})

    def rollback(self, action, spec, ctx):
        ip = action.params["ip"]
        r = self.client.post(f"/api/firewall/alias_util/delete/{self.alias}", json={"address": ip})
        still = ip in self._list()
        return AdapterResult(r.status_code == 200 and not still,
                             f"alias_util delete {ip} -> HTTP {r.status_code}; still present: {still}",
                             request={"endpoint": f"alias_util/delete/{self.alias}", "address": ip},
                             response={"status_code": r.status_code, "body": _json(r), "still_present": still})


def _json(r):
    try:
        return r.json()
    except ValueError:
        return r.text[:500]
