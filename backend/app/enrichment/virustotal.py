from __future__ import annotations

import ipaddress
import re
import threading
import time
from datetime import timedelta
from typing import Optional

from app.core.util import Clock
from app.models.schemas import EnrichmentResult, Incident, SecurityEvent
from app.services.repository import Repository

SHA256 = re.compile(r"^[a-f0-9]{64}$")
DOMAIN = re.compile(r"^(?=.{4,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$")
SKIP_DOMAINS = (".local", ".lan", ".internal", ".arpa", "microsoft.com", "windowsupdate.com", "windows.com")
SYSTEM_PATH = re.compile(r"(?i)^c:\\windows\\(system32|syswow64|winsxs)\\")


class RateLimited(Exception):
    pass


def classify_ip(ip: str) -> Optional[str]:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "invalid ip"
    if not addr.is_global:
        return "private/non-routable address: no external threat intel exists for it"
    return None


def indicators_for(incident: Incident, events: list[SecurityEvent], limit: int = 4) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []

    def add(ind: str, kind: str):
        if (ind, kind) not in out and len(out) < limit:
            out.append((ind, kind))

    for ev in events:
        if ev.channel == "fim" and SHA256.match(ev.hashes.get("sha256", "")):
            add(ev.hashes["sha256"], "sha256")
    for ev in events:
        h = ev.hashes.get("sha256", "")
        if ev.channel == "sysmon" and ev.event_id == "1" and SHA256.match(h) and not SYSTEM_PATH.match(ev.process or ""):
            add(h, "sha256")
    for ev in events:
        q = str(ev.fields.get("query_name") or "").lower().rstrip(".")
        if q and DOMAIN.match(q) and not q.endswith(SKIP_DOMAINS):
            add(q, "domain")
    for ip in incident.entities.ips:
        add(ip, "ip")
    return out


class VirusTotalClient:
    BASE = "https://www.virustotal.com/api/v3"

    def __init__(self, api_key: str, min_interval_s: float = 15.0, timeout_s: float = 15.0):
        self.api_key = api_key
        self.min_interval_s = min_interval_s
        self.timeout_s = timeout_s
        self._last = 0.0
        self._lock = threading.Lock()

    def lookup(self, indicator: str, kind: str) -> dict:
        import httpx

        with self._lock:
            wait = self.min_interval_s - (time.monotonic() - self._last)
            if wait > 0:
                raise RateLimited(f"next VirusTotal call allowed in {wait:.0f}s")
            self._last = time.monotonic()
        path = {"sha256": "files", "domain": "domains", "ip": "ip_addresses"}[kind]
        r = httpx.get(f"{self.BASE}/{path}/{indicator}", headers={"x-apikey": self.api_key}, timeout=self.timeout_s)
        if r.status_code == 404:
            return {"not_found": True}
        if r.status_code == 429:
            raise RateLimited("VirusTotal quota exceeded")
        r.raise_for_status()
        return r.json().get("data", {}).get("attributes", {})


def to_result(indicator: str, kind: str, attrs: dict, clock: Clock) -> EnrichmentResult:
    if attrs.get("not_found"):
        return EnrichmentResult(indicator=indicator, kind=kind, fetched_at=clock.now(), label="not found in VirusTotal")
    stats = attrs.get("last_analysis_stats", {}) or {}
    label = (attrs.get("popular_threat_classification") or {}).get("suggested_threat_label") \
        or attrs.get("meaningful_name") or attrs.get("as_owner")
    return EnrichmentResult(indicator=indicator, kind=kind, malicious=stats.get("malicious"),
                            suspicious=stats.get("suspicious"), harmless=stats.get("harmless"),
                            undetected=stats.get("undetected"), reputation=attrs.get("reputation"),
                            label=str(label)[:200] if label else None, fetched_at=clock.now())


class Enricher:
    def __init__(self, repo: Repository, clock: Clock, client: Optional[VirusTotalClient],
                 cache_ttl_h: int = 24, max_per_incident: int = 4):
        self.repo, self.clock, self.client = repo, clock, client
        self.cache_ttl = timedelta(hours=cache_ttl_h)
        self.max_per_incident = max_per_incident

    def enrich(self, incident: Incident, events: list[SecurityEvent]) -> list[EnrichmentResult]:
        results: list[EnrichmentResult] = []
        done = {(r.indicator, r.kind) for r in incident.enrichment if not r.error}
        for ind, kind in indicators_for(incident, events, self.max_per_incident):
            if (ind, kind) in done:
                continue
            if kind == "ip":
                reason = classify_ip(ind)
                if reason:
                    results.append(EnrichmentResult(indicator=ind, kind=kind, skipped_reason=reason,
                                                    fetched_at=self.clock.now()))
                    continue
            cached = self.repo.get_cached_enrichment(ind)
            if cached and cached.fetched_at and self.clock.now() - cached.fetched_at < self.cache_ttl:
                cached.cached = True
                results.append(cached)
                continue
            if self.client is None:
                results.append(EnrichmentResult(indicator=ind, kind=kind, skipped_reason="VirusTotal not configured",
                                                fetched_at=self.clock.now()))
                continue
            try:
                res = to_result(ind, kind, self.client.lookup(ind, kind), self.clock)
            except RateLimited:
                if results:
                    break
                raise
            except Exception as exc:
                res = EnrichmentResult(indicator=ind, kind=kind, error=f"{type(exc).__name__}: {exc}"[:300],
                                       fetched_at=self.clock.now())
            if not res.error:
                self.repo.put_cached_enrichment(res)
            results.append(res)
        return results
