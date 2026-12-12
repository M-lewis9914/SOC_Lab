from __future__ import annotations

import bisect
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta


@dataclass
class DetectionSettings:
    brute_force_threshold: int = 5
    brute_force_window_s: int = 300
    spray_distinct_users: int = 5
    spray_window_s: int = 600
    success_after_brute_s: int = 900
    scan_then_auth_s: int = 1800
    new_admin_window_s: int = 900
    powershell_min_score: int = 30
    scan_cooldown_s: int = 600
    authorized_change_accounts: tuple[str, ...] = ("ansible_svc",)
    authorized_scanner_ips: tuple[str, ...] = ("10.10.0.50",)
    lsass_access_allowlist: tuple[str, ...] = (
        "msmpeng.exe", "wininit.exe", "csrss.exe", "lsm.exe", "wmiprvse.exe", "svchost.exe", "vmtoolsd.exe",
    )


class WindowCounter:

    def __init__(self, window_s: int):
        self.window = timedelta(seconds=window_s)
        self._data: dict[str, list[datetime]] = defaultdict(list)

    def add(self, key: str, ts: datetime) -> int:
        series = self._data[key]
        bisect.insort(series, ts)
        newest = series[-1]
        cutoff = newest - self.window
        while series and series[0] < cutoff:
            series.pop(0)
        lo = bisect.bisect_left(series, ts - self.window)
        hi = bisect.bisect_right(series, ts)
        return hi - lo


class DistinctCounter:

    def __init__(self, window_s: int):
        self.window = timedelta(seconds=window_s)
        self._data: dict[str, list[tuple[datetime, str]]] = defaultdict(list)

    def add(self, key: str, ts: datetime, value: str) -> int:
        series = self._data[key]
        bisect.insort(series, (ts, value))
        cutoff = series[-1][0] - self.window
        while series and series[0][0] < cutoff:
            series.pop(0)
        return len({v for t, v in series if ts - self.window <= t <= ts})


class Cooldown:

    def __init__(self, window_s: int):
        self.window = timedelta(seconds=window_s)
        self._until: dict[str, datetime] = {}

    def active(self, key: str, ts: datetime) -> bool:
        until = self._until.get(key)
        return until is not None and ts < until

    def arm(self, key: str, ts: datetime) -> None:
        self._until[key] = ts + self.window


@dataclass
class Marker:
    ts: datetime
    evidence_id: str | None
    data: dict = field(default_factory=dict)


class Markers:

    def __init__(self):
        self._m: dict[str, Marker] = {}

    def set(self, key: str, ts: datetime, evidence_id: str | None, **data) -> None:
        self._m[key] = Marker(ts, evidence_id, data)

    def recent(self, key: str, ts: datetime, within_s: int) -> Marker | None:
        m = self._m.get(key)
        if m and timedelta(0) <= ts - m.ts <= timedelta(seconds=within_s):
            return m
        return None


class DetectionState:
    def __init__(self, s: DetectionSettings):
        self.failures_by_src = WindowCounter(s.brute_force_window_s)
        self.spray_users = DistinctCounter(s.spray_window_s)
        self.brute_cooldown = Cooldown(s.brute_force_window_s)
        self.spray_cooldown = Cooldown(s.spray_window_s)
        self.scan_cooldown = Cooldown(s.scan_cooldown_s)
        self.brute_alerted = Markers()
        self.scans = Markers()
        self.created_accounts = Markers()
        self.fired_once: set[str] = set()
