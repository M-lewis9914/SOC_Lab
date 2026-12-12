from __future__ import annotations

import hashlib
import json
import re
import secrets
import threading
from datetime import datetime, timedelta, timezone
from typing import Any


class Clock:

    def now(self) -> datetime:
        return datetime.now(timezone.utc)


class FakeClock(Clock):
    def __init__(self, start: datetime | None = None):
        self._now = start or datetime(2026, 1, 1, tzinfo=timezone.utc)
        self._lock = threading.Lock()

    def now(self) -> datetime:
        with self._lock:
            return self._now

    def set(self, value: datetime) -> None:
        with self._lock:
            if value > self._now:
                self._now = value

    def advance(self, seconds: float) -> None:
        with self._lock:
            self._now = self._now + timedelta(seconds=seconds)


def new_id(prefix: str) -> str:
    return f"{prefix}-{secrets.token_hex(6)}"


def stable_hash(obj: Any) -> str:
    data = json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(data.encode()).hexdigest()


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


_FRACTION = re.compile(r"(\.\d{6})\d+")


def parse_ts(value: Any) -> datetime | None:
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), tz=timezone.utc)
    s = str(value).strip()
    s = _FRACTION.sub(r"\1", s)
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    s = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", s)
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def basename(path: str | None) -> str:
    if not path:
        return ""
    return re.split(r"[\\/]", path.strip().strip('"'))[-1].lower()


SYSTEM_ACCOUNTS = {
    "system", "local service", "network service", "anonymous logon", "-", "",
    "dwm-1", "dwm-2", "umfd-0", "umfd-1", "font driver host",
}


def normalize_user(value: str | None) -> str | None:
    if value is None:
        return None
    v = str(value).strip()
    if "\\" in v:
        v = v.split("\\")[-1]
    if "@" in v:
        v = v.split("@")[0]
    if v.lower() in ("-", ""):
        return None
    return v


def is_interesting_user(value: str | None) -> bool:
    if not value:
        return False
    v = value.lower()
    return v not in SYSTEM_ACCOUNTS and not v.endswith("$")
