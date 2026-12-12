import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

BACKEND = Path(__file__).resolve().parents[1]
ROOT = BACKEND.parent
sys.path.insert(0, str(BACKEND))

from app.core.util import FakeClock
from app.models.schemas import LogSource, SecurityEvent
from app.services.factory import build_stack
from app.services.repository import MemoryRepository

T0 = datetime(2026, 11, 29, 16, 0, tzinfo=timezone.utc)
SIGMA_DIR = ROOT / "sigma-rules"


class EventFactory:
    def __init__(self):
        self.n = 0

    def __call__(self, dt: float = 0, **kw) -> SecurityEvent:
        self.n += 1
        kw.setdefault("host", "WIN-VICTIM01")
        kw.setdefault("source", LogSource.windows)
        return SecurityEvent(evidence_id=f"ev-{self.n:05d}", timestamp=T0 + timedelta(seconds=dt), **kw)


@pytest.fixture
def ev():
    return EventFactory()


@pytest.fixture
def stack():
    clock = FakeClock(T0 - timedelta(seconds=1))
    return build_stack(MemoryRepository(), clock, SIGMA_DIR)


def feed(stack, events):
    from app.services.worker import drain

    for e in events:
        stack.clock.set(e.timestamp)
        stack.pipeline.ingest(e)
        drain(stack.runner, stack.clock, until=e.timestamp)
    stack.clock.advance(300)
    drain(stack.runner, stack.clock)
