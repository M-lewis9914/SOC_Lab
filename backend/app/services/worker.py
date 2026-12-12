from __future__ import annotations

import logging
import threading
import time
from datetime import timedelta
from typing import Callable, Iterable, Optional

from app.core.util import Clock, FakeClock
from app.models.schemas import Job
from app.services.pipeline import Retry
from app.services.repository import Repository

log = logging.getLogger(__name__)

Handler = Callable[[Job], None]

LANES = {
    "pipeline": ("process_event", "enrich_incident"),
    "ai": ("analyze_incident",),
    "response": ("execute_action", "callback_timeout"),
}


class JobRunner:
    def __init__(self, repo: Repository, clock: Clock, handlers: dict[str, Handler], max_attempts: int = 3):
        self.repo, self.clock, self.handlers, self.max_attempts = repo, clock, handlers, max_attempts

    def run_due(self, kinds: Iterable[str], limit: int = 20) -> int:
        jobs = self.repo.claim_jobs(kinds, self.clock.now(), limit)
        for job in jobs:
            handler = self.handlers.get(job.kind)
            if handler is None:
                self.repo.finish_job(job.id, False, f"no handler for {job.kind}")
                continue
            try:
                handler(job)
                self.repo.finish_job(job.id, True)
            except Retry as r:
                retry_at = self.clock.now() + timedelta(seconds=r.seconds) if job.attempts < 30 else None
                self.repo.finish_job(job.id, False, f"retry: {r}", retry_at=retry_at)
            except Exception as exc:
                log.exception("job %s (%s) failed", job.id, job.kind)
                retry_at = self.clock.now() + timedelta(seconds=5 * job.attempts) if job.attempts < self.max_attempts else None
                self.repo.finish_job(job.id, False, f"{type(exc).__name__}: {exc}"[:500], retry_at=retry_at)
        return len(jobs)


def drain(runner: JobRunner, clock: FakeClock, until=None, max_rounds: int = 10_000) -> int:
    kinds = [k for lane in LANES.values() for k in lane]
    total = 0
    for _ in range(max_rounds):
        n = runner.run_due(kinds, limit=100)
        total += n
        if n:
            continue
        queued = [j for j in runner.repo.pending_jobs() if j.status == "queued"]
        if not queued:
            break
        nxt = min(j.due_at for j in queued)
        if until is not None and nxt > until:
            break
        clock.set(nxt)
    return total


class WorkerThread(threading.Thread):
    def __init__(self, runner: JobRunner, lane: str, poll_s: float = 0.5,
                 periodic: Optional[Callable[[], object]] = None, periodic_s: float = 30.0):
        super().__init__(name=f"worker-{lane}", daemon=True)
        self.runner, self.kinds = runner, LANES[lane]
        self.poll_s, self.periodic, self.periodic_s = poll_s, periodic, periodic_s
        self._stop_evt = threading.Event()
        self._last_periodic = 0.0

    def stop(self) -> None:
        self._stop_evt.set()

    def run(self) -> None:
        while not self._stop_evt.is_set():
            try:
                n = self.runner.run_due(self.kinds)
                if self.periodic and time.monotonic() - self._last_periodic > self.periodic_s:
                    self._last_periodic = time.monotonic()
                    self.periodic()
            except Exception:
                log.exception("worker %s loop error", self.name)
                n = 0
            if n == 0:
                self._stop_evt.wait(self.poll_s)
