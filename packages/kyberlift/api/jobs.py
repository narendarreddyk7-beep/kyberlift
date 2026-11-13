"""Background jobs for the slow parts of the pipeline.

Scanning, previewing and verifying used to run inside the HTTP request, so a large repository
either made the browser wait or hit a proxy timeout, and a disconnect lost the work. A request
now validates what it can answer immediately (access, state, whether the recipe exists) and
enqueues the rest. A worker thread in the same process does the work and records the outcome.

One process, one queue, no broker: Kyberlift is self-hosted and often runs on one machine, and a
database-backed queue keeps the deployment to a single container. A job is claimed with a
conditional UPDATE, so several workers (or several processes against PostgreSQL) never run the
same job twice. Jobs left RUNNING by a process that died are failed on the next startup rather
than left to look alive forever.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import TYPE_CHECKING, Any, cast

from sqlalchemy import select, update

from kyberlift.api.config import Settings
from kyberlift.api.models import Job

if TYPE_CHECKING:
    from sqlalchemy.engine import CursorResult
    from sqlalchemy.orm import Session, sessionmaker

log = logging.getLogger("kyberlift.jobs")


class JobKind(StrEnum):
    SCAN = "scan"
    PREVIEW = "preview"
    VERIFY = "verify"


class JobStatus(StrEnum):
    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"


TERMINAL = {JobStatus.SUCCEEDED, JobStatus.FAILED}


class JobFailed(Exception):
    """A handler failed for a reason worth showing the user, with a stable code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class Outcome:
    """What a finished job produced, so the client can fetch it."""

    result_kind: str  # scan | migration | verification
    result_id: str


class Progress:
    """Lets a handler say what it is doing now. Counts are real or absent; there are no
    invented percentages."""

    def __init__(self, db: Session, job: Job) -> None:
        self._db, self._job = db, job

    def __call__(self, step: str, done: int | None = None, total: int | None = None) -> None:
        self._job.step, self._job.done, self._job.total = step, done, total
        self._db.commit()


@dataclass(frozen=True)
class JobContext:
    """What a handler needs from the application: the settings that decide which paths may be
    read. Passed in rather than imported, so a worker in a test runs against test settings."""

    settings: Settings


Handler = Callable[[JobContext, "Session", Job, Progress], Outcome]
_handlers: dict[str, Handler] = {}


def handler(kind: JobKind) -> Callable[[Handler], Handler]:
    def register(fn: Handler) -> Handler:
        _handlers[kind.value] = fn
        return fn

    return register


def enqueue(db: Session, kind: JobKind, repository_id: str, actor: str, request: dict[str, Any]) -> Job:
    job = Job(
        kind=kind.value,
        status=JobStatus.QUEUED.value,
        repository_id=repository_id,
        request=request,
        actor=actor,
        step="waiting for a worker",
    )
    db.add(job)
    db.flush()
    return job


def recover_interrupted(sessions: sessionmaker[Session], worker: str) -> int:
    """Fail jobs this worker left RUNNING when its process stopped. Called once when a worker
    starts, and only for its own name: another worker's running jobs are still running."""
    with sessions() as db:
        rows = db.scalars(select(Job).where(Job.status == JobStatus.RUNNING.value, Job.worker == worker)).all()
        for job in rows:
            job.status = JobStatus.FAILED.value
            job.error_code = "interrupted"
            job.error = "The worker stopped before this job finished. Start it again."
            job.finished_at = datetime.now(UTC)
            job.step = None
        db.commit()
        return len(rows)


class Worker:
    """Runs queued jobs. Started with the API; also drivable one job at a time, which is how
    the tests avoid depending on thread timing."""

    def __init__(
        self,
        sessions: sessionmaker[Session],
        context: JobContext,
        name: str = "worker-1",
        poll_seconds: float = 0.2,
        kinds: tuple[str, ...] = (),
    ) -> None:
        self.kinds = kinds  # empty = every kind
        self.sessions = sessions
        self.context = context
        self.name = name
        self.poll_seconds = poll_seconds
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # ---- lifecycle ------------------------------------------------------

    def start(self) -> None:
        if self._thread is not None:
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name=self.name, daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 10.0) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout)
            self._thread = None

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                if not self.run_once():
                    self._stop.wait(self.poll_seconds)
            except Exception:  # noqa: BLE001 - a worker must never die on one bad job
                log.exception("job worker loop error")
                self._stop.wait(self.poll_seconds)

    # ---- one job --------------------------------------------------------

    def run_once(self) -> bool:
        """Claim and run a single queued job. Returns False when the queue is empty."""
        job_id = self._claim()
        if job_id is None:
            return False
        with self.sessions() as db:
            job = db.get(Job, job_id)
            if job is None:
                return True
            fn = _handlers.get(job.kind)
            try:
                if fn is None:
                    raise JobFailed("unknown_kind", f"No handler is registered for {job.kind!r} jobs.")
                outcome = fn(self.context, db, job, Progress(db, job))
            except JobFailed as exc:
                self._finish(db, job, JobStatus.FAILED, error_code=exc.code, error=str(exc))
            except Exception as exc:  # noqa: BLE001 - recorded on the job, not raised into the loop
                log.exception("job %s (%s) failed", job.id, job.kind)
                self._finish(db, job, JobStatus.FAILED, error_code="internal_error", error=repr(exc))
            else:
                self._finish(db, job, JobStatus.SUCCEEDED, outcome=outcome)
        return True

    def _claim(self) -> str | None:
        """Take the oldest queued job. The conditional UPDATE is what makes this safe when
        more than one worker is running."""
        with self.sessions() as db:
            while True:
                queued = select(Job.id).where(Job.status == JobStatus.QUEUED.value)
                if self.kinds:
                    queued = queued.where(Job.kind.in_(self.kinds))
                candidate = db.scalar(queued.order_by(Job.created_at).limit(1))
                if candidate is None:
                    return None
                claimed = db.execute(
                    update(Job)
                    .where(Job.id == candidate, Job.status == JobStatus.QUEUED.value)
                    .values(status=JobStatus.RUNNING.value, started_at=datetime.now(UTC), worker=self.name, step=None)
                )
                taken = cast("CursorResult[Any]", claimed).rowcount
                db.commit()
                if taken == 1:
                    return str(candidate)
                # Another worker took it between the select and the update; try the next one.

    def _finish(
        self,
        db: Session,
        job: Job,
        status: JobStatus,
        *,
        outcome: Outcome | None = None,
        error_code: str | None = None,
        error: str | None = None,
    ) -> None:
        job.status = status.value
        job.finished_at = datetime.now(UTC)
        job.step = None
        job.error_code, job.error = error_code, error
        if outcome is not None:
            job.result_kind, job.result_id = outcome.result_kind, outcome.result_id
        db.commit()


def job_out(job: Job) -> dict[str, Any]:
    """The shape the API returns for a job."""
    return {
        "id": job.id,
        "kind": job.kind,
        "status": job.status,
        "repository_id": job.repository_id,
        "worker": job.worker,
        "step": job.step,
        "done": job.done,
        "total": job.total,
        "result_kind": job.result_kind,
        "result_id": job.result_id,
        "error_code": job.error_code,
        "error": job.error,
        "created_at": job.created_at,
        "started_at": job.started_at,
        "finished_at": job.finished_at,
    }
