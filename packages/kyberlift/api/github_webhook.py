"""GitHub webhook receiver. Records what people do on GitHub; never acts on the repository."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Request
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from kyberlift.api.app import ApiError
from kyberlift.api.config import Settings
from kyberlift.api.models import AuditEvent, PatchRun, PullRequestRow
from kyberlift.github_integration import verify_signature
from kyberlift.migration_planner import InvalidTransition, transition
from kyberlift.schema import MigrationStatus as M

MAX_BODY = 5 * 1024 * 1024


def _advance(run: PatchRun, *targets: M) -> None:
    state = M(run.state)
    for t in targets:
        if t is state:
            continue  # already there (for example APPROVED by a review, then merged)
        try:
            state = transition(state, t)
        except InvalidTransition:
            return
    run.state = state.value


def build_webhook_router(settings: Settings, sessions: sessionmaker[Session]) -> APIRouter:
    router = APIRouter()

    @router.post("/github/webhook", tags=["github"], status_code=200)
    async def webhook(request: Request) -> dict[str, Any]:
        secret = settings.github.webhook_secret
        if not secret:
            raise ApiError(503, "webhook_not_configured", "KYBERLIFT_GITHUB_WEBHOOK_SECRET is not set.")
        body = await request.body()
        if len(body) > MAX_BODY:
            raise ApiError(413, "payload_too_large", "Webhook payload is too large.")
        if not verify_signature(secret, body, request.headers.get("X-Hub-Signature-256")):
            raise ApiError(401, "bad_signature", "The webhook signature is missing or does not match.")
        event = request.headers.get("X-GitHub-Event", "")
        try:
            payload = json.loads(body)
        except json.JSONDecodeError as exc:
            raise ApiError(400, "invalid_payload", "The webhook payload is not JSON.") from exc
        if event == "ping":
            return {"result": "pong"}
        if event not in {"pull_request", "pull_request_review"} or not isinstance(payload, dict):
            return {"result": "ignored", "event": event}
        pr = payload.get("pull_request") or {}
        repo = (payload.get("repository") or {}).get("full_name", "")
        number = pr.get("number")
        with sessions() as db:
            row = db.scalar(select(PullRequestRow).where(PullRequestRow.github_repository == repo,
                                                         PullRequestRow.number == number))  # fmt: skip
            if row is None:
                return {"result": "ignored", "reason": "not a Kyberlift pull request"}
            run = db.get(PatchRun, row.patch_run_id)
            assert run is not None
            action, user = payload.get("action"), (payload.get("sender") or {}).get("login", "unknown")
            outcome = "recorded"
            if (
                event == "pull_request_review"
                and action == "submitted"
                and (payload.get("review") or {}).get("state") == "approved"
            ):
                if row.state == "OPEN":
                    row.state = "APPROVED"
                _advance(run, M.APPROVED)
            elif event == "pull_request" and action == "closed" and pr.get("merged"):
                # A person merged it on GitHub; Kyberlift only records that.
                row.state = "MERGED"
                _advance(run, M.APPROVED, M.MERGED)
            elif event == "pull_request" and action == "closed":
                row.state = "CLOSED"
                _advance(run, M.BLOCKED)
            elif event == "pull_request" and action == "reopened":
                row.state = "OPEN"
            else:
                outcome = "ignored"
            row.updated_at = datetime.now(UTC)
            db.add(AuditEvent(actor=f"github:{user}", action=f"github.{event}.{action}", entity_type="pull_request",
                              entity_id=row.id, detail={"state": row.state, "migration_state": run.state}))  # fmt: skip
            db.commit()
            return {"result": outcome, "pull_request_state": row.state, "migration_state": run.state}

    return router
