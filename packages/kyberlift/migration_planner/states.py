"""Migration state machine. Transitions not listed here are rejected."""

from __future__ import annotations

from kyberlift.schema import MigrationStatus as M

ALLOWED: dict[M, frozenset[M]] = {
    M.DISCOVERED: frozenset({M.CLASSIFIED, M.NEEDS_CONTEXT, M.BLOCKED, M.NOT_APPLICABLE}),
    M.CLASSIFIED: frozenset({M.READY_FOR_REVIEW, M.NEEDS_CONTEXT, M.BLOCKED}),
    M.NEEDS_CONTEXT: frozenset({M.CLASSIFIED, M.READY_FOR_REVIEW, M.BLOCKED}),
    M.READY_FOR_REVIEW: frozenset({M.PATCH_PREPARED, M.NEEDS_CONTEXT, M.BLOCKED}),
    M.PATCH_PREPARED: frozenset({M.VERIFICATION_PENDING, M.BLOCKED}),
    M.VERIFICATION_PENDING: frozenset({M.VERIFIED, M.VERIFICATION_FAILED, M.BLOCKED}),
    M.VERIFICATION_FAILED: frozenset({M.READY_FOR_REVIEW, M.BLOCKED}),
    # Only a verified migration may become a pull request, and only an
    # approved pull request may be merged (by a human, outside Kyberlift).
    M.VERIFIED: frozenset({M.PULL_REQUEST_OPENED, M.BLOCKED}),
    M.PULL_REQUEST_OPENED: frozenset({M.APPROVED, M.BLOCKED}),
    M.APPROVED: frozenset({M.MERGED, M.BLOCKED}),
    M.BLOCKED: frozenset({M.NEEDS_CONTEXT, M.CLASSIFIED, M.READY_FOR_REVIEW}),
    M.MERGED: frozenset(),
    M.NOT_APPLICABLE: frozenset(),
}


class InvalidTransition(ValueError):
    pass


def transition(current: M, target: M) -> M:
    if target not in ALLOWED[current]:
        allowed = ", ".join(sorted(s.value for s in ALLOWED[current])) or "none (terminal state)"
        raise InvalidTransition(f"Cannot move from {current.value} to {target.value}; allowed: {allowed}")
    return target
