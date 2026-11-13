"""API settings, read from the environment (see .env.example)."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from kyberlift.ai_assistant.config import AISettings
from kyberlift.github_integration.config import GitHubSettings
from kyberlift.verifier.sandbox import SandboxConfig


@dataclass(frozen=True)
class Settings:
    database_url: str = "sqlite:///./kyberlift.db"
    # Directories under which local repositories may be registered. Empty = none.
    workspaces: tuple[Path, ...] = field(default_factory=tuple)
    # When set, every /api request must send "Authorization: Bearer <token>".
    api_token: str | None = None
    cors_origins: tuple[str, ...] = ("http://localhost:5173", "http://127.0.0.1:5173")
    github: GitHubSettings = field(default_factory=GitHubSettings)
    ai: AISettings = field(default_factory=AISettings)
    # Host names the API answers to (defends a local server against DNS rebinding).
    allowed_hosts: tuple[str, ...] = ("127.0.0.1", "localhost", "::1")
    # Mark the session cookie Secure. Turn on whenever the API is served over HTTPS.
    cookie_secure: bool = False
    run_worker: bool = True  # background worker thread for scans, previews and verifications
    session_hours: int = 12
    # Job kinds the worker in this process takes. Empty = all. With a separate sandbox worker
    # (kyberlift worker --kinds verify) the API is given "scan,preview" and never touches Docker.
    worker_kinds: tuple[str, ...] = ()
    # Where code from repositories other than the bundled fixtures is built and tested. None = nowhere.
    sandbox: SandboxConfig | None = None

    @classmethod
    def from_env(cls) -> Settings:
        raw = os.environ.get("KYBERLIFT_WORKSPACES", "")
        roots = tuple(Path(p).expanduser().resolve() for p in raw.split(os.pathsep) if p.strip())
        origins = os.environ.get("KYBERLIFT_CORS_ORIGINS")
        return cls(
            database_url=os.environ.get("KYBERLIFT_DATABASE_URL", cls.database_url),
            workspaces=roots,
            api_token=os.environ.get("KYBERLIFT_API_TOKEN") or None,
            cors_origins=tuple(o.strip() for o in origins.split(",") if o.strip()) if origins else cls.cors_origins,
            github=GitHubSettings.from_env(),
            ai=AISettings.from_env(),
            allowed_hosts=tuple(h.strip() for h in os.environ["KYBERLIFT_ALLOWED_HOSTS"].split(",") if h.strip())
            if os.environ.get("KYBERLIFT_ALLOWED_HOSTS")
            else cls.allowed_hosts,
            cookie_secure=os.environ.get("KYBERLIFT_COOKIE_SECURE", "").lower() in {"1", "true", "yes"},
            run_worker=os.environ.get("KYBERLIFT_RUN_WORKER", "true").lower() not in {"0", "false", "no"},
            worker_kinds=parse_kinds(os.environ.get("KYBERLIFT_WORKER_KINDS", "")),
            sandbox=SandboxConfig.from_env(),
        )


JOB_KINDS = ("scan", "preview", "verify")


def parse_kinds(raw: str) -> tuple[str, ...]:
    kinds = tuple(k.strip().lower() for k in raw.split(",") if k.strip())
    unknown = [k for k in kinds if k not in JOB_KINDS]
    if unknown:
        raise ValueError(f"Unknown job kind(s) {', '.join(unknown)}; choose from {', '.join(JOB_KINDS)}.")
    return kinds


class WorkspaceError(ValueError):
    """A path is not inside an approved workspace, or is not usable. Raised by the shared check
    so that both the HTTP layer and the background worker can use it."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


WORKSPACE_STATUS = {"invalid_path": 422, "no_workspaces": 403, "outside_workspace": 403}


def check_workspace_path(raw: str, settings: Settings) -> Path:
    """Return the real path of a directory inside an approved workspace, or refuse.

    ``resolve()`` follows symlinks first, so a link inside a workspace that points
    outside it is rejected, as are ``..`` segments and relative paths.
    """
    if "\0" in raw:
        raise WorkspaceError("invalid_path", "The path is not valid.")
    candidate = Path(raw)
    if not candidate.is_absolute():
        raise WorkspaceError("invalid_path", "The path must be absolute.")
    if not settings.workspaces:
        raise WorkspaceError("no_workspaces", "No approved workspace is configured (KYBERLIFT_WORKSPACES).")
    try:
        real = candidate.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise WorkspaceError("invalid_path", "The path does not exist.") from exc
    if not real.is_dir():
        raise WorkspaceError("invalid_path", "The path is not a directory.")
    if not any(real == root or real.is_relative_to(root) for root in settings.workspaces):
        raise WorkspaceError("outside_workspace", "The path is outside the approved workspaces.")
    return real
