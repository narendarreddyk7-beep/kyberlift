"""API settings, read from the environment (see .env.example)."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from kyberlift.ai_assistant.config import AISettings
from kyberlift.github_integration.config import GitHubSettings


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
        )
