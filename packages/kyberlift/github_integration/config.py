"""GitHub App settings, read from the environment. Secrets are never logged or returned by the API."""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_API_URL = "https://api.github.com"
# Minimum installation permissions the implemented features need (see docs/security/github-app.md).
REQUIRED_PERMISSIONS = {"contents": "write", "pull_requests": "write", "metadata": "read"}


class GitHubNotConfigured(RuntimeError):
    pass


@dataclass(frozen=True)
class GitHubSettings:
    issuer: str | None = None  # the app's client ID (recommended by GitHub) or numeric app ID
    private_key_file: Path | None = None
    webhook_secret: str | None = field(default=None, repr=False)
    api_url: str = DEFAULT_API_URL

    @classmethod
    def from_env(cls) -> GitHubSettings:
        key = os.environ.get("KYBERLIFT_GITHUB_PRIVATE_KEY_FILE")
        return cls(
            issuer=os.environ.get("KYBERLIFT_GITHUB_APP_ID") or None,
            private_key_file=Path(key).expanduser() if key else None,
            webhook_secret=os.environ.get("KYBERLIFT_GITHUB_WEBHOOK_SECRET") or None,
            api_url=(os.environ.get("KYBERLIFT_GITHUB_API_URL") or DEFAULT_API_URL).rstrip("/"),
        )

    @property
    def app_configured(self) -> bool:
        return bool(self.issuer and self.private_key_file)

    def _key_problem(self) -> str | None:
        """Why the key file cannot be used, or None. Never includes the key itself."""
        if self.private_key_file is None:
            return None
        try:
            self.read_private_key()
        except GitHubNotConfigured as exc:
            return str(exc)
        return None

    def read_private_key(self) -> bytes:
        if not self.app_configured or self.private_key_file is None:
            raise GitHubNotConfigured(
                "GitHub App is not configured: set KYBERLIFT_GITHUB_APP_ID and KYBERLIFT_GITHUB_PRIVATE_KEY_FILE."
            )
        path = self.private_key_file
        try:
            mode = path.stat().st_mode
            data = path.read_bytes()
        except OSError as exc:
            raise GitHubNotConfigured(f"The GitHub App private key file cannot be read: {exc.strerror}") from exc
        if os.name == "posix" and mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise GitHubNotConfigured(
                f"The private key file {path} is readable by other users. Restrict it with: chmod 600 {path}"
            )
        if b"PRIVATE KEY" not in data:
            raise GitHubNotConfigured("The GitHub App private key file is not a PEM private key.")
        return data

    def status(self) -> dict[str, object]:
        """Safe to show to clients: says what is set, never the values."""
        problem = self._key_problem()
        return {
            "configured": self.app_configured and problem is None,
            "app_id_set": bool(self.issuer),
            "private_key_file_set": self.private_key_file is not None,
            "private_key_problem": problem,
            "webhook_secret_set": bool(self.webhook_secret),
            "api_url": self.api_url,
            "required_permissions": REQUIRED_PERMISSIONS,
        }
