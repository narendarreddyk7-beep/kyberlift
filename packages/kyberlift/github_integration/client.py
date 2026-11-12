"""Minimal GitHub REST client for a GitHub App (JWT and installation tokens).

Only the endpoints Kyberlift needs are wrapped. There is deliberately no method
that merges a pull request, force-updates a ref, deletes a branch or changes
repository or branch-protection settings.
"""

from __future__ import annotations

import re
import time
from typing import Any
from urllib.parse import quote

import httpx
import jwt

from kyberlift import __version__
from kyberlift.github_integration.config import REQUIRED_PERMISSIONS, GitHubSettings

API_VERSION = "2022-11-28"
_REPO = re.compile(r"^(?P<owner>[A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/(?P<name>[A-Za-z0-9._-]{1,100})$")


class GitHubError(RuntimeError):
    """GitHub refused or failed a request. The message never contains credentials."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


def split_repository(full_name: str) -> tuple[str, str]:
    m = _REPO.match(full_name.strip())
    if not m or m["name"] in {".", ".."}:
        raise ValueError(f"{full_name!r} is not a GitHub repository name of the form owner/name")
    return m["owner"], m["name"]


def app_jwt(issuer: str, private_key_pem: bytes, now: float | None = None) -> str:
    """JWT that authenticates as the app (RS256; iat 60 s in the past for clock drift; 9 minute lifetime)."""
    t = int(now if now is not None else time.time())
    return jwt.encode({"iat": t - 60, "exp": t + 540, "iss": str(issuer)}, private_key_pem, algorithm="RS256")


def _covers(granted: object, needed: str) -> bool:
    return granted == "write" or (needed == "read" and granted == "read")


class GitHubClient:
    def __init__(self, settings: GitHubSettings, transport: httpx.BaseTransport | None = None) -> None:
        self.settings = settings
        self._http = httpx.Client(
            base_url=settings.api_url,
            transport=transport,
            timeout=30.0,
            headers={
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": API_VERSION,
                "User-Agent": f"kyberlift/{__version__}",
            },
        )

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> GitHubClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def request(self, method: str, path: str, token: str, *, json: Any = None, params: dict[str, Any] | None = None,
                ok: tuple[int, ...] = (200, 201)) -> Any:  # fmt: skip
        try:
            res = self._http.request(
                method, path, json=json, params=params, headers={"Authorization": f"Bearer {token}"}
            )
        except httpx.HTTPError as exc:
            raise GitHubError(0, f"GitHub could not be reached ({type(exc).__name__}).") from exc
        if res.status_code not in ok:
            try:
                detail = str(res.json().get("message", ""))
            except ValueError:
                detail = ""
            detail = detail.replace(token, "[redacted]") if token else detail
            raise GitHubError(
                res.status_code, f"GitHub answered {res.status_code} for {method} {path}: {detail or 'no details'}"
            )
        return res.json() if res.content else None

    # ---- app-level ----------------------------------------------------------

    def _app_token(self) -> str:
        key = self.settings.read_private_key()  # raises GitHubNotConfigured with a clear message
        assert self.settings.issuer is not None
        return app_jwt(self.settings.issuer, key)

    def installation_token(self, owner: str, name: str) -> str:
        """Token for one installation, scoped to this single repository and the minimum permissions."""
        app = self._app_token()
        try:
            inst = self.request("GET", f"/repos/{quote(owner)}/{quote(name)}/installation", app)
        except GitHubError as exc:
            if exc.status == 404:
                raise GitHubError(404, self._why_not_installed(owner, name, app)) from exc
            raise
        body = {"repositories": [name], "permissions": REQUIRED_PERMISSIONS}
        data = self.request("POST", f"/app/installations/{int(inst['id'])}/access_tokens", app, json=body)
        repos = {r.get("name") for r in data.get("repositories", [])} if "repositories" in data else {name}
        if name not in repos:
            raise GitHubError(403, f"The installation token does not include {owner}/{name}.")
        return str(data["token"])

    def _why_not_installed(self, owner: str, name: str, app: str) -> str:
        """GitHub answers 404 for three different setup problems; say which one it is."""
        generic = (f"The Kyberlift GitHub App is not installed on {owner}/{name}, or that repository was not "
                   "selected in the installation.")  # fmt: skip
        try:
            info = self.request("GET", "/app", app) or {}
            granted = info.get("permissions") or {}
            missing = [k for k, need in REQUIRED_PERMISSIONS.items() if not _covers(granted.get(k), need)]
            if missing:
                return (
                    f"The GitHub App has no {' or '.join(m.replace('_', ' ') for m in missing)} permission, so it "
                    "cannot be given any repository. In the app's settings (Permissions & events) set Contents and "
                    "Pull requests to 'Read and write' and save; then accept the new permissions on the "
                    f"installation and select {owner}/{name} under Repository access."
                )
            installs = self.request("GET", "/app/installations", app) or []
            accounts = {str((i.get("account") or {}).get("login", "")).lower() for i in installs}
            if owner.lower() not in accounts:
                return (f"The GitHub App is not installed on the {owner} account. Install it (app settings, "
                        f"Install App) and select {owner}/{name}.")  # fmt: skip
            return (f"The GitHub App is installed on {owner}, but {owner}/{name} is not selected. Add it under "
                    "Repository access in the installation's settings.")  # fmt: skip
        except GitHubError:
            return generic

    def accessible_repositories(self) -> list[str]:
        """Repositories the app's installations were explicitly granted (first 100 per installation)."""
        app = self._app_token()
        names: list[str] = []
        for inst in self.request("GET", "/app/installations", app, params={"per_page": 100}):
            token = self.request("POST", f"/app/installations/{int(inst['id'])}/access_tokens", app,
                                 json={"permissions": {"metadata": "read"}})["token"]  # fmt: skip
            data = self.request("GET", "/installation/repositories", token, params={"per_page": 100})
            names += [str(r["full_name"]) for r in data.get("repositories", [])]
        return sorted(set(names))
