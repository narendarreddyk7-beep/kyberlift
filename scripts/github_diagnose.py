#!/usr/bin/env python3
"""Show where the configured GitHub App is installed. Read-only; prints no secrets.

Uses KYBERLIFT_GITHUB_APP_ID and KYBERLIFT_GITHUB_PRIVATE_KEY_FILE, like `kyberlift github pr`.
Usage: .venv/bin/python scripts/github_diagnose.py
"""

from __future__ import annotations

import sys

from kyberlift.github_integration.client import GitHubClient, GitHubError
from kyberlift.github_integration.config import GitHubNotConfigured, GitHubSettings


def main() -> int:
    settings = GitHubSettings.from_env()
    try:
        with GitHubClient(settings) as gh:
            app_token = gh._app_token()
            app = gh.request("GET", "/app", app_token)
            print(f"app: {app.get('slug')} (owner {app.get('owner', {}).get('login')})")
            installations = gh.request("GET", "/app/installations", app_token)
            if not installations:
                print("installations: none. The app is not installed anywhere yet.")
                return 1
            for inst in installations:
                account = inst.get("account", {}).get("login")
                print(f"installation {inst['id']} on {account}: repository access = {inst.get('repository_selection')}")
                tok = gh.request("POST", f"/app/installations/{inst['id']}/access_tokens", app_token)["token"]
                repos = gh.request("GET", "/installation/repositories", tok, params={"per_page": 100})
                names = [r["full_name"] for r in repos.get("repositories", [])]
                print("  repositories: " + (", ".join(names) if names else "none selected"))
    except (GitHubError, GitHubNotConfigured) as exc:
        print(f"error: {exc}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
