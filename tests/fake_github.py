"""TEST DOUBLE: an in-memory GitHub REST API for the endpoints Kyberlift uses.

It records every request so tests can assert what was (and was not) called,
and checks that app endpoints get a valid RS256 JWT and repository endpoints
get the installation token.
"""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass, field

import httpx
import jwt

INSTALLATION_TOKEN = "ghs_fake_installation_token_for_tests"


@dataclass
class FakeGitHub:
    public_key: bytes
    issuer: str
    repos: dict[str, dict[str, bytes]] = field(default_factory=dict)  # full_name -> {path: content} on main
    installed: set[str] = field(default_factory=set)
    branches: dict[str, dict[str, str]] = field(default_factory=dict)  # full_name -> {branch: commit sha}
    calls: list[tuple[str, str, dict]] = field(default_factory=list)
    pulls: list[dict] = field(default_factory=list)
    token_requests: list[dict] = field(default_factory=list)
    objects: dict[str, object] = field(default_factory=dict)  # sha -> blob bytes | tree dict | commit dict
    app_permissions: dict[str, str] = field(
        default_factory=lambda: {"contents": "write", "pull_requests": "write", "metadata": "read"}
    )
    installation_accounts: list[str] = field(default_factory=list)  # accounts the app is installed on

    def add_repo(self, full_name: str, files: dict[str, bytes], installed: bool = True) -> None:
        self.repos[full_name] = dict(files)
        if installed:
            self.installed.add(full_name)
        tree = self._put({"files": {p: self._put(c) for p, c in files.items()}})
        self.branches[full_name] = {"main": self._put({"tree": tree, "parents": []})}

    def _put(self, obj: object) -> str:
        raw = obj if isinstance(obj, bytes) else json.dumps(obj, sort_keys=True).encode()
        sha = hashlib.sha1(raw).hexdigest()  # noqa: S324 - content address in a test double
        self.objects[sha] = obj
        return sha

    def files_at(self, full_name: str, branch: str) -> dict[str, bytes]:
        commit = self.objects[self.branches[full_name][branch]]
        tree = self.objects[commit["tree"]]  # type: ignore[index]
        return {p: self.objects[s] for p, s in tree["files"].items()}  # type: ignore[index,misc]

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handle)

    def _json(self, status: int, body: object) -> httpx.Response:
        return httpx.Response(status, json=body)

    def handle(self, req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content) if req.content else {}
        path = req.url.path
        self.calls.append((req.method, path, body))
        auth = req.headers.get("Authorization", "")
        assert req.headers.get("X-GitHub-Api-Version") == "2022-11-28"
        if path.startswith("/app"):
            claims = jwt.decode(auth.removeprefix("Bearer "), self.public_key, algorithms=["RS256"])
            assert claims["iss"] == self.issuer and claims["exp"] - claims["iat"] <= 600
            if path == "/app":
                return self._json(200, {"slug": "kyberlift-test", "permissions": self.app_permissions})
            if path == "/app/installations":
                owners = self.installation_accounts or sorted({n.split("/")[0] for n in self.installed})
                return self._json(200, [{"id": 7, "account": {"login": o}} for o in owners])
            if path.endswith("/access_tokens"):
                self.token_requests.append(body)
                repos = [{"name": n.split("/")[1]} for n in sorted(self.installed) if not body.get("repositories")
                         or n.split("/")[1] in body["repositories"]]  # fmt: skip
                return self._json(
                    201, {"token": INSTALLATION_TOKEN, "expires_at": "2099-01-01T00:00:00Z", "repositories": repos}
                )
        if path == "/installation/repositories":
            assert auth == f"Bearer {INSTALLATION_TOKEN}"
            return self._json(200, {"repositories": [{"full_name": n} for n in sorted(self.installed)]})
        parts = path.split("/")
        full = f"{parts[2]}/{parts[3]}"
        rest = "/".join(parts[4:])
        if rest == "installation":
            return self._json(200, {"id": 7}) if full in self.installed else self._json(404, {"message": "Not Found"})
        assert auth == f"Bearer {INSTALLATION_TOKEN}", f"repository endpoint {path} without the installation token"
        if full not in self.repos:
            return self._json(404, {"message": "Not Found"})
        if req.method == "GET" and rest == "":
            return self._json(200, {"full_name": full, "default_branch": "main", "archived": False})
        if req.method == "GET" and rest.startswith("git/ref/heads/"):
            b = rest.removeprefix("git/ref/heads/")
            return (
                self._json(200, {"object": {"sha": self.branches[full][b]}})
                if b in self.branches[full]
                else self._json(404, {"message": "Not Found"})
            )
        if req.method == "GET" and rest.startswith("git/commits/"):
            return self._json(
                200, {"sha": rest.split("/")[-1], "tree": {"sha": self.objects[rest.split("/")[-1]]["tree"]}}
            )  # type: ignore[index]
        if req.method == "GET" and rest.startswith("contents/"):
            ref = req.url.params.get("ref")
            commit = self.objects[ref]
            files = self.objects[commit["tree"]]["files"]  # type: ignore[index]
            p = rest.removeprefix("contents/")
            if p not in files:
                return self._json(404, {"message": "Not Found"})
            return self._json(
                200,
                {"type": "file", "encoding": "base64", "content": base64.b64encode(self.objects[files[p]]).decode()},
            )  # type: ignore[arg-type]
        if req.method == "POST" and rest == "git/blobs":
            return self._json(201, {"sha": self._put(base64.b64decode(body["content"]))})
        if req.method == "POST" and rest == "git/trees":
            base = dict(self.objects[body["base_tree"]]["files"])  # type: ignore[index]
            base.update({e["path"]: e["sha"] for e in body["tree"]})
            return self._json(201, {"sha": self._put({"files": base})})
        if req.method == "POST" and rest == "git/commits":
            return self._json(
                201, {"sha": self._put({"tree": body["tree"], "parents": body["parents"], "message": body["message"]})}
            )
        if req.method == "POST" and rest == "git/refs":
            b = body["ref"].removeprefix("refs/heads/")
            if b in self.branches[full]:
                return self._json(422, {"message": "Reference already exists"})
            self.branches[full][b] = body["sha"]
            return self._json(201, {"ref": body["ref"]})
        if req.method == "POST" and rest == "pulls":
            n = len(self.pulls) + 1
            self.pulls.append({**body, "number": n, "repo": full})
            return self._json(201, {"number": n, "html_url": f"https://github.test/{full}/pull/{n}"})
        return self._json(404, {"message": f"fake GitHub has no route for {req.method} {path}"})
