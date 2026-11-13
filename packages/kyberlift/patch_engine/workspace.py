"""Isolated workspace: a filtered copy of a source tree in a private temporary directory.

The copy leaves out version-control metadata, symlinks (never followed, so a
repository cannot pull in files from outside its root) and files whose names
look like credentials. Writes go through :meth:`Workspace.write`, which only
accepts the repository-relative paths the caller lists as allowed.
"""

from __future__ import annotations

import fnmatch
import hashlib
import os
import shutil
import stat
import tempfile
from collections.abc import Collection
from pathlib import Path, PurePosixPath

from pydantic import BaseModel

SKIP_DIRS = frozenset({".git", ".hg", ".svn", "node_modules"})
SECRET_PATTERNS = (
    ".env", ".env.*", "*.pem", "*.key", "*.p12", "*.pfx", "*.jks", "*.keystore", "*.kdbx", "id_rsa*", "id_dsa*",
    "id_ecdsa*", "id_ed25519*", ".netrc", ".npmrc", ".pypirc", ".git-credentials", ".htpasswd", "*.tfvars",
    "*.tfstate", "credentials", "credentials.*", "secrets.*", "service-account*.json",
)  # fmt: skip
SECRET_EXCEPTIONS = (".env.example", ".env.sample", ".env.template", ".env.dist")
DEFAULT_MAX_BYTES = 256 * 1024 * 1024
DEFAULT_MAX_FILES = 50_000
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


class WorkspaceError(RuntimeError):
    """The workspace could not be created or a write was refused."""


class OmittedPath(BaseModel):
    path: str
    reason: str


def is_secret_like(rel: str) -> bool:
    """True when the file name matches a credential pattern (case-insensitive)."""
    name = PurePosixPath(rel).name.lower()
    if name in SECRET_EXCEPTIONS:
        return False
    return any(fnmatch.fnmatchcase(name, pattern) for pattern in SECRET_PATTERNS)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def tree_digest(root: Path) -> dict[str, str]:
    """Content hash of every entry under ``root`` (version-control directories excluded).

    Regular files map to their sha256; symlinks map to a hash of their target
    string and are never followed. Used to prove that a tree did not change.
    """
    out: dict[str, str] = {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        base = Path(dirpath)
        kept = []
        for d in sorted(dirnames):
            if d in SKIP_DIRS:
                continue
            if (base / d).is_symlink():
                out[(base / d).relative_to(root).as_posix()] = "symlink:" + sha256_bytes(os.readlink(base / d).encode())
                continue
            kept.append(d)
        dirnames[:] = kept
        for name in sorted(filenames):
            p = base / name
            rel = p.relative_to(root).as_posix()
            try:
                st = p.lstat()
            except OSError:
                out[rel] = "unreadable"
                continue
            if stat.S_ISLNK(st.st_mode):
                out[rel] = "symlink:" + sha256_bytes(os.readlink(p).encode())
            elif stat.S_ISREG(st.st_mode):
                try:
                    out[rel] = _sha256_file(p)
                except OSError:
                    out[rel] = "unreadable"
            else:
                out[rel] = "special"
    return out


def tree_sha256(digest: dict[str, str]) -> str:
    h = hashlib.sha256()
    for rel in sorted(digest):
        h.update(rel.encode() + b"\0" + digest[rel].encode() + b"\n")
    return h.hexdigest()


class Workspace:
    """A private copy of a source tree. Use as a context manager; it is deleted on exit."""

    def __init__(self, tmp: Path, omitted: list[OmittedPath], files: int, size: int) -> None:
        self._tmp = tmp
        self.path = tmp / "src"
        self.omitted = omitted
        self.files = files
        self.size = size

    @classmethod
    def create(
        cls,
        source: Path,
        *,
        max_bytes: int = DEFAULT_MAX_BYTES,
        max_files: int = DEFAULT_MAX_FILES,
        parent: Path | None = None,
    ) -> Workspace:
        source = source.resolve()
        if not source.is_dir():
            raise WorkspaceError(f"Not a directory: {source}")
        if parent is not None:
            parent.mkdir(parents=True, exist_ok=True)
        tmp = Path(tempfile.mkdtemp(prefix="kyberlift-ws-", dir=parent))  # created with mode 0700
        dest = tmp / "src"
        dest.mkdir()
        omitted: list[OmittedPath] = []
        files = size = 0
        try:
            for dirpath, dirnames, filenames in os.walk(source, followlinks=False):
                base = Path(dirpath)
                rel_dir = base.relative_to(source)
                kept = []
                for d in sorted(dirnames):
                    rel = (rel_dir / d).as_posix()
                    if d in SKIP_DIRS:
                        omitted.append(OmittedPath(path=rel, reason="version-control or dependency directory"))
                    elif (base / d).is_symlink():
                        omitted.append(OmittedPath(path=rel, reason="symlink (not followed)"))
                    else:
                        kept.append(d)
                        (dest / rel_dir / d).mkdir(mode=0o700)
                dirnames[:] = kept
                for name in sorted(filenames):
                    src = base / name
                    rel = (rel_dir / name).as_posix()
                    st = src.lstat()
                    if stat.S_ISLNK(st.st_mode):
                        omitted.append(OmittedPath(path=rel, reason="symlink (not followed)"))
                    elif not stat.S_ISREG(st.st_mode):
                        omitted.append(OmittedPath(path=rel, reason="not a regular file"))
                    elif is_secret_like(rel):
                        omitted.append(OmittedPath(path=rel, reason="file name looks like a credential or key file"))
                    else:
                        files += 1
                        size += st.st_size
                        if files > max_files or size > max_bytes:
                            raise WorkspaceError(
                                f"Source tree is too large for an isolated copy (limit {max_files} files / "
                                f"{max_bytes} bytes). Point Kyberlift at a smaller directory."
                            )
                        cls._copy_file(src, dest / rel, st.st_mode)
        except BaseException:
            shutil.rmtree(tmp, ignore_errors=True)
            raise
        return cls(tmp, omitted, files, size)

    @staticmethod
    def _copy_file(src: Path, dst: Path, mode: int) -> None:
        # O_NOFOLLOW: refuse a file that was swapped for a symlink after it was listed.
        try:
            fd = os.open(src, os.O_RDONLY | _NOFOLLOW)
        except OSError as exc:
            raise WorkspaceError(f"Could not read {src}: {exc.strerror}") from exc
        with os.fdopen(fd, "rb") as fin, open(dst, "wb") as fout:
            shutil.copyfileobj(fin, fout, 1 << 20)
        os.chmod(dst, 0o700 if mode & stat.S_IXUSR else 0o600)

    def __enter__(self) -> Workspace:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def close(self) -> None:
        shutil.rmtree(self._tmp, ignore_errors=True)

    @property
    def scratch(self) -> Path:
        """Private directory next to the copy, for temporary files."""
        return self._tmp

    def digest(self) -> dict[str, str]:
        return tree_digest(self.path)

    def _resolve(self, rel: str) -> Path:
        pure = PurePosixPath(rel)
        if pure.is_absolute() or not pure.parts or ".." in pure.parts or "\\" in rel or "\0" in rel:
            raise WorkspaceError(f"Refusing {rel!r}: not a repository-relative path")
        target = self.path.joinpath(*pure.parts)
        if not target.resolve().is_relative_to(self.path.resolve()):
            raise WorkspaceError(f"Refusing {rel!r}: resolves outside the workspace")
        return target

    def read(self, rel: str) -> bytes:
        target = self._resolve(rel)
        if target.is_symlink() or not target.is_file():
            raise WorkspaceError(f"Refusing {rel!r}: not a regular file in the workspace")
        return target.read_bytes()

    def write(self, rel: str, data: bytes, *, allowed: Collection[str], create: bool = False) -> None:
        """Replace (or with ``create``, add) one file. ``allowed`` is the exact set of paths that may change."""
        if rel not in allowed:
            raise WorkspaceError(f"Refusing to modify {rel!r}: not in the approved set of files")
        if is_secret_like(rel):
            raise WorkspaceError(f"Refusing to modify {rel!r}: file name looks like a credential or key file")
        target = self._resolve(rel)
        if target.is_symlink():
            raise WorkspaceError(f"Refusing to modify {rel!r}: symlink")
        if create:
            if target.exists():
                raise WorkspaceError(f"Refusing to create {rel!r}: it already exists")
            if not target.parent.is_dir():
                raise WorkspaceError(f"Refusing to create {rel!r}: its directory does not exist")
        elif not target.is_file():
            raise WorkspaceError(f"Refusing to modify {rel!r}: not an existing regular file")
        target.write_bytes(data)
