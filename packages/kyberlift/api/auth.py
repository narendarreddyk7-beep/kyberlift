"""Authentication and authorisation.

Modes, decided on every request:

* token    - KYBERLIFT_API_TOKEN is set and the request sends it as a bearer token (automation; admin).
* accounts - a valid session cookie from /auth/login.
* local    - no account exists and no API token is configured: a single local user with full rights.
             Only allowed while listening on loopback; creating the first account ends it.

Authorisation is enforced here and in the routes, never only in the browser. Roles are ordered
viewer < operator < admin. Admins can do everything. Other users act only on repositories they were
granted, with the lower of their own role and the grant's role.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import time
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import IntEnum

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from kyberlift.api.models import RepositoryAccess, User, UserSession

COOKIE = "kyberlift_session"
CSRF_HEADER = "X-Kyberlift-Request"
MIN_PASSWORD = 12
USERNAME = re.compile(r"^[a-z0-9][a-z0-9._-]{1,62}$")


class Role(IntEnum):
    VIEWER = 1
    OPERATOR = 2
    ADMIN = 3

    @classmethod
    def parse(cls, value: str) -> Role:
        try:
            return cls[value.upper()]
        except KeyError as exc:
            raise ValueError(f"Unknown role {value!r}; use viewer, operator or admin.") from exc

    @property
    def label(self) -> str:
        return self.name.lower()


@dataclass(frozen=True)
class Principal:
    name: str
    mode: str  # local | token | accounts
    role: Role
    user_id: str | None = None
    grants: dict[str, Role] = field(default_factory=dict)  # repository id -> role (non-admins)

    @property
    def is_admin(self) -> bool:
        return self.role is Role.ADMIN

    def role_on(self, repository_id: str) -> Role | None:
        if self.is_admin:
            return Role.ADMIN
        grant = self.grants.get(repository_id)
        return None if grant is None else Role(min(grant, self.role))

    def can(self, repository_id: str, need: Role) -> bool:
        have = self.role_on(repository_id)
        return have is not None and have >= need

    def visible(self, repository_ids: list[str]) -> list[str]:
        return [r for r in repository_ids if self.role_on(r) is not None]


# ---- passwords -------------------------------------------------------------------

# OWASP Password Storage Cheat Sheet minimum for scrypt is N=2^17, r=8, p=1 (128 MiB), or an equal-cost
# variant. N=2^14, r=8, p=5 is the 16 MiB variant (also Django's choice); it fits hashlib's default
# 32 MiB memory limit. Parameters are stored in each hash, so they can be raised later.
_SCRYPT = {"n": 2**14, "r": 8, "p": 5}


def hash_password(password: str) -> str:
    if len(password) < MIN_PASSWORD:
        raise ValueError(f"Passwords must be at least {MIN_PASSWORD} characters.")
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, dklen=32, **_SCRYPT)
    return f"scrypt${_SCRYPT['n']}${_SCRYPT['r']}${_SCRYPT['p']}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt, digest = stored.split("$")
        if scheme != "scrypt":
            return False
        got = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), dklen=32, n=int(n), r=int(r), p=int(p))
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(got.hex(), digest)


_DUMMY_HASH = hash_password("x" * MIN_PASSWORD)  # keeps login time similar for unknown users


# ---- login throttling --------------------------------------------------------------


class LoginThrottle:
    """At most `limit` failures per key in `window` seconds (in memory, per process)."""

    def __init__(self, limit: int = 5, window: float = 300.0) -> None:
        self.limit, self.window = limit, window
        self._fails: dict[str, list[float]] = defaultdict(list)

    def blocked(self, key: str) -> bool:
        now = time.monotonic()
        recent = [t for t in self._fails[key] if now - t < self.window]
        self._fails[key] = recent
        return len(recent) >= self.limit

    def fail(self, key: str) -> None:
        self._fails[key].append(time.monotonic())

    def clear(self, key: str) -> None:
        self._fails.pop(key, None)


# ---- users, sessions -------------------------------------------------------------------


def accounts_exist(db: Session) -> bool:
    return (db.scalar(select(func.count()).select_from(User)) or 0) > 0


def create_user(db: Session, username: str, password: str, role: Role) -> User:
    """The first account must be an admin, so turning accounts on can never lock everyone out."""
    username = username.strip().lower()
    if role is not Role.ADMIN and not accounts_exist(db):
        raise ValueError("The first account must be an admin.")
    if not USERNAME.match(username):
        raise ValueError("Usernames use lowercase letters, digits, '.', '_' or '-' (2-63 characters).")
    if db.scalar(select(User).where(User.username == username)) is not None:
        raise ValueError(f"User {username!r} already exists.")
    user = User(username=username, password_hash=hash_password(password), role=role.label)
    db.add(user)
    db.flush()
    return user


def grant(db: Session, user: User, repository_id: str, role: Role | None) -> None:
    """Give (or with role=None remove) a user's access to one repository."""
    row = db.scalar(select(RepositoryAccess).where(RepositoryAccess.user_id == user.id,
                                                   RepositoryAccess.repository_id == repository_id))  # fmt: skip
    if role is None:
        if row is not None:
            db.delete(row)
        return
    if role is Role.ADMIN:
        raise ValueError("Repository grants are viewer or operator; make the user an admin instead.")
    if row is None:
        db.add(RepositoryAccess(user_id=user.id, repository_id=repository_id, role=role.label))
    else:
        row.role = role.label


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def start_session(db: Session, user: User, hours: int) -> str:
    token = secrets.token_urlsafe(32)
    now = datetime.now(UTC)
    db.add(UserSession(id=_token_hash(token), user_id=user.id, created_at=now, expires_at=now + timedelta(hours=hours)))
    return token


def end_session(db: Session, token: str) -> None:
    row = db.get(UserSession, _token_hash(token))
    if row is not None:
        db.delete(row)


def principal_for_session(db: Session, token: str) -> Principal | None:
    row = db.get(UserSession, _token_hash(token))
    if row is None:
        return None
    expires = row.expires_at if row.expires_at.tzinfo else row.expires_at.replace(tzinfo=UTC)
    if expires <= datetime.now(UTC):
        db.delete(row)
        db.commit()
        return None
    user = db.get(User, row.user_id)
    if user is None or user.disabled:
        return None
    grants = {
        g.repository_id: Role.parse(g.role)
        for g in db.scalars(select(RepositoryAccess).where(RepositoryAccess.user_id == user.id))
    }
    return Principal(name=user.username, mode="accounts", role=Role.parse(user.role), user_id=user.id, grants=grants)


def authenticate(db: Session, username: str, password: str) -> User | None:
    user = db.scalar(select(User).where(User.username == username.strip().lower()))
    if user is None:
        verify_password(password, _DUMMY_HASH)
        return None
    if not verify_password(password, user.password_hash) or user.disabled:
        return None
    return user


def _end_all_sessions(db: Session, user: User) -> None:
    for row in db.scalars(select(UserSession).where(UserSession.user_id == user.id)).all():
        db.delete(row)


def set_disabled(db: Session, user: User, disabled: bool) -> None:
    """Disabling also ends every session of the user immediately."""
    user.disabled = disabled
    if disabled:
        _end_all_sessions(db, user)


def set_password(db: Session, user: User, password: str) -> None:
    """A new password ends the user's existing sessions."""
    user.password_hash = hash_password(password)
    _end_all_sessions(db, user)


def find_user(db: Session, username: str) -> User | None:
    return db.scalar(select(User).where(User.username == username.strip().lower()))


def user_out(db: Session, user: User) -> dict[str, object]:
    grants = db.scalars(select(RepositoryAccess).where(RepositoryAccess.user_id == user.id)).all()
    return {"id": user.id, "username": user.username, "role": user.role, "disabled": user.disabled,
            "created_at": user.created_at, "grants": {g.repository_id: g.role for g in grants}}  # fmt: skip
