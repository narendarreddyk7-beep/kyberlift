"""Webhook signature verification (X-Hub-Signature-256: "sha256=" + HMAC-SHA256 hex of the raw body)."""

from __future__ import annotations

import hashlib
import hmac


def verify_signature(secret: str, body: bytes, header: str | None) -> bool:
    if not secret or not header or not header.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, header)
