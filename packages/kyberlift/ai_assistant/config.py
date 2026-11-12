"""AI provider settings. The default is no AI: nothing is ever sent anywhere unless configured."""

from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass, field
from enum import StrEnum
from urllib.parse import urlparse


class ProviderKind(StrEnum):
    NONE = "none"
    OPENAI_COMPATIBLE = "openai-compatible"  # OpenAI, Ollama, LM Studio, llama.cpp server, vLLM, ...
    ANTHROPIC = "anthropic"


DEFAULT_URLS = {
    ProviderKind.OPENAI_COMPATIBLE: "http://127.0.0.1:11434/v1",
    ProviderKind.ANTHROPIC: "https://api.anthropic.com",
}


class AIConfigError(ValueError):
    pass


def is_local_url(url: str) -> bool:
    """True when the URL points at this machine (loopback). Anything else counts as external."""
    host = (urlparse(url).hostname or "").strip("[]").lower()
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


@dataclass(frozen=True)
class AISettings:
    provider: ProviderKind = ProviderKind.NONE
    model: str | None = None
    base_url: str | None = None
    api_key: str | None = field(default=None, repr=False)
    # Sending source code to a provider that is not on this machine needs this explicit opt-in,
    # in addition to the per-request choice.
    allow_code_to_external: bool = False
    timeout_seconds: float = 60.0

    @classmethod
    def from_env(cls) -> AISettings:
        raw = (os.environ.get("KYBERLIFT_AI_PROVIDER") or "none").strip().lower()
        try:
            kind = ProviderKind(raw)
        except ValueError as exc:
            choices = ", ".join(k.value for k in ProviderKind)
            raise AIConfigError(f"KYBERLIFT_AI_PROVIDER={raw!r} is not one of: {choices}") from exc
        return cls(
            provider=kind,
            model=os.environ.get("KYBERLIFT_AI_MODEL") or None,
            base_url=(os.environ.get("KYBERLIFT_AI_BASE_URL") or "").rstrip("/") or None,
            api_key=os.environ.get("KYBERLIFT_AI_API_KEY") or None,
            allow_code_to_external=os.environ.get("KYBERLIFT_AI_ALLOW_CODE_TO_EXTERNAL", "").lower()
            in {"1", "true", "yes"},
        )

    @property
    def url(self) -> str:
        return self.base_url or DEFAULT_URLS.get(self.provider, "")

    @property
    def enabled(self) -> bool:
        return self.provider is not ProviderKind.NONE

    @property
    def external(self) -> bool:
        return self.enabled and not is_local_url(self.url)

    def problems(self) -> list[str]:
        if not self.enabled:
            return []
        out = []
        if not self.model:
            out.append("KYBERLIFT_AI_MODEL is not set. Kyberlift never picks a model for you.")
        if self.provider is ProviderKind.ANTHROPIC and not self.api_key:
            out.append("KYBERLIFT_AI_API_KEY is required for the anthropic provider.")
        scheme = urlparse(self.url).scheme
        if scheme not in {"http", "https"}:
            out.append(f"AI base URL {self.url!r} is not an http(s) URL.")
        elif scheme == "http" and self.external:
            out.append("Refusing to send data to an external AI provider over plain http; use https.")
        return out

    def status(self) -> dict[str, object]:
        """Safe to show: never includes the key."""
        return {
            "provider": self.provider.value,
            "configured": self.enabled and not self.problems(),
            "model": self.model,
            "external": self.external,
            "base_url": self.url if self.enabled else None,
            "api_key_set": bool(self.api_key),
            "allow_code_to_external": self.allow_code_to_external,
            "problems": self.problems(),
        }
