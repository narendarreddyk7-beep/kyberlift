"""Provider-neutral text completion. Providers get text in and return text out: no tools, no actions."""

from __future__ import annotations

from typing import Protocol

import httpx

from kyberlift.ai_assistant.config import AISettings, ProviderKind

ANTHROPIC_VERSION = "2023-06-01"
MAX_OUTPUT_TOKENS = 1200


class AIProviderError(RuntimeError):
    """The provider failed. Messages never contain the API key."""


class Provider(Protocol):
    name: str

    def complete(self, system: str, user: str) -> str: ...


class _Http:
    def __init__(self, settings: AISettings, transport: httpx.BaseTransport | None) -> None:
        self.settings = settings
        self._http = httpx.Client(base_url=settings.url, transport=transport, timeout=settings.timeout_seconds)

    def _post(self, path: str, body: dict[str, object], headers: dict[str, str]) -> dict[str, object]:
        try:
            res = self._http.post(path, json=body, headers=headers)
        except httpx.HTTPError as exc:
            raise AIProviderError(
                f"The AI provider at {self.settings.url} could not be reached ({type(exc).__name__})."
            ) from exc
        if res.status_code != 200:
            detail = res.text[:300]
            if self.settings.api_key:
                detail = detail.replace(self.settings.api_key, "[redacted]")
            raise AIProviderError(f"The AI provider answered {res.status_code}: {detail}")
        try:
            data = res.json()
        except ValueError as exc:
            raise AIProviderError("The AI provider returned a response that is not JSON.") from exc
        if not isinstance(data, dict):
            raise AIProviderError("The AI provider returned an unexpected response.")
        return data


class OpenAICompatible(_Http):
    """POST {base}/chat/completions; reads choices[0].message.content."""

    name = "openai-compatible"

    def complete(self, system: str, user: str) -> str:
        headers = {"Authorization": f"Bearer {self.settings.api_key}"} if self.settings.api_key else {}
        data = self._post("/chat/completions", {
            "model": self.settings.model, "max_tokens": MAX_OUTPUT_TOKENS, "temperature": 0.2,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        }, headers)  # fmt: skip
        try:
            text = data["choices"][0]["message"]["content"]  # type: ignore[index]
        except (KeyError, IndexError, TypeError) as exc:
            raise AIProviderError("The AI provider response has no message content.") from exc
        if not isinstance(text, str) or not text.strip():
            raise AIProviderError("The AI provider returned an empty answer.")
        return text


class Anthropic(_Http):
    """POST {base}/v1/messages with x-api-key and anthropic-version; reads text content blocks."""

    name = "anthropic"

    def complete(self, system: str, user: str) -> str:
        headers = {"x-api-key": self.settings.api_key or "", "anthropic-version": ANTHROPIC_VERSION}
        data = self._post("/v1/messages", {
            "model": self.settings.model, "max_tokens": MAX_OUTPUT_TOKENS, "temperature": 0.2, "system": system,
            "messages": [{"role": "user", "content": user}],
        }, headers)  # fmt: skip
        blocks = data.get("content")
        text = (
            "".join(b.get("text", "") for b in blocks if isinstance(b, dict) and b.get("type") == "text")
            if isinstance(blocks, list)
            else ""
        )
        if not text.strip():
            raise AIProviderError("The AI provider returned no text.")
        return text


def make_provider(settings: AISettings, transport: httpx.BaseTransport | None = None) -> Provider | None:
    if settings.provider is ProviderKind.NONE:
        return None
    if settings.provider is ProviderKind.ANTHROPIC:
        return Anthropic(settings, transport)
    return OpenAICompatible(settings, transport)
