"""Optional AI explanations. Off by default; the deterministic analysis never depends on it."""

from kyberlift.ai_assistant.assistant import AIExplanation, Assistant, check_answer, clean, deterministic_explanation
from kyberlift.ai_assistant.config import AIConfigError, AISettings, ProviderKind, is_local_url
from kyberlift.ai_assistant.providers import AIProviderError, make_provider

__all__ = [
    "AIConfigError", "AIExplanation", "AIProviderError", "AISettings", "Assistant", "ProviderKind", "check_answer",
    "clean", "deterministic_explanation", "is_local_url", "make_provider",
]  # fmt: skip
