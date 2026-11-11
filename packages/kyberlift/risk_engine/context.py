"""User-supplied deployment context. Everything defaults to UNKNOWN."""

from __future__ import annotations

import json
from enum import StrEnum
from pathlib import Path

from pydantic import BaseModel, ConfigDict, ValidationError


class DataSensitivity(StrEnum):
    PUBLIC = "public"  # nothing confidential is protected
    INTERNAL = "internal"  # limited harm if disclosed later
    CONFIDENTIAL = "confidential"  # must stay secret for years
    LONG_LIVED_SECRET = "long_lived_secret"  # noqa: S105 - enum label; secret for a decade or more
    UNKNOWN = "unknown"


class Exposure(StrEnum):
    INTERNET = "internet"  # traffic crosses networks an adversary can record
    INTERNAL = "internal"  # private network
    LOCAL = "local"  # same host / development only
    UNKNOWN = "unknown"


class RiskContext(BaseModel):
    """Facts only the repository owner can provide."""

    model_config = ConfigDict(extra="forbid")

    data_sensitivity: DataSensitivity = DataSensitivity.UNKNOWN
    exposure: Exposure = Exposure.UNKNOWN
    # True when signatures made by this code are trusted for many years
    # (code/firmware signing, root or intermediate CAs, archived documents).
    long_lived_signatures: bool | None = None

    @property
    def provided(self) -> bool:
        return (
            self.data_sensitivity is not DataSensitivity.UNKNOWN
            or self.exposure is not Exposure.UNKNOWN
            or self.long_lived_signatures is not None
        )


class ContextError(ValueError):
    pass


def load_context(path: Path) -> RiskContext:
    try:
        return RiskContext.model_validate(json.loads(path.read_text(encoding="utf-8")))
    except OSError as exc:
        raise ContextError(f"Could not read context file {path}: {exc.strerror}") from exc
    except json.JSONDecodeError as exc:
        raise ContextError(f"Context file {path} is not valid JSON: {exc.msg}") from exc
    except ValidationError as exc:
        problems = "; ".join(f"{'.'.join(map(str, e['loc'])) or 'root'}: {e['msg']}" for e in exc.errors())
        raise ContextError(f"Context file {path} is invalid: {problems}") from exc
