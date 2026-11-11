"""Recipe definition model and loader."""

from __future__ import annotations

import json
from enum import StrEnum
from functools import cache
from importlib import resources

from pydantic import BaseModel, ConfigDict


class PreconditionSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    description: str


class Transformation(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: str
    summary: str


class Recipe(BaseModel):
    model_config = ConfigDict(extra="forbid")

    recipe_id: str
    version: str
    name: str
    description: str
    supported_languages: list[str]
    supported_library_versions: dict[str, str]
    applies_to_rules: list[str]
    preconditions: list[PreconditionSpec]
    transformation: Transformation
    expected_security_property: str
    compatibility_requirements: list[str]
    verification_steps: list[str]
    rollback_instructions: str
    limitations: list[str]
    references: list[str]


class CheckStatus(StrEnum):
    SATISFIED = "SATISFIED"
    NOT_SATISFIED = "NOT_SATISFIED"
    UNKNOWN = "UNKNOWN"


class PreconditionResult(BaseModel):
    id: str
    description: str
    status: CheckStatus
    detail: str


@cache
def load_recipes() -> dict[str, Recipe]:
    recipes: dict[str, Recipe] = {}
    folder = resources.files("kyberlift.recipe_engine").joinpath("definitions")
    for entry in sorted(folder.iterdir(), key=lambda e: e.name):
        if entry.name.endswith(".json"):
            r = Recipe.model_validate(json.loads(entry.read_text(encoding="utf-8")))
            if r.recipe_id in recipes or entry.name != f"{r.recipe_id}.json":
                raise ValueError(f"Recipe file {entry.name} does not match its recipe_id or is duplicated")
            recipes[r.recipe_id] = r
    return recipes
