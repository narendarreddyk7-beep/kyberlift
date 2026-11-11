"""Validate a CBOM against the official CycloneDX 1.7 JSON Schema (bundled, offline)."""

from __future__ import annotations

import json
from functools import cache
from importlib import resources
from typing import Any

from jsonschema import Draft7Validator, FormatChecker
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT7

_FILES = ["bom-1.7.schema.json", "spdx.schema.json", "jsf-0.82.schema.json", "cryptography-defs.schema.json"]


class CbomValidationError(ValueError):
    def __init__(self, errors: list[str]) -> None:
        super().__init__("CBOM does not conform to CycloneDX 1.7:\n" + "\n".join(errors))
        self.errors = errors


@cache
def _validator() -> Draft7Validator:
    registry: Registry[Any] = Registry()
    main: dict[str, Any] = {}
    for name in _FILES:
        doc = json.loads(resources.files("kyberlift.cbom").joinpath("schemas", name).read_text(encoding="utf-8"))
        registry = registry.with_resource(doc["$id"], Resource.from_contents(doc, default_specification=DRAFT7))
        if name == _FILES[0]:
            main = doc
    return Draft7Validator(main, registry=registry, format_checker=FormatChecker())


def validation_errors(bom: dict[str, Any]) -> list[str]:
    errors = [
        f"{'/'.join(str(p) for p in e.absolute_path) or '<root>'}: {e.message}"
        for e in sorted(_validator().iter_errors(bom), key=lambda e: list(map(str, e.absolute_path)))
    ]
    # The schema's uniqueness rule for bom-ref is prose only; enforce it here.
    refs = [c.get("bom-ref") for c in bom.get("components", []) if isinstance(c, dict)]
    dupes = sorted({r for r in refs if r is not None and refs.count(r) > 1})
    errors += [f"components: duplicate bom-ref {r!r}" for r in dupes]
    known = set(refs) | {bom.get("metadata", {}).get("component", {}).get("bom-ref")}
    for dep in bom.get("dependencies", []):
        for r in [dep.get("ref"), *dep.get("dependsOn", [])]:
            if r not in known:
                errors.append(f"dependencies: reference to unknown bom-ref {r!r}")
    return errors


def validate_cbom(bom: dict[str, Any]) -> None:
    errors = validation_errors(bom)
    if errors:
        raise CbomValidationError(errors)
