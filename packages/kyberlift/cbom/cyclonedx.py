"""Export an inventory as a CycloneDX 1.7 JSON CBOM.

Field names follow the official schema (bom-1.7.schema.json): components of
type ``cryptographic-asset`` with ``cryptoProperties``, ``evidence.occurrences``
for source locations and ``dependencies`` to link a protocol to its algorithms.
Kyberlift-specific facts go into ``properties`` under the ``kyberlift:`` prefix.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from pathlib import PurePath
from typing import Any

from kyberlift import __version__
from kyberlift.cbom.inventory import AssetKind, CryptoAsset, Inventory

SPEC_VERSION = "1.7"


def _props(pairs: list[tuple[str, str]]) -> list[dict[str, str]]:
    return [{"name": f"kyberlift:{k}", "value": v} for k, v in pairs]


def _component(a: CryptoAsset) -> dict[str, Any]:
    crypto: dict[str, Any] = {"assetType": a.kind.value}
    if a.kind is AssetKind.ALGORITHM:
        alg: dict[str, Any] = {}
        if a.primitive:
            alg["primitive"] = a.primitive
        if a.algorithm_family:
            alg["algorithmFamily"] = a.algorithm_family
        if a.parameter_set:
            alg["parameterSetIdentifier"] = a.parameter_set
        if a.elliptic_curve:
            alg["ellipticCurve"] = a.elliptic_curve
        if a.padding:
            alg["padding"] = a.padding
        if a.crypto_functions:
            alg["cryptoFunctions"] = sorted(a.crypto_functions)
        if a.nist_quantum_security_level is not None:
            alg["nistQuantumSecurityLevel"] = a.nist_quantum_security_level
        crypto["algorithmProperties"] = alg
    elif a.kind is AssetKind.PROTOCOL:
        crypto["protocolProperties"] = {"type": a.protocol_type or "unknown"}
    pairs = [("purpose", v) for v in sorted(a.purpose)]
    pairs += [("quantumRelevance", v) for v in sorted(a.quantum_relevance)]
    pairs += [("library", v) for v in sorted(a.libraries)]
    pairs += [(f"protocol:{k}", v) for k, v in sorted(a.protocol_context.items())]
    pairs += [("unresolved", v) for v in sorted(a.unresolved)]
    pairs += [("finding", o.finding_id) for o in a.occurrences]
    return {
        "type": "cryptographic-asset",
        "bom-ref": a.ref,
        "name": a.name,
        "cryptoProperties": crypto,
        "evidence": {
            "occurrences": [
                {
                    "location": o.file_path,
                    "line": o.line,
                    "symbol": o.symbol,
                    "additionalContext": f"{o.detection_kind}; confidence {o.confidence}; finding {o.finding_id}",
                }
                for o in a.occurrences
            ]
        },
        "properties": _props(pairs),
    }


def to_cyclonedx(
    inv: Inventory, *, serial_number: str | None = None, timestamp: datetime | None = None
) -> dict[str, Any]:
    scan = inv.source
    root_ref = f"repository/{scan.repository_id}"
    when = (timestamp or datetime.now(UTC)).astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    meta_props = [
        ("scanId", scan.scan_id),
        ("schemaVersion", scan.schema_version),
        ("filesScanned", str(scan.stats.files_scanned)),
        ("parseErrors", str(scan.stats.parse_errors)),
        ("excludedImportOnlyFindings", str(inv.excluded_import_only)),
        ("coverageNotice", scan.coverage_notice),
    ]
    meta_props += [("analyzer", f"{a.name} {a.version} ({a.language}, {a.runtime})") for a in scan.analyzers]
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.7.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": serial_number or f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": when,
            "lifecycles": [{"phase": "pre-build"}],
            "tools": {"components": [{"type": "application", "name": "kyberlift", "version": __version__}]},
            "component": {"type": "application", "bom-ref": root_ref, "name": PurePath(scan.root).name or "repository"},
            "properties": _props(meta_props),
        },
        "components": [_component(a) for a in inv.assets],
        "dependencies": [{"ref": root_ref, "dependsOn": [a.ref for a in inv.assets]}]
        + [{"ref": a.ref, "dependsOn": sorted(set(a.uses))} for a in inv.assets if a.uses],
    }
