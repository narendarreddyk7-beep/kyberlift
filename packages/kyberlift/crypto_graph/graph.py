"""Build a usage graph from scan findings.

Nodes: repository, source file, cryptographic operation (one per finding),
algorithm, library. Edges carry a ``certainty``:

* CONFIRMED - follows directly from parsed source (file contains a call
  resolved through its imports, a literal configuration, ...).
* INFERRED  - based on a heuristic (method-name match, unresolved receiver,
  import without a detected operation).

Service/peer nodes and COMMUNICATES_WITH edges are part of the model but are
never emitted today: static analysis of one repository gives no evidence
about remote peers, and Kyberlift does not guess them.
"""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, Field

from kyberlift.schema import Confidence, DetectionKind, ScanResult


class NodeType(StrEnum):
    REPOSITORY = "repository"
    SOURCE_FILE = "source_file"
    OPERATION = "operation"
    ALGORITHM = "algorithm"
    LIBRARY = "library"
    SERVICE = "service"


class EdgeType(StrEnum):
    CONTAINS = "CONTAINS"
    USES = "USES"
    IMPLEMENTS = "IMPLEMENTS"
    DEPENDS_ON = "DEPENDS_ON"
    COMMUNICATES_WITH = "COMMUNICATES_WITH"


class Certainty(StrEnum):
    CONFIRMED = "CONFIRMED"
    INFERRED = "INFERRED"


class Node(BaseModel):
    id: str
    type: NodeType
    label: str
    attributes: dict[str, str] = Field(default_factory=dict)


class Edge(BaseModel):
    source: str
    target: str
    type: EdgeType
    certainty: Certainty
    evidence: str


class CryptoGraph(BaseModel):
    repository_id: str
    scan_id: str
    nodes: list[Node]
    edges: list[Edge]
    notes: list[str]


def build_graph(result: ScanResult, repository_label: str | None = None) -> CryptoGraph:
    nodes: dict[str, Node] = {}
    edges: dict[tuple[str, str, str], Edge] = {}

    def node(nid: str, ntype: NodeType, label: str, **attrs: str) -> str:
        nodes.setdefault(nid, Node(id=nid, type=ntype, label=label, attributes=attrs))
        return nid

    def edge(src: str, dst: str, etype: EdgeType, certainty: Certainty, evidence: str) -> None:
        key = (src, dst, etype.value)
        cur = edges.get(key)
        # One confirmed observation is enough to confirm the relationship.
        if cur is None or (cur.certainty is Certainty.INFERRED and certainty is Certainty.CONFIRMED):
            edges[key] = Edge(source=src, target=dst, type=etype, certainty=certainty, evidence=evidence)

    label = repository_label or result.repository_id
    repo = node(f"repo:{result.repository_id}", NodeType.REPOSITORY, label, root=result.root)
    for f in result.findings:
        ev = f.source_evidence
        where = f"{f.file_path}:{f.start_line}"
        file_id = node(f"file:{f.file_path}", NodeType.SOURCE_FILE, f.file_path, language=f.language)
        edge(repo, file_id, EdgeType.CONTAINS, Certainty.CONFIRMED, "file was parsed during the scan")
        lib = node(f"lib:{f.library}", NodeType.LIBRARY, f.library)
        if ev.detection_kind is DetectionKind.IMPORT_ONLY:
            edge(file_id, lib, EdgeType.DEPENDS_ON, Certainty.CONFIRMED, f"import declaration at {where}")
            continue  # an import is a dependency, not an operation
        inferred = ev.detection_kind is DetectionKind.HEURISTIC_METHOD_CALL or f.confidence is not Confidence.HIGH
        certainty = Certainty.INFERRED if inferred else Certainty.CONFIRMED
        op = node(
            f"op:{f.finding_id}", NodeType.OPERATION, f"{ev.symbol} ({ev.operation or ev.detection_kind.value})",
            finding_id=f.finding_id, purpose=f.cryptographic_purpose.value, risk_level=f.risk_level.value,
            quantum_relevance=f.quantum_relevance.value, location=where,
        )  # fmt: skip
        alg = node(f"alg:{f.algorithm}", NodeType.ALGORITHM, f.algorithm, quantum_relevance=f.quantum_relevance.value)
        edge(file_id, op, EdgeType.CONTAINS, Certainty.CONFIRMED, f"{ev.evidence_type} at {where}")
        edge(op, alg, EdgeType.USES, certainty, f"rule {ev.rule_id} at {where}")
        edge(op, lib, EdgeType.DEPENDS_ON, certainty, f"symbol {ev.symbol}")
        edge(lib, alg, EdgeType.IMPLEMENTS, certainty, f"symbol {ev.symbol}")
        edge(file_id, lib, EdgeType.DEPENDS_ON, Certainty.CONFIRMED, f"import used at {where}")
    return CryptoGraph(
        repository_id=result.repository_id,
        scan_id=result.scan_id,
        nodes=sorted(nodes.values(), key=lambda n: (n.type.value, n.id)),
        edges=sorted(edges.values(), key=lambda e: (e.source, e.target, e.type.value)),
        notes=[
            "No service/peer nodes or COMMUNICATES_WITH edges: remote peers cannot be determined by static analysis.",
            "INFERRED edges come from heuristics (method-name matches or unresolved receivers) and may be wrong.",
        ],
    )
