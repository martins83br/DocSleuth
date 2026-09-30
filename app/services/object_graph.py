from __future__ import annotations

import re
from collections import Counter, defaultdict, deque
from typing import Any

REFERENCE_RE = re.compile(
    rb"(?<!\d)(\d+)\s+(\d+)\s+R\b"
)

ROOT_RE = re.compile(
    rb"/Root\s+(\d+)\s+(\d+)\s+R\b"
)

INFO_RE = re.compile(
    rb"/Info\s+(\d+)\s+(\d+)\s+R\b"
)

PREV_RE = re.compile(
    rb"/Prev\s+(\d+)"
)

OBJSTM_RE = re.compile(
    rb"/ObjStm\b"
)

XREFSTM_RE = re.compile(
    rb"/XRef\b"
)

OPEN_ACTION_RE = re.compile(
    rb"/OpenAction\b"
)

AA_RE = re.compile(
    rb"/AA\b"
)

LAUNCH_RE = re.compile(
    rb"/Launch\b"
)

EMBEDDED_RE = re.compile(
    rb"/EmbeddedFile\b|/EmbeddedFiles\b"
)

JAVASCRIPT_RE = re.compile(
    rb"/JavaScript\b|/JS\b"
)

URI_RE = re.compile(
    rb"/URI\b"
)

SIGNATURE_RE = re.compile(
    rb"/ByteRange\b|/Type\s*/Sig\b|/Sig\b"
)

ACROFORM_RE = re.compile(
    rb"/AcroForm\b"
)

RICHMEDIA_RE = re.compile(
    rb"/RichMedia\b"
)

XFA_RE = re.compile(
    rb"/XFA\b"
)


def _object_key(
    number: int,
    generation: int,
) -> str:
    return f"{number} {generation}"


def _severity_rank(
    severity: str,
) -> int:
    return {
        "HIGH": 4,
        "MEDIUM": 3,
        "LOW": 2,
        "INFO": 1,
    }.get(
        severity,
        0,
    )


def _raw_object(
    data: bytes,
    obj: dict[str, Any],
) -> bytes:
    start = int(
        obj.get("offset") or 0
    )

    length = int(
        obj.get("length") or 0
    )

    if start < 0:
        return b""

    if length <= 0:
        length = 8192

    end = min(
        len(data),
        start + length,
    )

    return data[start:end]


def _flags(
    raw: bytes,
    obj: dict[str, Any],
) -> list[str]:
    flags: list[str] = []

    if (
        obj.get("has_javascript")
        or JAVASCRIPT_RE.search(raw)
    ):
        flags.append("JavaScript")

    if (
        obj.get("has_uri")
        or URI_RE.search(raw)
    ):
        flags.append("URI")

    if (
        obj.get("has_signature")
        or SIGNATURE_RE.search(raw)
    ):
        flags.append("Signature")

    if OPEN_ACTION_RE.search(raw):
        flags.append("OpenAction")

    if AA_RE.search(raw):
        flags.append(
            "Additional Action"
        )

    if LAUNCH_RE.search(raw):
        flags.append("Launch")

    if EMBEDDED_RE.search(raw):
        flags.append(
            "Embedded File"
        )

    if ACROFORM_RE.search(raw):
        flags.append("AcroForm")

    if RICHMEDIA_RE.search(raw):
        flags.append("RichMedia")

    if XFA_RE.search(raw):
        flags.append("XFA")

    if OBJSTM_RE.search(raw):
        flags.append(
            "Object Stream"
        )

    if XREFSTM_RE.search(raw):
        flags.append(
            "XRef Stream"
        )

    return list(
        dict.fromkeys(flags)
    )


def _risk_for_flags(
    flags: list[str],
) -> str:
    high = {
        "JavaScript",
        "Launch",
    }

    medium = {
        "OpenAction",
        "Additional Action",
        "Embedded File",
        "RichMedia",
        "XFA",
    }

    if any(
        flag in high
        for flag in flags
    ):
        return "HIGH"

    if any(
        flag in medium
        for flag in flags
    ):
        return "MEDIUM"

    if "URI" in flags:
        return "LOW"

    return "INFO"


def _meaning(
    obj: dict[str, Any],
    flags: list[str],
) -> str:
    obj_type = str(
        obj.get("type")
        or "Unknown"
    )

    subtype = str(
        obj.get("subtype")
        or ""
    )

    if "JavaScript" in flags:
        return (
            "Contains a JavaScript "
            "action or script reference."
        )

    if "Launch" in flags:
        return (
            "Contains a Launch action "
            "that warrants manual review."
        )

    if "Embedded File" in flags:
        return (
            "Contains or references "
            "embedded-file content."
        )

    if "OpenAction" in flags:
        return (
            "Participates in an action "
            "that may run when the "
            "document is opened."
        )

    if "Signature" in flags:
        return (
            "Contains digital-signature "
            "related structure."
        )

    if "URI" in flags:
        return (
            "Contains an external URI "
            "or link-related structure."
        )

    if subtype:
        return (
            f"PDF {obj_type} object "
            f"with subtype {subtype}."
        )

    return (
        f"PDF {obj_type} object."
    )


def _find_roots(
    data: bytes,
) -> list[str]:
    roots: list[str] = []

    for regex in (
        ROOT_RE,
        INFO_RE,
    ):
        for match in regex.finditer(
            data
        ):
            roots.append(
                _object_key(
                    int(
                        match.group(1)
                    ),
                    int(
                        match.group(2)
                    ),
                )
            )

    return list(
        dict.fromkeys(roots)
    )


def _reachable(
    roots: list[str],
    adjacency: dict[
        str,
        list[str],
    ],
    defined: set[str],
) -> set[str]:
    visited: set[str] = set()

    queue = deque(
        root
        for root in roots
        if root in defined
    )

    while queue:
        current = queue.popleft()

        if current in visited:
            continue

        visited.add(current)

        for target in adjacency.get(
            current,
            [],
        ):
            if (
                target in defined
                and target
                not in visited
            ):
                queue.append(target)

    return visited


def analyze_object_graph(
    data: bytes,
    investigation: dict[str, Any],
) -> dict[str, Any]:
    objects = list(
        investigation.get(
            "objects"
        )
        or []
    )

    nodes: list[
        dict[str, Any]
    ] = []

    edges: list[
        dict[str, Any]
    ] = []

    definitions: dict[
        str,
        list[dict[str, Any]],
    ] = defaultdict(list)

    adjacency: dict[
        str,
        list[str],
    ] = defaultdict(list)

    incoming: Counter[str] = (
        Counter()
    )

    for obj in objects:
        key = _object_key(
            int(
                obj.get("object")
                or 0
            ),
            int(
                obj.get("generation")
                or 0
            ),
        )

        definitions[key].append(
            obj
        )

    defined = set(
        definitions
    )

    for obj in objects:
        number = int(
            obj.get("object")
            or 0
        )

        generation = int(
            obj.get("generation")
            or 0
        )

        key = _object_key(
            number,
            generation,
        )

        raw = _raw_object(
            data,
            obj,
        )

        flags = _flags(
            raw,
            obj,
        )

        references: list[str] = []

        for match in REFERENCE_RE.finditer(
            raw
        ):
            target = _object_key(
                int(
                    match.group(1)
                ),
                int(
                    match.group(2)
                ),
            )

            if target == key:
                continue

            references.append(
                target
            )

        references = list(
            dict.fromkeys(
                references
            )
        )

        adjacency[key] = references

        for target in references:
            incoming[target] += 1

            edges.append(
                {
                    "source": key,
                    "target": target,
                    "resolved":
                        target
                        in defined,
                }
            )

        nodes.append(
            {
                "id": key,
                "object": number,
                "generation":
                    generation,
                "type":
                    obj.get(
                        "type"
                    )
                    or "Unknown",
                "subtype":
                    obj.get(
                        "subtype"
                    ),
                "offset": int(
                    obj.get(
                        "offset"
                    )
                    or 0
                ),
                "length": int(
                    obj.get(
                        "length"
                    )
                    or 0
                ),
                "has_stream": bool(
                    obj.get(
                        "has_stream"
                    )
                ),
                "flags": flags,
                "risk":
                    _risk_for_flags(
                        flags
                    ),
                "references":
                    references,
                "meaning":
                    _meaning(
                        obj,
                        flags,
                    ),
                "preview":
                    str(
                        obj.get(
                            "preview"
                        )
                        or ""
                    )[:900],
            }
        )

    roots = _find_roots(
        data
    )

    reachable = _reachable(
        roots,
        adjacency,
        defined,
    )

    dangling = [
        edge
        for edge in edges
        if not edge["resolved"]
    ]

    duplicate_definitions = []

    for key, items in definitions.items():
        if len(items) <= 1:
            continue

        duplicate_definitions.append(
            {
                "object": key,
                "count": len(items),
                "offsets": [
                    int(
                        item.get(
                            "offset"
                        )
                        or 0
                    )
                    for item in items
                ],
            }
        )

    orphan_candidates = []

    if roots:
        for node in nodes:
            if (
                node["id"]
                not in reachable
            ):
                orphan_candidates.append(
                    {
                        "object":
                            node["id"],
                        "type":
                            node[
                                "type"
                            ],
                        "offset":
                            node[
                                "offset"
                            ],
                        "flags":
                            node[
                                "flags"
                            ],
                        "reason": (
                            "The object was not "
                            "reached from the "
                            "Root/Info reference "
                            "graph reconstructed "
                            "by this static scan."
                        ),
                    }
                )

    findings: list[
        dict[str, Any]
    ] = []

    for item in dangling[:100]:
        findings.append(
            {
                "severity":
                    "MEDIUM",
                "kind":
                    "DANGLING_REFERENCE",
                "title":
                    "Unresolved object reference",
                "object":
                    item["source"],
                "related":
                    item["target"],
                "description": (
                    f"Object "
                    f"{item['source']} "
                    f"references "
                    f"{item['target']}, "
                    "but that target was not "
                    "found among the indexed "
                    "physical object "
                    "definitions."
                ),
            }
        )

    for item in (
        duplicate_definitions[:100]
    ):
        findings.append(
            {
                "severity":
                    "LOW",
                "kind":
                    "DUPLICATE_DEFINITION",
                "title":
                    "Repeated object definition",
                "object":
                    item["object"],
                "related":
                    None,
                "description": (
                    f"Object "
                    f"{item['object']} "
                    f"has "
                    f"{item['count']} "
                    "physical definitions. "
                    "This can occur during "
                    "incremental PDF updates "
                    "and is not automatically "
                    "malicious."
                ),
            }
        )

    for node in nodes:
        flags = set(
            node["flags"]
        )

        if (
            "OpenAction" in flags
            and "JavaScript"
            in flags
        ):
            findings.append(
                {
                    "severity":
                        "HIGH",
                    "kind":
                        "AUTO_JAVASCRIPT",
                    "title":
                        "Automatic JavaScript "
                        "relationship",
                    "object":
                        node["id"],
                    "related":
                        None,
                    "description": (
                        "The same object contains "
                        "both OpenAction and "
                        "JavaScript indicators."
                    ),
                }
            )

        elif (
            "JavaScript" in flags
        ):
            findings.append(
                {
                    "severity":
                        "HIGH",
                    "kind":
                        "JAVASCRIPT_OBJECT",
                    "title":
                        "JavaScript-bearing object",
                    "object":
                        node["id"],
                    "related":
                        None,
                    "description": (
                        "This physical object "
                        "contains JavaScript "
                        "syntax or a JavaScript "
                        "action reference."
                    ),
                }
            )

        if "Launch" in flags:
            findings.append(
                {
                    "severity":
                        "HIGH",
                    "kind":
                        "LAUNCH_ACTION",
                    "title":
                        "Launch action detected",
                    "object":
                        node["id"],
                    "related":
                        None,
                    "description": (
                        "A Launch action was "
                        "identified in this "
                        "object and warrants "
                        "manual review."
                    ),
                }
            )

        if (
            "Embedded File" in flags
        ):
            findings.append(
                {
                    "severity":
                        "MEDIUM",
                    "kind":
                        "EMBEDDED_FILE",
                    "title":
                        "Embedded-file structure",
                    "object":
                        node["id"],
                    "related":
                        None,
                    "description": (
                        "Embedded-file related "
                        "PDF structure was "
                        "identified."
                    ),
                }
            )

    findings.sort(
        key=lambda item: (
            -_severity_rank(
                item[
                    "severity"
                ]
            ),
            item.get(
                "object"
            )
            or "",
        )
    )

    risk_nodes = sorted(
        (
            node
            for node in nodes
            if node["risk"]
            != "INFO"
        ),
        key=lambda node: (
            -_severity_rank(
                node["risk"]
            ),
            node["object"],
        ),
    )

    stream_count = sum(
        1
        for node in nodes
        if node["has_stream"]
    )

    referenced_count = sum(
        1
        for node in nodes
        if incoming[
            node["id"]
        ] > 0
    )

    eof_count = len(
        list(
            re.finditer(
                rb"%%EOF",
                data,
            )
        )
    )

    startxref_count = len(
        list(
            re.finditer(
                rb"startxref",
                data,
            )
        )
    )

    prev_count = len(
        list(
            PREV_RE.finditer(
                data
            )
        )
    )

    highest_end = 0

    for obj in objects:
        highest_end = max(
            highest_end,
            int(
                obj.get(
                    "offset"
                )
                or 0
            )
            + int(
                obj.get(
                    "length"
                )
                or 0
            ),
        )

    return {
        "summary": {
            "objects":
                len(nodes),
            "references":
                len(edges),
            "referenced_objects":
                referenced_count,
            "reachable_objects":
                len(reachable),
            "orphan_candidates":
                len(
                    orphan_candidates
                ),
            "dangling_references":
                len(dangling),
            "duplicate_definitions":
                len(
                    duplicate_definitions
                ),
            "streams":
                stream_count,
            "risk_objects":
                len(risk_nodes),
            "findings":
                len(findings),
            "eof_markers":
                eof_count,
            "startxref_markers":
                startxref_count,
            "prev_markers":
                prev_count,
            "indexed_physical_end":
                highest_end,
        },
        "roots": roots,
        "nodes": nodes[:1000],
        "edges": edges[:5000],
        "risk_nodes":
            risk_nodes[:100],
        "findings":
            findings[:200],
        "orphan_candidates":
            orphan_candidates[
                :200
            ],
        "dangling_references":
            dangling[:200],
        "duplicate_definitions":
            duplicate_definitions[
                :200
            ],
        "methodology": {
            "graph_type":
                "STATIC PHYSICAL OBJECT GRAPH",
            "status":
                "FORENSIC HEURISTIC",
            "note": (
                "References are reconstructed "
                "from indexed physical PDF "
                "objects. Object streams, "
                "incremental revisions, damaged "
                "cross-reference structures and "
                "parser limitations can affect "
                "reachability. Orphan and "
                "dangling results are review "
                "candidates, not proof of "
                "tampering."
            ),
        },
    }
