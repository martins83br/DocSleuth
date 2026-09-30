from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

EMAIL_RE = re.compile(
    rb"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"
)

URL_RE = re.compile(
    rb"https?://[^\s<>{}\[\]\"']+",
    re.IGNORECASE,
)

WINDOWS_PATH_RE = re.compile(
    rb"[A-Za-z]:\\(?:[^\\\r\n:*?\"<>|]+\\)*[^\\\r\n:*?\"<>|]+"
)

UNIX_PATH_RE = re.compile(
    rb"/(?:Users|home|tmp|var|private|Documents|Desktop)"
    rb"/[A-Za-z0-9_./ -]{2,}"
)

PDF_NAME_RE = re.compile(
    rb"/[A-Za-z][A-Za-z0-9_.+-]{2,}"
)

PDF_DATE_RE = re.compile(
    rb"D:\d{4}(?:\d{2}){0,5}(?:Z|[+-]\d{2}'?\d{2}'?)?"
)

OBJECT_START_RE = re.compile(
    rb"(?m)(\d+)\s+(\d+)\s+obj\b"
)

OBJECT_END_RE = re.compile(
    rb"\bendobj\b"
)


def _decode(value: bytes) -> str:
    return value.decode(
        "utf-8",
        errors="replace",
    )


def _unique(
    values: list[str],
    limit: int = 200,
) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()

    for value in values:
        cleaned = value.strip()

        if not cleaned:
            continue

        if cleaned in seen:
            continue

        seen.add(cleaned)
        result.append(cleaned)

        if len(result) >= limit:
            break

    return result


def _find_offsets(
    data: bytes,
    needle: bytes,
    limit: int = 50,
) -> list[int]:
    offsets: list[int] = []

    start = 0

    while len(offsets) < limit:
        index = data.find(
            needle,
            start,
        )

        if index < 0:
            break

        offsets.append(index)
        start = index + max(
            1,
            len(needle),
        )

    return offsets


def build_link_intelligence(
    data: bytes,
) -> list[dict[str, Any]]:
    discovered: dict[str, dict[str, Any]] = {}

    for match in URL_RE.finditer(data):
        raw = match.group()

        url = _decode(raw).rstrip(
            ".,);>"
        )

        parsed = urlparse(url)

        domain = (
            parsed.hostname
            or "Unknown"
        )

        if url not in discovered:
            discovered[url] = {
                "url": url,
                "domain": domain,
                "scheme": (
                    parsed.scheme
                    or "unknown"
                ),
                "type": "Web Link",
                "occurrences": 0,
                "offsets": [],
                "external": True,
            }

        discovered[url][
            "occurrences"
        ] += 1

        discovered[url][
            "offsets"
        ].append(
            match.start()
        )

    return sorted(
        discovered.values(),
        key=lambda item: (
            item["domain"],
            item["url"],
        ),
    )


def _evidence_item(
    category: str,
    value: str,
    offset: int | None,
    evidence_type: str = "FACT",
    detail: str = "",
) -> dict[str, Any]:
    return {
        "category": category,
        "value": value,
        "offset": offset,
        "evidence_type":
            evidence_type,
        "detail": detail,
    }


def build_evidence(
    data: bytes,
    analysis: dict[str, Any],
) -> dict[str, Any]:
    categories: dict[
        str,
        list[dict[str, Any]],
    ] = {
        "software": [],
        "dates": [],
        "emails": [],
        "urls": [],
        "file_paths": [],
        "pdf_names": [],
        "interesting_text": [],
    }

    software = (
        analysis.get(
            "software_markers"
        )
        or []
    )

    for name in software:
        encoded = name.encode(
            "utf-8",
            errors="ignore",
        )

        offset = (
            data.lower().find(
                encoded.lower()
            )
            if encoded
            else -1
        )

        categories[
            "software"
        ].append(
            _evidence_item(
                "Software",
                name,
                offset
                if offset >= 0
                else None,
                "INFERENCE",
                (
                    "Software marker found in "
                    "document evidence. It may "
                    "indicate part of the creation "
                    "or conversion workflow."
                ),
            )
        )

    for match in PDF_DATE_RE.finditer(
        data
    ):
        categories[
            "dates"
        ].append(
            _evidence_item(
                "Date",
                _decode(
                    match.group()
                ),
                match.start(),
                "FACT",
                "PDF-style date string.",
            )
        )

    for match in EMAIL_RE.finditer(
        data
    ):
        categories[
            "emails"
        ].append(
            _evidence_item(
                "Email",
                _decode(
                    match.group()
                ),
                match.start(),
                "FACT",
                (
                    "Email-like string found "
                    "in document bytes."
                ),
            )
        )

    for link in build_link_intelligence(
        data
    ):
        offset = (
            link["offsets"][0]
            if link["offsets"]
            else None
        )

        categories[
            "urls"
        ].append(
            _evidence_item(
                "URL",
                link["url"],
                offset,
                "FACT",
                (
                    f"External reference to "
                    f"{link['domain']}."
                ),
            )
        )

    for pattern in (
        WINDOWS_PATH_RE,
        UNIX_PATH_RE,
    ):
        for match in pattern.finditer(
            data
        ):
            categories[
                "file_paths"
            ].append(
                _evidence_item(
                    "File Path",
                    _decode(
                        match.group()
                    ),
                    match.start(),
                    "FACT",
                    (
                        "File-system-like path "
                        "found in raw evidence."
                    ),
                )
            )

    seen_names: set[str] = set()

    for match in PDF_NAME_RE.finditer(
        data
    ):
        value = _decode(
            match.group()
        )

        if value in seen_names:
            continue

        seen_names.add(value)

        categories[
            "pdf_names"
        ].append(
            _evidence_item(
                "PDF Name",
                value,
                match.start(),
                "FACT",
                (
                    "PDF name token found "
                    "in document structure."
                ),
            )
        )

        if (
            len(
                categories[
                    "pdf_names"
                ]
            )
            >= 150
        ):
            break

    metadata = (
        analysis.get(
            "metadata"
        )
        or {}
    )

    raw_metadata = (
        analysis.get(
            "raw_metadata"
        )
        or {}
    )

    for key, value in metadata.items():
        text = (
            f"{key}: {value}"
        )

        categories[
            "interesting_text"
        ].append(
            _evidence_item(
                "Metadata",
                text,
                None,
                "FACT",
                (
                    "Value exposed by "
                    "the PDF metadata parser."
                ),
            )
        )

    for key, values in (
        raw_metadata.items()
    ):
        for value in values:
            categories[
                "interesting_text"
            ].append(
                _evidence_item(
                    "Raw Metadata",
                    f"{key}: {value}",
                    None,
                    "FACT",
                    (
                        "Metadata-like value "
                        "identified in raw PDF "
                        "syntax."
                    ),
                )
            )

    counts = {
        key: len(value)
        for key, value
        in categories.items()
    }

    total = sum(
        counts.values()
    )

    return {
        "total": total,
        "counts": counts,
        "categories": categories,
    }


def build_object_explorer(
    data: bytes,
) -> list[dict[str, Any]]:
    starts = list(
        OBJECT_START_RE.finditer(
            data
        )
    )

    objects: list[
        dict[str, Any]
    ] = []

    for index, match in enumerate(
        starts
    ):
        start = match.start()

        if index + 1 < len(starts):
            search_end = (
                starts[
                    index + 1
                ].start()
            )
        else:
            search_end = len(data)

        end_match = (
            OBJECT_END_RE.search(
                data,
                match.end(),
                search_end,
            )
        )

        if end_match:
            end = end_match.end()
        else:
            end = search_end

        raw = data[
            start:min(
                end,
                start + 8192,
            )
        ]

        type_match = re.search(
            rb"/Type\s*/([A-Za-z0-9]+)",
            raw,
        )

        subtype_match = re.search(
            rb"/Subtype\s*/([A-Za-z0-9]+)",
            raw,
        )

        object_type = (
            _decode(
                type_match.group(1)
            )
            if type_match
            else "Unknown"
        )

        subtype = (
            _decode(
                subtype_match.group(1)
            )
            if subtype_match
            else None
        )

        has_stream = (
            b"stream" in raw
        )

        has_javascript = (
            b"/JavaScript" in raw
            or b"/JS" in raw
        )

        has_uri = (
            b"/URI" in raw
        )

        has_signature = (
            b"/ByteRange" in raw
            or b"/Sig" in raw
        )

        preview = (
            raw[:600]
            .decode(
                "latin-1",
                errors="replace",
            )
            .replace(
                "\x00",
                "·",
            )
        )

        objects.append(
            {
                "object": int(
                    match.group(1)
                ),
                "generation": int(
                    match.group(2)
                ),
                "offset": start,
                "length": max(
                    0,
                    end - start,
                ),
                "type":
                    object_type,
                "subtype":
                    subtype,
                "has_stream":
                    has_stream,
                "has_javascript":
                    has_javascript,
                "has_uri":
                    has_uri,
                "has_signature":
                    has_signature,
                "preview":
                    preview,
            }
        )

    return objects[:1000]


def build_hex_regions(
    data: bytes,
    analysis: dict[str, Any],
) -> list[dict[str, Any]]:
    regions: list[
        dict[str, Any]
    ] = []

    if data.startswith(b"%PDF-"):
        line_end = data.find(
            b"\n"
        )

        if line_end < 0:
            line_end = min(
                len(data),
                16,
            )

        regions.append(
            {
                "kind": "header",
                "label": "PDF Header",
                "offset": 0,
                "length":
                    line_end + 1,
                "meaning":
                    (
                        "Declares the PDF "
                        "file format version."
                    ),
            }
        )

    for obj in build_object_explorer(
        data
    ):
        regions.append(
            {
                "kind": "object",
                "label": (
                    f"Object "
                    f"{obj['object']} "
                    f"{obj['generation']}"
                ),
                "offset":
                    obj["offset"],
                "length":
                    obj["length"],
                "meaning": (
                    "PDF indirect object"
                    + (
                        f" ({obj['type']})"
                        if (
                            obj["type"]
                            != "Unknown"
                        )
                        else ""
                    )
                    + "."
                ),
            }
        )

    for match in re.finditer(
        rb"(?m)^xref\s*$",
        data,
    ):
        regions.append(
            {
                "kind": "xref",
                "label":
                    "Cross-reference Table",
                "offset":
                    match.start(),
                "length": 4,
                "meaning":
                    (
                        "Maps PDF object "
                        "numbers to byte "
                        "offsets."
                    ),
            }
        )

    for match in re.finditer(
        rb"(?m)^trailer\s*$",
        data,
    ):
        regions.append(
            {
                "kind": "trailer",
                "label": "PDF Trailer",
                "offset":
                    match.start(),
                "length": 7,
                "meaning":
                    (
                        "Contains document "
                        "trailer information "
                        "such as Root, Info "
                        "and Size references."
                    ),
            }
        )

    for match in re.finditer(
        rb"startxref",
        data,
    ):
        regions.append(
            {
                "kind": "startxref",
                "label": "startxref",
                "offset":
                    match.start(),
                "length": 9,
                "meaning":
                    (
                        "Points toward the "
                        "cross-reference "
                        "structure."
                    ),
            }
        )

    for match in re.finditer(
        rb"%%EOF",
        data,
    ):
        regions.append(
            {
                "kind": "eof",
                "label":
                    "End of PDF Revision",
                "offset":
                    match.start(),
                "length": 5,
                "meaning":
                    (
                        "Marks the end of "
                        "a PDF revision."
                    ),
            }
        )

    signatures = (
        analysis.get(
            "signatures"
        )
        or {}
    )

    for item in (
        signatures.get(
            "byte_ranges"
        )
        or []
    ):
        regions.append(
            {
                "kind": "signature",
                "label":
                    "Signature ByteRange",
                "offset":
                    item.get(
                        "offset",
                        0,
                    ),
                "length": 10,
                "meaning":
                    (
                        "Defines byte ranges "
                        "covered by a PDF "
                        "digital signature."
                    ),
            }
        )

    return sorted(
        regions,
        key=lambda item:
            item["offset"],
    )


def build_hex_dump(
    data: bytes,
    width: int = 16,
    max_bytes: int = 131072,
) -> dict[str, Any]:
    limited = data[
        :max_bytes
    ]

    rows = []

    for offset in range(
        0,
        len(limited),
        width,
    ):
        chunk = limited[
            offset:
            offset + width
        ]

        rows.append(
            {
                "offset": offset,
                "offset_hex":
                    f"{offset:08X}",
                "hex": " ".join(
                    f"{byte:02X}"
                    for byte in chunk
                ),
                "ascii": "".join(
                    chr(byte)
                    if 32 <= byte <= 126
                    else "."
                    for byte in chunk
                ),
            }
        )

    return {
        "rows": rows,
        "bytes_in_view":
            len(limited),
        "file_size":
            len(data),
        "truncated":
            len(data) > max_bytes,
    }


def build_investigation(
    data: bytes,
    analysis: dict[str, Any],
) -> dict[str, Any]:
    return {
        "links":
            build_link_intelligence(
                data
            ),
        "evidence":
            build_evidence(
                data,
                analysis,
            ),
        "objects":
            build_object_explorer(
                data
            ),
        "hex": {
            **build_hex_dump(
                data
            ),
            "regions":
                build_hex_regions(
                    data,
                    analysis,
                ),
        },
    }
