from __future__ import annotations

import re
from io import BytesIO
from typing import Any

from pypdf import PdfReader

URL_RE = re.compile(
    rb"https?://[^\s<>{}\[\]\"']+",
    re.IGNORECASE,
)

PDF_DATE_RE = re.compile(
    rb"D:\d{4}(?:\d{2}){0,5}(?:Z|[+-]\d{2}'?\d{2}'?)?"
)

OBJECT_RE = re.compile(
    rb"(?m)(\d+)\s+(\d+)\s+obj\b"
)

PDF_INDICATORS = {
    "javascript": [
        b"/JavaScript",
        b"/JS",
    ],
    "open_action": [
        b"/OpenAction",
    ],
    "additional_actions": [
        b"/AA",
    ],
    "launch_action": [
        b"/Launch",
    ],
    "embedded_file": [
        b"/EmbeddedFile",
        b"/EmbeddedFiles",
    ],
    "acroform": [
        b"/AcroForm",
    ],
    "uri_action": [
        b"/URI",
    ],
    "submit_form": [
        b"/SubmitForm",
    ],
    "rich_media": [
        b"/RichMedia",
    ],
    "xfa": [
        b"/XFA",
    ],
    "digital_signature": [
        b"/Sig",
        b"/ByteRange",
    ],
}


SOFTWARE_MARKERS = {
    "Adobe Acrobat": [
        b"Adobe Acrobat",
        b"Acrobat Distiller",
    ],
    "Microsoft Word": [
        b"Microsoft Word",
        b"Microsoft Office Word",
    ],
    "LibreOffice": [
        b"LibreOffice",
    ],
    "Google Docs / Chrome": [
        b"Google Docs",
        b"Skia/PDF",
        b"Chromium",
        b"Chrome",
    ],
    "macOS Quartz": [
        b"Quartz PDFContext",
        b"Mac OS X",
    ],
    "Ghostscript": [
        b"Ghostscript",
        b"GPL Ghostscript",
    ],
}


def _clean_metadata(
    metadata: Any,
) -> dict[str, str]:
    if not metadata:
        return {}

    result: dict[str, str] = {}

    for key, value in metadata.items():
        if value is None:
            continue

        result[
            str(key).lstrip("/")
        ] = str(value)

    return result


def _count_patterns(
    data: bytes,
) -> dict[str, int]:
    return {
        name: sum(
            data.count(pattern)
            for pattern in patterns
        )
        for name, patterns
        in PDF_INDICATORS.items()
    }


def _extract_urls(
    data: bytes,
) -> list[str]:
    urls: set[str] = set()

    for match in URL_RE.findall(data):
        urls.add(
            match.decode(
                "utf-8",
                errors="replace",
            )
        )

    return sorted(urls)


def _extract_dates(
    data: bytes,
) -> list[str]:
    dates: set[str] = set()

    for match in PDF_DATE_RE.findall(data):
        dates.add(
            match.decode(
                "latin-1",
                errors="replace",
            )
        )

    return sorted(dates)


def _detect_software(
    data: bytes,
) -> list[str]:
    detected: list[str] = []

    for software, markers in (
        SOFTWARE_MARKERS.items()
    ):
        if any(
            marker.lower() in data.lower()
            for marker in markers
        ):
            detected.append(software)

    return detected


def _extract_xmp(
    data: bytes,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "present": False,
        "length": 0,
        "preview": None,
    }

    start_candidates = [
        data.find(b"<?xpacket"),
        data.find(b"<x:xmpmeta"),
        data.find(b"<rdf:RDF"),
    ]

    starts = [
        value
        for value in start_candidates
        if value >= 0
    ]

    if not starts:
        return result

    start = min(starts)

    end_candidates = [
        data.find(
            b"<?xpacket end=",
            start,
        ),
        data.find(
            b"</x:xmpmeta>",
            start,
        ),
        data.find(
            b"</rdf:RDF>",
            start,
        ),
    ]

    ends = [
        value
        for value in end_candidates
        if value >= 0
    ]

    if ends:
        end = max(ends) + 100
    else:
        end = min(
            len(data),
            start + 8192,
        )

    xmp = data[
        start:min(end, len(data))
    ]

    result["present"] = True
    result["length"] = len(xmp)
    result["preview"] = (
        xmp[:4000]
        .decode(
            "utf-8",
            errors="replace",
        )
    )

    return result


def _object_inventory(
    data: bytes,
) -> dict[str, Any]:
    objects = []

    for match in OBJECT_RE.finditer(data):
        objects.append(
            {
                "object": int(
                    match.group(1)
                ),
                "generation": int(
                    match.group(2)
                ),
                "offset": match.start(),
            }
        )

    return {
        "count": len(objects),
        "objects": objects[:500],
    }


def _incremental_updates(
    data: bytes,
) -> dict[str, Any]:
    eof_offsets = [
        match.start()
        for match in re.finditer(
            rb"%%EOF",
            data,
        )
    ]

    startxref_offsets = [
        match.start()
        for match in re.finditer(
            rb"startxref",
            data,
        )
    ]

    return {
        "eof_count": len(eof_offsets),
        "eof_offsets": eof_offsets,
        "startxref_count":
            len(startxref_offsets),
        "startxref_offsets":
            startxref_offsets,
        "possible_incremental_updates":
            max(
                0,
                len(eof_offsets) - 1,
            ),
    }


def _signature_evidence(
    data: bytes,
) -> dict[str, Any]:
    byte_ranges = []

    pattern = re.compile(
        rb"/ByteRange\s*\[\s*"
        rb"(\d+)\s+"
        rb"(\d+)\s+"
        rb"(\d+)\s+"
        rb"(\d+)\s*\]"
    )

    for match in pattern.finditer(data):
        values = [
            int(value)
            for value in match.groups()
        ]

        byte_ranges.append(
            {
                "values": values,
                "offset": match.start(),
            }
        )

    return {
        "signature_markers":
            data.count(b"/Sig"),
        "byte_range_count":
            len(byte_ranges),
        "byte_ranges":
            byte_ranges,
        "contents_markers":
            data.count(b"/Contents"),
    }


def _raw_metadata_markers(
    data: bytes,
) -> dict[str, list[str]]:
    fields = {
        "Title": rb"/Title\s*\((.*?)\)",
        "Author": rb"/Author\s*\((.*?)\)",
        "Subject": rb"/Subject\s*\((.*?)\)",
        "Keywords": rb"/Keywords\s*\((.*?)\)",
        "Creator": rb"/Creator\s*\((.*?)\)",
        "Producer": rb"/Producer\s*\((.*?)\)",
        "CreationDate":
            rb"/CreationDate\s*\((.*?)\)",
        "ModDate":
            rb"/ModDate\s*\((.*?)\)",
    }

    result: dict[str, list[str]] = {}

    for name, pattern in fields.items():
        matches = re.findall(
            pattern,
            data,
            re.DOTALL,
        )

        if not matches:
            continue

        values = []

        for match in matches[:20]:
            values.append(
                match.decode(
                    "latin-1",
                    errors="replace",
                )
            )

        result[name] = values

    return result


def analyze_pdf(
    data: bytes,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "valid": False,
        "version": None,
        "pages": None,
        "encrypted": False,
        "metadata": {},
        "raw_metadata": {},
        "xmp": {},
        "urls": [],
        "indicators": {},
        "software_markers": [],
        "dates": [],
        "signatures": {},
        "incremental_updates": {},
        "objects": {},
        "structure": {},
        "errors": [],
    }

    header_match = re.match(
        rb"%PDF-(\d\.\d)",
        data[:16],
    )

    if header_match:
        result["version"] = (
            header_match
            .group(1)
            .decode("ascii")
        )

    result["urls"] = (
        _extract_urls(data)
    )

    result["indicators"] = (
        _count_patterns(data)
    )

    result["dates"] = (
        _extract_dates(data)
    )

    result["software_markers"] = (
        _detect_software(data)
    )

    result["xmp"] = (
        _extract_xmp(data)
    )

    result["raw_metadata"] = (
        _raw_metadata_markers(data)
    )

    result["objects"] = (
        _object_inventory(data)
    )

    result["incremental_updates"] = (
        _incremental_updates(data)
    )

    result["signatures"] = (
        _signature_evidence(data)
    )

    result["structure"] = {
        "object_markers":
            result["objects"]["count"],

        "stream_markers":
            len(
                re.findall(
                    rb"(?m)^stream"
                    rb"(?:\r?\n|\r)",
                    data,
                )
            ),

        "endstream_markers":
            len(
                re.findall(
                    rb"(?m)^endstream"
                    rb"(?:\r?\n|\r)",
                    data,
                )
            ),

        "xref_markers":
            len(
                re.findall(
                    rb"(?m)^xref\s*$",
                    data,
                )
            ),

        "trailer_markers":
            len(
                re.findall(
                    rb"(?m)^trailer\s*$",
                    data,
                )
            ),

        "startxref_markers":
            data.count(
                b"startxref"
            ),

        "eof_markers":
            data.count(
                b"%%EOF"
            ),
    }

    try:
        reader = PdfReader(
            BytesIO(data),
            strict=False,
        )

        result["valid"] = True

        result["encrypted"] = (
            reader.is_encrypted
        )

        if not reader.is_encrypted:
            result["pages"] = len(
                reader.pages
            )

            result["metadata"] = (
                _clean_metadata(
                    reader.metadata
                )
            )

            attachment_names: list[str] = []

            try:
                attachments = (
                    reader.attachments
                )

                attachment_names = list(
                    attachments.keys()
                )

            except (
                AttributeError,
                TypeError,
                ValueError,
            ):
                attachment_names = []

            result["structure"][
                "attachments"
            ] = len(
                attachment_names
            )

            result["structure"][
                "attachment_names"
            ] = attachment_names

    except (
        OSError,
        TypeError,
        ValueError,
        KeyError,
        AttributeError,
    ) as exc:
        result["errors"].append(
            f"{type(exc).__name__}: {exc}"
        )

    return result
