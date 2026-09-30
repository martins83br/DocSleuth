from __future__ import annotations

import re
from typing import Any


def _first_value(*values: Any) -> str | None:
    for value in values:
        if value is None:
            continue

        text = str(value).strip()

        if text:
            return text

    return None


def _metadata_value(
    standard: dict[str, Any],
    raw: dict[str, Any],
    *names: str,
) -> str | None:
    candidates: list[Any] = []

    for name in names:
        candidates.extend(
            [
                standard.get(name),
                standard.get(name.lower()),
                standard.get(name.upper()),
                raw.get(name),
                raw.get(name.lower()),
                raw.get(name.upper()),
            ]
        )

    return _first_value(*candidates)


def _parse_user_agent(
    creator: str | None,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "is_user_agent": False,
        "browser_family": None,
        "browser_version": None,
        "operating_system": None,
        "architecture": None,
        "rendering_family": None,
    }

    if not creator:
        return result

    creator_lower = creator.lower()

    user_agent_signals = (
        "mozilla/",
        "applewebkit/",
        "chrome/",
        "chromium/",
        "safari/",
        "firefox/",
        "edg/",
    )

    if not any(
        signal in creator_lower
        for signal in user_agent_signals
    ):
        return result

    result["is_user_agent"] = True

    chrome_match = re.search(
        r"(?:Chrome|Chromium)/([\d.]+)",
        creator,
        re.IGNORECASE,
    )

    edge_match = re.search(
        r"Edg/([\d.]+)",
        creator,
        re.IGNORECASE,
    )

    firefox_match = re.search(
        r"Firefox/([\d.]+)",
        creator,
        re.IGNORECASE,
    )

    safari_match = re.search(
        r"Version/([\d.]+).*Safari/",
        creator,
        re.IGNORECASE,
    )

    if edge_match:
        result["browser_family"] = "Microsoft Edge"
        result["browser_version"] = edge_match.group(1)

    elif chrome_match:
        result["browser_family"] = "Chrome / Chromium"
        result["browser_version"] = chrome_match.group(1)

    elif firefox_match:
        result["browser_family"] = "Firefox"
        result["browser_version"] = firefox_match.group(1)

    elif safari_match:
        result["browser_family"] = "Safari"
        result["browser_version"] = safari_match.group(1)

    elif "applewebkit/" in creator_lower:
        result["browser_family"] = "WebKit-based browser"

    if "macintosh" in creator_lower:
        result["operating_system"] = "macOS"

        mac_match = re.search(
            r"Mac OS X ([\d_]+)",
            creator,
            re.IGNORECASE,
        )

        if mac_match:
            version = mac_match.group(1).replace(
                "_",
                ".",
            )

            result["operating_system"] = (
                f"macOS {version}"
            )

    elif "windows nt" in creator_lower:
        windows_match = re.search(
            r"Windows NT ([\d.]+)",
            creator,
            re.IGNORECASE,
        )

        if windows_match:
            result["operating_system"] = (
                "Windows "
                + windows_match.group(1)
            )
        else:
            result["operating_system"] = "Windows"

    elif "linux" in creator_lower:
        result["operating_system"] = "Linux"

    if (
        "intel" in creator_lower
        or "x86_64" in creator_lower
    ):
        result["architecture"] = (
            "Intel / x86_64 family"
        )

    elif (
        "arm64" in creator_lower
        or "aarch64" in creator_lower
    ):
        result["architecture"] = "ARM64"

    if "applewebkit/" in creator_lower:
        result["rendering_family"] = "WebKit"

    return result


def _parse_producer(
    producer: str | None,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "engine": None,
        "engine_version": None,
        "family": None,
    }

    if not producer:
        return result

    producer_lower = producer.lower()

    skia_match = re.search(
        r"Skia/PDF\s*(.*)",
        producer,
        re.IGNORECASE,
    )

    if skia_match:
        result["engine"] = "Skia/PDF"
        result["family"] = (
            "Browser / Chromium PDF rendering"
        )

        version = skia_match.group(1).strip()

        if version:
            result["engine_version"] = version

        return result

    pdfsharp_match = re.search(
        r"PDFsharp\s*([^\s(]+)?",
        producer,
        re.IGNORECASE,
    )

    if pdfsharp_match:
        result["engine"] = "PDFsharp"
        result["family"] = (
            ".NET PDF generation library"
        )

        version = pdfsharp_match.group(1)

        if version:
            result["engine_version"] = (
                version.strip()
            )

        return result

    if "microsoft" in producer_lower:
        result["engine"] = producer
        result["family"] = (
            "Microsoft document workflow"
        )

    elif "libreoffice" in producer_lower:
        result["engine"] = "LibreOffice"
        result["family"] = (
            "LibreOffice document workflow"
        )

    elif (
        "adobe" in producer_lower
        or "acrobat" in producer_lower
        or "distiller" in producer_lower
    ):
        result["engine"] = producer
        result["family"] = (
            "Adobe PDF workflow"
        )

    elif "quartz" in producer_lower:
        result["engine"] = "Quartz PDFContext"
        result["family"] = (
            "macOS PDF rendering"
        )

    elif "ghostscript" in producer_lower:
        result["engine"] = "Ghostscript"
        result["family"] = (
            "Ghostscript PDF processing"
        )

    else:
        result["engine"] = producer

    return result


def build_creation_intelligence(
    analysis: dict[str, Any],
) -> dict[str, Any]:
    standard = analysis.get("metadata") or {}
    raw = analysis.get("raw_metadata") or {}

    title = _metadata_value(
        standard,
        raw,
        "Title",
        "title",
    )

    author = _metadata_value(
        standard,
        raw,
        "Author",
        "author",
    )

    subject = _metadata_value(
        standard,
        raw,
        "Subject",
        "subject",
    )

    creator = _metadata_value(
        standard,
        raw,
        "Creator",
        "creator",
    )

    producer = _metadata_value(
        standard,
        raw,
        "Producer",
        "producer",
    )

    language = _metadata_value(
        standard,
        raw,
        "Language",
        "language",
        "Lang",
        "lang",
    )

    created = _metadata_value(
        standard,
        raw,
        "CreationDate",
        "creation_date",
    )

    modified = _metadata_value(
        standard,
        raw,
        "ModDate",
        "modification_date",
        "modified",
    )

    user_agent = _parse_user_agent(
        creator
    )

    producer_info = _parse_producer(
        producer
    )

    environment_parts: list[str] = []

    if user_agent.get("browser_family"):
        environment_parts.append(
            user_agent["browser_family"]
        )

    if user_agent.get("operating_system"):
        environment_parts.append(
            user_agent["operating_system"]
        )

    likely_environment = (
        " on ".join(environment_parts)
        if environment_parts
        else None
    )

    declared = {
        "title": {
            "value": title,
            "status": (
                "DECLARED"
                if title
                else "NOT DECLARED"
            ),
        },
        "author": {
            "value": author,
            "status": (
                "DECLARED"
                if author
                else "NOT DECLARED"
            ),
        },
        "subject": {
            "value": subject,
            "status": (
                "DECLARED"
                if subject
                else "NOT DECLARED"
            ),
        },
        "language": {
            "value": language,
            "status": (
                "DECLARED"
                if language
                else "NOT DECLARED"
            ),
        },
    }

    facts: list[dict[str, Any]] = []

    if created:
        facts.append(
            {
                "type": "FACT",
                "label": (
                    "Creation timestamp present"
                ),
                "value": created,
                "basis": (
                    "Document metadata"
                ),
            }
        )

    if modified:
        facts.append(
            {
                "type": "FACT",
                "label": (
                    "Modification timestamp present"
                ),
                "value": modified,
                "basis": (
                    "Document metadata"
                ),
            }
        )

    if producer_info.get("engine"):
        facts.append(
            {
                "type": "FACT",
                "label": (
                    "PDF generation engine trace"
                ),
                "value": producer_info[
                    "engine"
                ],
                "basis": (
                    "Producer metadata"
                ),
            }
        )

    inferences: list[dict[str, Any]] = []

    if likely_environment:
        inferences.append(
            {
                "type": "INFERENCE",
                "label": (
                    "Likely creation environment"
                ),
                "value": likely_environment,
                "confidence": "MODERATE",
                "basis": (
                    "Creator metadata contains "
                    "a browser User-Agent string"
                ),
            }
        )

    if (
        producer_info.get("engine")
        == "Skia/PDF"
    ):
        inferences.append(
            {
                "type": "INFERENCE",
                "label": (
                    "Browser-generated PDF workflow"
                ),
                "value": (
                    "Consistent with a "
                    "Chromium-family print/export "
                    "workflow"
                ),
                "confidence": "MODERATE",
                "basis": (
                    "Skia/PDF producer trace"
                ),
            }
        )

    missing_fields = [
        name
        for name, item in declared.items()
        if item["status"] == "NOT DECLARED"
    ]

    assessment = {
        "declared_fields": sum(
            1
            for item in declared.values()
            if item["status"] == "DECLARED"
        ),
        "missing_fields": missing_fields,
        "software_trace_available": bool(
            creator or producer
        ),
        "timestamp_trace_available": bool(
            created or modified
        ),
        "individual_author_declared": bool(
            author
        ),
    }

    return {
        "declared": declared,
        "timestamps": {
            "created": created,
            "modified": modified,
        },
        "raw_creator": creator,
        "raw_producer": producer,
        "creator_interpretation": user_agent,
        "producer_interpretation": (
            producer_info
        ),
        "likely_environment": (
            likely_environment
        ),
        "facts": facts,
        "inferences": inferences,
        "assessment": assessment,
    }
