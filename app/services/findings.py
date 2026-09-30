from __future__ import annotations

from typing import Any


def build_findings(
    analysis: dict[str, Any],
) -> list[dict[str, str]]:
    findings: list[
        dict[str, str]
    ] = []

    if analysis.get("valid"):
        findings.append(
            {
                "type": "FACT",
                "severity": "info",
                "title":
                    "Document parsed successfully",
                "detail":
                    "The PDF parser was able "
                    "to process the document.",
            }
        )

    metadata = (
        analysis.get("metadata")
        or {}
    )

    raw_metadata = (
        analysis.get("raw_metadata")
        or {}
    )

    if not metadata and raw_metadata:
        findings.append(
            {
                "type": "FACT",
                "severity": "info",
                "title":
                    "Raw metadata artifacts detected",
                "detail":
                    "Metadata-like PDF fields "
                    "were found in the raw file "
                    "even though the parser did "
                    "not expose a standard "
                    "metadata dictionary.",
            }
        )

    if not metadata and not raw_metadata:
        findings.append(
            {
                "type": "FACT",
                "severity": "info",
                "title":
                    "No traditional metadata found",
                "detail":
                    "No standard PDF metadata "
                    "fields were identified. "
                    "This does not mean the "
                    "document contains no "
                    "forensic evidence.",
            }
        )

    software = (
        analysis.get(
            "software_markers"
        )
        or []
    )

    if software:
        findings.append(
            {
                "type": "INFERENCE",
                "severity": "info",
                "title":
                    "Software markers detected",
                "detail":
                    "The document contains "
                    "markers associated with: "
                    + ", ".join(software)
                    + ". These markers may "
                    "indicate part of the "
                    "document creation or "
                    "conversion workflow.",
            }
        )

    incremental = (
        analysis.get(
            "incremental_updates"
        )
        or {}
    )

    update_count = int(
        incremental.get(
            "possible_incremental_updates",
            0,
        )
        or 0
    )

    if update_count > 0:
        findings.append(
            {
                "type": "INFERENCE",
                "severity": "review",
                "title":
                    "Possible incremental updates",
                "detail":
                    f"{update_count} possible "
                    "incremental update(s) were "
                    "identified from multiple "
                    "PDF EOF markers. Further "
                    "object-level analysis is "
                    "recommended.",
            }
        )

    indicators = (
        analysis.get("indicators")
        or {}
    )

    active_names = [
        name
        for name, count
        in indicators.items()
        if int(count or 0) > 0
        and name
        in {
            "javascript",
            "open_action",
            "additional_actions",
            "launch_action",
            "embedded_file",
            "submit_form",
            "rich_media",
            "xfa",
        }
    ]

    if active_names:
        findings.append(
            {
                "type": "FACT",
                "severity": "review",
                "title":
                    "Active or embedded content indicators",
                "detail":
                    "PDF structural names were "
                    "detected for: "
                    + ", ".join(active_names)
                    + ". Their presence alone "
                    "does not establish malicious "
                    "behavior.",
            }
        )

    signatures = (
        analysis.get("signatures")
        or {}
    )

    if int(
        signatures.get(
            "byte_range_count",
            0,
        )
        or 0
    ) > 0:
        findings.append(
            {
                "type": "FACT",
                "severity": "info",
                "title":
                    "Digital signature structure detected",
                "detail":
                    "One or more PDF ByteRange "
                    "structures were found. "
                    "Cryptographic validation "
                    "has not yet been performed.",
            }
        )

    return findings
