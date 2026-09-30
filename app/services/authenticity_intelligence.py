from __future__ import annotations

import re
from typing import Any

C2PA_MARKERS = (
    b"c2pa",
    b"C2PA",
    b"application/c2pa",
    b"c2pa_manifest",
    b"C2PA_Manifest",
)


def _count(
    value: Any,
) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _value(
    mapping: dict[str, Any],
    key: str,
) -> Any:
    value = mapping.get(key)

    if isinstance(value, dict):
        return value.get("value")

    return value


def _observation(
    category: str,
    status: str,
    title: str,
    detail: str,
    basis: str,
) -> dict[str, str]:
    return {
        "category": category,
        "status": status,
        "title": title,
        "detail": detail,
        "basis": basis,
    }


def _c2pa_evidence(
    data: bytes,
) -> dict[str, Any]:
    marker_hits = []

    for marker in C2PA_MARKERS:
        count = data.count(marker)

        if count:
            marker_hits.append(
                {
                    "marker": marker.decode(
                        "ascii",
                        errors="replace",
                    ),
                    "count": count,
                }
            )

    afrelationship_hits = len(
        re.findall(
            rb"/AFRelationship\s*/C2PA_Manifest",
            data,
            flags=re.IGNORECASE,
        )
    )

    detected = bool(
        marker_hits or afrelationship_hits
    )

    return {
        "status": (
            "POSSIBLE C2PA EVIDENCE"
            if detected
            else "NOT DETECTED"
        ),
        "detected": detected,
        "marker_hits": marker_hits,
        "afrelationship_hits":
            afrelationship_hits,
        "cryptographically_validated": False,
        "validation_status": "NOT PERFORMED",
        "ai_declaration": "NOT DETERMINED",
        "provenance_chain": (
            "POSSIBLE"
            if detected
            else "NOT AVAILABLE"
        ),
        "explanation": (
            "C2PA-related byte markers were "
            "identified. V1 does not validate "
            "a C2PA manifest or its signature."
            if detected
            else
            "No C2PA-related byte markers were "
            "identified by the V1 static scan."
        ),
    }


def analyze_authenticity(
    data: bytes,
    analysis: dict[str, Any],
    creation: dict[str, Any],
    revisions: dict[str, Any],
    security: dict[str, Any],
) -> dict[str, Any]:
    creator_info = (
        creation.get(
            "creator_interpretation"
        )
        or {}
    )

    producer_info = (
        creation.get(
            "producer_interpretation"
        )
        or {}
    )

    raw_creator = creation.get(
        "raw_creator"
    )

    raw_producer = creation.get(
        "raw_producer"
    )

    browser = creator_info.get(
        "browser_family"
    )

    browser_version = creator_info.get(
        "browser_version"
    )

    operating_system = creator_info.get(
        "operating_system"
    )

    architecture = creator_info.get(
        "architecture"
    )

    rendering = creator_info.get(
        "rendering_family"
    )

    engine = producer_info.get(
        "engine"
    )

    engine_version = producer_info.get(
        "engine_version"
    )

    family = producer_info.get(
        "family"
    )

    if browser and browser_version:
        browser_trace = (
            f"{browser} {browser_version}"
        )
    else:
        browser_trace = browser

    if engine and engine_version:
        pdf_engine = (
            f"{engine} {engine_version}"
        )
    else:
        pdf_engine = engine

    generation_family = (
        family
        or browser
        or engine
        or "UNKNOWN"
    )

    observations: list[
        dict[str, str]
    ] = []

    if browser and engine == "Skia/PDF":
        observations.append(
            _observation(
                "generation",
                "CONSISTENT",
                "Browser and PDF engine agree",
                (
                    "Browser metadata and the "
                    "Skia/PDF producer trace are "
                    "consistent with a Chromium-"
                    "family PDF workflow."
                ),
                (
                    "Creator and Producer "
                    "metadata"
                ),
            )
        )

    elif browser and engine:
        observations.append(
            _observation(
                "generation",
                "REVIEW",
                "Multiple software traces",
                (
                    "Creator and Producer identify "
                    "different software families. "
                    "This can be legitimate when a "
                    "document passes through more "
                    "than one application."
                ),
                (
                    "Creator and Producer "
                    "metadata"
                ),
            )
        )

    else:
        observations.append(
            _observation(
                "generation",
                "UNKNOWN",
                "Generation workflow incomplete",
                (
                    "There is not enough software "
                    "metadata to correlate Creator "
                    "and Producer traces."
                ),
                "Document metadata",
            )
        )

    if operating_system:
        observations.append(
            _observation(
                "environment",
                "CONSISTENT",
                "Operating-system trace present",
                (
                    f"Creator metadata declares "
                    f"{operating_system}."
                ),
                "Creator metadata",
            )
        )
    else:
        observations.append(
            _observation(
                "environment",
                "UNKNOWN",
                "Operating system unknown",
                (
                    "No reliable operating-system "
                    "trace was extracted."
                ),
                "Creator metadata",
            )
        )

    if architecture:
        observations.append(
            _observation(
                "environment",
                "CONSISTENT",
                "Architecture trace present",
                (
                    f"Creator metadata declares "
                    f"{architecture}."
                ),
                "Creator metadata",
            )
        )

    signatures = (
        analysis.get("signatures")
        or {}
    )

    signature_count = _count(
        signatures.get(
            "byte_range_count"
        )
    )

    if signature_count:
        observations.append(
            _observation(
                "signature",
                "REVIEW",
                "Digital signature structure",
                (
                    f"{signature_count} ByteRange "
                    "structure(s) were detected. "
                    "Cryptographic signature "
                    "validation has not been "
                    "performed."
                ),
                "PDF ByteRange structures",
            )
        )
    else:
        observations.append(
            _observation(
                "signature",
                "UNKNOWN",
                "No signature provenance",
                (
                    "No PDF ByteRange signature "
                    "structure was detected."
                ),
                "PDF structure",
            )
        )

    possible_updates = _count(
        revisions.get(
            "possible_incremental_updates"
        )
    )

    revision_candidates = (
        revisions.get(
            "revision_candidates"
        )
        or revisions.get(
            "revisions"
        )
        or []
    )

    if possible_updates:
        observations.append(
            _observation(
                "history",
                "REVIEW",
                "Incremental history present",
                (
                    f"{possible_updates} possible "
                    "incremental update(s) were "
                    "reported. Incremental updates "
                    "can result from normal editing, "
                    "signing, or other PDF changes."
                ),
                "Revision Intelligence",
            )
        )
    else:
        observations.append(
            _observation(
                "history",
                "CONSISTENT",
                "No additional revision reported",
                (
                    "Revision Intelligence did not "
                    "report a possible incremental "
                    "update."
                ),
                "Revision Intelligence",
            )
        )

    created = (
        creation.get("timestamps")
        or {}
    ).get("created")

    modified = (
        creation.get("timestamps")
        or {}
    ).get("modified")

    if created and modified:
        if str(created) == str(modified):
            observations.append(
                _observation(
                    "timestamps",
                    "CONSISTENT",
                    "Creation and modification match",
                    (
                        "The declared creation and "
                        "modification timestamps are "
                        "identical."
                    ),
                    "Document metadata",
                )
            )
        else:
            observations.append(
                _observation(
                    "timestamps",
                    "REVIEW",
                    "Timestamps differ",
                    (
                        "Creation and modification "
                        "timestamps differ. This can "
                        "be expected after a normal "
                        "save or edit."
                    ),
                    "Document metadata",
                )
            )
    else:
        observations.append(
            _observation(
                "timestamps",
                "UNKNOWN",
                "Timestamp correlation incomplete",
                (
                    "Both creation and modification "
                    "timestamps were not available."
                ),
                "Document metadata",
            )
        )

    c2pa = _c2pa_evidence(data)

    if c2pa["detected"]:
        observations.append(
            _observation(
                "provenance",
                "REVIEW",
                "Possible Content Credentials",
                (
                    "C2PA-related markers were "
                    "detected. Dedicated manifest "
                    "parsing and cryptographic "
                    "validation are required."
                ),
                "Raw PDF byte scan",
            )
        )
    else:
        observations.append(
            _observation(
                "provenance",
                "UNKNOWN",
                "Content Credentials not detected",
                (
                    "No C2PA-related markers were "
                    "found by the V1 scan. Their "
                    "absence does not establish "
                    "whether the document is "
                    "authentic or AI-generated."
                ),
                "Raw PDF byte scan",
            )
        )

    counts = {
        "consistent": sum(
            item["status"] == "CONSISTENT"
            for item in observations
        ),
        "review": sum(
            item["status"] == "REVIEW"
            for item in observations
        ),
        "inconsistent": sum(
            item["status"] == "INCONSISTENT"
            for item in observations
        ),
        "unknown": sum(
            item["status"] == "UNKNOWN"
            for item in observations
        ),
    }

    if counts["inconsistent"]:
        assessment = "INCONSISTENCIES DETECTED"
    elif counts["review"]:
        assessment = "REVIEW RECOMMENDED"
    else:
        assessment = "NO MAJOR CONFLICT DETECTED"

    timeline = []

    if raw_creator or raw_producer:
        timeline.append(
            {
                "stage": "Creation traces",
                "detail": (
                    raw_creator
                    or raw_producer
                ),
            }
        )

    timeline.append(
        {
            "stage": "Initial PDF state",
            "detail": (
                "Current structural evidence "
                "was inspected."
            ),
        }
    )

    if possible_updates:
        timeline.append(
            {
                "stage": "Incremental updates",
                "detail": (
                    f"{possible_updates} possible "
                    "update(s) reported."
                ),
            }
        )

    if signature_count:
        timeline.append(
            {
                "stage": "Signature structure",
                "detail": (
                    f"{signature_count} ByteRange "
                    "structure(s) detected."
                ),
            }
        )

    timeline.append(
        {
            "stage": "Current document",
            "detail": (
                "This is the state analyzed by "
                "DocSleuth."
            ),
        }
    )

    return {
        "assessment": {
            "status": assessment,
            "counts": counts,
            "total_observations":
                len(observations),
            "statement": (
                "This assessment correlates "
                "forensic observations. It does "
                "not establish authenticity, "
                "authorship, or intent."
            ),
        },
        "fingerprint": {
            "generation_family":
                generation_family,
            "browser": browser_trace,
            "operating_system":
                operating_system,
            "architecture": architecture,
            "rendering_engine": rendering,
            "pdf_engine": pdf_engine,
            "raw_creator": raw_creator,
            "raw_producer": raw_producer,
        },
        "content_credentials": c2pa,
        "signature": {
            "structures_detected":
                signature_count,
            "cryptographically_validated":
                False,
            "validation_status":
                "NOT PERFORMED",
        },
        "revision": {
            "possible_incremental_updates":
                possible_updates,
            "candidate_count":
                len(revision_candidates),
        },
        "observations": observations,
        "timeline": timeline,
        "limitations": [
            (
                "Metadata can be edited or "
                "removed and is not proof of "
                "authorship."
            ),
            (
                "C2PA V1 performs marker "
                "detection only; manifest and "
                "signature validation are not "
                "performed."
            ),
            (
                "PDF ByteRange detection does "
                "not validate a digital "
                "signature."
            ),
            (
                "Incremental updates can occur "
                "during legitimate PDF editing "
                "and signing."
            ),
        ],
    }
