from __future__ import annotations

import re
from typing import Any

EOF_RE = re.compile(rb"%%EOF")
STARTXREF_RE = re.compile(
    rb"startxref\s+(\d+)",
    re.MULTILINE,
)
OBJECT_RE = re.compile(
    rb"(?m)(\d+)\s+(\d+)\s+obj\b"
)


def _revision_boundaries(
    data: bytes,
) -> list[int]:
    """
    Return physical boundaries ending immediately after each
    %%EOF marker.

    This is structural evidence only. A boundary does not by
    itself prove that a revision was malicious or improper.
    """

    boundaries: list[int] = []

    for match in EOF_RE.finditer(data):
        end = match.end()

        # Include the line ending after %%EOF when present.
        if data[end:end + 2] == b"\r\n":
            end += 2
        elif data[end:end + 1] in (b"\r", b"\n"):
            end += 1

        boundaries.append(end)

    return boundaries


def _objects_in_range(
    data: bytes,
    start: int,
    end: int,
) -> list[dict[str, int]]:
    objects: list[dict[str, int]] = []

    for match in OBJECT_RE.finditer(
        data,
        start,
        end,
    ):
        objects.append(
            {
                "object": int(match.group(1)),
                "generation": int(match.group(2)),
                "offset": match.start(),
            }
        )

    return objects


def _startxref_in_range(
    data: bytes,
    start: int,
    end: int,
) -> list[dict[str, int]]:
    entries: list[dict[str, int]] = []

    for match in STARTXREF_RE.finditer(
        data,
        start,
        end,
    ):
        entries.append(
            {
                "declared_xref_offset": int(
                    match.group(1)
                ),
                "marker_offset": match.start(),
            }
        )

    return entries


def analyze_revisions(
    data: bytes,
) -> dict[str, Any]:
    boundaries = _revision_boundaries(data)

    result: dict[str, Any] = {
        "revision_count": 0,
        "incremental_update_count": 0,
        "multiple_revisions_detected": False,
        "recoverable_states_detected": False,
        "revisions": [],
        "changes": [],
        "interpretation": {
            "status": "UNKNOWN",
            "summary": (
                "Revision structure could not be "
                "reliably determined."
            ),
            "tampering_proven": False,
        },
    }

    if not boundaries:
        result["interpretation"] = {
            "status": "NO_EOF",
            "summary": (
                "No standard %%EOF revision boundary "
                "was detected."
            ),
            "tampering_proven": False,
        }
        return result

    previous_boundary = 0
    previous_object_keys: set[
        tuple[int, int]
    ] = set()

    revisions: list[dict[str, Any]] = []
    changes: list[dict[str, Any]] = []

    for index, boundary in enumerate(
        boundaries,
        start=1,
    ):
        segment_start = previous_boundary

        segment_objects = _objects_in_range(
            data,
            segment_start,
            boundary,
        )

        cumulative_objects = _objects_in_range(
            data,
            0,
            boundary,
        )

        xrefs = _startxref_in_range(
            data,
            segment_start,
            boundary,
        )

        cumulative_keys = {
            (
                item["object"],
                item["generation"],
            )
            for item in cumulative_objects
        }

        segment_keys = {
            (
                item["object"],
                item["generation"],
            )
            for item in segment_objects
        }

        new_keys = (
            cumulative_keys
            - previous_object_keys
        )

        repeated_keys = (
            segment_keys
            & previous_object_keys
        )

        revision = {
            "revision": index,
            "kind": (
                "ORIGINAL"
                if index == 1
                else "INCREMENTAL_UPDATE"
            ),
            "start_offset": segment_start,
            "end_offset": boundary,
            "revision_bytes": (
                boundary - segment_start
            ),
            "document_size_at_revision": boundary,
            "objects_in_segment": len(
                segment_objects
            ),
            "objects_visible_by_marker": len(
                cumulative_objects
            ),
            "new_object_markers": len(
                new_keys
            ),
            "repeated_object_markers": len(
                repeated_keys
            ),
            "startxref_entries": xrefs,
            "recoverable_prefix": (
                index < len(boundaries)
            ),
        }

        revisions.append(revision)

        if index > 1:
            changes.append(
                {
                    "from_revision": index - 1,
                    "to_revision": index,
                    "bytes_added": (
                        boundary
                        - previous_boundary
                    ),
                    "new_object_markers": len(
                        new_keys
                    ),
                    "repeated_object_markers": len(
                        repeated_keys
                    ),
                    "interpretation": (
                        "Repeated object numbers can "
                        "be consistent with objects "
                        "being superseded by an "
                        "incremental update."
                        if repeated_keys
                        else (
                            "No previously observed "
                            "object numbers were "
                            "repeated in this segment."
                        )
                    ),
                }
            )

        previous_object_keys = (
            cumulative_keys
        )

        previous_boundary = boundary

    trailing_bytes = (
        len(data) - boundaries[-1]
    )

    result["revision_count"] = len(
        revisions
    )

    result["incremental_update_count"] = max(
        0,
        len(revisions) - 1,
    )

    result[
        "multiple_revisions_detected"
    ] = len(revisions) > 1

    result[
        "recoverable_states_detected"
    ] = len(revisions) > 1

    result["revisions"] = revisions
    result["changes"] = changes
    result["trailing_bytes_after_last_eof"] = (
        trailing_bytes
    )

    if len(revisions) == 1:
        result["interpretation"] = {
            "status": "SINGLE_REVISION",
            "summary": (
                "One standard PDF revision boundary "
                "was detected."
            ),
            "tampering_proven": False,
        }
    else:
        result["interpretation"] = {
            "status": "MULTIPLE_REVISIONS",
            "summary": (
                f"{len(revisions)} physical PDF "
                "revision boundaries were detected. "
                "This is consistent with incremental "
                "updates. Multiple revisions alone "
                "do not demonstrate tampering."
            ),
            "tampering_proven": False,
        }

    return result
