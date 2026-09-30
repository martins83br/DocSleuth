from __future__ import annotations

from typing import Any

from app.analyzers.pdf.analyzer import (
    analyze_pdf,
)
from app.core.security import (
    detect_document_type,
    extension_matches_type,
    get_extension,
)
from app.services.authenticity_intelligence import analyze_authenticity
from app.services.content_intelligence import analyze_content_intelligence
from app.services.creation_intelligence import build_creation_intelligence
from app.services.deep_metadata import analyze_deep_metadata
from app.services.document_intelligence import build_document_intelligence
from app.services.findings import (
    build_findings,
)
from app.services.investigation import (
    build_investigation,
)
from app.services.object_graph import analyze_object_graph
from app.services.pdf_security import analyze_pdf_security
from app.services.revision_intelligence import analyze_revisions
from app.services.threat_intelligence import analyze_threat_intelligence
from app.utils.hashing import (
    calculate_hashes,
)
from app.utils.hexview import (
    hex_preview,
)
from app.utils.strings import (
    extract_ascii_strings,
)


def analyze_document(
    filename: str,
    data: bytes,
) -> dict[str, Any]:
    extension = get_extension(
        filename
    )

    detected_type = (
        detect_document_type(
            data
        )
    )

    result: dict[str, Any] = {
        "identity": {
            "filename":
                filename,
            "extension":
                extension,
            "detected_type":
                detected_type,
            "size_bytes":
                len(data),
            "size_kb":
                round(
                    len(data) / 1024,
                    2,
                ),
            "extension_matches_signature":
                extension_matches_type(
                    extension,
                    detected_type,
                ),
            "magic_bytes":
                data[:16]
                .hex(" ")
                .upper(),
        },

        "hashes":
            calculate_hashes(
                data
            ),

        "analysis": {},

        "findings": [],

        "investigation": {},

        "hex_preview":
            hex_preview(
                data,
                limit=4096,
            ),

        "strings":
            extract_ascii_strings(
                data,
                limit=500,
            ),
    }

    if detected_type == "pdf":
        result["analysis"] = (
            analyze_pdf(
                data
            )
        )

        result["security"] = (
            analyze_pdf_security(
                data
            )
        )

        result["content_intelligence"] = (
            analyze_content_intelligence(
                data
            )
        )


        result["revision_intelligence"] = (
            analyze_revisions(
                data
            )
        )


        result["findings"] = (
            build_findings(
                result[
                    "analysis"
                ]
            )
        )

        result[
            "investigation"
        ] = build_investigation(
            data,
            result["analysis"],
        )

        result[
            "object_graph"
        ] = analyze_object_graph(
            data,
            result["investigation"],
        )

        result[
            "intelligence"
        ] = build_document_intelligence(
            result["analysis"],
            result["investigation"],
        )

        result[
            "creation_intelligence"
        ] = build_creation_intelligence(
            result["analysis"]
        )

        result[
            "deep_metadata"
        ] = analyze_deep_metadata(
            data,
            result["analysis"],
            "pdf",
        )

        result[
            "authenticity"
        ] = analyze_authenticity(
            data,
            result["analysis"],
            result[
                "creation_intelligence"
            ],
            result[
                "revision_intelligence"
            ],
            result["security"],
        )

        result[
            "threat_intelligence"
        ] = analyze_threat_intelligence(
            data,
            result["analysis"],
        )


    else:
        result["analysis"] = {
            "valid": False,
            "errors": [
                (
                    "The file signature "
                    "does not identify a "
                    "supported PDF document."
                )
            ],
        }

    return result
