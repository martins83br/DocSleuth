from __future__ import annotations

import re
from io import BytesIO
from typing import Any

from pypdf import PdfReader

IMAGE_RE = re.compile(
    rb"/Subtype\s*/Image\b"
)

FONT_RE = re.compile(
    rb"/Type\s*/Font\b"
)

FORM_RE = re.compile(
    rb"/AcroForm\b"
)

XFA_RE = re.compile(
    rb"/XFA\b"
)

ANNOT_RE = re.compile(
    rb"/Annots\b"
)

JAVASCRIPT_RE = re.compile(
    rb"/(?:JavaScript|JS)\b"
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
    rb"/EmbeddedFile\b"
)

OPTIONAL_CONTENT_RE = re.compile(
    rb"/OCG\b|/OCProperties\b"
)

RENDER_MODE_RE = re.compile(
    rb"\b3\s+Tr\b"
)

WHITE_TEXT_RE = re.compile(
    rb"(?:1(?:\.0+)?\s+){3}(?:rg|RG)\b"
)

ZERO_FONT_RE = re.compile(
    rb"\b0(?:\.0+)?\s+Tf\b"
)


def _safe_extract_text(
    reader: PdfReader,
) -> tuple[int, int, list[dict[str, Any]]]:
    total_chars = 0
    pages_with_text = 0
    pages: list[dict[str, Any]] = []

    try:
        page_count = len(reader.pages)
    except Exception:
        return 0, 0, []

    for index in range(page_count):
        chars = 0

        try:
            text = (
                reader.pages[index].extract_text()
                or ""
            )

            normalized = "".join(
                character
                for character in text
                if not character.isspace()
            )

            chars = len(normalized)

        except Exception:
            chars = 0

        if chars:
            pages_with_text += 1

        total_chars += chars

        pages.append(
            {
                "page": index + 1,
                "text_characters": chars,
                "has_extractable_text": bool(chars),
            }
        )

    return (
        total_chars,
        pages_with_text,
        pages,
    )


def analyze_content_intelligence(
    data: bytes,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "classification": "UNKNOWN",
        "classification_confidence": "LOW",
        "summary": (
            "Document content type could not "
            "be reliably classified."
        ),
        "page_count": None,
        "text_characters": 0,
        "pages_with_text": 0,
        "pages_without_text": 0,
        "image_markers": len(
            IMAGE_RE.findall(data)
        ),
        "font_markers": len(
            FONT_RE.findall(data)
        ),
        "forms": {
            "acroform_markers": len(
                FORM_RE.findall(data)
            ),
            "xfa_markers": len(
                XFA_RE.findall(data)
            ),
        },
        "interactive_content": {
            "javascript_markers": len(
                JAVASCRIPT_RE.findall(data)
            ),
            "open_action_markers": len(
                OPEN_ACTION_RE.findall(data)
            ),
            "additional_action_markers": len(
                AA_RE.findall(data)
            ),
            "launch_markers": len(
                LAUNCH_RE.findall(data)
            ),
            "annotation_markers": len(
                ANNOT_RE.findall(data)
            ),
            "embedded_file_markers": len(
                EMBEDDED_RE.findall(data)
            ),
        },
        "hidden_content_indicators": {
            "optional_content_markers": len(
                OPTIONAL_CONTENT_RE.findall(data)
            ),
            "invisible_text_render_mode_markers": len(
                RENDER_MODE_RE.findall(data)
            ),
            "white_text_color_markers": len(
                WHITE_TEXT_RE.findall(data)
            ),
            "zero_font_size_markers": len(
                ZERO_FONT_RE.findall(data)
            ),
        },
        "pages": [],
        "findings": [],
        "limitations": [
            (
                "Marker counts are structural indicators "
                "and are not proof of malicious or "
                "intentionally hidden content."
            ),
            (
                "Text extraction results depend on PDF "
                "encoding, fonts, object structure and "
                "parser support."
            ),
        ],
    }

    try:
        reader = PdfReader(
            BytesIO(data),
            strict=False,
        )

        if reader.is_encrypted:
            result["summary"] = (
                "The PDF is encrypted. Content "
                "classification is limited until "
                "the document can be opened."
            )

            result[
                "classification"
            ] = "ENCRYPTED_OR_RESTRICTED"

            return result

        page_count = len(reader.pages)

        (
            text_chars,
            pages_with_text,
            page_details,
        ) = _safe_extract_text(reader)

        result["page_count"] = page_count
        result["text_characters"] = text_chars
        result["pages_with_text"] = (
            pages_with_text
        )
        result["pages_without_text"] = max(
            0,
            page_count - pages_with_text,
        )
        result["pages"] = page_details

        image_count = result["image_markers"]
        font_count = result["font_markers"]

        if page_count == 0:
            classification = "EMPTY_OR_UNUSUAL"
            confidence = "LOW"
            summary = (
                "No standard pages were available "
                "for content classification."
            )

        elif (
            pages_with_text == 0
            and image_count > 0
        ):
            classification = (
                "LIKELY_SCANNED_OR_IMAGE_BASED"
            )
            confidence = "MODERATE"
            summary = (
                "No extractable page text was found "
                "while image objects are present. "
                "This is consistent with a scanned "
                "or image-based PDF."
            )

        elif (
            pages_with_text == page_count
            and text_chars >= 40
        ):
            classification = (
                "LIKELY_DIGITALLY_GENERATED"
            )
            confidence = "MODERATE"
            summary = (
                "Extractable text is present across "
                "the document. This is consistent "
                "with a digitally generated or "
                "OCR-processed PDF."
            )

        elif (
            pages_with_text > 0
            and image_count > 0
        ):
            classification = (
                "MIXED_TEXT_AND_IMAGE"
            )
            confidence = "MODERATE"
            summary = (
                "The document contains both "
                "extractable text and image objects."
            )

        else:
            classification = "UNDETERMINED"
            confidence = "LOW"
            summary = (
                "Available text and image evidence "
                "does not support a stronger "
                "classification."
            )

        result["classification"] = classification
        result[
            "classification_confidence"
        ] = confidence
        result["summary"] = summary

        if font_count == 0 and text_chars > 0:
            result["findings"].append(
                {
                    "type": "OBSERVATION",
                    "label": (
                        "Text extracted with few or "
                        "no raw font markers"
                    ),
                    "detail": (
                        "Parser-extracted text exists "
                        "but conventional raw font "
                        "markers were not observed."
                    ),
                }
            )

    except Exception as exc:
        result["findings"].append(
            {
                "type": "PARSER_LIMITATION",
                "label": (
                    "Content parser encountered "
                    "an exception"
                ),
                "detail": (
                    f"{type(exc).__name__}: {exc}"
                ),
            }
        )

    hidden = result[
        "hidden_content_indicators"
    ]

    hidden_total = sum(
        int(value)
        for value in hidden.values()
    )

    result[
        "hidden_content_indicator_count"
    ] = hidden_total

    interactive = result[
        "interactive_content"
    ]

    active_total = (
        interactive["javascript_markers"]
        + interactive["open_action_markers"]
        + interactive[
            "additional_action_markers"
        ]
        + interactive["launch_markers"]
    )

    result[
        "active_content_indicator_count"
    ] = active_total

    if active_total:
        result["findings"].append(
            {
                "type": "REVIEW",
                "label": (
                    "Active-content indicators detected"
                ),
                "detail": (
                    "JavaScript or automatic-action "
                    "markers are present. Inspect the "
                    "related PDF objects before drawing "
                    "a security conclusion."
                ),
            }
        )

    if hidden_total:
        result["findings"].append(
            {
                "type": "REVIEW",
                "label": (
                    "Potential hidden-content "
                    "indicators detected"
                ),
                "detail": (
                    "One or more structural patterns "
                    "associated with optional or "
                    "non-visible content were found. "
                    "These patterns can also occur in "
                    "legitimate PDFs."
                ),
            }
        )

    return result
