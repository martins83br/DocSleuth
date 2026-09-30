from __future__ import annotations

import re
from datetime import datetime
from typing import Any

PDF_DATE_RE = re.compile(
    r"^D:(\d{4})(\d{2})?(\d{2})?"
    r"(\d{2})?(\d{2})?(\d{2})?"
    r"(Z|[+-]\d{2}'?\d{2}'?)?$"
)


def _first(value: Any) -> Any:
    if isinstance(value, list):
        return value[0] if value else None
    return value


def _metadata_value(
    analysis: dict[str, Any],
    *names: str,
) -> Any:
    metadata = analysis.get("metadata") or {}
    raw = analysis.get("raw_metadata") or {}

    normalized = {
        str(key).lstrip("/").lower(): value
        for key, value in metadata.items()
    }

    raw_normalized = {
        str(key).lstrip("/").lower(): value
        for key, value in raw.items()
    }

    for name in names:
        key = name.lstrip("/").lower()

        if key in normalized:
            return _first(normalized[key])

        if key in raw_normalized:
            return _first(raw_normalized[key])

    return None


def _friendly_pdf_date(
    value: Any,
) -> dict[str, Any] | None:
    if not value:
        return None

    raw = str(value).strip()

    match = PDF_DATE_RE.match(raw)

    if not match:
        return {
            "raw": raw,
            "display": raw,
            "parsed": False,
        }

    (
        year,
        month,
        day,
        hour,
        minute,
        second,
        timezone,
    ) = match.groups()

    try:
        dt = datetime(
            int(year),
            int(month or 1),
            int(day or 1),
            int(hour or 0),
            int(minute or 0),
            int(second or 0),
        )

        display = dt.strftime(
            "%b %d, %Y · %H:%M:%S"
        )

        if timezone:
            display += f" {timezone}"

        return {
            "raw": raw,
            "display": display,
            "parsed": True,
            "iso_local": dt.isoformat(),
            "timezone": timezone,
        }

    except ValueError:
        return {
            "raw": raw,
            "display": raw,
            "parsed": False,
        }


def _password_state(
    analysis: dict[str, Any],
) -> dict[str, Any]:
    encrypted = bool(
        analysis.get("encrypted")
    )

    parser_valid = bool(
        analysis.get("valid")
        or analysis.get("parser_valid")
    )

    pages = analysis.get("pages")

    password_required = analysis.get(
        "password_required"
    )

    opens_without_password = analysis.get(
        "opens_without_password"
    )

    if password_required is True:
        return {
            "encrypted": True,
            "opening_password": "REQUIRED",
            "opens_without_password": False,
            "inspection": "LIMITED",
            "explanation": (
                "The document requires a password "
                "before protected content can be "
                "fully inspected."
            ),
        }

    if opens_without_password is True:
        return {
            "encrypted": encrypted,
            "opening_password": "NOT REQUIRED",
            "opens_without_password": True,
            "inspection": "AVAILABLE",
            "explanation": (
                "PDF security settings are present, "
                "but the document can be opened "
                "without an opening password."
                if encrypted
                else
                "No opening password requirement "
                "was detected."
            ),
        }

    if encrypted and pages is None:
        return {
            "encrypted": True,
            "opening_password": "UNKNOWN",
            "opens_without_password": None,
            "inspection": "POSSIBLY LIMITED",
            "explanation": (
                "Encryption was detected. The "
                "current evidence is not sufficient "
                "to state whether an opening "
                "password is required."
            ),
        }

    return {
        "encrypted": encrypted,
        "opening_password": (
            "UNKNOWN"
            if encrypted
            else "NOT DETECTED"
        ),
        "opens_without_password": (
            None
            if encrypted
            else True
        ),
        "inspection": (
            "AVAILABLE"
            if parser_valid
            else "LIMITED"
        ),
        "explanation": (
            "No PDF encryption flag was reported."
            if not encrypted
            else
            "PDF encryption is present."
        ),
    }


def _active_content(
    analysis: dict[str, Any],
) -> list[dict[str, Any]]:
    indicators = (
        analysis.get("indicators")
        or {}
    )

    labels = {
        "javascript": "JavaScript",
        "open_action": "OpenAction",
        "additional_actions": "Additional Actions",
        "launch_action": "Launch Action",
        "embedded_file": "Embedded Files",
        "acroform": "AcroForm",
        "uri_action": "URI Actions",
        "submit_form": "SubmitForm",
        "rich_media": "Rich Media",
        "xfa": "XFA Forms",
    }

    found = []

    for key, label in labels.items():
        count = int(
            indicators.get(key) or 0
        )

        if count:
            found.append(
                {
                    "name": label,
                    "count": count,
                }
            )

    return found


def _privacy_profile(
    analysis: dict[str, Any],
    investigation: dict[str, Any],
) -> list[dict[str, Any]]:
    evidence = (
        investigation.get("evidence")
        or {}
    )

    categories = (
        evidence.get("categories")
        or {}
    )

    author = _metadata_value(
        analysis,
        "Author",
    )

    creator = _metadata_value(
        analysis,
        "Creator",
    )

    producer = _metadata_value(
        analysis,
        "Producer",
    )

    creation = _metadata_value(
        analysis,
        "CreationDate",
    )

    modification = _metadata_value(
        analysis,
        "ModDate",
    )

    return [
        {
            "name": "Author identity",
            "exposed": bool(author),
            "value": author,
        },
        {
            "name": "Creator software",
            "exposed": bool(
                creator or producer
            ),
            "value": (
                creator
                or producer
            ),
        },
        {
            "name": "Document timestamps",
            "exposed": bool(
                creation or modification
            ),
            "value": None,
        },
        {
            "name": "Email addresses",
            "exposed": bool(
                categories.get("emails")
            ),
            "value": None,
        },
        {
            "name": "File-system paths",
            "exposed": bool(
                categories.get(
                    "file_paths"
                )
            ),
            "value": None,
        },
        {
            "name": "External URLs",
            "exposed": bool(
                categories.get("urls")
            ),
            "value": None,
        },
    ]


def _history(
    analysis: dict[str, Any],
) -> dict[str, Any]:
    created = _friendly_pdf_date(
        _metadata_value(
            analysis,
            "CreationDate",
            "CreateDate",
        )
    )

    modified = _friendly_pdf_date(
        _metadata_value(
            analysis,
            "ModDate",
            "ModifyDate",
        )
    )

    updates = (
        analysis.get(
            "incremental_updates"
        )
        or {}
    )

    possible_updates = int(
        updates.get(
            "possible_incremental_updates"
        )
        or 0
    )

    eof_count = int(
        updates.get("eof_count")
        or updates.get("eof_markers")
        or 0
    )

    observations = []

    if created and modified:
        if (
            created.get("iso_local")
            and modified.get("iso_local")
        ):
            if (
                modified["iso_local"]
                < created["iso_local"]
            ):
                observations.append(
                    {
                        "type": "INCONSISTENCY",
                        "title": (
                            "Modification predates "
                            "creation"
                        ),
                        "detail": (
                            "The parsed modification "
                            "timestamp is earlier than "
                            "the creation timestamp."
                        ),
                    }
                )

    if possible_updates > 0:
        observations.append(
            {
                "type": "REVIEW",
                "title": (
                    "Possible previous revision"
                ),
                "detail": (
                    "Evidence consistent with "
                    f"{possible_updates} possible "
                    "incremental PDF update(s) "
                    "was identified. Incremental "
                    "updates can occur during "
                    "normal PDF editing or signing."
                ),
            }
        )

    return {
        "created": created,
        "modified": modified,
        "possible_incremental_updates":
            possible_updates,
        "eof_count": eof_count,
        "observations": observations,
    }


def build_document_intelligence(
    analysis: dict[str, Any],
    investigation: dict[str, Any],
) -> dict[str, Any]:
    title = _metadata_value(
        analysis,
        "Title",
    )

    author = _metadata_value(
        analysis,
        "Author",
    )

    subject = _metadata_value(
        analysis,
        "Subject",
    )

    creator = _metadata_value(
        analysis,
        "Creator",
    )

    producer = _metadata_value(
        analysis,
        "Producer",
    )

    created = _friendly_pdf_date(
        _metadata_value(
            analysis,
            "CreationDate",
            "CreateDate",
        )
    )

    modified = _friendly_pdf_date(
        _metadata_value(
            analysis,
            "ModDate",
            "ModifyDate",
        )
    )

    software_markers = (
        analysis.get(
            "software_markers"
        )
        or []
    )

    workflow_parts = []

    if creator:
        workflow_parts.append(
            str(creator)
        )

    if producer:
        producer_text = str(producer)

        if producer_text not in workflow_parts:
            workflow_parts.append(
                producer_text
            )

    for marker in software_markers:
        if marker not in workflow_parts:
            workflow_parts.append(
                marker
            )

    workflow = (
        " → ".join(workflow_parts)
        if workflow_parts
        else None
    )

    return {
        "metadata": {
            "identity": {
                "title": title,
                "author": author,
                "subject": subject,
            },
            "creation": {
                "created": created,
                "modified": modified,
                "creator": creator,
                "producer": producer,
            },
            "fingerprint": {
                "workflow": workflow,
                "software_markers":
                    software_markers,
                "confidence": (
                    "INFERENCE"
                    if workflow
                    else "UNKNOWN"
                ),
                "explanation": (
                    "The workflow is inferred from "
                    "metadata and software markers. "
                    "It is not proof of authorship."
                    if workflow
                    else
                    "No reliable creation workflow "
                    "could be inferred."
                ),
            },
            "privacy": _privacy_profile(
                analysis,
                investigation,
            ),
        },
        "security": {
            **_password_state(
                analysis
            ),
            "digital_signature_structure":
                bool(
                    (
                        analysis.get(
                            "signatures"
                        )
                        or {}
                    ).get(
                        "byte_range_count"
                    )
                ),
            "active_content":
                _active_content(
                    analysis
                ),
        },
        "history": _history(
            analysis
        ),
    }
