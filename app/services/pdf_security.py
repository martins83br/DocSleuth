from __future__ import annotations

from io import BytesIO
from typing import Any

from pypdf import PdfReader

PASSWORD_REQUIRED = "REQUIRED"  # noqa: S105
PASSWORD_NOT_REQUIRED = "NOT REQUIRED"  # noqa: S105
PASSWORD_UNKNOWN = "UNKNOWN"  # noqa: S105

INSPECTION_AVAILABLE = "AVAILABLE"
INSPECTION_LIMITED = "LIMITED"
INSPECTION_PASSWORD = "PASSWORD REQUIRED"  # noqa: S105


def _read_encryption_dictionary(
    reader: PdfReader,
) -> dict[str, str]:
    details: dict[str, str] = {}

    try:
        encrypt_ref = reader.trailer.get(
            "/Encrypt"
        )

        if not encrypt_ref:
            return details

        try:
            encrypt = (
                encrypt_ref.get_object()
            )
        except (
            AttributeError,
            TypeError,
            ValueError,
        ):
            encrypt = encrypt_ref

        for key in (
            "/Filter",
            "/SubFilter",
            "/V",
            "/R",
            "/Length",
            "/EncryptMetadata",
            "/P",
        ):
            try:
                value = encrypt.get(key)
            except (
                AttributeError,
                TypeError,
                ValueError,
            ):
                continue

            if value is not None:
                details[
                    key.lstrip("/")
                ] = str(value)

    except (
        AttributeError,
        KeyError,
        TypeError,
        ValueError,
    ):
        return details

    return details


def _read_permissions(
    reader: PdfReader,
) -> dict[str, bool]:
    result: dict[str, bool] = {}

    try:
        permissions = getattr(
            reader,
            "user_access_permissions",
            None,
        )
    except (
        AttributeError,
        TypeError,
        ValueError,
    ):
        return result

    if permissions is None:
        return result

    names = (
        "print",
        "modify",
        "extract",
        "add_or_modify",
        "fill_form_fields",
        "extract_text_and_graphics",
        "assemble_document",
        "print_to_representation",
    )

    for name in names:
        try:
            value = getattr(
                permissions,
                name,
                None,
            )
        except (
            AttributeError,
            TypeError,
            ValueError,
        ):
            continue

        if value is not None:
            result[name] = bool(value)

    return result


def analyze_pdf_security(
    data: bytes,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "encrypted": False,
        "opening_password":
            PASSWORD_NOT_REQUIRED,
        "opens_without_password": True,
        "inspection":
            INSPECTION_AVAILABLE,
        "pages_accessible": False,
        "page_count": None,
        "permissions": {},
        "encryption": {},
        "document_access": {
            "status": "UNKNOWN",
            "equivalent": "UNKNOWN",
            "reason": (
                "Document access has not yet "
                "been determined."
            ),
        },
        "errors": [],
    }

    try:
        reader = PdfReader(
            BytesIO(data),
            strict=False,
        )

    except (
        OSError,
        TypeError,
        ValueError,
        KeyError,
        AttributeError,
    ) as exc:
        result["inspection"] = (
            INSPECTION_LIMITED
        )

        result["errors"].append(
            
                "Unable to initialize "
                f"PDF reader: {exc}"
            
        )

        return result

    encrypted = bool(
        reader.is_encrypted
    )

    result["encrypted"] = encrypted

    if not encrypted:
        try:
            result["page_count"] = len(
                reader.pages
            )

            result[
                "pages_accessible"
            ] = True

        except (
            OSError,
            TypeError,
            ValueError,
            KeyError,
            AttributeError,
        ) as exc:
            result["errors"].append(
                
                    "Unable to inspect "
                    f"pages: {exc}"
                
            )

        result["document_access"] = {
            "status": "FULL ACCESS",
            "equivalent": "RW",
            "reason": (
                "No standard PDF encryption "
                "restrictions were detected."
            ),
        }

        return result

    result["opening_password"] = (
        PASSWORD_UNKNOWN
    )

    result[
        "opens_without_password"
    ] = None

    result["inspection"] = (
        INSPECTION_LIMITED
    )

    try:
        unlock_result = (
            reader.decrypt("")
        )

    except (
        OSError,
        TypeError,
        ValueError,
        KeyError,
        AttributeError,
    ):
        unlock_result = 0

    if unlock_result:
        result["opening_password"] = (
            PASSWORD_NOT_REQUIRED
        )

        result[
            "opens_without_password"
        ] = True

        result["inspection"] = (
            INSPECTION_AVAILABLE
        )

        try:
            result["page_count"] = len(
                reader.pages
            )

            result[
                "pages_accessible"
            ] = True

        except (
            OSError,
            TypeError,
            ValueError,
            KeyError,
            AttributeError,
        ) as exc:
            result["errors"].append(
                
                    "PDF opened without an "
                    "opening password, but "
                    "page inspection failed: "
                    f"{exc}"
                
            )

    else:
        result["opening_password"] = (
            PASSWORD_REQUIRED
        )

        result[
            "opens_without_password"
        ] = False

        result["inspection"] = (
            INSPECTION_PASSWORD
        )

    result["encryption"] = (
        _read_encryption_dictionary(
            reader
        )
    )

    if result[
        "opens_without_password"
    ]:
        result["permissions"] = (
            _read_permissions(
                reader
            )
        )

        permissions = result["permissions"]

        modification_keys = (
            "modify",
            "add_or_modify",
            "fill_form_fields",
            "assemble_document",
        )

        modification_values = [
            permissions[key]
            for key in modification_keys
            if key in permissions
        ]

        if (
            modification_values
            and not any(modification_values)
        ):
            result["document_access"] = {
                "status": "RESTRICTED",
                "equivalent": "RO",
                "reason": (
                    "The PDF declares restrictions "
                    "on document modification."
                ),
            }

        elif (
            modification_values
            and any(modification_values)
        ):
            result["document_access"] = {
                "status": "EDITING ALLOWED",
                "equivalent": "RW",
                "reason": (
                    "The inspected PDF permission "
                    "flags allow document editing."
                ),
            }

        else:
            result["document_access"] = {
                "status": "UNKNOWN",
                "equivalent": "UNKNOWN",
                "reason": (
                    "The document opened, but its "
                    "editing permissions could not "
                    "be reliably determined."
                ),
            }

    else:
        result["document_access"] = {
            "status": "PASSWORD REQUIRED",
            "equivalent": "UNKNOWN",
            "reason": (
                "The PDF requires an opening "
                "password, so editing permissions "
                "could not be fully inspected."
            ),
        }

    return result
