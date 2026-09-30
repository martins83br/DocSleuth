from __future__ import annotations

import re
from pathlib import Path

ALLOWED_EXTENSIONS = {".pdf"}

SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


def sanitize_filename(filename: str) -> str:
    name = Path(filename).name
    name = SAFE_NAME_RE.sub("_", name).strip("._")
    return name[:180] or "document"


def get_extension(filename: str) -> str:
    return Path(filename).suffix.lower()


def validate_extension(filename: str) -> str:
    extension = get_extension(filename)

    if extension not in ALLOWED_EXTENSIONS:
        raise ValueError("DocSleuth currently analyzes PDF documents only.")

    return extension


def detect_document_type(data: bytes) -> str:
    if data.startswith(b"%PDF-"):
        return "pdf"

    if data.startswith(bytes.fromhex("D0CF11E0A1B11AE1")):
        return "doc"

    if data.startswith(b"PK\x03\x04"):
        return "docx"

    return "unknown"


def extension_matches_type(extension: str, detected_type: str) -> bool:
    return extension.lstrip(".") == detected_type


def security_headers() -> dict[str, str]:
    return {
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
        "Cross-Origin-Opener-Policy": "same-origin",
        "Cross-Origin-Resource-Policy": "same-origin",
        "Content-Security-Policy": (
            "default-src 'self'; "
            "img-src 'self' data:; "
            "style-src 'self' 'unsafe-inline'; "
            "script-src 'self'; "
            "connect-src 'self'; "
            "font-src 'self'; "
            "object-src 'none'; "
            "frame-src 'none'; "
            "base-uri 'none'; "
            "form-action 'self'; "
            "frame-ancestors 'none'"
        ),
    }
