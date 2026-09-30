from app.core.security import (
    detect_document_type,
    sanitize_filename,
)
from app.utils.hashing import calculate_hashes
from app.utils.hexview import hex_preview


def test_detect_pdf():
    assert detect_document_type(b"%PDF-1.7\n") == "pdf"


def test_detect_doc():
    data = bytes.fromhex("D0CF11E0A1B11AE1")
    assert detect_document_type(data) == "doc"


def test_detect_docx():
    assert detect_document_type(b"PK\x03\x04") == "docx"


def test_unknown_file():
    assert detect_document_type(b"hello world") == "unknown"


def test_filename_sanitization():
    result = sanitize_filename("../../dangerous file.pdf")

    assert result == "dangerous_file.pdf"


def test_sha256():
    hashes = calculate_hashes(b"DocSleuth")

    assert len(hashes["sha256"]) == 64
    assert len(hashes["sha512"]) == 128


def test_hex_preview():
    rows = hex_preview(b"%PDF-1.7")

    assert rows[0]["offset"] == "00000000"
    assert "25 50 44 46" in rows[0]["hex"]
    assert "%PDF-1.7" in rows[0]["ascii"]
