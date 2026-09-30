from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_home():
    response = client.get("/")

    assert response.status_code == 200
    assert "DocSleuth" in response.text


def test_health():
    response = client.get("/api/health")

    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_reject_unsupported_extension():
    response = client.post(
        "/api/analyze",
        files={
            "file": (
                "malware.exe",
                b"MZ",
                "application/octet-stream",
            )
        },
    )

    assert response.status_code == 415


def test_reject_fake_pdf():
    response = client.post(
        "/api/analyze",
        files={
            "file": (
                "fake.pdf",
                b"This is not really a PDF.",
                "application/pdf",
            )
        },
    )

    assert response.status_code == 415


def test_security_headers():
    response = client.get("/")

    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
