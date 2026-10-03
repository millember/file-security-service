from fastapi.testclient import TestClient

from file_security.main import app

client = TestClient(app)


def test_missing_token_is_rejected() -> None:
    response = client.post(
        "/v1/files/inspect",
        data={"profile": "document"},
        files={"file": ("a.pdf", b"%PDF-1.7\n%%EOF", "application/pdf")},
    )
    assert response.status_code == 401


def test_wrong_token_is_rejected() -> None:
    response = client.post(
        "/v1/files/inspect",
        headers={"Authorization": "Bearer wrong"},
        data={"profile": "document"},
        files={"file": ("a.pdf", b"%PDF-1.7\n%%EOF", "application/pdf")},
    )
    assert response.status_code == 401
