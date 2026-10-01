from fastapi.testclient import TestClient

from file_security.main import app

client = TestClient(app)

def test_health_live() -> None:
    response = client.get("/health/live")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}

def test_upload_returns_same_bytes() -> None:
    response = client.post(
        "/v1/files/inspect",
        files={"file": ("hello.txt", b"hello", "text/plain")},
    )
    assert response.status_code == 200
    assert response.content == b"hello"

def test_empty_upload_is_rejected() -> None:
    response = client.post(
        "/v1/files/inspect",
        files={"file": ("empty.txt", b"", "text/plain")},
    )
    assert response.status_code == 400