from fastapi.testclient import TestClient

from file_security.main import app

client = TestClient(app)


def test_health_live() -> None:
    response = client.get("/v1/health/live")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
