import pytest
from fastapi.testclient import TestClient

from file_security.main import app

client = TestClient(app)


class ReadyScanner:
    def ping(self) -> bool:
        return True


@pytest.fixture(autouse=True)
def use_ready_scanner(monkeypatch) -> None:
    monkeypatch.setattr(app.state.container, "scanner", ReadyScanner())
    monkeypatch.setattr(app.state, "database_is_ready", lambda: True)


def test_liveness() -> None:
    response = client.get("/v1/health/live")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_readiness() -> None:
    response = client.get("/v1/health/ready")
    assert response.status_code == 200


def test_metrics() -> None:
    response = client.get("/v1/metrics")
    assert response.status_code == 200
    assert "text/plain" in response.headers["content-type"]
