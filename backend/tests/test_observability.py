import pytest
from fastapi.testclient import TestClient

from file_security.main import app
from tests.test_managed_keys import create_key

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


def test_metrics_requires_scope(managed_app) -> None:
    app, _ = managed_app
    client = TestClient(app)
    assert client.get("/v1/metrics").status_code == 401
    wrong = create_key(app)
    assert (
        client.get("/v1/metrics", headers={"Authorization": f"Bearer {wrong.secret}"}).status_code
        == 403
    )
    key = create_key(app, frozenset({"metrics.read"}))
    response = client.get("/v1/metrics", headers={"Authorization": f"Bearer {key.secret}"})
    assert response.status_code == 200
    assert "text/plain" in response.headers["content-type"]
