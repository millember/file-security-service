from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from file_security.domain.scopes import ApiScope


def create_key(app, scopes=frozenset({"files.inspect"}), **kwargs):
    return app.state.container.create_api_key().execute(
        project_code="test-project",
        project_name="Test Project",
        name="backend",
        environment="live",
        scopes=scopes,
        **kwargs,
    )


def upload(client, secret):
    return client.post(
        "/v1/files/inspect",
        headers={"Authorization": f"Bearer {secret}"},
        data={"profile": "document"},
        files={"file": ("a.pdf", b"%PDF-1.7\n%%EOF", "application/pdf")},
    )


@pytest.mark.parametrize(
    "case",
    [
        "valid",
        "malformed",
        "unknown",
        "wrong-secret",
        "revoked",
        "disabled",
        "expired",
        "disabled-project",
        "legacy-prefix",
        "old-global-token",
    ],
)
def test_authentication_cases(managed_app, case):
    app, state = managed_app
    created = create_key(app)
    key = state.keys[created.id]
    secret = created.secret
    if case == "malformed":
        secret = "malformed"
    elif case == "unknown":
        secret = "fsk_live_000000000000.unknown"
    elif case == "wrong-secret":
        secret = created.key_prefix + ".wrong"
    elif case == "old-global-token":
        secret = "dev-project-token"
    elif case == "revoked":
        app.state.container.revoke_api_key().execute(created.id)
    elif case == "disabled":
        state.keys[key.id] = replace(key, enabled=False)
    elif case == "expired":
        state.keys[key.id] = replace(key, expires_at=datetime.now(UTC) - timedelta(seconds=1))
    elif case == "disabled-project":
        state.projects[key.project.id] = replace(key.project, enabled=False)
    elif case == "legacy-prefix":
        prefix = "fsk_live_123456abcdef"
        state.keys[key.id] = replace(key, key_prefix=prefix)
        secret = prefix + "." + created.secret.partition(".")[2]
    principal = app.state.container.authenticate_api_key().execute(secret)
    if case in {"valid", "legacy-prefix"}:
        assert principal.project_code == "test-project"
        assert principal.scopes == frozenset({"files.inspect"})
        assert state.keys[key.id].last_used_at is not None
    else:
        assert principal is None
        assert state.keys[key.id].last_used_at is None
        assert upload(TestClient(app), secret).status_code == 401


def test_admin_create_rotate_revoke_and_list(managed_app):
    app, state = managed_app
    admin = create_key(app, frozenset(scope.value for scope in ApiScope))
    client = TestClient(app, headers={"Authorization": f"Bearer {admin.secret}"})
    response = client.post(
        "/v1/admin/api-keys",
        json={
            "project_code": "rs-alabuga",
            "project_name": "RS Alabuga",
            "name": "backend",
            "scopes": ["files.inspect"],
        },
    )
    assert response.status_code == 200
    created = response.json()
    assert created["shown_once"] is True
    assert len(created["key_prefix"].split("_")[-1]) == 12
    assert all(created["api_key"] != key.secret_hash for key in state.keys.values())
    listed = client.get("/v1/admin/api-keys")
    assert listed.status_code == 200
    assert "api_key" not in listed.text and "secret_hash" not in listed.text
    rotated = client.post(f"/v1/admin/api-keys/{created['id']}/rotate")
    assert rotated.status_code == 200
    assert rotated.json()["id"] != created["id"]
    assert upload(client, created["api_key"]).status_code == 401
    revoked = client.post(f"/v1/admin/api-keys/{rotated.json()['id']}/revoke")
    assert revoked.status_code == 204 and revoked.content == b""
    assert upload(client, rotated.json()["api_key"]).status_code == 401
    assert client.post(f"/v1/admin/api-keys/{rotated.json()['id']}/revoke").status_code == 204


@pytest.mark.parametrize(
    "method,path",
    [
        ("post", "/v1/admin/api-keys"),
        ("get", "/v1/admin/api-keys"),
        ("post", "/v1/admin/api-keys/00000000-0000-0000-0000-000000000001/rotate"),
        ("post", "/v1/admin/api-keys/00000000-0000-0000-0000-000000000001/revoke"),
    ],
)
def test_admin_scopes_required(managed_app, method, path):
    app, _ = managed_app
    key = create_key(app)
    response = TestClient(app).request(
        method, path, headers={"Authorization": f"Bearer {key.secret}"}, json={}
    )
    assert response.status_code == 403


def test_inspection_scope_required(managed_app):
    app, _ = managed_app
    created = create_key(app, frozenset({"admin.api.keys.read"}))
    assert upload(TestClient(app), created.secret).status_code == 403


def test_unknown_key_is_404(managed_app):
    app, _ = managed_app
    key = create_key(app, frozenset({"admin.api.keys.revoke"}))
    client = TestClient(app, headers={"Authorization": f"Bearer {key.secret}"})
    response = client.post("/v1/admin/api-keys/00000000-0000-0000-0000-000000000001/revoke")
    assert response.status_code == 404
    assert response.json()["code"] == "api_key_not_found"


@pytest.mark.parametrize(
    "patch",
    [{"environment": "invalid"}, {"scopes": ["made.up"]}, {"expires_at": "2026-12-01T12:00:00"}],
)
def test_invalid_key_payload_rejected(managed_app, patch):
    app, _ = managed_app
    key = create_key(app, frozenset({"admin.api.keys.create"}))
    payload = dict(project_code="test", project_name="Test", name="key", scopes=["files.inspect"])
    payload.update(patch)
    response = TestClient(app).post(
        "/v1/admin/api-keys", json=payload, headers={"Authorization": f"Bearer {key.secret}"}
    )
    assert response.status_code == 422


def test_rotate_failure_rolls_back(managed_app, monkeypatch):
    app, state = managed_app
    created = create_key(app)

    def fail(*args, **kwargs):
        raise RuntimeError("revoke failed")

    monkeypatch.setattr(app.state.container.api_key_service, "revoke", fail)
    with pytest.raises(RuntimeError, match="revoke failed"):
        app.state.container.rotate_api_key().execute(created.id)
    assert len(state.keys) == 1
    assert state.keys[created.id].enabled
