from dataclasses import replace
from uuid import UUID, uuid4

from fastapi.testclient import TestClient

from tests.pdf_sample import sample_pdf
from tests.test_managed_keys import create_key


def test_batch_preserves_order_and_cleans_files(managed_app):
    app, state = managed_app
    container = app.state.container
    key = create_key(app, frozenset({"files.inspect.batch"}))
    request_id = str(uuid4())
    response = TestClient(app).post(
        "/v1/files/inspect-batch",
        headers={"Authorization": f"Bearer {key.secret}", "X-Request-ID": request_id},
        data={"profile": "document", "mode": "structure"},
        files=[
            ("files", ("broken.pdf", b"invalid")),
            ("files", ("valid.pdf", sample_pdf())),
        ],
    )
    assert response.status_code == 200
    assert response.headers["X-Request-ID"] == request_id
    items = response.json()["items"]
    assert [(item["index"], item["accepted"]) for item in items] == [(0, False), (1, True)]
    assert items[1]["format"] == "pdf"
    assert state.audits[0].request_id == f"{request_id}:1"
    assert list(container.upload_store._work_dir.iterdir()) == []


def test_batch_scope_and_total_size_limit(managed_app):
    app, _ = managed_app
    container = app.state.container
    container.settings = replace(container.settings, batch_max_total_bytes=5)
    client = TestClient(app)
    key = create_key(app)
    kwargs = {
        "data": {"profile": "document"},
        "files": [("files", ("file.pdf", b"123456"))],
    }
    assert client.post("/v1/files/inspect-batch", **kwargs).status_code == 401
    wrong = client.post(
        "/v1/files/inspect-batch", headers={"Authorization": f"Bearer {key.secret}"}, **kwargs
    )
    assert wrong.status_code == 403
    batch_key = create_key(app, frozenset({"files.inspect.batch"}))
    response = client.post(
        "/v1/files/inspect-batch",
        headers={"Authorization": f"Bearer {batch_key.secret}", "X-Request-ID": "bad id"},
        **kwargs,
    )
    assert response.status_code == 413
    assert str(UUID(response.headers["X-Request-ID"])) == response.headers["X-Request-ID"]


def test_validation_error_uses_documented_contract(managed_app):
    app, _ = managed_app
    key = create_key(app, frozenset({"files.inspect"}))
    response = TestClient(app).post(
        "/v1/files/inspect",
        headers={"Authorization": f"Bearer {key.secret}"},
        data={"profile": "unexpected-user-value"},
        files={"file": ("document.pdf", sample_pdf())},
    )
    assert response.status_code == 422
    assert response.json() == {
        "code": "validation_error",
        "detail": "Некорректные параметры запроса.",
        "request_id": response.headers["X-Request-ID"],
    }
    assert "unexpected-user-value" not in response.text
