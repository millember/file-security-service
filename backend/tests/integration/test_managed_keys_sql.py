from dataclasses import replace
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from file_security.application.services.malware_scan_service import MalwareScanService
from file_security.cli import bootstrap_admin
from file_security.domain.errors import InspectionUnavailableError
from file_security.infrastructure.clamav import DisabledScanner
from file_security.infrastructure.files import LocalUploadStore
from file_security.infrastructure.persistence.database import SessionLocal
from file_security.infrastructure.persistence.models import ApiKey, FileAudit, Project
from file_security.infrastructure.persistence.repositories.api_keys import SqlApiKeyRepository
from file_security.infrastructure.persistence.unit_of_work import SqlUnitOfWork
from file_security.main import create_app
from tests.pdf_sample import sample_pdf

pytestmark = pytest.mark.integration


@pytest.fixture
def sql_app(tmp_path):
    app = create_app()
    app.state.container.scanner = DisabledScanner()
    app.state.container.malware_service = MalwareScanService(
        app.state.container.scanner, enabled=False
    )
    app.state.container.settings = replace(
        app.state.container.settings, clamav_enabled=False, policy_version=uuid4().hex
    )
    app.state.container.upload_store = LocalUploadStore(tmp_path)
    return app


def post_file(client, secret):
    return client.post(
        "/v1/files/inspect",
        headers={"Authorization": f"Bearer {secret}"},
        data={"profile": "document"},
        files={"file": ("test.pdf", sample_pdf(), "application/pdf")},
    )


def test_bootstrap_admin_to_revoke_sql(sql_app, capsys):
    bootstrap_admin()
    admin_secret = capsys.readouterr().out.strip()
    client = TestClient(sql_app, headers={"Authorization": f"Bearer {admin_secret}"})
    code = "integration-" + uuid4().hex
    created = client.post(
        "/v1/admin/api-keys",
        json={
            "project_code": code,
            "project_name": "RS Alabuga",
            "name": "backend",
            "scopes": ["files.inspect"],
        },
    )
    assert created.status_code == 200
    key = created.json()
    for _ in range(2):
        response = post_file(client, key["api_key"])
        assert response.status_code == 200
        assert response.content == sample_pdf()
        assert response.headers["x-malware-scan"] == "disabled"
    with SessionLocal() as session:
        audits = session.scalars(
            select(FileAudit).where(FileAudit.project == code).order_by(FileAudit.id)
        ).all()
        assert [a.cache_hit for a in audits] == [False, True]
        assert all(a.inspection_mode == "full" for a in audits)
        assert all(a.file_format == "pdf" for a in audits)
        assert all(a.sha256 == sha256(sample_pdf()).hexdigest() for a in audits)
        assert all(a.duration_ms is not None for a in audits)
        assert len({a.request_id for a in audits if a.request_id is not None}) == 2
        row = session.scalar(select(ApiKey).where(ApiKey.key_prefix == key["key_prefix"]))
        assert row.last_used_at is not None
        assert row.secret_hash != key["api_key"].partition(".")[2]
    assert client.get("/v1/admin/api-keys").status_code == 200
    assert client.post(f"/v1/admin/api-keys/{key['id']}/revoke").status_code == 204
    assert post_file(client, key["api_key"]).status_code == 401
    assert list(sql_app.state.container.upload_store._work_dir.iterdir()) == []


def test_rotation_is_atomic_on_sql_failure(sql_app, monkeypatch):
    container = sql_app.state.container
    code = "rollback-" + uuid4().hex
    key = container.create_api_key().execute(
        project_code=code,
        project_name="Rollback",
        name="old",
        environment="dev",
        scopes=frozenset({"files.inspect"}),
    )

    def fail(*args, **kwargs):
        raise RuntimeError("injected revoke failure")

    monkeypatch.setattr(SqlApiKeyRepository, "revoke", fail)
    with pytest.raises(RuntimeError, match="injected revoke failure"):
        container.rotate_api_key().execute(key.id)
    with SessionLocal() as session:
        project = session.scalar(select(Project).where(Project.code == code))
        keys = session.scalars(select(ApiKey).where(ApiKey.project_id == project.id)).all()
        assert len(keys) == 1 and keys[0].id == key.id and keys[0].enabled


def test_expiry_project_status_and_rotation_sql(sql_app):
    container = sql_app.state.container
    key = container.create_api_key().execute(
        project_code="expiry-" + uuid4().hex,
        project_name="Expiry",
        name="api",
        environment="live",
        scopes=frozenset({"files.inspect"}),
        expires_at=datetime.now(UTC) + timedelta(days=1),
    )
    rotated = container.rotate_api_key().execute(key.id)
    assert container.authenticate_api_key().execute(key.secret) is None
    assert container.authenticate_api_key().execute(rotated.secret) is not None
    with SessionLocal() as session:
        row = session.get(ApiKey, rotated.id)
        row.expires_at = datetime.now(UTC) - timedelta(seconds=1)
        session.commit()
    assert container.authenticate_api_key().execute(rotated.secret) is None
    with SessionLocal() as session:
        row = session.get(ApiKey, rotated.id)
        row.expires_at = None
        row.project.enabled = False
        session.commit()
    assert container.authenticate_api_key().execute(rotated.secret) is None


def test_uow_rolls_back_uncommitted_and_closes():
    code = "uncommitted-" + uuid4().hex
    uow = SqlUnitOfWork()
    with uow:
        uow.projects.add(project_id=uuid4(), code=code, name="Uncommitted")
    with SessionLocal() as session:
        assert (
            session.scalar(select(func.count()).select_from(Project).where(Project.code == code))
            == 0
        )
    with pytest.raises(RuntimeError, match="not active"):
        uow.commit()


def test_failed_scan_removes_normalized_upload(sql_app):
    from io import BytesIO

    from PIL import Image

    class UnavailableScanner(DisabledScanner):
        def scan(self, path):
            raise InspectionUnavailableError(reason="test unavailable")

    container = sql_app.state.container
    container.scanner = UnavailableScanner()
    container.malware_service = MalwareScanService(container.scanner)
    key = container.create_api_key().execute(
        project_code="cleanup-" + uuid4().hex,
        project_name="Cleanup",
        name="api",
        environment="dev",
        scopes=frozenset({"files.inspect"}),
    )
    buffer = BytesIO()
    Image.new("RGB", (8, 8)).save(buffer, format="JPEG")
    response = TestClient(sql_app).post(
        "/v1/files/inspect",
        headers={"Authorization": f"Bearer {key.secret}"},
        data={"profile": "photo"},
        files={"file": ("photo.jpg", buffer.getvalue(), "image/jpeg")},
    )
    assert response.status_code == 503
    assert list(container.upload_store._work_dir.iterdir()) == []
