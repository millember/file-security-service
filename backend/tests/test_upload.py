from contextlib import contextmanager
from io import BytesIO
from types import SimpleNamespace
from uuid import uuid4
from zipfile import ZIP_DEFLATED, ZipFile

import pytest
from fastapi.testclient import TestClient
from PIL import Image

from file_security.application.dto.auth import AuthenticatedProject
from file_security.application.services.cached_inspection_service import CachedInspectionService
from file_security.application.services.format_detection_service import FormatDetectionService
from file_security.application.services.inspection_policy_service import InspectionPolicyService
from file_security.application.services.malware_scan_service import MalwareScanService
from file_security.application.services.structure_inspection_service import (
    StructureInspectionService,
)
from file_security.application.use_cases.inspect_file import InspectFileUseCase
from file_security.infrastructure.clamav import ScanResult
from file_security.infrastructure.parser.capacity import ParserCapacity
from file_security.infrastructure.parser.runtime import ProcessParserRuntime
from file_security.infrastructure.system_clock import SystemClock
from file_security.main import app
from file_security.presentation.dependencies import require_project
from tests.fakes import inspection_uow
from tests.pdf_sample import sample_pdf


class CleanScanner:
    def scan(self, path) -> ScanResult:
        return ScanResult(clean=True)

    def version(self) -> str:
        return "clamav-test"


class MemoryRepository:
    def __init__(self) -> None:
        self.verdicts = {}

    def get(self, sha256, policy_version, mode):
        return self.verdicts.get((sha256, policy_version))

    def save(self, verdict) -> None:
        self.verdicts[(verdict.sha256, verdict.policy_version)] = verdict

    def save_audit(self, record) -> None:
        pass


class FakeInspectFileFactory:
    def __init__(self) -> None:
        self.scanner = CleanScanner()
        self.repository = MemoryRepository()

    @contextmanager
    def create(self):
        yield CachedInspectionService(
            structure_service=StructureInspectionService(
                ProcessParserRuntime(capacity=ParserCapacity(1))
            ),
            malware_service=MalwareScanService(self.scanner),
            uow_factory=lambda: inspection_uow(
                self.repository, SimpleNamespace(save=self.repository.save_audit)
            ),
            policy_version="1.0.0-test",
            clock=SystemClock(),
        )


@pytest.fixture(autouse=True)
def use_test_inspection_factory(monkeypatch) -> None:
    factory = FakeInspectFileFactory()

    @contextmanager
    def inspection():
        with factory.create() as service:
            yield InspectFileUseCase(
                upload_store=app.state.container.upload_store,
                policy_service=InspectionPolicyService(),
                format_service=FormatDetectionService(app.state.container.detector),
                inspection_service=service,
            )

    monkeypatch.setattr(app.state.container, "inspect_file", inspection)
    app.dependency_overrides[require_project] = lambda: AuthenticatedProject(
        uuid4(), "upload-test", uuid4(), frozenset({"files.inspect"})
    )
    yield
    app.dependency_overrides.pop(require_project, None)


client = TestClient(app, headers={"Authorization": "Bearer dev-project-token"})


def make_docx() -> bytes:
    buffer = BytesIO()
    with ZipFile(buffer, "w", ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", "<Types />")
        archive.writestr(
            "word/document.xml",
            "<w:document xmlns:w='http://schemas.openxmlformats.org/wordprocessingml/2006/main' />",
        )
    return buffer.getvalue()


def make_jpeg() -> bytes:
    buffer = BytesIO()
    Image.new("RGB", (10, 10), "white").save(buffer, format="JPEG")
    return buffer.getvalue()


def make_png() -> bytes:
    buffer = BytesIO()
    Image.new("RGB", (10, 10), "white").save(buffer, format="PNG")
    return buffer.getvalue()


def make_xlsx() -> bytes:
    buffer = BytesIO()
    with ZipFile(buffer, "w", ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", "<Types />")
        archive.writestr("xl/workbook.xml", "<workbook />")
    return buffer.getvalue()


def test_real_pdf_is_detected() -> None:
    payload = sample_pdf()
    response = client.post(
        "/v1/files/inspect",
        data={"profile": "document"},
        files={"file": ("document.pdf", payload, "text/plain")},
    )
    assert response.status_code == 200
    assert response.content == payload
    assert response.headers["x-detected-format"] == "pdf"
    assert response.headers["content-type"].startswith("application/pdf")


def test_client_content_type_is_not_trusted() -> None:
    payload = make_jpeg()
    response = client.post(
        "/v1/files/inspect",
        data={"profile": "photo"},
        files={"file": ("photo.jpg", payload, "application/x-msdownload")},
    )
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("image/jpeg")


def test_pdf_renamed_to_jpg_is_rejected() -> None:
    response = client.post(
        "/v1/files/inspect",
        data={"profile": "photo"},
        files={"file": ("photo.jpg", b"%PDF-1.7\nbody", "image/jpeg")},
    )
    assert response.status_code == 400
    assert response.json()["code"] == "file_content_mismatch"


def test_random_bytes_with_pdf_extension_are_rejected() -> None:
    response = client.post(
        "/v1/files/inspect",
        data={"profile": "document"},
        files={"file": ("document.pdf", b"not-a-pdf", "application/pdf")},
    )
    assert response.status_code == 400
    assert response.json()["code"] == "file_structure_invalid"


def test_docx_container_is_detected() -> None:
    response = client.post(
        "/v1/files/inspect",
        data={"profile": "document"},
        files={"file": ("document.docx", make_docx(), "application/zip")},
    )
    assert response.status_code == 200
    assert response.headers["x-detected-format"] == "docx"


def test_pdf_without_eof_is_rejected() -> None:
    response = client.post(
        "/v1/files/inspect",
        data={"profile": "document"},
        files={"file": ("document.pdf", b"%PDF-1.7\nbody", "application/pdf")},
    )
    assert response.status_code == 400
    assert response.json()["code"] == "file_structure_invalid"


def test_real_png_is_detected() -> None:
    response = client.post(
        "/v1/files/inspect",
        data={"profile": "photo"},
        files={"file": ("photo.png", make_png(), "image/png")},
    )
    assert response.status_code == 200
    assert response.headers["x-detected-format"] == "png"
    assert response.headers["content-type"].startswith("image/png")


def test_xlsx_has_canonical_mime() -> None:
    response = client.post(
        "/v1/files/inspect",
        data={"profile": "document"},
        files={"file": ("table.xlsx", make_xlsx(), "application/zip")},
    )
    assert response.status_code == 200
    assert response.headers["x-detected-format"] == "xlsx"
    assert response.headers["content-type"].startswith(
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    )
