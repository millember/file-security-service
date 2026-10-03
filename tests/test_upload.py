from io import BytesIO
from zipfile import ZIP_DEFLATED, ZipFile

import pytest
from fastapi.testclient import TestClient
from PIL import Image

from file_security.main import app
from file_security.infrastructure.clamav import ScanResult

class CleanScanner:
    def scan(self, path) -> ScanResult:
        return ScanResult(clean=True)

@pytest.fixture(autouse=True)
def use_clean_scanner(monkeypatch) -> None:
    monkeypatch.setattr(app.state, "scanner", CleanScanner())


client = TestClient(
    app,
    headers={"Authorization": "Bearer dev-project-token"}
)


def make_docx() -> bytes:
    buffer = BytesIO()
    with ZipFile(buffer, "w", ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", "<Types />")
        archive.writestr("word/document.xml", "<w:document />")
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
    payload = b"%PDF-1.7\nminimal-for-v05\n%%EOF"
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
