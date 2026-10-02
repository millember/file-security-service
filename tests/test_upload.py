from fastapi.testclient import TestClient

from file_security.main import app

client = TestClient(app)


def test_photo_jpg_is_accepted() -> None:
    response = client.post(
        "/v1/files/inspect",
        data={"profile": "photo"},
        files={"file": ("photo.jpg", b"demo-image", "image/jpeg")},
    )
    assert response.status_code == 200
    assert response.content == b"demo-image"
    assert response.headers["x-detected-extension"] == ".jpg"


def test_document_pdf_is_accepted() -> None:
    response = client.post(
        "/v1/files/inspect",
        data={"profile": "document"},
        files={"file": ("document.pdf", b"demo-pdf", "application/pdf")},
    )
    assert response.status_code == 200


def test_empty_file_is_rejected() -> None:
    response = client.post(
        "/v1/files/inspect",
        data={"profile": "photo"},
        files={"file": ("photo.jpg", b"", "image/jpeg")},
    )
    assert response.status_code == 400
    assert response.json()["code"] == "file_empty"


def test_forbidden_extension_is_rejected() -> None:
    response = client.post(
        "/v1/files/inspect",
        data={"profile": "photo"},
        files={"file": ("table.xlsx", b"data", "application/octet-stream")},
    )
    assert response.status_code == 400
    assert response.json()["code"] == "file_extension_not_allowed"