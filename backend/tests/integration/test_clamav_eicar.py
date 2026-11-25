from io import BytesIO
from zipfile import ZIP_DEFLATED, ZipFile

import pytest
from fastapi.testclient import TestClient

from file_security.main import app

pytestmark = pytest.mark.integration
client = TestClient(app)


def test_eicar_is_rejected(managed_app) -> None:
    app, _ = managed_app
    client = TestClient(app)
    created = app.state.container.create_api_key().execute(
        project_code="eicar",
        project_name="Eicar",
        name="integration",
        environment="dev",
        scopes=frozenset({"files.inspect"}),
    )
    eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    buffer = BytesIO()
    with ZipFile(buffer, "w", ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", "<Types />")
        archive.writestr(
            "word/document.xml",
            "<w:document xmlns:w='http://schemas.openxmlformats.org/wordprocessingml/2006/main' />",
        )
        archive.writestr("word/eicar.txt", eicar)
    response = client.post(
        "/v1/files/inspect",
        headers={"Authorization": f"Bearer {created.secret}"},
        data={"profile": "document"},
        files={"file": ("eicar.docx", buffer.getvalue(), "application/zip")},
    )
    assert response.status_code == 400
    assert response.json()["code"] == "malware_detected"


@pytest.mark.parametrize("endpoint", ["antivirus", "inspect"])
def test_raw_eicar_rejected_without_format_detection(managed_app, endpoint):
    app, _ = managed_app
    scope = "files.antivirus" if endpoint == "antivirus" else "files.inspect"
    key = app.state.container.create_api_key().execute(
        project_code="eicar-raw",
        project_name="Eicar Raw",
        name="integration",
        environment="dev",
        scopes=frozenset({scope}),
    )
    payload = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    data = {"profile": "document", "mode": "antivirus"} if endpoint == "inspect" else {}
    response = TestClient(app).post(
        "/v1/files/" + endpoint,
        headers={"Authorization": "Bearer " + key.secret},
        data=data,
        files={"file": ("eicar.txt", payload, "text/plain")},
    )
    assert response.status_code == 400
    assert response.json()["code"] == "malware_detected"
