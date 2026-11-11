from io import BytesIO

from PIL import Image

from file_security.domain.enums import UploadFileFormat
from file_security.domain.policies import FORMAT_MIME
from file_security.infrastructure.detector import detect_format
from file_security.main import app


def test_real_png_is_detected(tmp_path) -> None:
    path = tmp_path / "image.png"
    buffer = BytesIO()
    Image.new("RGB", (8, 8), "white").save(buffer, format="PNG")
    path.write_bytes(buffer.getvalue())

    assert detect_format(path, "image.png") is UploadFileFormat.PNG


def test_xlsx_uses_canonical_mime() -> None:
    assert (
        FORMAT_MIME[UploadFileFormat.XLSX]
        == "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    )


def test_app_version_matches_release() -> None:
    assert app.version == "1.4.0"
