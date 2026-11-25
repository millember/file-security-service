import os
import subprocess
import sys
from io import BytesIO
from pathlib import Path
from zipfile import ZipFile

import pytest
from PIL import Image
from pypdf import PdfWriter
from pypdf.generic import DecodedStreamObject

from file_security.domain.enums import UploadFileFormat
from file_security.domain.errors import FileStructureInvalidError
from file_security.infrastructure.detector_adapter import LocalFormatDetector
from file_security.infrastructure.files import LocalUploadStore
from file_security.infrastructure.parser.capacity import ParserCapacity
from file_security.infrastructure.parser.runtime import ProcessParserRuntime


def parser() -> ProcessParserRuntime:
    return ProcessParserRuntime(capacity=ParserCapacity(1))


def test_structure_rejects_signature_only_pdf(tmp_path: Path) -> None:
    path = tmp_path / "invalid.pdf"
    path.write_bytes(b"%PDF-1.7\n%%EOF")
    with pytest.raises(FileStructureInvalidError):
        parser().parse(path, UploadFileFormat.PDF)


def test_office_format_is_derived_from_container(tmp_path: Path) -> None:
    path = tmp_path / "workbook"
    with ZipFile(path, "w") as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
        archive.writestr("xl/workbook.xml", "<workbook/>")
    detector = LocalFormatDetector(parser())
    assert detector.detect(path, "renamed.docx") is UploadFileFormat.XLSX
    with ZipFile(path, "a") as archive:
        archive.writestr("word/document.xml", "<document/>")
    with pytest.raises(FileStructureInvalidError):
        detector.detect(path, "renamed.docx")


@pytest.mark.parametrize("file_format", [UploadFileFormat.PNG, UploadFileFormat.JPEG])
def test_clean_removes_trailer_without_reencoding(tmp_path: Path, file_format) -> None:
    path = tmp_path / "image"
    buffer = BytesIO()
    Image.new("RGB", (32, 32), "red").save(buffer, format=file_format.value.upper())
    original = buffer.getvalue()
    path.write_bytes(original + b"unused-trailer")
    result = parser().parse(path, file_format, normalize_images=False, clean=True)
    assert result.transformed
    assert result.path.read_bytes() == original


def test_png_optimization_only_publishes_smaller_verified_file(tmp_path: Path) -> None:
    path = tmp_path / "image.png"
    Image.new("RGB", (256, 256), "red").save(path, compress_level=0)
    result = parser().parse(path, UploadFileFormat.PNG, normalize_images=False, optimize=True)
    assert result.transformed and result.path.stat().st_size < path.stat().st_size
    with Image.open(path) as original, Image.open(result.path) as optimized:
        assert original.tobytes() == optimized.tobytes()


def test_pdf_optimization_keeps_valid_pages(tmp_path: Path) -> None:
    path = tmp_path / "document.pdf"
    writer = PdfWriter()
    page = writer.add_blank_page(width=72, height=72)
    stream = DecodedStreamObject()
    stream.set_data(b"q Q\n" * 5000)
    page.replace_contents(stream)
    writer.write(path)
    result = parser().parse(path, UploadFileFormat.PDF, optimize=True)
    assert result.transformed and result.path.stat().st_size < path.stat().st_size
    parser().parse(result.path, UploadFileFormat.PDF)


def test_startup_cleans_abandoned_workspace_and_keeps_active(tmp_path: Path) -> None:
    active = LocalUploadStore.for_worker(tmp_path)
    subprocess.run(
        [
            sys.executable,
            "-c",
            "from io import BytesIO; import os, sys; from pathlib import Path; "
            "from file_security.infrastructure.files import LocalUploadStore; "
            "s = LocalUploadStore.for_worker(Path(sys.argv[1])); "
            "s.spool(stream=BytesIO(b'file'), filename='test.pdf', max_size=100); os._exit(0)",
            os.fspath(tmp_path),
        ],
        check=True,
        timeout=10,
    )
    assert len(list(tmp_path.glob("worker-*/upload-*"))) == 1
    LocalUploadStore.for_worker(tmp_path)
    assert active._work_dir.exists()
    assert not list(tmp_path.glob("worker-*/upload-*"))


def test_supported_pdf_xref_repair_rechecks_rewritten_file(tmp_path: Path) -> None:
    from tests.pdf_sample import sample_pdf

    source = tmp_path / "damaged.pdf"
    before, offset = sample_pdf().rsplit(b"startxref\n", 1)
    start, eof = offset.split(b"\n", 1)
    source.write_bytes(before + b"startxref\n" + str(int(start) + 1).encode() + b"\n" + eof)
    with pytest.raises(FileStructureInvalidError):
        parser().parse(source, UploadFileFormat.PDF)
    result = parser().parse(source, UploadFileFormat.PDF, clean=True)
    assert result.transformed
    parser().parse(result.path, UploadFileFormat.PDF)


def test_full_cleaning_scans_original_and_transformed_bytes(managed_app):
    from fastapi.testclient import TestClient

    from file_security.application.services.malware_scan_service import MalwareScanService
    from file_security.domain.value_objects import ScanResult
    from tests.test_managed_keys import create_key

    scanned = []

    class Scanner:
        def version(self) -> str:
            return "test"

        def scan(self, path: Path) -> ScanResult:
            scanned.append(path.read_bytes())
            return ScanResult(clean=True)

    app, _ = managed_app
    app.state.container.malware_service = MalwareScanService(Scanner())
    upload = BytesIO()
    Image.new("RGB", (8, 8)).save(upload, "PNG")
    clean = upload.getvalue()
    original = clean + b"harmless trailer"
    key = create_key(app)
    response = TestClient(app).post(
        "/v1/files/inspect",
        headers={"Authorization": f"Bearer {key.secret}"},
        data={"profile": "document"},
        files={"file": ("image.png", original, "image/png")},
    )
    assert response.status_code == 200
    assert response.headers["X-Transformed"] == "1"
    assert response.content == clean
    assert scanned == [original, clean]


def test_pdf_with_lost_eof_can_be_restored_but_trailing_bytes_are_rejected(tmp_path: Path) -> None:
    from tests.pdf_sample import sample_pdf

    source = tmp_path / "document.pdf"
    original = sample_pdf()
    source.write_bytes(original.rsplit(b"%%EOF", 1)[0])
    repaired = parser().parse(source, UploadFileFormat.PDF, clean=True)
    assert repaired.transformed
    parser().parse(repaired.path, UploadFileFormat.PDF)
    source.write_bytes(original + b"extra data")
    with pytest.raises(FileStructureInvalidError):
        parser().parse(source, UploadFileFormat.PDF, clean=True)
