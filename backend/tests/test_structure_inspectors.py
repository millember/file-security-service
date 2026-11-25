from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

import pytest
from PIL import Image

from file_security.domain.enums import UploadFileFormat
from file_security.domain.errors import FileStructureInvalidError
from file_security.infrastructure.parser.registry import InspectorRegistry


@pytest.mark.parametrize(
    ("relationship", "expected_error"),
    [
        ("<Relationships><Relationship TargetMode='Internal'/></Relationships>", None),
        ("<Relationships><Relationship TargetMode = 'External'/></Relationships>", "external"),
        ("<!DOCTYPE Relationships><Relationships/>", "DTD"),
        ("<Relationships>", "broken OOXML"),
    ],
)
def test_ooxml_relationship_policy(
    tmp_path: Path, relationship: str, expected_error: str | None
) -> None:
    archive_path = tmp_path / "document.docx"
    with ZipFile(archive_path, "w") as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
        archive.writestr("word/document.xml", "<document/>")
        archive.writestr("word/_rels/document.xml.rels", relationship.encode("utf-16"))

    file_format = UploadFileFormat.DOCX
    inspector = InspectorRegistry().get(file_format)
    if expected_error is None:
        inspector.inspect(archive_path, file_format)
    else:
        with pytest.raises(FileStructureInvalidError) as error:
            inspector.inspect(archive_path, file_format)
        assert expected_error in error.value.reason


def test_archive_compression_limit(tmp_path: Path) -> None:
    archive_path = tmp_path / "document.xlsx"
    with ZipFile(archive_path, "w", compression=ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
        archive.writestr("xl/workbook.xml", "<workbook/>")
        archive.writestr("xl/worksheets/sheet1.xml", b" " * 20_000)
    file_format = UploadFileFormat.XLSX
    with pytest.raises(FileStructureInvalidError) as error:
        InspectorRegistry().get(file_format).inspect(archive_path, file_format)
    assert "compression ratio" in error.value.reason


def test_image_inspector_checks_actual_format(tmp_path: Path) -> None:
    path = tmp_path / "image.png"
    Image.new("RGB", (4, 4)).save(path, format="JPEG")
    file_format = UploadFileFormat.PNG
    with pytest.raises(FileStructureInvalidError) as error:
        InspectorRegistry().get(file_format).inspect(path, file_format)
    assert "format mismatch" in error.value.reason
