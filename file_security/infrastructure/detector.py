from pathlib import Path
from zipfile import BadZipfile, ZipFile

from file_security.domain.enums import UploadFileFormat
from file_security.domain.errors import FileStructureInvalidError

PDF_MAGIC = b"%PDF-"
JPEG_MAGIC = b"\xff\xd8\xff"
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
OLE_MAGIC = bytes.fromhex("D0CF11E0A1B11AE1")


def detect_format(path: Path, filename: str) -> UploadFileFormat:
    with path.open("rb") as stream:
        head = stream.read(16)

    if head.startswith(PDF_MAGIC):
        return UploadFileFormat.PDF
    if head.startswith(JPEG_MAGIC):
        return UploadFileFormat.JPEG
    if head.startswith(PNG_MAGIC):
        return UploadFileFormat.PNG
    if head.startswith(b"RIFF") and head[8:12] == b"WEBP":
        return UploadFileFormat.WEBP
    if head.startswith(b"PK\x03\x04"):
        return _detect_ooxml(path)
    if head.startswith(OLE_MAGIC):
        suffix = Path(filename).suffix.lower()
        if suffix == ".doc":
            return UploadFileFormat.DOC
        if suffix == ".xls":
            return UploadFileFormat.XLS
    raise FileStructureInvalidError(reason="unknown signature/container")


def _detect_ooxml(path: Path) -> UploadFileFormat:
    try:
        with ZipFile(path) as archive:
            names = set(archive.namelist())
    except (BadZipfile, OSError) as exc:
        raise FileStructureInvalidError(reason=f"broken zip: {exc}") from exc
    if "[Content_Types].xml" not in names:
        raise FileStructureInvalidError(reason="missing [Content_Types].xml")
    if "word/document.xml" in names:
        return UploadFileFormat.DOCX
    if "xl/workbook.xml" in names:
        return UploadFileFormat.XLSX
    raise FileStructureInvalidError(reason="zip is not supported OOXML")
