from pathlib import Path

from file_security.domain.enums import UploadFileFormat
from file_security.domain.errors import FileStructureInvalidError
from file_security.infrastructure.parser.ole import OLE_SIGNATURE, detect_ole
from file_security.infrastructure.parser.ooxml import OoxmlInspector
from file_security.infrastructure.parser.zip_guard import ZipArchiveGuard

PDF_MAGIC = b"%PDF-"
JPEG_MAGIC = b"\xff\xd8\xff"
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"


def detect_signature(path: Path) -> UploadFileFormat | None:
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
    return None


def detect_container(path: Path) -> UploadFileFormat:
    with path.open("rb") as stream:
        head = stream.read(8)
    if head.startswith(b"PK\x03\x04"):
        return OoxmlInspector(ZipArchiveGuard()).detect(path)
    if head.startswith(OLE_SIGNATURE):
        return detect_ole(path)
    raise FileStructureInvalidError(reason="unknown signature/container")
