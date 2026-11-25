from file_security.domain.enums import UploadFileFormat
from file_security.infrastructure.parser.image import ImageInspector
from file_security.infrastructure.parser.inspector import StructureInspector
from file_security.infrastructure.parser.ole import OleInspector
from file_security.infrastructure.parser.ooxml import OoxmlInspector
from file_security.infrastructure.parser.pdf import PdfInspector
from file_security.infrastructure.parser.zip_guard import ZipArchiveGuard


class InspectorRegistry:
    def __init__(self) -> None:
        zip_guard = ZipArchiveGuard()
        pdf = PdfInspector()
        ooxml = OoxmlInspector(zip_guard)
        ole = OleInspector()
        image = ImageInspector()

        self._inspectors: dict[UploadFileFormat, StructureInspector] = {
            UploadFileFormat.PDF: pdf,
            UploadFileFormat.DOCX: ooxml,
            UploadFileFormat.XLSX: ooxml,
            UploadFileFormat.DOC: ole,
            UploadFileFormat.XLS: ole,
            UploadFileFormat.JPEG: image,
            UploadFileFormat.PNG: image,
            UploadFileFormat.WEBP: image,
        }

    def get(self, file_format: UploadFileFormat) -> StructureInspector:
        try:
            return self._inspectors[file_format]
        except KeyError as exc:
            raise ValueError(f"no inspector for {file_format}") from exc
