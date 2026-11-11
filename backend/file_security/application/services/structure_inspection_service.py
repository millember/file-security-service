from pathlib import Path

from file_security.application.ports.inspection import ParserPort
from file_security.domain.enums import UploadFileFormat
from file_security.domain.value_objects import ParserResult


class StructureInspectionService:
    def __init__(self, parser: ParserPort) -> None:
        self._parser = parser

    def inspect(
        self,
        *,
        path: Path,
        file_format: UploadFileFormat,
        normalize_images: bool = False,
    ) -> ParserResult:
        return self._parser.parse(path, file_format, normalize_images=normalize_images)

    def version(self) -> str:
        return self._parser.version()
