from pathlib import Path

from file_security.domain.enums import UploadFileFormat
from file_security.domain.value_objects import ParserResult
from file_security.infrastructure.parser import PARSER_VERSION, parse_file


class LocalParser:
    def parse(
        self,
        path: Path,
        file_format: UploadFileFormat,
        *,
        normalize_images: bool = True,
    ) -> ParserResult:
        return parse_file(path, file_format, normalize_images=normalize_images)

    def version(self) -> str:
        return PARSER_VERSION
