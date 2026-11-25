from pathlib import Path

from file_security.domain.enums import UploadFileFormat
from file_security.infrastructure.detector import detect_signature
from file_security.infrastructure.parser.runtime import ProcessParserRuntime


class LocalFormatDetector:
    def __init__(self, parser: ProcessParserRuntime) -> None:
        self._parser = parser

    def detect(
        self,
        path: Path,
        filename: str,
    ) -> UploadFileFormat:
        return detect_signature(path) or self._parser.detect(path)
