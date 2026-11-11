from pathlib import Path

from file_security.domain.enums import UploadFileFormat
from file_security.infrastructure.detector import detect_format


class LocalFormatDetector:
    def detect(
        self,
        path: Path,
        filename: str,
    ) -> UploadFileFormat:
        return detect_format(path, filename)
