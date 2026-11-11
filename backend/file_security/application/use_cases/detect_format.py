from pathlib import Path

from file_security.application.dto.inspection import FormatDetectionResult
from file_security.application.services.format_detection_service import (
    FormatDetectionService,
)


class DetectFormatUseCase:
    def __init__(self, service: FormatDetectionService) -> None:
        self._service = service

    def execute(
        self,
        *,
        path: Path,
        filename: str,
    ) -> FormatDetectionResult:
        return FormatDetectionResult(file_format=self._service.detect(path=path, filename=filename))
