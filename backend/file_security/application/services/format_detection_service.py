from pathlib import Path

from file_security.application.ports.inspection import FormatDetectorPort
from file_security.domain.enums import UploadFileFormat, UploadProfile
from file_security.domain.errors import FileContentMismatchError
from file_security.domain.policies import expected_format


class FormatDetectionService:
    def __init__(self, detector: FormatDetectorPort) -> None:
        self._detector = detector

    def detect_and_validate(
        self,
        *,
        path: Path,
        filename: str,
        profile: UploadProfile,
    ) -> UploadFileFormat:
        _, expected = expected_format(filename, profile)
        actual = self._detector.detect(path, filename)
        if actual != expected:
            raise FileContentMismatchError(
                reason=f"expected={expected.value}, actual={actual.value}"
            )
        return actual

    def detect(
        self,
        *,
        path: Path,
        filename: str,
    ) -> UploadFileFormat:
        return self._detector.detect(path, filename)
