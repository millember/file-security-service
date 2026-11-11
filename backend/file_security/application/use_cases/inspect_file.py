from typing import BinaryIO

from file_security.application.dto.inspection import InspectionResponse
from file_security.application.ports.inspection import (
    FormatDetectorPort,
    UploadStorePort,
)
from file_security.application.services.cached_inspection_service import CachedInspectionService
from file_security.domain.enums import UploadProfile
from file_security.domain.errors import FileContentMismatchError
from file_security.domain.policies import PROFILE_MAX_SIZE, expected_format


class InspectFileUseCase:
    def __init__(
        self,
        *,
        upload_store: UploadStorePort,
        detector: FormatDetectorPort,
        inspection_service: CachedInspectionService,
    ) -> None:
        self._upload_store = upload_store
        self._detector = detector
        self._inspection_service = inspection_service

    def execute(
        self,
        *,
        stream: BinaryIO,
        filename: str,
        profile: UploadProfile,
        project_code: str,
    ) -> InspectionResponse:

        upload = self._upload_store.spool(
            stream=stream,
            filename=filename,
            max_size=PROFILE_MAX_SIZE[profile],
        )

        try:
            _, expected = expected_format(upload.filename, profile)
            actual = self._detector.detect(upload.path, upload.filename)
            if actual != expected:
                raise FileContentMismatchError(
                    reason=f"expected={expected.value}, actual={actual.value}"
                )

            result = self._inspection_service.execute(upload.path, actual, project_code)
            parsed = result.parsed

            cleanup_paths = tuple(dict.fromkeys((upload.path, parsed.path)))
            return InspectionResponse(
                path=parsed.path,
                filename=upload.filename,
                extension=upload.extension,
                file_format=parsed.format,
                mime=parsed.mime,
                parser_version=parsed.parser_version,
                transformed=parsed.transformed,
                cleanup_paths=cleanup_paths,
            )
        except Exception:
            self._upload_store.cleanup(upload.path)
            raise
