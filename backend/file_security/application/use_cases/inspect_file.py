from time import monotonic
from typing import BinaryIO

from file_security.application.dto.inspection import InspectionResponse
from file_security.application.dto.request_context import RequestContext
from file_security.application.ports.inspection import UploadStorePort
from file_security.application.services.cached_inspection_service import CachedInspectionService
from file_security.application.services.format_detection_service import FormatDetectionService
from file_security.application.services.inspection_policy_service import InspectionPolicyService
from file_security.domain.enums import InspectionMode, UploadProfile
from file_security.domain.policies import FORMAT_MIME, PROFILE_MAX_SIZE


class InspectFileUseCase:
    def __init__(
        self,
        *,
        upload_store: UploadStorePort,
        policy_service: InspectionPolicyService,
        format_service: FormatDetectionService,
        inspection_service: CachedInspectionService,
    ) -> None:
        self._upload_store = upload_store
        self._policy_service = policy_service
        self._format_service = format_service
        self._inspection_service = inspection_service

    def execute(
        self,
        *,
        stream: BinaryIO,
        filename: str,
        profile: UploadProfile,
        context: RequestContext,
        requested_mode: InspectionMode = InspectionMode.FULL,
    ) -> InspectionResponse:
        started = monotonic()
        policy = self._policy_service.resolve(profile=profile, requested=requested_mode)
        upload = self._upload_store.spool(
            stream=stream, filename=filename, max_size=PROFILE_MAX_SIZE[profile]
        )
        try:
            actual = (
                self._format_service.detect_and_validate(
                    path=upload.path,
                    filename=upload.filename,
                    profile=profile,
                )
                if policy.detect_format
                else None
            )
            result = self._inspection_service.execute(upload, actual, context, policy, started)
            parsed = result.parsed
            return InspectionResponse(
                path=result.path,
                filename=upload.filename,
                extension=upload.extension,
                file_format=actual,
                mime=FORMAT_MIME[actual] if actual else "application/octet-stream",
                parser_version=result.parser_version,
                transformed=parsed.transformed if parsed else False,
                cleanup_paths=tuple(dict.fromkeys((upload.path, result.path))),
                malware_scan_requested=policy.scan_original or policy.scan_output,
            )
        except Exception:
            self._upload_store.cleanup(upload.path)
            raise
