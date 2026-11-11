from time import monotonic
from typing import BinaryIO

from file_security.application.dto.inspection import InspectionResponse
from file_security.application.use_cases.inspect_file import InspectFileUseCase
from file_security.domain.enums import InspectionMode, UploadProfile
from file_security.monitoring import INSPECTIONS, INSPECTIONS_SECONDS


class MeasuredInspection:
    def __init__(self, use_case: InspectFileUseCase) -> None:
        self._use_case = use_case

    def execute(
        self,
        *,
        stream: BinaryIO,
        filename: str,
        profile: UploadProfile,
        project_code: str,
        requested_mode: InspectionMode = InspectionMode.FULL,
    ) -> InspectionResponse:
        started = monotonic()
        try:
            result = self._use_case.execute(
                stream=stream,
                filename=filename,
                profile=profile,
                project_code=project_code,
                requested_mode=requested_mode,
            )
        except Exception:
            INSPECTIONS.labels(result="rejected", profile=profile.value).inc()
            raise
        else:
            INSPECTIONS.labels(result="accepted", profile=profile.value).inc()
            return result
        finally:
            INSPECTIONS_SECONDS.observe(monotonic() - started)
