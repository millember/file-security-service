import logging
from time import monotonic
from typing import BinaryIO

from file_security.application.dto.inspection import InspectionResponse
from file_security.application.dto.request_context import RequestContext
from file_security.application.ports.workflow import InspectionWorkflow
from file_security.application.services.inspection_capacity_service import InspectionCapacityService
from file_security.domain.enums import InspectionMode, UploadProfile
from file_security.domain.errors import FileSecurityError
from file_security.monitoring import INSPECTIONS, INSPECTIONS_SECONDS

logger = logging.getLogger(__name__)


class MeasuredInspection:
    def __init__(self, use_case: InspectionWorkflow, capacity: InspectionCapacityService) -> None:
        self._use_case = use_case
        self._capacity = capacity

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
        try:
            with self._capacity.slot():
                result = self._use_case.execute(
                    stream=stream,
                    filename=filename,
                    profile=profile,
                    context=context,
                    requested_mode=requested_mode,
                )
        except Exception as exc:
            logger.info(
                "inspection rejected request_id=%s code=%s",
                context.request_id,
                exc.code if isinstance(exc, FileSecurityError) else "internal_error",
            )
            INSPECTIONS.labels(result="rejected", profile=profile.value).inc()
            raise
        else:
            logger.info("inspection accepted request_id=%s", context.request_id)
            INSPECTIONS.labels(result="accepted", profile=profile.value).inc()
            return result
        finally:
            INSPECTIONS_SECONDS.observe(monotonic() - started)
