from typing import BinaryIO, Protocol

from file_security.application.dto.inspection import InspectionResponse
from file_security.application.dto.request_context import RequestContext
from file_security.domain.enums import InspectionMode, UploadProfile


class InspectionWorkflow(Protocol):
    def execute(
        self,
        *,
        stream: BinaryIO,
        filename: str,
        profile: UploadProfile,
        context: RequestContext,
        requested_mode: InspectionMode = InspectionMode.FULL,
    ) -> InspectionResponse: ...
