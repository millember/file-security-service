from pathlib import Path

from file_security.application.dto.inspection import StructureInspectionResult
from file_security.application.services.structure_inspection_service import (
    StructureInspectionService,
)
from file_security.domain.enums import UploadFileFormat


class InspectStructureUseCase:
    def __init__(self, service: StructureInspectionService) -> None:
        self._service = service

    def execute(
        self,
        *,
        path: Path,
        file_format: UploadFileFormat,
    ) -> StructureInspectionResult:
        parsed = self._service.inspect(path=path, file_format=file_format)
        return StructureInspectionResult(
            file_format=parsed.format,
            parser_version=parsed.parser_version,
            transformed=parsed.transformed,
        )
