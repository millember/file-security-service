from dataclasses import dataclass
from pathlib import Path

from file_security.domain.enums import UploadFileFormat


@dataclass(frozen=True, slots=True)
class InspectionResponse:
    path: Path
    filename: str
    extension: str
    file_format: UploadFileFormat
    mime: str
    parser_version: str
    transformed: bool
    cleanup_paths: tuple[Path, ...]
