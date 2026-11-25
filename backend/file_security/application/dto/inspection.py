from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from file_security.domain.enums import UploadFileFormat


@dataclass(frozen=True, slots=True)
class InspectionResponse:
    path: Path
    filename: str
    extension: str
    file_format: UploadFileFormat | None
    mime: str
    parser_version: str
    transformed: bool
    cleanup_paths: tuple[Path, ...]
    malware_scan_requested: bool


@dataclass(frozen=True, slots=True)
class FormatDetectionResult:
    file_format: UploadFileFormat


@dataclass(frozen=True, slots=True)
class MalwareScanResult:
    clean: bool | None
    scanned: bool


@dataclass(frozen=True, slots=True)
class StructureInspectionResult:
    file_format: UploadFileFormat
    parser_version: str
    transformed: bool


@dataclass(frozen=True, slots=True)
class BatchUpload:
    stream: BinaryIO
    filename: str


@dataclass(frozen=True, slots=True)
class BatchItemResult:
    index: int
    accepted: bool
    format: UploadFileFormat | None
    error_code: str | None
