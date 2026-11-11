from dataclasses import dataclass
from pathlib import Path

from file_security.domain.enums import UploadFileFormat


@dataclass(frozen=True, slots=True)
class ParserResult:
    path: Path
    format: UploadFileFormat
    mime: str
    transformed: bool
    parser_version: str


@dataclass(frozen=True, slots=True)
class ScanResult:
    clean: bool
    signature: str | None = None
