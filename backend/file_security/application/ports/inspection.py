from pathlib import Path
from typing import BinaryIO, Protocol

from file_security.domain.enums import UploadFileFormat
from file_security.domain.value_objects import ParserResult, ScanResult


class ParserPort(Protocol):
    def parse(
        self,
        path: Path,
        file_format: UploadFileFormat,
        *,
        normalize_images: bool = True,
        clean: bool = False,
        optimize: bool = False,
    ) -> ParserResult: ...

    def version(self) -> str: ...


class MalwareScannerPort(Protocol):
    def scan(self, path: Path) -> ScanResult: ...
    def ping(self) -> bool: ...
    def version(self) -> str: ...


class FormatDetectorPort(Protocol):
    def detect(
        self,
        path: Path,
        filename: str,
    ) -> UploadFileFormat: ...


class StoredUploadPort(Protocol):
    @property
    def sha256(self) -> str: ...

    @property
    def path(self) -> Path: ...

    @property
    def filename(self) -> str: ...

    @property
    def extension(self) -> str: ...


class UploadStorePort(Protocol):
    def spool(
        self,
        *,
        stream: BinaryIO,
        filename: str,
        max_size: int,
    ) -> StoredUploadPort: ...

    def cleanup(self, *paths: Path) -> None: ...
