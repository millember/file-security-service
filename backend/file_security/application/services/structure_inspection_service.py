from pathlib import Path

from file_security.application.ports.inspection import ParserPort
from file_security.domain.enums import UploadFileFormat
from file_security.domain.value_objects import ParserResult


class StructureInspectionService:
    def __init__(self, parser: ParserPort, *, clean: bool = False, optimize: bool = False) -> None:
        self._parser = parser
        self._clean = clean
        self._optimize = optimize

    def inspect(
        self,
        *,
        path: Path,
        file_format: UploadFileFormat,
        normalize_images: bool = False,
        full: bool = False,
    ) -> ParserResult:
        if full and (self._clean or self._optimize):
            return self._parser.parse(
                path,
                file_format,
                normalize_images=normalize_images,
                clean=self._clean,
                optimize=self._optimize,
            )
        return self._parser.parse(path, file_format, normalize_images=normalize_images)

    def transforms(self, file_format: UploadFileFormat | None, *, full: bool) -> bool:
        return (
            full
            and (self._clean or self._optimize)
            and file_format
            in {
                UploadFileFormat.PDF,
                UploadFileFormat.PNG,
                UploadFileFormat.JPEG,
            }
        )

    def version(self) -> str:
        version = self._parser.version()
        if self._clean or self._optimize:
            return f"{version}+c{int(self._clean)}o{int(self._optimize)}"
        return version
