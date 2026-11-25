from pathlib import Path
from xml.parsers import expat
from zipfile import BadZipFile, ZipFile

from file_security.domain.enums import UploadFileFormat
from file_security.domain.errors import FileStructureInvalidError
from file_security.infrastructure.parser.zip_guard import ZipArchiveGuard


class OoxmlInspector:
    def __init__(self, guard: ZipArchiveGuard) -> None:
        self._guard = guard

    def inspect(
        self,
        path: Path,
        file_format: UploadFileFormat,
    ) -> None:
        if self.detect(path, inspect=True) is not file_format:
            raise FileStructureInvalidError(reason="OOXML format mismatch")

    def detect(self, path: Path, *, inspect: bool = False) -> UploadFileFormat:
        try:
            with ZipFile(path) as archive:
                self._guard.validate(archive)
                names = {name.casefold() for name in archive.namelist()}

                if "[content_types].xml" not in names:
                    raise FileStructureInvalidError(reason="missing OOXML content types")
                word = "word/document.xml" in names
                excel = "xl/workbook.xml" in names
                if word == excel:
                    raise FileStructureInvalidError(reason="missing or ambiguous OOXML format")
                if inspect:
                    self._check_parts(archive)
                return UploadFileFormat.DOCX if word else UploadFileFormat.XLSX
        except (BadZipFile, expat.ExpatError, NotImplementedError) as exc:
            raise FileStructureInvalidError(reason="broken OOXML archive or XML") from exc

    @staticmethod
    def _check_parts(archive: ZipFile) -> None:
        forbidden = {"vbaproject.bin", "externallinks", "activex", "embeddings"}
        required = {"[content_types].xml", "word/document.xml", "xl/workbook.xml"}
        for entry in archive.infolist():
            name = entry.filename.casefold()
            if forbidden.intersection(name.split("/")):
                raise FileStructureInvalidError(reason="active OOXML content is forbidden")
            relationship = name.endswith(".rels")
            if not relationship and name not in required:
                continue
            parser = expat.ParserCreate(namespace_separator=" ")
            parser.StartDoctypeDeclHandler = OoxmlInspector._reject_doctype
            if relationship:
                parser.StartElementHandler = OoxmlInspector._check_relationship
            size = 0
            with archive.open(entry) as stream:
                while chunk := stream.read(64 * 1024):
                    size += len(chunk)
                    if size > 10 * 1024 * 1024:
                        raise FileStructureInvalidError(reason="OOXML XML part too large")
                    parser.Parse(chunk, False)
                parser.Parse(b"", True)

    @staticmethod
    def _reject_doctype(
        name: str, system_id: str | None, public_id: str | None, has_internal_subset: int
    ) -> None:
        raise FileStructureInvalidError(reason="OOXML relationship DTD is forbidden")

    @staticmethod
    def _check_relationship(name: str, attributes: dict[str, str]) -> None:
        if (
            name.rsplit(" ", 1)[-1] == "Relationship"
            and attributes.get("TargetMode", "").strip().casefold() == "external"
        ):
            raise FileStructureInvalidError(reason="external OOXML relationship is forbidden")
