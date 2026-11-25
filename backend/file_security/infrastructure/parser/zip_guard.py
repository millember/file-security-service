from dataclasses import dataclass
from pathlib import PurePosixPath
from zipfile import ZipFile, ZipInfo

from file_security.domain.errors import FileStructureInvalidError


@dataclass(frozen=True, slots=True)
class ZipGuardLimits:
    max_entries: int = 5000
    max_total_unpacked_bytes: int = 50 * 1024 * 1024
    max_single_entry_bytes: int = 50 * 1024 * 1024
    max_compression_ratio: float = 200.0


class ZipArchiveGuard:
    def __init__(self, limits: ZipGuardLimits | None = None) -> None:
        self._limits = limits or ZipGuardLimits()

    def validate(self, archive: ZipFile) -> None:
        entries = archive.infolist()
        if len(entries) > self._limits.max_entries:
            raise FileStructureInvalidError(reason="too many archive entries")

        total_unpacked = 0
        seen: set[str] = set()

        for entry in entries:
            path = self._validate_name(entry)
            self._validate_entry_size(entry)

            normalized = str(path).casefold()
            if normalized in seen:
                raise FileStructureInvalidError(reason="duplicate archive entry")
            seen.add(normalized)

            total_unpacked += entry.file_size
            if total_unpacked > self._limits.max_total_unpacked_bytes:
                raise FileStructureInvalidError(reason="archive unpacked size is too large")

    def _validate_name(self, entry: ZipInfo) -> PurePosixPath:
        name = entry.filename.replace("\\", "/")
        path = PurePosixPath(name)

        if path.is_absolute() or ".." in path.parts or (path.parts and ":" in path.parts[0]):
            raise FileStructureInvalidError(reason="archive path traversal")
        return path

    def _validate_entry_size(self, entry: ZipInfo) -> None:
        if entry.file_size > self._limits.max_single_entry_bytes:
            raise FileStructureInvalidError(reason="archive entry is too large")

        if entry.flag_bits & 0x1:
            raise FileStructureInvalidError(reason="encrypted archive entry")

        if entry.file_size == 0:
            return

        compressed = max(entry.compress_size, 1)
        ratio = entry.file_size / compressed
        if ratio > self._limits.max_compression_ratio:
            raise FileStructureInvalidError(reason="suspicious compression ratio")
