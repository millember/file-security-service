from pathlib import Path

import olefile

from file_security.domain.enums import UploadFileFormat
from file_security.domain.errors import FileStructureInvalidError

OLE_SIGNATURE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"

_FORBIDDEN_ENTRIES = frozenset(
    {
        "macros",
        "_vba_project_cur",
        "vba",
        "objectpool",
        "\x01ole10native",
    }
)
_EXCEL_EMBEDDED_PREFIX = "mbd"
_ENCRYPTED_PACKAGE = "encryptedpackage"

_WORD_STREAM = "worddocument"
_EXCEL_STREAMS = ("workbook", "book")

_FIB_IDENT = 0xA5EC
_FIB_FLAGS_OFFSET = 0x0A
_FIB_ENCRYPTED = 0x0100
_FIB_WHICH_TABLE = 0x0200

_BIFF_BOF = 0x0809
_BIFF_EOF = 0x000A
_BIFF_FILEPASS = 0x002F
_BIFF_BOUNDSHEET = 0x0085
_BIFF_RECORD_HEADER = 4
_MACRO_SHEET_TYPES = frozenset({0x01, 0x06})


def detect_ole(path: Path, *, inspect: bool = False) -> UploadFileFormat:
    with olefile.OleFileIO(str(path)) as ole:
        paths = [
            [part.lower() for part in path] for path in ole.listdir(streams=True, storages=True)
        ]
        top_level = {path[0] for path in paths}

        if _ENCRYPTED_PACKAGE in top_level:
            raise FileStructureInvalidError(reason="ole: encrypted ooxml package")
        if inspect and any(
            _FORBIDDEN_ENTRIES.intersection(parts) or parts[0].startswith(_EXCEL_EMBEDDED_PREFIX)
            for parts in paths
        ):
            raise FileStructureInvalidError(reason="ole: active content")

        is_word = _WORD_STREAM in top_level
        excel_stream = next((name for name in _EXCEL_STREAMS if name in top_level), None)
        if is_word and excel_stream:
            raise FileStructureInvalidError(reason="ole: both word and excel streams")

        if is_word:
            if inspect:
                _check_word(ole, top_level)
            return UploadFileFormat.DOC
        if excel_stream:
            if inspect:
                _check_excel(ole.openstream(excel_stream).read())
            return UploadFileFormat.XLS
    raise FileStructureInvalidError(reason="ole: unsupported container")


def _check_word(ole: olefile.OleFileIO, top_level: set[str]) -> None:
    fib = ole.openstream(_WORD_STREAM).read(_FIB_FLAGS_OFFSET + 2)
    if len(fib) < _FIB_FLAGS_OFFSET + 2 or int.from_bytes(fib[:2], "little") != _FIB_IDENT:
        raise FileStructureInvalidError(reason="doc: bad FIB")
    flags = int.from_bytes(fib[_FIB_FLAGS_OFFSET : _FIB_FLAGS_OFFSET + 2], "little")
    if flags & _FIB_ENCRYPTED:
        raise FileStructureInvalidError(reason="doc: fEncrypted")
    table_stream = "1table" if flags & _FIB_WHICH_TABLE else "0table"
    if table_stream not in top_level:
        raise FileStructureInvalidError(reason=f"doc: no {table_stream}")


def _check_excel(stream: bytes) -> None:
    """Пройти записи глобального подпотока книги до первого EOF."""
    offset = 0
    first = True
    while offset + _BIFF_RECORD_HEADER <= len(stream):
        record_type = int.from_bytes(stream[offset : offset + 2], "little")
        record_size = int.from_bytes(stream[offset + 2 : offset + 4], "little")
        data_start = offset + _BIFF_RECORD_HEADER
        data = stream[data_start : data_start + record_size]
        if len(data) != record_size:
            raise FileStructureInvalidError(reason="xls: truncated record")

        if first:
            if record_type != _BIFF_BOF:
                raise FileStructureInvalidError(reason="xls: no BOF")
            first = False
        elif record_type == _BIFF_FILEPASS:
            raise FileStructureInvalidError(reason="xls: FILEPASS")
        elif record_type == _BIFF_BOUNDSHEET:
            if len(data) < 6:
                raise FileStructureInvalidError(reason="xls: bad BOUNDSHEET")
            if data[5] in _MACRO_SHEET_TYPES:
                raise FileStructureInvalidError(reason="xls: macro sheet")
        elif record_type == _BIFF_EOF:
            return
        offset = data_start + record_size
    raise FileStructureInvalidError(reason="xls: no EOF in globals")


class OleInspector:
    def inspect(self, path: Path, file_format: UploadFileFormat) -> None:
        if detect_ole(path, inspect=True) is not file_format:
            raise FileStructureInvalidError(reason="ole: format mismatch")
