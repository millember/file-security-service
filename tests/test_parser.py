from pathlib import Path

import pytest

from file_security.domain.enums import UploadFileFormat
from file_security.domain.errors import FileStructureInvalidError
from file_security.infrastructure.parser import parse_file


def test_parser_returns_result(tmp_path: Path) -> None:
    path = tmp_path / "document.pdf"
    path.write_bytes(b"%PDF-1.7\n%%EOF")
    result = parse_file(path, UploadFileFormat.PDF)
    assert result.path == path
    assert result.mime == "application/pdf"
    assert result.parser_version == "0.5.0"


def test_missing_file_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(FileStructureInvalidError):
        parse_file(tmp_path / "missing.pdf", UploadFileFormat.PDF)
