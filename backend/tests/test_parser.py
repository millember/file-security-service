from pathlib import Path

import pytest

from file_security.domain.enums import UploadFileFormat
from file_security.domain.errors import FileStructureInvalidError
from file_security.infrastructure.parser.capacity import ParserCapacity
from file_security.infrastructure.parser.runtime import ProcessParserRuntime
from tests.pdf_sample import sample_pdf


def test_parser_returns_result(tmp_path: Path) -> None:
    path = tmp_path / "document.pdf"
    path.write_bytes(sample_pdf())
    result = ProcessParserRuntime(capacity=ParserCapacity(1)).parse(path, UploadFileFormat.PDF)
    assert result.path == path
    assert result.mime == "application/pdf"
    assert result.parser_version == "1.7.0"


def test_missing_file_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(FileStructureInvalidError):
        ProcessParserRuntime(capacity=ParserCapacity(1)).parse(
            tmp_path / "missing.pdf", UploadFileFormat.PDF
        )
