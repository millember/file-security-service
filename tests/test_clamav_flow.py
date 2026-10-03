from pathlib import Path

import pytest

from file_security.domain.errors import InspectionUnavailableError
from file_security.infrastructure.clamav import ClamAVScanner


class FakeClient:
    def __init__(self, result) -> None:
        self.result = result

    def instream(self, path: str):
        if isinstance(self.result, Exception):
            raise self.result
        return {"stream": self.result}


def test_clean_file(tmp_path: Path) -> None:
    path = tmp_path / "file"
    path.write_bytes(b"safe")
    result = ClamAVScanner(FakeClient(("OK", None))).scan(path)
    assert result.clean is True


def test_infected_file(tmp_path: Path) -> None:
    path = tmp_path / "file"
    path.write_bytes(b"unsafe")
    result = ClamAVScanner(FakeClient(("FOUND", "Eicar"))).scan(path)
    assert result.clean is False
    assert result.signature == "Eicar"


def test_unavailable_scanner_fails_closed(tmp_path: Path) -> None:
    path = tmp_path / "file"
    path.write_bytes(b"data")
    with pytest.raises(InspectionUnavailableError):
        ClamAVScanner(FakeClient(ConnectionError())).scan(path)
