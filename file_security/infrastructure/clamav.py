from dataclasses import dataclass
from pathlib import Path

from file_security.domain.errors import InspectionUnavailableError


@dataclass(frozen=True, slots=True)
class ScanResult:
    clean: bool
    signature: str | None = None


class DisabledScanner:
    def scan(self, path: Path) -> ScanResult:
        return ScanResult(clean=True)

    def ping(self) -> bool:
        return True

    def version(self) -> str:
        return "disabled"


class ClamAVScanner:
    def __init__(self, client) -> None:
        self._client = client

    def scan(self, path: Path) -> ScanResult:
        try:
            with path.open("rb") as stream:
                response = self._client.instream(stream)
        except Exception as exc:
            raise InspectionUnavailableError(reason=str(exc)) from exc

        if not response:
            raise InspectionUnavailableError(reason="empty ClamAV response")

        _, result = next(iter(response.items()))
        status, signature = result
        if status == "OK":
            return ScanResult(clean=True)
        if status == "FOUND":
            return ScanResult(clean=False, signature=str(signature))
        raise InspectionUnavailableError(reason=f"unknown ClamAV status={status}")

    def ping(self) -> bool:
        try:
            return self._client.ping() == "PONG"
        except Exception:
            return False

    def version(self) -> str:
        try:
            return str(self._client.version())
        except Exception as exc:
            raise InspectionUnavailableError(reason=str(exc)) from exc
