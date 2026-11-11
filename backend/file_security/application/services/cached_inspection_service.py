import hashlib
from dataclasses import dataclass
from pathlib import Path

from file_security.application.dto.persistence import AuditRecord, CachedVerdict
from file_security.application.ports.inspection import MalwareScannerPort, ParserPort
from file_security.application.ports.persistence import AuditRepositoryPort, VerdictRepositoryPort
from file_security.domain.enums import UploadFileFormat
from file_security.domain.errors import MalwareDetectedError
from file_security.domain.value_objects import ParserResult


@dataclass(frozen=True, slots=True)
class InspectionResult:
    path: Path
    sha256: str
    parsed: ParserResult
    from_cache: bool


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


class CachedInspectionService:
    def __init__(
        self,
        parser: ParserPort,
        scanner: MalwareScannerPort,
        repository: VerdictRepositoryPort,
        audit: AuditRepositoryPort,
        policy_version: str,
    ) -> None:
        self._parser = parser
        self._scanner = scanner
        self._repository = repository
        self._audit = audit
        self._policy_version = policy_version

    def execute(self, path: Path, file_format: UploadFileFormat, project: str) -> InspectionResult:
        sha256 = sha256_file(path)
        clamav_version = self._scanner.version()
        parser_version = self._parser.version()
        cached = self._repository.get(sha256, self._policy_version)

        parsed = self._parser.parse(path, file_format)
        try:
            if (
                cached is not None
                and cached.clean
                and cached.parser_version == parser_version
                and cached.clamav_version == clamav_version
            ):
                self._audit.save(AuditRecord(sha256, project, "clean", True))
                return InspectionResult(parsed.path, sha256, parsed, True)

            scan = self._scanner.scan(parsed.path)
            if not scan.clean:
                self._audit.save(AuditRecord(sha256, project, "malware", False))
                raise MalwareDetectedError(reason=f"signature={scan.signature}")

            self._repository.save(
                CachedVerdict(
                    sha256=sha256,
                    clean=True,
                    policy_version=self._policy_version,
                    parser_version=parsed.parser_version,
                    clamav_version=clamav_version,
                )
            )
            self._audit.save(AuditRecord(sha256, project, "clean", False))
            return InspectionResult(parsed.path, sha256, parsed, False)
        except Exception:
            if parsed.path != path:
                parsed.path.unlink(missing_ok=True)
            raise
