import hashlib
from dataclasses import dataclass
from pathlib import Path

from file_security.application.dto.persistence import AuditRecord, CachedVerdict
from file_security.application.ports.persistence import AuditRepositoryPort, VerdictRepositoryPort
from file_security.application.services.malware_scan_service import MalwareScanService
from file_security.application.services.structure_inspection_service import (
    StructureInspectionService,
)
from file_security.domain.enums import UploadFileFormat
from file_security.domain.errors import MalwareDetectedError
from file_security.domain.inspection_policy import InspectionPolicy
from file_security.domain.value_objects import ParserResult


@dataclass(frozen=True, slots=True)
class InspectionResult:
    path: Path
    parsed: ParserResult | None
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
        structure_service: StructureInspectionService,
        malware_service: MalwareScanService,
        repository: VerdictRepositoryPort,
        audit: AuditRepositoryPort,
        policy_version: str,
    ) -> None:
        self._structure = structure_service
        self._malware = malware_service
        self._repository = repository
        self._audit = audit
        self._policy_version = policy_version

    def execute(
        self,
        path: Path,
        file_format: UploadFileFormat | None,
        project: str,
        policy: InspectionPolicy,
    ) -> InspectionResult:
        sha256 = sha256_file(path)
        cache_key = hashlib.sha256(f"{self._policy_version}:{policy!r}".encode()).hexdigest()[:32]
        scanning = policy.scan_original or policy.scan_output
        scanner_version = self._malware.version() if scanning else "not-run"
        parser_version = self._structure.version() if policy.inspect_structure else "not-run"
        cached = self._repository.get(sha256, cache_key) if policy.use_cache else None
        hit = (
            cached is not None
            and cached.clean
            and cached.parser_version == parser_version
            and cached.clamav_version == scanner_version
        )
        parsed = None
        try:
            if policy.scan_original and not hit:
                self._malware.require_clean(path)
            if policy.inspect_structure:
                if file_format is None:
                    raise ValueError("Structure inspection requires a detected format")
                parsed = self._structure.inspect(
                    path=path, file_format=file_format, normalize_images=policy.normalize_image
                )
            output = parsed.path if parsed is not None else path
            if policy.scan_output and not hit:
                self._malware.require_clean(output)
            if policy.use_cache and not hit:
                self._repository.save(
                    CachedVerdict(
                        sha256=sha256,
                        clean=True,
                        policy_version=cache_key,
                        parser_version=parser_version,
                        clamav_version=scanner_version,
                    )
                )
            result = "clean" if scanning and self._malware.enabled else "accepted"
            self._audit.save(AuditRecord(sha256, project, result, hit))
            return InspectionResult(output, parsed, hit)
        except Exception as exc:
            try:
                if isinstance(exc, MalwareDetectedError):
                    self._audit.save(AuditRecord(sha256, project, "malware", False))
            finally:
                if parsed is not None and parsed.path != path:
                    parsed.path.unlink(missing_ok=True)
            raise
