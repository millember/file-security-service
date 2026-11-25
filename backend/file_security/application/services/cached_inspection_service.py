import hashlib
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import timedelta
from pathlib import Path
from time import monotonic

from file_security.application.dto.persistence import AuditRecord, CachedVerdict
from file_security.application.dto.request_context import RequestContext
from file_security.application.ports.inspection import StoredUploadPort
from file_security.application.ports.security import ClockPort
from file_security.application.ports.unit_of_work import UnitOfWorkPort
from file_security.application.services.malware_scan_service import MalwareScanService
from file_security.application.services.structure_inspection_service import (
    StructureInspectionService,
)
from file_security.domain.enums import InspectionMode, UploadFileFormat
from file_security.domain.errors import FileSecurityError, MalwareDetectedError
from file_security.domain.inspection_policy import InspectionPolicy
from file_security.domain.value_objects import ParserResult

CACHE_TTL = timedelta(days=1)


@dataclass(frozen=True, slots=True)
class InspectionResult:
    path: Path
    parsed: ParserResult | None
    from_cache: bool
    parser_version: str


def sha256_file(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


class CachedInspectionService:
    def __init__(
        self,
        structure_service: StructureInspectionService,
        malware_service: MalwareScanService,
        uow_factory: Callable[[], UnitOfWorkPort],
        policy_version: str,
        clock: ClockPort,
    ) -> None:
        self._structure = structure_service
        self._malware = malware_service
        self._uow_factory = uow_factory
        self._policy_version = policy_version
        self._clock = clock

    def execute(
        self,
        upload: StoredUploadPort,
        file_format: UploadFileFormat | None,
        context: RequestContext,
        policy: InspectionPolicy,
        started: float,
    ) -> InspectionResult:
        full = policy.mode is InspectionMode.FULL
        may_transform = self._structure.transforms(file_format, full=full)
        scan_output = policy.scan_output or (may_transform and policy.scan_original)
        scanning = policy.scan_original or scan_output
        verdict = CachedVerdict(
            sha256=upload.sha256,
            policy_version=hashlib.sha256(
                f"{self._policy_version}:{policy!r}".encode()
            ).hexdigest()[:32],
            mode=policy.mode,
            parser_version=self._structure.version() if policy.inspect_structure else "not-run",
            clamav_version=self._malware.version() if scanning else "not-run",
            output_sha256=None,
            expires_at=self._clock.now() + CACHE_TTL,
        )
        cached = self._read_cache(verdict) if policy.use_cache else None
        parsed: ParserResult | None = None
        output_digest = None
        hit = cached is not None
        accepted = False
        audit = AuditRecord(
            sha256=upload.sha256,
            project=context.project_code,
            result="clean" if scanning and self._malware.enabled else "accepted",
            cache_hit=hit,
            project_id=context.project_id,
            api_key_id=context.api_key_id,
            request_id=context.request_id,
            mode=policy.mode,
            file_format=file_format.value if file_format else "unknown",
            output_sha256=None,
            parser_version=verdict.parser_version,
            clamav_version=verdict.clamav_version,
            duration_ms=0,
        )
        try:
            if policy.scan_original and not hit:
                self._malware.require_clean(upload.path)
            if policy.inspect_structure and (not hit or policy.normalize_image or may_transform):
                if file_format is None:
                    raise ValueError("Structure inspection requires a detected format")
                parsed = self._structure.inspect(
                    path=upload.path,
                    file_format=file_format,
                    normalize_images=policy.normalize_image,
                    full=full,
                )
            output = parsed.path if parsed else upload.path
            if output != upload.path:
                output_digest = sha256_file(output)
                if cached and cached.output_sha256 != output_digest:
                    hit = False
                if scan_output and not hit:
                    self._malware.require_clean(output)
            audit = replace(audit, cache_hit=hit, output_sha256=output_digest)
            self._persist(
                audit,
                started,
                replace(verdict, output_sha256=output_digest)
                if policy.use_cache and not hit
                else None,
            )
            accepted = True
            return InspectionResult(output, parsed, hit, verdict.parser_version)
        except FileSecurityError as exc:
            status = "malware" if isinstance(exc, MalwareDetectedError) else exc.code
            self._persist(
                replace(audit, result=status, cache_hit=False, output_sha256=output_digest), started
            )
            raise
        finally:
            if not accepted and parsed and parsed.path != upload.path:
                parsed.path.unlink(missing_ok=True)

    def _read_cache(self, expected: CachedVerdict) -> CachedVerdict | None:
        with self._uow_factory() as uow:
            cached = uow.verdicts.get(expected.sha256, expected.policy_version, expected.mode)
        if (
            cached is not None
            and cached.parser_version == expected.parser_version
            and cached.clamav_version == expected.clamav_version
            and cached.expires_at > self._clock.now()
        ):
            return cached
        return None

    def _persist(
        self,
        audit: AuditRecord,
        started: float,
        verdict: CachedVerdict | None = None,
    ) -> None:
        with self._uow_factory() as uow:
            if verdict is not None:
                uow.verdicts.save(verdict)
            uow.audits.save(replace(audit, duration_ms=int((monotonic() - started) * 1000)))
            uow.commit()
