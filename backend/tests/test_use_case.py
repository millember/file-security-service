from dataclasses import replace
from datetime import timedelta
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from time import monotonic
from types import SimpleNamespace

from file_security.application.services.cached_inspection_service import CachedInspectionService
from file_security.application.services.inspection_policy_service import InspectionPolicyService
from file_security.application.services.malware_scan_service import MalwareScanService
from file_security.application.services.structure_inspection_service import (
    StructureInspectionService,
)
from file_security.domain.enums import InspectionMode, UploadFileFormat, UploadProfile
from file_security.infrastructure.files import LocalUploadStore
from file_security.infrastructure.system_clock import SystemClock
from tests.fakes import inspection_context, inspection_uow


class Repository:
    def __init__(self) -> None:
        self.value = None
        self.audit = []

    def get(self, sha256, policy_version, mode):
        return self.value

    def save(self, verdict):
        self.value = verdict

    def save_audit(self, record):
        self.audit.append(record)


class Scanner:
    calls = 0

    def version(self):
        return "clamav-test"

    def scan(self, path):
        self.calls += 1
        return type("Scan", (), {"clean": True, "signature": None})()


def test_clean_verdict_is_cached(tmp_path: Path) -> None:
    upload = LocalUploadStore(tmp_path).spool(
        stream=BytesIO(b"%PDF-1.7\n%%EOF"), filename="file.pdf", max_size=128
    )
    assert upload.sha256 == sha256(b"%PDF-1.7\n%%EOF").hexdigest()
    repository = Repository()
    scanner = Scanner()
    parser = type(
        "Parser",
        (),
        {
            "version": lambda self: "1.0.0",
            "parse": lambda self, path, fmt, **kwargs: type(
                "Parsed",
                (),
                {"path": path, "parser_version": "1.0.0"},
            )(),
        },
    )()
    use_case = CachedInspectionService(
        StructureInspectionService(parser),
        MalwareScanService(scanner),
        lambda: inspection_uow(repository, SimpleNamespace(save=repository.save_audit)),
        "1.0.0",
        SystemClock(),
    )

    policy = InspectionPolicyService().resolve(
        profile=UploadProfile.DOCUMENT, requested=InspectionMode.FULL
    )
    context = inspection_context()
    first = use_case.execute(
        upload, UploadFileFormat.PDF, replace(context, request_id="first"), policy, monotonic()
    )
    second = use_case.execute(
        upload, UploadFileFormat.PDF, replace(context, request_id="second"), policy, monotonic()
    )

    assert first.from_cache is False
    assert second.from_cache is True
    assert scanner.calls == 1
    assert len(repository.audit) == 2

    assert repository.audit[-1].request_id == "second"
    assert repository.audit[-1].project_id == context.project_id
    assert repository.audit[-1].sha256 == upload.sha256

    repository.value = replace(
        repository.value, expires_at=SystemClock().now() - timedelta(seconds=1)
    )
    expired = use_case.execute(
        upload, UploadFileFormat.PDF, replace(context, request_id="expired"), policy, monotonic()
    )
    assert not expired.from_cache
    assert scanner.calls == 2
