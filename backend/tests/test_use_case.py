from pathlib import Path

from file_security.application.services.cached_inspection_service import CachedInspectionService
from file_security.application.services.inspection_policy_service import InspectionPolicyService
from file_security.application.services.malware_scan_service import MalwareScanService
from file_security.application.services.structure_inspection_service import (
    StructureInspectionService,
)
from file_security.domain.enums import InspectionMode, UploadProfile


class Repository:
    def __init__(self) -> None:
        self.value = None
        self.audit = []

    def get(self, sha256, policy_version):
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
    path = tmp_path / "file.pdf"
    path.write_bytes(b"%PDF-1.7\n%%EOF")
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
        repository,
        type("Audit", (), {"save": lambda _, record: repository.save_audit(record)})(),
        "1.0.0",
    )

    policy = InspectionPolicyService().resolve(
        profile=UploadProfile.DOCUMENT, requested=InspectionMode.FULL
    )
    first = use_case.execute(path, "pdf", "test-project", policy)
    second = use_case.execute(path, "pdf", "test-project", policy)

    assert first.from_cache is False
    assert second.from_cache is True
    assert scanner.calls == 1
    assert len(repository.audit) == 2
