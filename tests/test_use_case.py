from pathlib import Path

from file_security.application.ports import CachedVerdict
from file_security.application.use_case.inspect_file import InspectFileUseCase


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
            "parse": lambda self, path, fmt: type(
                "Parsed",
                (),
                {"path": path, "parser_version": "1.0.0"},
            )(),
        },
    )()
    use_case = InspectFileUseCase(parser, scanner, repository, "1.0.0")

    first = use_case.execute(path, "pdf", "test-project")
    second = use_case.execute(path, "pdf", "test-project")

    assert first.from_cache is False
    assert second.from_cache is True
    assert scanner.calls == 1
    assert len(repository.audit) == 2
