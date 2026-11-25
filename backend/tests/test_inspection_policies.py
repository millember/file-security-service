from contextlib import contextmanager
from io import BytesIO

import pytest
from fastapi.testclient import TestClient
from PIL import Image

from file_security.application.dto.persistence import AuditRecord
from file_security.application.services.cached_inspection_service import CachedInspectionService
from file_security.application.services.format_detection_service import FormatDetectionService
from file_security.application.services.inspection_policy_service import InspectionPolicyService
from file_security.application.services.malware_scan_service import MalwareScanService
from file_security.application.services.structure_inspection_service import (
    StructureInspectionService,
)
from file_security.application.use_cases.inspect_file import InspectFileUseCase
from file_security.domain.enums import InspectionMode as Mode
from file_security.domain.enums import UploadFileFormat as Format
from file_security.domain.enums import UploadProfile as Profile
from file_security.domain.errors import (
    InspectionModeNotAllowedError,
    InspectionUnavailableError,
    MalwareDetectedError,
)
from file_security.domain.policies import FORMAT_MIME
from file_security.domain.value_objects import ParserResult, ScanResult
from file_security.infrastructure.files import LocalUploadStore
from file_security.infrastructure.system_clock import SystemClock
from tests.fakes import inspection_context, inspection_uow
from tests.pdf_sample import sample_pdf
from tests.test_managed_keys import create_key


class MemoryVerdicts:
    def __init__(self):
        self.verdicts = {}
        self.audit = []

    def get(self, sha, version, mode):
        return self.verdicts.get((sha, version))

    def save(self, record):
        if isinstance(record, AuditRecord):
            self.audit.append(record)
        else:
            self.verdicts[(record.sha256, record.policy_version)] = record


class RecordingScanner:
    def __init__(self, events):
        self.events = events
        self.fail_on = None
        self.calls = 0

    def version(self):
        return "test-scanner"

    def scan(self, path):
        self.calls += 1
        self.events.append("scan-output" if path.name == "normalized.jpg" else "scan-original")
        return ScanResult(
            clean=self.calls != self.fail_on,
            signature="test" if self.calls == self.fail_on else None,
        )


class RecordingParser:
    def __init__(self, events):
        self.events = events

    def version(self):
        return "test-parser"

    def parse(self, path, file_format, *, normalize_images=True):
        self.events.append("normalize" if normalize_images else "structure")
        target = path
        if normalize_images:
            target = path.parent / "normalized.jpg"
            target.write_bytes(b"normalized image")
        return ParserResult(
            target, file_format, FORMAT_MIME[file_format], normalize_images, self.version()
        )


class RecordingDetector:
    def __init__(self, events, fmt):
        self.events, self.fmt = events, fmt

    def detect(self, path, filename):
        self.events.append("detect")
        return self.fmt


def pipeline(tmp_path, *, photo=False):
    events = []
    repository = MemoryVerdicts()
    scanner = RecordingScanner(events)
    service = CachedInspectionService(
        StructureInspectionService(RecordingParser(events)),
        MalwareScanService(scanner),
        lambda: inspection_uow(repository, repository),
        "1.4.0",
        SystemClock(),
    )
    use_case = InspectFileUseCase(
        upload_store=LocalUploadStore(tmp_path),
        policy_service=InspectionPolicyService(),
        format_service=FormatDetectionService(
            RecordingDetector(events, Format.JPEG if photo else Format.PDF)
        ),
        inspection_service=service,
    )
    return use_case, events, scanner, repository


def inspect(use_case, mode, photo=False):
    return use_case.execute(
        stream=BytesIO(b"input bytes"),
        filename="a.jpg" if photo else "a.pdf",
        profile=Profile.PHOTO if photo else Profile.DOCUMENT,
        context=inspection_context(),
        requested_mode=mode,
    )


@pytest.mark.parametrize(
    "mode,photo,operations",
    [
        (Mode.FULL, False, ["detect", "scan-original", "structure"]),
        (Mode.FULL, True, ["detect", "scan-original", "normalize", "scan-output"]),
        (Mode.FORMAT_ONLY, False, ["detect"]),
        (Mode.FORMAT_ONLY, True, ["detect"]),
        (Mode.STRUCTURE_ONLY, False, ["detect", "structure"]),
        (Mode.STRUCTURE_ONLY, True, ["detect", "structure"]),
        (Mode.ANTIVIRUS_ONLY, False, ["scan-original"]),
        (Mode.ANTIVIRUS_ONLY, True, ["scan-original"]),
        (Mode.STRUCTURE_AND_ANTIVIRUS, False, ["detect", "scan-original", "structure"]),
        (Mode.STRUCTURE_AND_ANTIVIRUS, True, ["detect", "scan-original", "structure"]),
        (Mode.IMAGE_NORMALIZE, True, ["detect", "normalize"]),
    ],
)
def test_modes_execute_only_requested_operations(tmp_path, mode, photo, operations):
    use_case, events, scanner, repository = pipeline(tmp_path, photo=photo)
    result = inspect(use_case, mode, photo)
    assert events == operations
    assert result.transformed == ("normalize" in operations)
    assert result.malware_scan_requested == ("scan-original" in operations)
    assert (
        result.file_format is None
        if mode is Mode.ANTIVIRUS_ONLY
        else result.file_format is not None
    )
    assert len(repository.audit) == 1
    LocalUploadStore.cleanup(*result.cleanup_paths)
    assert list(tmp_path.iterdir()) == []


def test_image_normalize_rejects_document_profile(tmp_path):
    use_case, events, _, _ = pipeline(tmp_path)
    with pytest.raises(InspectionModeNotAllowedError):
        inspect(use_case, Mode.IMAGE_NORMALIZE)
    assert events == [] and list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("failure", [1, 2])
def test_malware_aborts_and_cleans_original_and_output(tmp_path, failure):
    use_case, events, scanner, repository = pipeline(tmp_path, photo=True)
    scanner.fail_on = failure
    with pytest.raises(MalwareDetectedError):
        inspect(use_case, Mode.FULL, True)
    assert events == (
        ["detect", "scan-original"]
        if failure == 1
        else ["detect", "scan-original", "normalize", "scan-output"]
    )
    assert repository.verdicts == {}
    assert repository.audit[-1].result == "malware"
    assert list(tmp_path.iterdir()) == []


def test_full_and_structure_antivirus_do_not_share_verdict(tmp_path):
    use_case, events, scanner, repository = pipeline(tmp_path, photo=True)
    for mode in [Mode.STRUCTURE_AND_ANTIVIRUS, Mode.FULL, Mode.FULL]:
        result = inspect(use_case, mode, True)
        LocalUploadStore.cleanup(*result.cleanup_paths)
    assert scanner.calls == 3
    assert len(repository.verdicts) == 2
    assert [record.cache_hit for record in repository.audit] == [False, False, True]
    assert events[-2:] == ["detect", "normalize"]


@pytest.mark.parametrize(
    "mode", [Mode.FORMAT_ONLY, Mode.STRUCTURE_ONLY, Mode.ANTIVIRUS_ONLY, Mode.IMAGE_NORMALIZE]
)
def test_non_cached_modes_do_not_read_or_write_cache(tmp_path, mode):
    use_case, _, scanner, repository = pipeline(tmp_path, photo=True)

    def unexpected(*args):
        raise AssertionError("cache lookup for non-cached mode")

    repository.get = unexpected
    for _ in range(2):
        result = inspect(use_case, mode, True)
        LocalUploadStore.cleanup(*result.cleanup_paths)
    assert repository.verdicts == {}
    assert scanner.calls == (2 if mode is Mode.ANTIVIRUS_ONLY else 0)


@pytest.fixture
def diagnostics_app(managed_app, monkeypatch):
    app, state = managed_app
    container = app.state.container
    events = []
    scanner = RecordingScanner(events)
    container.malware_service = MalwareScanService(scanner)
    repository = MemoryVerdicts()

    @contextmanager
    def inspection():
        yield InspectFileUseCase(
            upload_store=container.upload_store,
            policy_service=container.policy_service,
            format_service=container.format_service,
            inspection_service=CachedInspectionService(
                container.structure_service,
                container.malware_service,
                lambda: inspection_uow(repository, repository),
                "1.4.0",
                SystemClock(),
            ),
        )

    monkeypatch.setattr(container, "inspect_file", inspection)
    return app, scanner, events


def post(client, endpoint, secret, payload=None, filename="a.pdf", **data):
    if payload is None:
        payload = sample_pdf()
    return client.post(
        "/v1/files/" + endpoint,
        headers={"Authorization": "Bearer " + secret},
        data=data,
        files={"file": (filename, payload, "application/octet-stream")},
    )


@pytest.mark.parametrize(
    "endpoint,scope", [("detect", "files.detect"), ("antivirus", "files.antivirus")]
)
def test_diagnostic_scopes_and_cleanup(diagnostics_app, endpoint, scope):
    app, scanner, events = diagnostics_app
    client = TestClient(app)
    wrong = create_key(app)
    assert post(client, endpoint, wrong.secret).status_code == 403
    key = create_key(app, frozenset({scope}))
    response = post(client, endpoint, key.secret)
    assert response.status_code == 200
    assert response.json() == (
        {"format": "pdf"} if endpoint == "detect" else {"clean": True, "scanned": True}
    )
    assert scanner.calls == (1 if endpoint == "antivirus" else 0)
    assert list(app.state.container.upload_store._work_dir.iterdir()) == []


def test_full_and_diagnostics_use_the_same_malware_service(diagnostics_app):
    app, scanner, events = diagnostics_app
    key = create_key(app, frozenset({"files.inspect", "files.antivirus"}))
    client = TestClient(app)
    assert post(client, "inspect", key.secret, profile="document").status_code == 200
    assert post(client, "antivirus", key.secret).status_code == 200
    assert scanner.calls == 2


@pytest.mark.parametrize("mode,expected", [("format", 200), ("structure", 400), ("full", 400)])
def test_http_mode_controls_structure_validation(diagnostics_app, mode, expected):
    app, scanner, _ = diagnostics_app
    key = create_key(app)
    response = post(
        TestClient(app),
        "inspect",
        key.secret,
        b"%PDF-1.7\nmissing eof",
        mode=mode,
        profile="document",
    )
    assert response.status_code == expected
    if mode == "format":
        assert response.headers["x-malware-scan"] == "disabled"
        assert response.headers["x-parser-version"] == "not-run"
        assert scanner.calls == 0
    assert list(app.state.container.upload_store._work_dir.iterdir()) == []


def test_antivirus_accepts_unknown_format_and_returns_original(diagnostics_app):
    app, _, _ = diagnostics_app
    key = create_key(app)
    response = post(
        TestClient(app),
        "inspect",
        key.secret,
        b"opaque binary",
        filename="sample.bin",
        mode="antivirus",
        profile="document",
    )
    assert response.status_code == 200 and response.content == b"opaque binary"
    assert response.headers["x-detected-format"] == "unknown"
    assert response.headers["content-type"] == "application/octet-stream"


@pytest.mark.parametrize("mode", ["structure", "structure_antivirus", "image_normalize", "full"])
def test_photo_reencoded_only_when_policy_requests(diagnostics_app, mode):
    app, scanner, _ = diagnostics_app
    key = create_key(app)
    buffer = BytesIO()
    exif = Image.Exif()
    exif[270] = "original metadata"
    Image.new("RGB", (8, 8), "white").save(buffer, format="JPEG", exif=exif)
    original = buffer.getvalue()
    response = post(
        TestClient(app),
        "inspect",
        key.secret,
        original,
        filename="photo.jpg",
        mode=mode,
        profile="photo",
    )
    assert response.status_code == 200
    normalized = mode in {"full", "image_normalize"}
    assert response.headers["x-transformed"] == ("1" if normalized else "0")
    assert response.content != original if normalized else response.content == original
    with Image.open(BytesIO(response.content)) as result:
        assert bool(result.getexif()) is not normalized
    assert (
        scanner.calls
        == {"full": 2, "structure_antivirus": 1, "structure": 0, "image_normalize": 0}[mode]
    )
    assert list(app.state.container.upload_store._work_dir.iterdir()) == []


@pytest.mark.parametrize(
    "case,expected", [("malware", 400), ("unavailable", 503), ("empty", 400), ("oversize", 413)]
)
def test_antivirus_diagnostic_errors_cleanup(diagnostics_app, case, expected):
    app, scanner, _ = diagnostics_app
    key = create_key(app, frozenset({"files.antivirus"}))
    payload = b"file"
    if case == "malware":
        scanner.fail_on = 1
    if case == "unavailable":

        def unavailable(path):
            raise InspectionUnavailableError()

        scanner.scan = unavailable
    if case == "empty":
        payload = b""
    if case == "oversize":
        payload = b"x" * (20 * 1024 * 1024 + 1)
    response = post(TestClient(app), "antivirus", key.secret, payload, filename="sample.bin")
    assert response.status_code == expected
    assert list(app.state.container.upload_store._work_dir.iterdir()) == []


def test_disabled_antivirus_does_not_claim_clean(diagnostics_app):
    from file_security.infrastructure.clamav import DisabledScanner

    app, _, _ = diagnostics_app
    app.state.container.malware_service = MalwareScanService(DisabledScanner(), enabled=False)
    key = create_key(app, frozenset({"files.antivirus"}))
    response = post(TestClient(app), "antivirus", key.secret)
    assert response.status_code == 200 and response.json() == {"clean": None, "scanned": False}


def test_unknown_diagnostic_format_cleans_upload(diagnostics_app):
    app, _, _ = diagnostics_app
    key = create_key(app, frozenset({"files.detect"}))
    assert post(TestClient(app), "detect", key.secret, b"unknown").status_code == 400
    assert list(app.state.container.upload_store._work_dir.iterdir()) == []


def test_structure_diagnostic_use_case_does_not_normalize(tmp_path):
    from file_security.application.use_cases.inspect_structure import InspectStructureUseCase
    from file_security.infrastructure.parser.capacity import ParserCapacity
    from file_security.infrastructure.parser.runtime import ProcessParserRuntime

    path = tmp_path / "photo.png"
    Image.new("RGB", (8, 8)).save(path)
    original = path.read_bytes()
    result = InspectStructureUseCase(
        StructureInspectionService(ProcessParserRuntime(capacity=ParserCapacity(1)))
    ).execute(path=path, file_format=Format.PNG)
    assert result.transformed is False and path.read_bytes() == original
    assert list(tmp_path.iterdir()) == [path]


def test_unknown_http_mode_rejected(diagnostics_app):
    app, scanner, _ = diagnostics_app
    key = create_key(app)
    assert (
        post(TestClient(app), "inspect", key.secret, mode="unknown", profile="document").status_code
        == 422
    )
    assert scanner.calls == 0


@pytest.mark.parametrize("malware", [False, True])
def test_audit_failure_does_not_leak_normalized_file(tmp_path, malware):
    use_case, _, scanner, repository = pipeline(tmp_path, photo=True)
    if malware:
        scanner.fail_on = 2
    save = repository.save

    def fail_audit(record):
        if isinstance(record, AuditRecord):
            raise RuntimeError("audit unavailable")
        save(record)

    repository.save = fail_audit
    with pytest.raises(RuntimeError, match="audit unavailable"):
        inspect(use_case, Mode.FULL, True)
    assert list(tmp_path.iterdir()) == []


def test_transaction_failure_cleans_files_before_response(diagnostics_app, monkeypatch):
    app, _, _ = diagnostics_app
    container = app.state.container
    original = container.inspect_file

    @contextmanager
    def commit_failure():
        with original() as use_case:
            yield use_case
        raise RuntimeError("commit unavailable")

    monkeypatch.setattr(container, "inspect_file", commit_failure)
    key = create_key(app)
    buffer = BytesIO()
    Image.new("RGB", (8, 8)).save(buffer, format="JPEG")
    response = post(
        TestClient(app, raise_server_exceptions=False),
        "inspect",
        key.secret,
        buffer.getvalue(),
        filename="photo.jpg",
        profile="photo",
    )
    assert response.status_code == 500
    assert list(container.upload_store._work_dir.iterdir()) == []


def test_parser_timeout_cleans_upload_and_parent_stays_available(diagnostics_app, monkeypatch):
    app, _, _ = diagnostics_app
    monkeypatch.setattr(app.state.container.parser, "_timeout_seconds", 0.0001)
    key = create_key(app)
    client = TestClient(app)
    failed = post(client, "inspect", key.secret, profile="document")
    assert failed.status_code == 400 and failed.json()["code"] == "file_structure_invalid"
    assert list(app.state.container.upload_store._work_dir.iterdir()) == []
    assert post(client, "inspect", key.secret, profile="document", mode="format").status_code == 200


def test_parser_capacity_exhaustion_returns_503_and_recovers(diagnostics_app):
    app, _, _ = diagnostics_app
    container = app.state.container
    key = create_key(app)
    client = TestClient(app)
    for _ in range(container.settings.parser_max_processes):
        container.parser_capacity.acquire(timeout=0)
    try:
        failed = post(client, "inspect", key.secret, profile="document")
        assert failed.status_code == 503 and failed.json()["code"] == "inspection_unavailable"
        assert list(container.upload_store._work_dir.iterdir()) == []
        assert (
            post(client, "inspect", key.secret, profile="document", mode="format").status_code
            == 200
        )
    finally:
        for _ in range(container.settings.parser_max_processes):
            container.parser_capacity.release()
    assert post(client, "inspect", key.secret, profile="document").status_code == 200
