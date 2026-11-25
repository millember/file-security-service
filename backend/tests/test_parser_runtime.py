import json
import multiprocessing as mp
import os
import signal
import time
from dataclasses import replace
from pathlib import Path

import pytest
from PIL import Image

from file_security.domain.enums import UploadFileFormat as Format
from file_security.domain.errors import FileStructureInvalidError, InspectionUnavailableError
from file_security.infrastructure.parser import runtime as runtime_module
from file_security.infrastructure.parser.capacity import ParserCapacity
from file_security.infrastructure.parser.limits import ParserResourceLimits
from file_security.infrastructure.parser.runtime import ProcessParserRuntime
from tests import parser_workers as workers
from tests.pdf_sample import sample_pdf


@pytest.fixture
def source(tmp_path):
    path = tmp_path / "source.pdf"
    path.write_bytes(sample_pdf())
    return path


def runtime(timeout=10, limits=None):
    return ProcessParserRuntime(capacity=ParserCapacity(1), timeout_seconds=timeout, limits=limits)


def assert_reaped(source):
    pid = int(Path(str(source) + ".pid").read_text())
    with pytest.raises(ProcessLookupError):
        os.kill(pid, 0)
    assert not Path(str(source) + ".late").exists()
    assert not list(source.parent.glob("parser-*"))
    assert not list(source.parent.glob("normalized-*"))
    assert pid not in {p.pid for p in mp.active_children()}


def test_valid_result_and_no_workspace_leaks(source):
    result = runtime().parse(source, Format.PDF)
    assert result.path == source and result.parser_version == "1.7.0"
    assert not result.transformed
    assert list(source.parent.iterdir()) == [source]


def test_normalized_output_survives_workspace_cleanup(tmp_path):
    source = tmp_path / "photo.png"
    Image.new("RGB", (8, 8)).save(source)
    parser = runtime()
    result = parser.parse(source, Format.PNG)
    assert result.transformed and result.path.is_file()
    assert result.path.parent == tmp_path
    assert not list(tmp_path.glob("parser-*"))
    result.path.unlink()
    unchanged = parser.parse(source, Format.PNG, normalize_images=False)
    assert unchanged.path == source and not unchanged.transformed
    assert list(tmp_path.iterdir()) == [source]


def test_child_exception_releases_capacity_and_preserves_parent(source):
    parser = runtime()
    source.write_bytes(b"broken pdf")
    with pytest.raises(FileStructureInvalidError) as error:
        parser.parse(source, Format.PDF)
    assert "invalid PDF structure" in error.value.reason
    source.write_bytes(sample_pdf())
    assert parser.parse(source, Format.PDF).path == source
    assert not list(source.parent.glob("parser-*"))


@pytest.mark.parametrize(
    "target,reason",
    [
        (workers.empty_child, "without a valid result"),
        (workers.crashed_child, "exitcode=17"),
        (workers.malformed_child, "without a valid result"),
        (workers.escaped_output_child, "invalid parser output path"),
    ],
)
def test_missing_failed_or_invalid_child_result_fails_closed(source, monkeypatch, target, reason):
    monkeypatch.setattr(runtime_module, "_child_main", target)
    with pytest.raises(FileStructureInvalidError) as error:
        runtime().parse(source, Format.JPEG)
    assert reason in error.value.reason
    assert not list(source.parent.glob("parser-*"))


@pytest.mark.parametrize(
    "target,exitcode",
    [
        (workers.sleeping_child, -signal.SIGTERM),
        (workers.stubborn_child, -signal.SIGKILL),
    ],
)
def test_real_timeout_terminate_and_kill_fallback(source, monkeypatch, target, exitcode):
    observed = []
    stop = runtime_module._stop_child

    def record_stop(process):
        stop(process)
        observed.append(process.exitcode)

    parser = runtime(timeout=1.2)
    started = time.monotonic()
    with monkeypatch.context() as patch:
        patch.setattr(runtime_module, "_child_main", target)
        patch.setattr(runtime_module, "_stop_child", record_stop)
        with pytest.raises(FileStructureInvalidError) as error:
            parser.parse(source, Format.PDF)
    assert error.value.reason == "parser hard timeout"
    assert time.monotonic() - started < 3.5
    assert exitcode in observed
    assert_reaped(source)
    assert parser.parse(source, Format.PDF).path == source


def test_capacity_exhaustion_does_not_start_a_child(source):
    capacity = ParserCapacity(1)
    capacity.acquire(timeout=0)
    parser = ProcessParserRuntime(capacity=capacity)
    try:
        with pytest.raises(InspectionUnavailableError) as error:
            parser.parse(source, Format.PDF)
        assert error.value.reason == "parser capacity exhausted"
        assert list(source.parent.iterdir()) == [source]
    finally:
        capacity.release()
    assert parser.parse(source, Format.PDF).path == source


def test_start_failure_releases_capacity_and_closes_pipes(source, monkeypatch):
    parser = runtime()

    def fail_start(self):
        raise OSError("process limit reached")

    with monkeypatch.context() as patch:
        patch.setattr(mp.context.SpawnProcess, "start", fail_start)
        with pytest.raises(InspectionUnavailableError) as error:
            parser.parse(source, Format.PDF)
    assert "could not be started" in error.value.reason
    assert list(source.parent.iterdir()) == [source]
    assert parser.parse(source, Format.PDF).path == source


def test_kernel_limits_are_child_only(source, monkeypatch):
    import resource

    before = {
        key: resource.getrlimit(key)
        for key in [
            resource.RLIMIT_CPU,
            resource.RLIMIT_AS,
            resource.RLIMIT_NOFILE,
            resource.RLIMIT_FSIZE,
            resource.RLIMIT_CORE,
        ]
    }
    limits = ParserResourceLimits(
        cpu_seconds=2,
        address_space_bytes=256 * 1024 * 1024,
        max_open_files=32,
        max_output_file_bytes=4096,
    )
    monkeypatch.setattr(runtime_module, "_child_main", workers.resource_report_child)
    with pytest.raises(FileStructureInvalidError) as error:
        runtime(limits=limits).parse(source, Format.PDF)
    assert json.loads(error.value.reason) == {
        "cpu": 2,
        "memory": 256 * 1024 * 1024,
        "files": 32,
        "output": 4096,
        "core": 0,
    }
    assert {key: resource.getrlimit(key) for key in before} == before


def test_kernel_cpu_limit_stops_busy_worker(source, monkeypatch):
    monkeypatch.setattr(runtime_module, "_child_main", workers.cpu_bound_child)
    with pytest.raises(FileStructureInvalidError) as error:
        runtime(timeout=5, limits=ParserResourceLimits(cpu_seconds=1)).parse(source, Format.PDF)
    assert "exitcode=" in error.value.reason
    assert "hard timeout" not in error.value.reason


@pytest.mark.parametrize(
    "resource_name,limits,reason",
    [
        ("memory", ParserResourceLimits(address_space_bytes=128 * 1024 * 1024), "memory limited"),
        ("output", ParserResourceLimits(max_output_file_bytes=4096), "resource limited"),
        ("files", ParserResourceLimits(max_open_files=32), "resource limited"),
    ],
)
def test_kernel_memory_file_and_descriptor_limits(
    source, monkeypatch, resource_name, limits, reason
):
    source.write_text(resource_name)
    monkeypatch.setattr(runtime_module, "_child_main", workers.resource_failure_child)
    with pytest.raises(FileStructureInvalidError) as error:
        runtime(limits=limits).parse(source, Format.PDF)
    assert error.value.reason == reason
    assert not list(source.parent.glob("parser-*"))


@pytest.mark.parametrize("value", [0, -1, float("nan"), float("inf")])
def test_invalid_runtime_timeout(value):
    with pytest.raises(ValueError, match="timeout"):
        runtime(timeout=value)


@pytest.mark.parametrize(
    "field", ["cpu_seconds", "address_space_bytes", "max_open_files", "max_output_file_bytes"]
)
def test_invalid_resource_limits(field):
    with pytest.raises(ValueError, match="resource limits"):
        replace(ParserResourceLimits(), **{field: 0})


def test_invalid_capacity():
    with pytest.raises(ValueError):
        ParserCapacity(0)
