import json
import math
import multiprocessing as mp
import os
import tempfile
from multiprocessing.connection import Connection
from multiprocessing.process import BaseProcess
from pathlib import Path

from file_security.domain.enums import UploadFileFormat
from file_security.domain.errors import FileStructureInvalidError, InspectionUnavailableError
from file_security.domain.policies import FORMAT_MIME
from file_security.domain.value_objects import ParserResult
from file_security.infrastructure.parser.basic_inspector import PARSER_VERSION, inspect_file
from file_security.infrastructure.parser.capacity import ParserCapacity
from file_security.infrastructure.parser.limits import ParserResourceLimits, apply_resource_limits

MAX_RESULT_BYTES = 4096


def _child_main(
    connection: Connection,
    path: str,
    file_format: str,
    normalize_images: bool,
    output_dir: str,
    limits: ParserResourceLimits,
) -> None:
    try:
        apply_resource_limits(limits)
        result = inspect_file(
            Path(path),
            UploadFileFormat(file_format),
            normalize_images=normalize_images,
            output_dir=Path(output_dir),
        )
        payload = {
            "output": result.path.name if result.transformed else None,
            "transformed": result.transformed,
        }
    except BaseException as exc:
        reason = exc.reason if isinstance(exc, FileStructureInvalidError) else str(exc)
        payload = {"error": f"{type(exc).__name__}: {reason}"[:512]}
    try:
        # A bounded JSON message avoids queue feeder threads and unpickling child data.
        connection.send_bytes(json.dumps(payload).encode())
    finally:
        connection.close()


def _stop_child(process: BaseProcess) -> None:
    if process.is_alive():
        process.terminate()
        process.join(0.25)
        if process.is_alive():
            process.kill()
            process.join(1.0)
        if process.is_alive():
            raise InspectionUnavailableError(reason="parser child could not be stopped")


class ProcessParserRuntime:
    def __init__(
        self,
        *,
        capacity: ParserCapacity,
        timeout_seconds: float = 10.0,
        limits: ParserResourceLimits | None = None,
    ) -> None:
        if not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
            raise ValueError("parser timeout must be finite and > 0")
        self._timeout_seconds = timeout_seconds
        self._limits = limits or ParserResourceLimits()
        self._capacity = capacity
        self._context = mp.get_context("spawn")

    def parse(
        self, path: Path, file_format: UploadFileFormat, *, normalize_images: bool = True
    ) -> ParserResult:
        self._capacity.acquire(timeout=1.0)
        try:
            return self._parse_in_child(path.resolve(), file_format, normalize_images)
        finally:
            self._capacity.release()

    def _parse_in_child(
        self, path: Path, file_format: UploadFileFormat, normalize_images: bool
    ) -> ParserResult:
        with tempfile.TemporaryDirectory(prefix="parser-", dir=path.parent) as directory:
            reader, writer = self._context.Pipe(duplex=False)
            process = None
            started = False
            try:
                process = self._context.Process(
                    target=_child_main,
                    args=(
                        writer,
                        str(path),
                        file_format.value,
                        normalize_images,
                        directory,
                        self._limits,
                    ),
                    daemon=False,
                )
                try:
                    process.start()
                    started = True
                except OSError as exc:
                    raise InspectionUnavailableError(
                        reason="parser child could not be started"
                    ) from exc
                writer.close()
                process.join(self._timeout_seconds)
                if process.is_alive():
                    _stop_child(process)
                    raise FileStructureInvalidError(reason="parser hard timeout")
                if process.exitcode != 0:
                    raise FileStructureInvalidError(
                        reason=f"parser child failed: exitcode={process.exitcode}"
                    )
                try:
                    if not reader.poll():
                        raise EOFError("empty parser result")
                    payload = json.loads(reader.recv_bytes(MAX_RESULT_BYTES))
                except (EOFError, OSError, ValueError) as exc:
                    raise FileStructureInvalidError(
                        reason="parser child exited without a valid result"
                    ) from exc
                return self._result(payload, Path(directory), path, file_format, normalize_images)
            finally:
                try:
                    if process is not None:
                        if started:
                            _stop_child(process)
                        process.close()
                finally:
                    reader.close()
                    writer.close()

    def _result(
        self,
        payload: object,
        directory: Path,
        source: Path,
        file_format: UploadFileFormat,
        normalize_images: bool,
    ) -> ParserResult:
        if not isinstance(payload, dict):
            raise FileStructureInvalidError(reason="invalid parser result")
        if isinstance(payload.get("error"), str):
            raise FileStructureInvalidError(reason=payload["error"][:512])
        transformed = payload.get("transformed")
        output = payload.get("output")
        if type(transformed) is not bool:
            raise FileStructureInvalidError(reason="invalid parser transformation result")
        path = source
        if transformed:
            if (
                not normalize_images
                or file_format
                not in {UploadFileFormat.JPEG, UploadFileFormat.PNG, UploadFileFormat.WEBP}
                or not isinstance(output, str)
                or Path(output).name != output
            ):
                raise FileStructureInvalidError(reason="invalid parser output path")
            candidate = directory / output
            if (
                candidate.is_symlink()
                or not candidate.is_file()
                or candidate.stat().st_size > self._limits.max_output_file_bytes
            ):
                raise FileStructureInvalidError(reason="invalid parser output file")
            descriptor, filename = tempfile.mkstemp(
                prefix="normalized-", suffix=candidate.suffix, dir=source.parent
            )
            os.close(descriptor)
            path = Path(filename)
            try:
                candidate.replace(path)
            except BaseException:
                path.unlink(missing_ok=True)
                raise
        elif output is not None:
            raise FileStructureInvalidError(reason="unexpected parser output")
        return ParserResult(
            path, file_format, FORMAT_MIME[file_format], transformed, PARSER_VERSION
        )

    def version(self) -> str:
        return PARSER_VERSION
