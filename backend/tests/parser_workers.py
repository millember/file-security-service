"""Importable spawn targets exercising real process and kernel resource behavior."""

import errno
import json
import os
import signal
import time
from pathlib import Path


def _send(connection, error):
    connection.send_bytes(json.dumps({"error": error}).encode())
    connection.close()


def sleeping_child(connection, path, file_format, normalize_images, output_dir, limits):
    (Path(output_dir) / "partial.jpg").write_bytes(b"unfinished output")
    Path(path + ".pid").write_text(str(os.getpid()))
    time.sleep(30)
    Path(path + ".late").write_text("work continued after timeout")


def stubborn_child(connection, path, file_format, normalize_images, output_dir, limits):
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    sleeping_child(connection, path, file_format, normalize_images, output_dir, limits)


def empty_child(connection, *args):
    connection.close()


def crashed_child(connection, *args):
    os._exit(17)


def malformed_child(connection, *args):
    connection.send_bytes(b"not json")
    connection.close()


def escaped_output_child(connection, path, file_format, normalize_images, output_dir, limits):
    connection.send_bytes(json.dumps({"transformed": True, "output": "../outside.jpg"}).encode())
    connection.close()


def resource_report_child(connection, path, file_format, normalize_images, output_dir, limits):
    import resource

    from file_security.infrastructure.parser.limits import apply_resource_limits

    apply_resource_limits(limits)
    _send(
        connection,
        json.dumps(
            {
                "cpu": resource.getrlimit(resource.RLIMIT_CPU)[0],
                "memory": resource.getrlimit(resource.RLIMIT_AS)[0],
                "files": resource.getrlimit(resource.RLIMIT_NOFILE)[0],
                "output": resource.getrlimit(resource.RLIMIT_FSIZE)[0],
                "core": resource.getrlimit(resource.RLIMIT_CORE)[0],
            }
        ),
    )


def cpu_bound_child(connection, path, file_format, normalize_images, output_dir, limits):
    from file_security.infrastructure.parser.limits import apply_resource_limits

    apply_resource_limits(limits)
    while True:
        pass


def resource_failure_child(connection, path, file_format, normalize_images, output_dir, limits):
    from file_security.infrastructure.parser.limits import apply_resource_limits

    apply_resource_limits(limits)
    command = Path(path).read_text()
    files = []
    try:
        if command == "memory":
            bytearray(256 * 1024 * 1024)
        elif command == "output":
            with (Path(output_dir) / "partial.dat").open("wb") as stream:
                stream.write(b"x" * 8192)
        elif command == "files":
            for _ in range(100):
                files.append(open(os.devnull, "rb"))
    except MemoryError:
        _send(connection, "memory limited")
    except OSError as exc:
        expected = errno.EFBIG if command == "output" else errno.EMFILE
        _send(
            connection,
            "resource limited" if exc.errno == expected else f"unexpected errno={exc.errno}",
        )
    else:
        _send(connection, "resource limit did not apply")
    finally:
        for stream in files:
            stream.close()
