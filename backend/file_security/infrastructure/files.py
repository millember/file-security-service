import atexit
import fcntl
import hashlib
import shutil
import tempfile
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from file_security.domain.errors import FileEmptyError, FileNameInvalidError, FileTooLargeError

BIDI_CHARS = frozenset("\u200e\u200f\u200b\u200c\u200d\u200e\u2066\u2067\u2068\u2069")


@dataclass(frozen=True, slots=True)
class StoredUpload:
    path: Path
    filename: str
    extension: str
    size: int
    sha256: str


class LocalUploadStore:
    def __init__(self, work_dir: Path, chunk_size: int = 60 * 1024) -> None:
        self._work_dir = work_dir
        self._chunk_size = chunk_size
        self._work_dir.mkdir(parents=True, exist_ok=True)

    @classmethod
    def for_worker(cls, root: Path) -> "LocalUploadStore":
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        # Serialize discovery with workspace registration across workers.
        with (root / ".registration.lock").open("ab") as registration:
            fcntl.flock(registration, fcntl.LOCK_EX)
            for entry in root.iterdir():
                if not entry.name.startswith("worker-") or entry.is_symlink() or not entry.is_dir():
                    continue
                with (entry / ".lease").open("ab") as lease:
                    try:
                        fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    except BlockingIOError:
                        continue
                    shutil.rmtree(entry)
            work_dir = Path(tempfile.mkdtemp(prefix="worker-", dir=root))
            lease = (work_dir / ".lease").open("ab")
            fcntl.flock(lease, fcntl.LOCK_EX)
        atexit.register(cls._close_workspace, work_dir, lease)
        return cls(work_dir)

    @staticmethod
    def _close_workspace(work_dir: Path, lease: BinaryIO) -> None:
        try:
            with (work_dir.parent / ".registration.lock").open("ab") as registration:
                fcntl.flock(registration, fcntl.LOCK_EX)
                shutil.rmtree(work_dir, ignore_errors=True)
        finally:
            lease.close()

    def spool(
        self,
        *,
        stream: BinaryIO,
        filename: str,
        max_size: int,
    ) -> StoredUpload:
        self._validate_filename(filename)
        extension = Path(filename).suffix.lower().lstrip(".")
        size = 0
        digest = hashlib.sha256()

        with tempfile.NamedTemporaryFile(
            mode="wb", prefix="upload-", dir=self._work_dir, delete=False
        ) as target:
            path = Path(target.name)
            try:
                while chunk := stream.read(self._chunk_size):
                    size += len(chunk)
                    if size > max_size:
                        raise FileTooLargeError(reason=f"received={size}, max={max_size}")
                    digest.update(chunk)
                    target.write(chunk)
            except Exception:
                path.unlink(missing_ok=True)
                raise

        if size == 0:
            path.unlink(missing_ok=True)
            raise FileEmptyError()

        return StoredUpload(
            path=path, filename=filename, extension=extension, size=size, sha256=digest.hexdigest()
        )

    @staticmethod
    def cleanup(*paths: Path) -> None:
        for path in set(paths):
            path.unlink(missing_ok=True)

    @staticmethod
    def _validate_filename(filename: str) -> None:
        if not filename or len(filename) > 255 or filename.endswith((" ", ".")):
            raise FileNameInvalidError(reason="empty, too long or invalid suffix")
        for char in filename:
            if char == "\x00" or char in BIDI_CHARS or unicodedata.category(char) == "Cc":
                raise FileNameInvalidError(reason="control, NUL or bidi character")
