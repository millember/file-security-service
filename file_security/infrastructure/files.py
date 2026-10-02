import tempfile
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from sys import path
from typing import BinaryIO

from file_security.domain.enums import UploadProfile
from file_security.domain.errors import FileEmptyError, FileNameInvalidError, FileTooLargeError
from file_security.domain.policies import validate_extension


BIDI_CHARS = frozenset("\u200e\u200f\u200b\u200c\u200d\u200e\u2066\u2067\u2068\u2069")


@dataclass(frozen=True, slots=True)
class StoredUpload:
    path: Path
    filename: str
    extension: str
    size: int

class LocalUploadStore:
    def __init__(self, work_dir: Path, chink_size: int = 60 * 1024) -> None:
        self._work_dir = work_dir
        self._chunk_size = chink_size
        self._work_dir.mkdir(parents=True, exist_ok=True)

    def spool(
            self,
            *,
            stream: BinaryIO,
            filename: str,
            profile: UploadProfile,
            max_size: int,
    ) -> StoredUpload:
        self._validate_filename(filename)
        extension = validate_extension(filename, profile)
        size = 0

        with tempfile.NamedTemporaryFile(
            mode="wb", prefix="upload-", dir=self._work_dir, delete=False
        ) as target:
            path = Path(target.name)
            try:
                while chunk := stream.read(self._chunk_size):
                    size += len(chunk)
                    if size > max_size:
                        raise FileTooLargeError(reason=f"received={size}, max={max_size}")
                    target.write(chunk)
            except Exception:
                path.unlink(missing_ok=True)
                raise

        if size == 0:
            path.unlink(missing_ok=True)
            raise FileEmptyError()

        return StoredUpload(path=path, filename=filename, extension=extension, size=size)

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
