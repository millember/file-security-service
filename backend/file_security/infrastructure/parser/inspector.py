from pathlib import Path
from typing import Protocol

from file_security.domain.enums import UploadFileFormat


class StructureInspector(Protocol):
    def inspect(
        self,
        path: Path,
        file_format: UploadFileFormat,
    ) -> None: ...
