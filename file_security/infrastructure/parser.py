from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from pathlib import Path

from file_security.domain.enums import UploadFileFormat
from file_security.domain.errors import FileStructureInvalidError
from file_security.domain.policies import FORMAT_MIME
from file_security.domain.value_objects import ParserResult


PARSER_VERSION = "0.4.0"
PARSER_TIMEOUT_SECONDS = 5.0


def parse_file(path: Path, file_format: UploadFileFormat) -> ParserResult:
    with ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(_parse_file, path, file_format)
        try:
            return future.result(timeout=PARSER_TIMEOUT_SECONDS)
        except FutureTimeout as exc:
            future.cancel()
            raise FileStructureInvalidError(reason="parser timeout") from exc

def _parse_file(path: Path, file_format: UploadFileFormat) -> ParserResult:
    if not path.is_file():
        raise FileStructureInvalidError(reason="temporary file does not exist")
    return ParserResult(
        path=path,
        format=file_format,
        mime=FORMAT_MIME[file_format],
        transformed=False,
        parser_version=PARSER_VERSION,
    )