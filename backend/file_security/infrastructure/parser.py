import tempfile
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from pathlib import Path
from zipfile import BadZipFile, ZipFile

from PIL import Image

from file_security.domain.enums import UploadFileFormat
from file_security.domain.errors import FileStructureInvalidError
from file_security.domain.policies import FORMAT_MIME
from file_security.domain.value_objects import ParserResult
from file_security.infrastructure.image_normalizer import normalize_image

PARSER_VERSION = "0.7.0"
PARSER_TIMEOUT_SECONDS = 5.0
MAX_UNPACKED_SIZE = 50 * 1024 * 1024


def parse_file(
    path: Path, file_format: UploadFileFormat, *, normalize_images: bool = True
) -> ParserResult:
    with ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(_parse_file, path, file_format, normalize_images=normalize_images)
        try:
            return future.result(timeout=PARSER_TIMEOUT_SECONDS)
        except FutureTimeout as exc:
            future.cancel()
            raise FileStructureInvalidError(reason="parser timeout") from exc


def _parse_file(
    path: Path, file_format: UploadFileFormat, *, normalize_images: bool = True
) -> ParserResult:
    if not path.is_file():
        raise FileStructureInvalidError(reason="temporary file does not exist")
    if file_format is UploadFileFormat.PDF:
        _validate_pdf(path)
    elif file_format in {UploadFileFormat.DOCX, UploadFileFormat.XLSX}:
        _validate_ooxml(path, file_format)
    output_path = path
    transformed = False
    if (
        file_format
        in {
            UploadFileFormat.JPEG,
            UploadFileFormat.PNG,
            UploadFileFormat.WEBP,
        }
        and not normalize_images
    ):
        try:
            with Image.open(path) as image:
                image.verify()
        except (OSError, ValueError, Image.DecompressionBombError) as exc:
            raise FileStructureInvalidError(reason="invalid image structure") from exc
    elif file_format in {UploadFileFormat.JPEG, UploadFileFormat.PNG, UploadFileFormat.WEBP}:
        suffix = ".jpg" if file_format is UploadFileFormat.JPEG else f".{file_format.value}"
        with tempfile.NamedTemporaryFile(
            prefix="normalized-",
            suffix=suffix,
            dir=path.parent,
            delete=False,
        ) as output:
            output_path = Path(output.name)
        try:
            normalize_image(path, output_path, file_format.value)
            transformed = True
        except (OSError, ValueError, Image.DecompressionBombError) as exc:
            raise FileStructureInvalidError(reason="invalid image structure") from exc
        finally:
            if not transformed:
                output_path.unlink(missing_ok=True)
    return ParserResult(
        path=output_path,
        format=file_format,
        mime=FORMAT_MIME[file_format],
        transformed=transformed,
        parser_version=PARSER_VERSION,
    )


def _validate_pdf(path: Path) -> None:
    data = path.read_bytes()
    if not data.startswith(b"%PDF-") or b"%%EOF" not in data[-1024:]:
        raise FileStructureInvalidError(reason="invalid PDF structure")


def _validate_ooxml(path: Path, file_format: UploadFileFormat) -> None:
    required = "word/document.xml" if file_format is UploadFileFormat.DOCX else "xl/workbook.xml"
    try:
        with ZipFile(path) as archive:
            names = set(archive.namelist())
            if "[Content_Types].xml" not in names or required not in names:
                raise FileStructureInvalidError(reason="invalid OOXML structure")
            if sum(item.file_size for item in archive.infolist()) > MAX_UNPACKED_SIZE:
                raise FileStructureInvalidError(reason="unpacked size is too large")
            if any("vbaProject" in name or "externalLink" in name for name in names):
                raise FileStructureInvalidError(reason="active content is forbidden")
    except BadZipFile as exc:
        raise FileStructureInvalidError(reason="broken OOXML zip") from exc
