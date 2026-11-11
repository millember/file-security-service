import tempfile
from pathlib import Path
from zipfile import BadZipFile, ZipFile

from PIL import Image

from file_security.domain.enums import UploadFileFormat
from file_security.domain.errors import FileStructureInvalidError
from file_security.domain.policies import FORMAT_MIME
from file_security.domain.value_objects import ParserResult
from file_security.infrastructure.image_normalizer import normalize_image

PARSER_VERSION = "1.5.0"
MAX_UNPACKED_SIZE = 50 * 1024 * 1024


def inspect_file(
    path: Path,
    file_format: UploadFileFormat,
    *,
    normalize_images: bool = True,
    output_dir: Path | None = None,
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
            dir=output_dir if output_dir is not None else path.parent,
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
    with path.open("rb") as stream:
        head = stream.read(8)
        stream.seek(max(0, path.stat().st_size - 1024))
        if not head.startswith(b"%PDF-") or b"%%EOF" not in stream.read():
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
