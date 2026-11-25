import tempfile
from pathlib import Path

from PIL import Image

from file_security.domain.enums import UploadFileFormat
from file_security.domain.errors import FileStructureInvalidError
from file_security.domain.policies import FORMAT_MIME
from file_security.domain.value_objects import ParserResult
from file_security.infrastructure.image_normalizer import normalize_image
from file_security.infrastructure.parser.image import IMAGE_FORMATS
from file_security.infrastructure.parser.jpeg_cleanup import strip_jpeg_extras
from file_security.infrastructure.parser.optimization import (
    clean_png,
    optimize_png,
    repair_pdf,
    rewrite_pdf,
)
from file_security.infrastructure.parser.registry import InspectorRegistry

PARSER_VERSION = "1.7.0"
_registry = InspectorRegistry()


def inspect_file(
    path: Path,
    file_format: UploadFileFormat,
    *,
    normalize_images: bool = True,
    output_dir: Path | None = None,
    clean: bool = False,
    optimize: bool = False,
) -> ParserResult:
    if not path.is_file():
        raise FileStructureInvalidError(reason="temporary file does not exist")
    workspace = output_dir if output_dir is not None else path.parent
    inspector = _registry.get(file_format)
    with tempfile.TemporaryDirectory(prefix="transform-", dir=workspace) as scratch:
        work = Path(scratch)
        source = path
        if clean and file_format in {UploadFileFormat.JPEG, UploadFileFormat.PNG}:
            original = path.read_bytes()
            cleaned = (
                strip_jpeg_extras(original)
                if file_format is UploadFileFormat.JPEG
                else clean_png(original)
            )
            if cleaned != original:
                source = work / f"cleaned.{file_format.value}"
                source.write_bytes(cleaned)

        try:
            inspector.inspect(source, file_format)
        except FileStructureInvalidError as exc:
            cause = str(exc.__cause__ or "").lower()
            missing_eof = exc.reason == "invalid PDF structure: missing final EOF"
            repairable = missing_eof or any(
                marker in cause for marker in ("startxref", "xref table", "xref stream")
            )
            if not clean or file_format is not UploadFileFormat.PDF or not repairable:
                raise
            source = work / "repaired.pdf"
            if not repair_pdf(path, source, missing_eof=missing_eof):
                raise

        if normalize_images and file_format in IMAGE_FORMATS:
            candidate = work / f"normalized.{file_format.value}"
            try:
                normalize_image(source, candidate, file_format.value)
                inspector.inspect(candidate, file_format)
            except (OSError, ValueError, Image.DecompressionBombError) as exc:
                raise FileStructureInvalidError(reason="invalid image structure") from exc
            source = candidate

        if optimize and file_format in {UploadFileFormat.PDF, UploadFileFormat.PNG}:
            candidate = work / f"optimized.{file_format.value}"
            try:
                smaller = (
                    rewrite_pdf(source, candidate)
                    if file_format is UploadFileFormat.PDF
                    else optimize_png(source, candidate)
                )
                if smaller:
                    inspector.inspect(candidate, file_format)
                    source = candidate
            except (OSError, ValueError, FileStructureInvalidError):
                pass

        output_path = path
        if source != path:
            with tempfile.NamedTemporaryFile(
                prefix="normalized-", suffix=source.suffix, dir=workspace, delete=False
            ) as output:
                output_path = Path(output.name)
            try:
                source.replace(output_path)
            except BaseException:
                output_path.unlink(missing_ok=True)
                raise
    transformed = output_path != path
    return ParserResult(
        path=output_path,
        format=file_format,
        mime=FORMAT_MIME[file_format],
        transformed=transformed,
        parser_version=PARSER_VERSION,
    )
