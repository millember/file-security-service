from pathlib import Path

from PIL import Image

from file_security.domain.enums import UploadFileFormat
from file_security.domain.errors import FileStructureInvalidError

IMAGE_FORMATS = {
    UploadFileFormat.JPEG: "JPEG",
    UploadFileFormat.PNG: "PNG",
    UploadFileFormat.WEBP: "WEBP",
}
MAX_PIXELS = 40_000_000


class ImageInspector:
    def inspect(
        self,
        path: Path,
        file_format: UploadFileFormat,
    ) -> None:
        expected = IMAGE_FORMATS.get(file_format)
        if expected is None:
            raise ValueError("ImageInspector received non-image format")

        try:
            with Image.open(path) as image:
                if image.format != expected:
                    raise FileStructureInvalidError(reason="image format mismatch")

                width, height = image.size
                if width <= 0 or height <= 0:
                    raise FileStructureInvalidError(reason="invalid image dimensions")
                if width * height > MAX_PIXELS:
                    raise FileStructureInvalidError(reason="image pixel limit exceeded")

                image.verify()
        except (OSError, ValueError, Image.DecompressionBombError) as exc:
            raise FileStructureInvalidError(reason="invalid image structure") from exc
