from pathlib import Path

from PIL import Image, ImageOps

PIL_FORMAT = {
    "jpeg": "JPEG",
    "png": "PNG",
    "webp": "WEBP",
}


def normalize_image(source: Path, target: Path, format_name: str) -> None:
    with Image.open(source) as image:
        normalized = ImageOps.exif_transpose(image)
        normalized.load()
        if format_name == "jpeg":
            normalized = normalized.convert("RGB")
        normalized.save(target, format=PIL_FORMAT[format_name])
