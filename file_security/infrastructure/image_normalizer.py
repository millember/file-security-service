from pathlib import Path

from PIL import Image, ImageOps

PIL_FORMAT = {
    "jpeg": "JPEG",
    "png": "PNG",
    "webp": "WEBP",
}


def normalize_image(source: Path, target: Path, format_name: str) -> None:
    with Image.open(source) as image:
        image = ImageOps.exif_transpose(image)
        image.load()
        if format_name == "jpeg":
            image = image.convert("RGB")
        image.save(target, format=PIL_FORMAT[format_name])
