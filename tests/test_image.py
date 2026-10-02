from pathlib import Path

from PIL import Image

from file_security.infrastructure.image_normalizer import normalize_image


def test_normalizer_removes_metadata(tmp_path: Path) -> None:
    source = tmp_path / "source.jpg"
    target = tmp_path / "target.jpg"
    Image.new("RGB", (10, 10), "white").save(source)

    normalize_image(source, target, "jpeg")

    with Image.open(target) as image:
        assert image.format == "JPEG"
        assert not image.getexif()
