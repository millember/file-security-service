import mmap
import re
import shutil
from collections.abc import Iterator
from io import BytesIO
from pathlib import Path

from PIL import Image
from pypdf import PdfWriter
from pypdf.errors import PdfReadError

from file_security.domain.errors import FileStructureInvalidError
from file_security.infrastructure.parser.pdf import inspect_pdf


def png_chunks(content: bytes) -> Iterator[tuple[bytes, memoryview, int]]:
    view = memoryview(content)
    offset = 8
    while offset + 12 <= len(view):
        size = int.from_bytes(view[offset : offset + 4], "big")
        end = offset + size + 12
        if end > len(view):
            break
        kind = bytes(view[offset + 4 : offset + 8])
        yield kind, view[offset:end], end
        if kind == b"IEND" and size == 0:
            return
        offset = end
    raise FileStructureInvalidError(reason="PNG has no complete IEND")


def clean_png(content: bytes) -> bytes:
    for kind, _, end in png_chunks(content):
        if kind == b"IEND":
            return content[:end]
    raise FileStructureInvalidError(reason="PNG has no IEND")


def optimize_png(source: Path, target: Path) -> bool:
    content = source.read_bytes()
    metadata = [chunk for kind, chunk, _ in png_chunks(content) if kind != b"IDAT"]
    with Image.open(BytesIO(content), formats=["PNG"]) as image:
        if getattr(image, "n_frames", 1) != 1:
            return False
        options = {
            key: image.info[key]
            for key in ("icc_profile", "exif", "dpi", "transparency")
            if key in image.info
        }
        image.save(target, "PNG", optimize=True, **options)
        if target.stat().st_size >= len(content):
            return False
        with Image.open(target, formats=["PNG"]) as candidate:
            if candidate.mode != image.mode or candidate.tobytes() != image.tobytes():
                return False
    return metadata == [
        chunk for kind, chunk, _ in png_chunks(target.read_bytes()) if kind != b"IDAT"
    ]


def rewrite_pdf(source: Path, target: Path, *, repair: bool = False) -> bool:
    try:
        reader, signed = inspect_pdf(source, strict=not repair)
        if signed:
            return False
        writer = PdfWriter(clone_from=reader)
        if not repair:
            for page in writer.pages:
                if page.get_contents() is not None:
                    page.compress_content_streams()
        writer.write(target)
        inspect_pdf(target)
    except (FileStructureInvalidError, PdfReadError, OSError, ValueError, KeyError, RecursionError):
        return False
    return repair or target.stat().st_size < source.stat().st_size


def repair_pdf(source: Path, target: Path, *, missing_eof: bool) -> bool:
    if not missing_eof:
        return rewrite_pdf(source, target, repair=True)
    with source.open("rb") as stream:
        stream.seek(max(0, source.stat().st_size - 8192))
        tail = stream.read().rstrip()
    # Recover a missing end marker only when the terminal xref pointer is intact.
    if not re.search(rb"(?:^|[\r\n])startxref[\r\n]+[0-9]+$", tail):
        return False
    restored = target.with_name("restored-eof.pdf")
    with source.open("rb") as original:
        with mmap.mmap(original.fileno(), 0, access=mmap.ACCESS_READ) as data:
            if data.find(b"%%EOF") != -1:
                return False
        with restored.open("wb") as output:
            shutil.copyfileobj(original, output)
            output.write(b"\n%%EOF\n")
    return rewrite_pdf(restored, target, repair=True)
