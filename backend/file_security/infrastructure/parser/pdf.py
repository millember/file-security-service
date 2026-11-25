from pathlib import Path

from pypdf import PdfReader
from pypdf.errors import PdfReadError
from pypdf.generic import ArrayObject, DictionaryObject, IndirectObject

from file_security.domain.enums import UploadFileFormat
from file_security.domain.errors import FileStructureInvalidError

MAX_OBJECTS = 100_000
FORBIDDEN_KEYS = {
    "/AA",
    "/OpenAction",
    "/JS",
    "/JavaScript",
    "/EmbeddedFiles",
    "/EF",
    "/XFA",
    "/RichMedia",
}
FORBIDDEN_VALUES = {
    "/JavaScript",
    "/Launch",
    "/RichMedia",
    "/EmbeddedFile",
    "/FileAttachment",
    "/Filespec",
}


def inspect_pdf(path: Path, *, strict: bool = True) -> tuple[PdfReader, bool]:
    with path.open("rb") as stream:
        stream.seek(max(0, path.stat().st_size - 8192))
        tail = stream.read().rstrip()
    if not tail.endswith(b"%%EOF"):
        reason = "trailing data" if b"%%EOF" in tail else "missing final EOF"
        raise FileStructureInvalidError(reason=f"invalid PDF structure: {reason}")
    try:
        reader = PdfReader(path, strict=strict)
        if reader.is_encrypted or not reader.pages:
            raise FileStructureInvalidError(reason="invalid PDF structure: encrypted or no pages")
        stack: list = [reader.trailer]
        for generation, entries in reader.xref.items():
            if len(stack) + len(entries) > MAX_OBJECTS:
                raise FileStructureInvalidError(reason="PDF object limit exceeded")
            stack.extend(IndirectObject(number, generation, reader) for number in entries if number)
        if len(stack) + len(reader.xref_objStm) > MAX_OBJECTS:
            raise FileStructureInvalidError(reason="PDF object limit exceeded")
        stack.extend(IndirectObject(number, 0, reader) for number in reader.xref_objStm)
        seen = set()
        visited = 0
        signed = False
        while stack:
            visited += 1
            if visited + len(stack) > MAX_OBJECTS:
                raise FileStructureInvalidError(reason="PDF object limit exceeded")
            item = stack.pop()
            if isinstance(item, IndirectObject):
                key = (item.idnum, item.generation)
                if key in seen:
                    continue
                seen.add(key)
                item = item.get_object()
            if isinstance(item, DictionaryObject):
                if FORBIDDEN_KEYS.intersection(item) or any(
                    str(item.get(key, "")) in FORBIDDEN_VALUES
                    for key in ("/S", "/Type", "/Subtype")
                ):
                    raise FileStructureInvalidError(reason="active PDF content is forbidden")
                signed |= "/ByteRange" in item or item.get("/FT") == "/Sig"
                stack.extend(item.values())
            elif isinstance(item, ArrayObject):
                stack.extend(item)
        return reader, signed
    except (PdfReadError, ValueError, OSError, RecursionError, KeyError) as exc:
        raise FileStructureInvalidError(reason="invalid PDF structure") from exc


class PdfInspector:
    def inspect(self, path: Path, file_format: UploadFileFormat) -> None:
        inspect_pdf(path)
