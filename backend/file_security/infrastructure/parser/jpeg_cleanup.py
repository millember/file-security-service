from file_security.domain.errors import FileStructureInvalidError

_SOI = 0xD8
_EOI = 0xD9
_SOS = 0xDA
_APP2 = 0xE2
_MPF_IDENTIFIER = b"MPF\x00"
# TEM и RST0-7 идут без поля длины.
_MARKERS_WITHOUT_LENGTH = frozenset({0x01, *range(0xD0, 0xD8)})


def strip_jpeg_extras(content: bytes) -> bytes:
    """Основной кадр JPEG без того, что телефон записал рядом с ним, без пережатия

    Отбрасывает данные после настоящего конца основного кадра (видео Motion Photo,
    трейлер Samsung, второй кадр MPO) и APP2-сегмент MPF, по которому Pillow
    считает файл многокадровым. Сжатые данные, EXIF и ICC-профиль копируются
    байт в байт, поэтому качество фото не меняется. Конец кадра ищется разбором
    сегментов, а не последним FF D9: эти байты бывают и внутри EXIF-превью.
    Args:
        content: Байты файла с сигнатурой JPEG.
    Returns:
        Основной кадр отдельным JPEG.
    Raises:
        FileStructureInvalidError: Разметка сегментов битая или файл оборван до конца кадра.
    """
    if content[:2] != b"\xff\xd8":
        raise FileStructureInvalidError(reason="jpeg cleanup: no SOI")
    result = bytearray(content[:2])
    position = 2
    has_scan = False
    while True:
        marker, position = _read_marker(content, position)
        if marker == _EOI:
            if not has_scan:
                raise FileStructureInvalidError(reason="jpeg cleanup: EOI before scan")
            result += b"\xff\xd9"
            return bytes(result)
        if marker == _SOI:
            raise FileStructureInvalidError(reason="jpeg cleanup: nested SOI")
        if marker in _MARKERS_WITHOUT_LENGTH:
            result += bytes((0xFF, marker))
            continue

        segment_end = _segment_end(content, position)
        segment = content[position:segment_end]
        if not (marker == _APP2 and segment[2:6] == _MPF_IDENTIFIER):
            result += bytes((0xFF, marker)) + segment
        position = segment_end

        if marker == _SOS:
            has_scan = True
            scan_end = _scan_end(content, position)
            result += content[position:scan_end]
            position = scan_end


def _read_marker(content: bytes, position: int) -> tuple[int, int]:
    if position >= len(content) or content[position] != 0xFF:
        raise FileStructureInvalidError(reason="jpeg cleanup: marker expected")
    while position < len(content) and content[position] == 0xFF:
        position += 1
    if position >= len(content):
        raise FileStructureInvalidError(reason="jpeg cleanup: truncated marker")
    return content[position], position + 1


def _segment_end(content: bytes, position: int) -> int:
    if position + 2 > len(content):
        raise FileStructureInvalidError(reason="jpeg cleanup: truncated segment length")
    length = int.from_bytes(content[position : position + 2], "big")
    if length < 2 or position + length > len(content):
        raise FileStructureInvalidError(reason="jpeg cleanup: bad segment length")
    return position + length


def _scan_end(content: bytes, position: int) -> int:
    """Начало маркера, которым закончились сжатые данные скана."""
    while True:
        position = content.find(b"\xff", position)
        if position == -1 or position + 1 >= len(content):
            raise FileStructureInvalidError(reason="jpeg cleanup: truncated scan")
        next_byte = content[position + 1]
        # FF00 — экранированный байт данных, RSTn — метка внутри скана, FFFF — заполнитель.
        if next_byte == 0x00 or 0xD0 <= next_byte <= 0xD7 or next_byte == 0xFF:
            position += 1 if next_byte == 0xFF else 2
            continue
        return position
