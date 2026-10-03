from pathlib import Path

from .enums import UploadFileFormat, UploadProfile
from .errors import FileExtensionNotAllowedError

EXTENSION_FORMATS: dict[str, UploadFileFormat] = {
    ".pdf": UploadFileFormat.PDF,
    ".jpg": UploadFileFormat.JPEG,
    ".jpeg": UploadFileFormat.JPEG,
    ".png": UploadFileFormat.PNG,
    ".webp": UploadFileFormat.WEBP,
    ".doc": UploadFileFormat.DOC,
    ".docx": UploadFileFormat.DOCX,
    ".xls": UploadFileFormat.XLS,
    ".xlsx": UploadFileFormat.XLSX,
}

PROFILE_FORMATS: dict[UploadProfile, frozenset[UploadFileFormat]] = {
    UploadProfile.PHOTO: frozenset(
        {
            UploadFileFormat.JPEG,
            UploadFileFormat.PNG,
            UploadFileFormat.WEBP,
        }
    ),
    UploadProfile.DOCUMENT: frozenset(UploadFileFormat),
}

PROFILE_MAX_SIZE: dict[UploadProfile, int] = {
    UploadProfile.PHOTO: 15 * 1024 * 1024,
    UploadProfile.DOCUMENT: 20 * 1024 * 1024,
}

FORMAT_MIME: dict[UploadFileFormat, str] = {
    UploadFileFormat.PDF: "application/pdf",
    UploadFileFormat.JPEG: "image/jpeg",
    UploadFileFormat.PNG: "image/png",
    UploadFileFormat.WEBP: "image/webp",
    UploadFileFormat.DOC: "application/msword",
    UploadFileFormat.DOCX: (
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    ),
    UploadFileFormat.XLS: "application/vnd.ms-excel",
    UploadFileFormat.XLSX: ("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
}


def expected_format(filename: str, profile: UploadProfile) -> tuple[str, UploadFileFormat]:
    extension = Path(filename).suffix.lower()
    file_format = EXTENSION_FORMATS.get(extension)
    if file_format is None or file_format not in PROFILE_FORMATS[profile]:
        raise FileExtensionNotAllowedError(
            reason=f"extension={extension!r}, profile={profile.value}"
        )
    return extension, file_format
