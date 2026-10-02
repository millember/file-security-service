from pathlib import Path

from .enums import UploadProfile
from .errors import FileExtensionNotAllowedError

PROFILE_EXTENSIONS: dict[UploadProfile, frozenset[str]] = {
    UploadProfile.PHOTO: frozenset({".jpg", ".jpeg", ".png", ".webp"}),
    UploadProfile.DOCUMENT: frozenset({".pdf", ".doc", "docx", ".xls", ".xlsx"}),
}

PROFILE_MAX_SIZE: dict[UploadProfile, int] = {
    UploadProfile.PHOTO: 15 * 1024 * 1024,
    UploadProfile.DOCUMENT: 20 * 1024 * 1024,
}

def validate_extension(filename: str, profile: UploadProfile) -> str:
    extension = Path(filename).suffix.lower()
    if extension not in PROFILE_EXTENSIONS[profile]:
        raise FileExtensionNotAllowedError(
            reason=f"extension={extension!r}, profile={profile.value}"
        )
    return extension
