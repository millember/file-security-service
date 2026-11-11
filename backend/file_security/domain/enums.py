from enum import StrEnum


class UploadProfile(StrEnum):
    PHOTO = "photo"
    DOCUMENT = "document"


class UploadFileFormat(StrEnum):
    PDF = "pdf"
    JPEG = "jpeg"
    PNG = "png"
    WEBP = "webp"
    DOC = "doc"
    DOCX = "docx"
    XLS = "xls"
    XLSX = "xlsx"


class ApiKeyEnvironment(StrEnum):
    DEV = "dev"
    STAGE = "stage"
    LIVE = "live"


class InspectionMode(StrEnum):
    FULL = "full"
    FORMAT_ONLY = "format"
    STRUCTURE_ONLY = "structure"
    ANTIVIRUS_ONLY = "antivirus"
    STRUCTURE_AND_ANTIVIRUS = "structure_antivirus"
    IMAGE_NORMALIZE = "image_normalize"
