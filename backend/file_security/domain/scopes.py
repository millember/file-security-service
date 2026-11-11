from enum import StrEnum


class ApiScope(StrEnum):
    FILE_INSPECT = "files.inspect"
    FILE_INSPECT_BATCH = "files.inspect.batch"
    FILE_DETECT = "files.detect"
    FILE_STRUCTURE = "files.structure"
    FILE_ANTIVIRUS = "files.antivirus"
    FILE_IMAGES_NORMALIZE = "files.images.normalize"

    METRICS_READ = "metrics.read"

    ADMIN_API_KEYS_READ = "admin.api.keys.read"
    ADMIN_API_KEYS_CREATE = "admin.api.keys.create"
    ADMIN_API_KEYS_ROTATE = "admin.api.keys.rotate"
    ADMIN_API_KEYS_REVOKE = "admin.api.keys.revoke"
