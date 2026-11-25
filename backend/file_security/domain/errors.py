class FileSecurityError(Exception):
    code = "file_security_error"
    public_message = "Файл не прошел проверку."
    status_code = 400

    def __init__(self, *, reason: str = "") -> None:
        super().__init__(self.public_message)
        self.reason = reason


class FileNameInvalidError(FileSecurityError):
    code = "file_name_invalid"
    public_message = "Недопутимое имя файла."


class FileEmptyError(FileSecurityError):
    code = "file_empty"
    public_message = "Файл пуст."


class FileTooLargeError(FileSecurityError):
    code = "file_too_large"
    public_message = "Размер файла превышает допустимый лимит."
    status_code = 413


class FileExtensionNotAllowedError(FileSecurityError):
    code = "file_extension_not_allowed"
    public_message = "Расширение файла не разрешено для этого профиля."


class FileContentMismatchError(FileSecurityError):
    code = "file_content_mismatch"
    public_message = "Содержимое файла не соответствует расширению."


class FileStructureInvalidError(FileSecurityError):
    code = "file_structure_invalid"
    public_message = "Не удалось определить допустимый формат файла."


class MalwareDetectedError(FileSecurityError):
    code = "malware_detected"
    public_message = "В файле обнаружено вредоносное содержимое."


class InspectionUnavailableError(FileSecurityError):
    code = "inspection_unavailable"
    public_message = "Проверка файла врменно недоступна."
    status_code = 503


class ApiKeyNotFoundError(FileSecurityError):
    code = "api_key_not_found"
    public_message = "API key не найден."
    status_code = 404


class InvalidApiKeyError(FileSecurityError):
    code = "invalid_api_key"
    public_message = "Недействительный API key."
    status_code = 401


class InsufficientScopeError(FileSecurityError):
    code = "insufficient_scope"
    public_message = "Недостаточно прав для операции."
    status_code = 403


class ProjectDisabledError(FileSecurityError):
    code = "project_disabled"
    public_message = "Проект отключен."
    status_code = 403


class InspectionModeNotAllowedError(FileSecurityError):
    code = "inspection_mode_not_allowed"
    public_message = "Режим проверки не разрешён для этого профиля."


class BatchFileCountError(FileSecurityError):
    code = "batch_file_count_invalid"
    public_message = "Недопустимое количество файлов в пакете."
