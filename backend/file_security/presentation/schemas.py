from datetime import datetime
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, Field

from file_security.domain.enums import ApiKeyEnvironment, InspectionMode, UploadProfile
from file_security.domain.scopes import ApiScope


class CreateApiKeyRequest(BaseModel):
    project_code: str = Field(min_length=1, max_length=128)
    project_name: str = Field(min_length=1, max_length=255)
    name: str = Field(min_length=1, max_length=255)
    environment: ApiKeyEnvironment = ApiKeyEnvironment.LIVE
    scopes: set[ApiScope]
    expires_at: AwareDatetime | None = None


class CreatedApiKeyResponse(BaseModel):
    id: UUID
    project_code: str
    name: str
    api_key: str
    key_prefix: str
    scopes: list[str]
    expires_at: datetime | None
    shown_once: bool = True


class ApiKeyListItem(BaseModel):
    id: UUID
    project_code: str
    name: str
    key_prefix: str
    scopes: list[str]
    enabled: bool
    expires_at: datetime | None
    last_used_at: datetime | None
    revoked_at: datetime | None


class BatchParameters(BaseModel):
    profile: UploadProfile
    mode: InspectionMode = InspectionMode.FULL


class ErrorResponse(BaseModel):
    code: str
    detail: str
    request_id: str | None
