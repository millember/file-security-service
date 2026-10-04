from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, Field


class CreateApiKeyRequest(BaseModel):
    project_code: str = Field(min_length=1, max_length=128)
    project_name: str = Field(min_length=1, max_length=255)
    name: str = Field(min_length=1, max_length=255)
    environment: str = Field(default="live", pattern="^(dev|stage|live)$")
    scopes: set[str]
    expires_at: datetime | None = None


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
    name: str
    key_prefix: str
    scopes: list[str]
    enabled: bool
    expires_at: datetime | None
    last_used_at: datetime | None
    revoked_at: datetime | None
