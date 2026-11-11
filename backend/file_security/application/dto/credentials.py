from dataclasses import dataclass
from datetime import datetime
from uuid import UUID


@dataclass(frozen=True, slots=True)
class ProjectRecord:
    id: UUID
    code: str
    name: str
    enabled: bool


@dataclass(frozen=True, slots=True)
class ApiKeyRecord:
    id: UUID
    project: ProjectRecord
    name: str
    environment: str
    key_prefix: str
    secret_hash: str
    scopes: frozenset[str]
    enabled: bool
    expires_at: datetime | None
    last_used_at: datetime | None
    revoked_at: datetime | None


@dataclass(frozen=True, slots=True)
class CreatedApiKey:
    id: UUID
    project_code: str
    name: str
    secret: str
    key_prefix: str
    scopes: frozenset[str]
    expires_at: datetime | None


@dataclass(frozen=True, slots=True)
class ApiKeyView:
    id: UUID
    project_code: str
    name: str
    key_prefix: str
    scopes: tuple[str, ...]
    enabled: bool
    expires_at: datetime | None
    last_used_at: datetime | None
    revoked_at: datetime | None
