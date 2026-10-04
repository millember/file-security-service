from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from uuid import UUID

from file_security.domain.enums import UploadFileFormat


@dataclass(frozen=True, slots=True)
class ParserResult:
    path: Path
    format: UploadFileFormat
    mime: str
    transformed: bool
    parser_version: str


@dataclass(frozen=True, slots=True)
class AuthenticatedProject:
    project_id: UUID
    project_code: str
    api_key_id: UUID
    scopes: frozenset[str]


@dataclass(frozen=True, slots=True)
class CreatedApiKey:
    id: UUID
    project_code: str
    name: str
    secret: str
    key_prefix: str
    scopes: frozenset[str]
    expires_at: datetime | None
