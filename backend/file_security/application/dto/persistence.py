from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

from file_security.domain.enums import InspectionMode


@dataclass(frozen=True, slots=True)
class CachedVerdict:
    sha256: str
    policy_version: str
    mode: InspectionMode
    parser_version: str
    clamav_version: str
    output_sha256: str | None
    expires_at: datetime


@dataclass(frozen=True, slots=True)
class AuditRecord:
    sha256: str
    project: str
    result: str
    cache_hit: bool
    project_id: UUID
    api_key_id: UUID
    request_id: str
    mode: InspectionMode
    file_format: str
    output_sha256: str | None
    parser_version: str
    clamav_version: str
    duration_ms: int
