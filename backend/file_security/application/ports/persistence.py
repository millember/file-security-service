from collections.abc import Sequence
from datetime import datetime
from typing import Protocol
from uuid import UUID

from file_security.application.dto.credentials import ApiKeyRecord, ProjectRecord
from file_security.application.dto.persistence import AuditRecord, CachedVerdict
from file_security.domain.enums import InspectionMode


class ProjectRepositoryPort(Protocol):
    def get_by_code(self, code: str) -> ProjectRecord | None: ...

    def add(
        self,
        *,
        project_id: UUID,
        code: str,
        name: str,
    ) -> ProjectRecord: ...


class ApiKeyRepositoryPort(Protocol):
    def get_by_id(self, key_id: UUID) -> ApiKeyRecord | None: ...

    def get_by_prefix(self, prefix: str) -> ApiKeyRecord | None: ...

    def list(
        self,
        *,
        project_id: UUID | None = None,
    ) -> Sequence[ApiKeyRecord]: ...

    def add(
        self,
        *,
        key_id: UUID,
        project_id: UUID,
        name: str,
        environment: str,
        key_prefix: str,
        secret_hash: str,
        scopes: frozenset[str],
        expires_at: datetime | None,
    ) -> ApiKeyRecord: ...

    def revoke(
        self,
        *,
        key_id: UUID,
        revoked_at: datetime,
    ) -> None: ...

    def touch_last_used(
        self,
        *,
        key_id: UUID,
        used_at: datetime,
    ) -> None: ...


class VerdictRepositoryPort(Protocol):
    def get(
        self, sha256: str, policy_version: str, mode: InspectionMode
    ) -> CachedVerdict | None: ...
    def save(self, verdict: CachedVerdict) -> None: ...


class AuditRepositoryPort(Protocol):
    def save(self, record: AuditRecord) -> None: ...
