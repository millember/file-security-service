from collections.abc import Sequence
from datetime import datetime
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import joinedload

from file_security.application.dto.credentials import ApiKeyRecord
from file_security.infrastructure.persistence.models import ApiKey, Project
from file_security.infrastructure.persistence.repositories.base import SqlRepositoryBase
from file_security.infrastructure.persistence.repositories.mappers import api_key_to_record


class SqlApiKeyRepository(SqlRepositoryBase):
    def _query(self):
        return select(ApiKey).options(joinedload(ApiKey.project))

    def get_by_id(self, key_id: UUID) -> ApiKeyRecord | None:
        row = self._session.scalar(
            self._query().where(ApiKey.id == key_id).with_for_update(of=ApiKey)
        )
        return None if row is None else api_key_to_record(row)

    def get_by_prefix(self, prefix: str) -> ApiKeyRecord | None:
        row = self._session.scalar(self._query().where(ApiKey.key_prefix == prefix))
        return None if row is None else api_key_to_record(row)

    def list(
        self,
        *,
        project_id: UUID | None = None,
    ) -> Sequence[ApiKeyRecord]:
        statement = self._query().order_by(ApiKey.created_at.desc())
        if project_id is not None:
            statement = statement.where(ApiKey.project_id == project_id)
        return tuple(api_key_to_record(row) for row in self._session.scalars(statement))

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
    ) -> ApiKeyRecord:
        project = self._session.get(Project, project_id)
        if project is None:
            raise LookupError("project disappeared inside active unit of work")

        row = ApiKey(
            id=key_id,
            project_id=project_id,
            project=project,
            name=name,
            environment=environment,
            key_prefix=key_prefix,
            secret_hash=secret_hash,
            scopes=sorted(scopes),
            enabled=True,
            expires_at=expires_at,
        )
        self._session.add(row)
        self._session.flush()
        return api_key_to_record(row)

    def revoke(
        self,
        *,
        key_id: UUID,
        revoked_at: datetime,
    ) -> None:
        row = self._session.get(ApiKey, key_id)
        if row is None:
            raise LookupError("api key disappeared inside active unit of work")
        row.enabled = False
        row.revoked_at = revoked_at
        self._session.flush()

    def touch_last_used(
        self,
        *,
        key_id: UUID,
        used_at: datetime,
    ) -> None:
        row = self._session.get(ApiKey, key_id)
        if row is None:
            raise LookupError("api key disappeared inside active unit of work")
        row.last_used_at = used_at
        self._session.flush()
