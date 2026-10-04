from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from file_security.infrastructure.persistence.models import ApiKey, Project


class SqlApiKeyRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def get_project_by_code(self, code: str) -> Project | None:
        return self._session.scalar(select(Project).where(Project.code == code))

    def create_project(self, *, code: str, name: str) -> Project:
        project = Project(code=code, name=name, enabled=True)
        self._session.add(project)
        self._session.commit()
        self._session.refresh(project)
        return project

    def add_key(self, key: ApiKey) -> None:
        self._session.add(key)
        self._session.commit()

    def get_key(self, key_id: UUID) -> ApiKey | None:
        return self._session.get(ApiKey, key_id)

    def list_keys(self, project_id: UUID | None = None) -> list[ApiKey]:
        stmt = select(ApiKey).order_by(ApiKey.created_at.desc())
        if project_id is not None:
            stmt = stmt.where(ApiKey.project_id == project_id)
        return list(self._session.scalars(stmt))

    def revoke(self, key: ApiKey) -> None:
        key.enabled = False
        key.revoked_at = datetime.now(UTC)
        self._session.commit()

    def touch_last_used(self, key: ApiKey) -> None:
        key.last_used_at = datetime.now(UTC)
        self._session.commit()
