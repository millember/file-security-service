from uuid import UUID

from sqlalchemy import select

from file_security.application.dto.credentials import ProjectRecord
from file_security.infrastructure.persistence.models import Project
from file_security.infrastructure.persistence.repositories.base import SqlRepositoryBase
from file_security.infrastructure.persistence.repositories.mappers import project_to_record


class SqlProjectRepository(SqlRepositoryBase):
    def get_by_code(self, code: str) -> ProjectRecord | None:
        row = self._session.scalar(select(Project).where(Project.code == code))
        return None if row is None else project_to_record(row)

    def add(
        self,
        *,
        project_id: UUID,
        code: str,
        name: str,
    ) -> ProjectRecord:
        row = Project(
            id=project_id,
            code=code,
            name=name,
            enabled=True,
        )
        self._session.add(row)
        self._session.flush()
        return project_to_record(row)
