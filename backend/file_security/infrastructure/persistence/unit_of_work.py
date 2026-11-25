from collections.abc import Callable
from types import TracebackType
from typing import Self

from sqlalchemy.orm import Session

from file_security.infrastructure.persistence.database import SessionLocal
from file_security.infrastructure.persistence.repositories.api_keys import SqlApiKeyRepository
from file_security.infrastructure.persistence.repositories.audit import SqlAuditRepository
from file_security.infrastructure.persistence.repositories.projects import SqlProjectRepository
from file_security.infrastructure.persistence.repositories.verdicts import SqlVerdictRepository


class SqlUnitOfWork:
    def __init__(self, session_factory: Callable[[], Session] = SessionLocal) -> None:
        self._session_factory = session_factory
        self._session: Session | None = None
        self.projects: SqlProjectRepository
        self.api_keys: SqlApiKeyRepository
        self.verdicts: SqlVerdictRepository
        self.audits: SqlAuditRepository

    def __enter__(self) -> Self:
        if self._session is not None:
            raise RuntimeError("UnitOfWork is already active")
        self._session = self._session_factory()
        self.projects = SqlProjectRepository(self._session)
        self.api_keys = SqlApiKeyRepository(self._session)
        self.verdicts = SqlVerdictRepository(self._session)
        self.audits = SqlAuditRepository(self._session)
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        if self._session is not None:
            try:
                self._session.rollback()
            finally:
                self._session.close()
                self._session = None

    def commit(self) -> None:
        if self._session is None:
            raise RuntimeError("UnitOfWork is not active")
        self._session.commit()

    def rollback(self) -> None:
        if self._session is None:
            raise RuntimeError("UnitOfWork is not active")
        self._session.rollback()
