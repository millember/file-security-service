from sqlalchemy.orm import Session

from file_security.application.dto.persistence import AuditRecord
from file_security.infrastructure.persistence.models import FileAudit


class SqlAuditRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def save(self, record: AuditRecord) -> None:
        self._session.add(
            FileAudit(
                sha256=record.sha256,
                project=record.project,
                result=record.result,
                cache_hit=record.cache_hit,
            )
        )
        self._session.flush()
