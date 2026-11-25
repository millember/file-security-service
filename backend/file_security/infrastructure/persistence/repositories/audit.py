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
                project_id=record.project_id,
                api_key_id=record.api_key_id,
                request_id=record.request_id,
                inspection_mode=record.mode.value,
                file_format=record.file_format,
                output_sha256=record.output_sha256,
                parser_version=record.parser_version,
                clamav_version=record.clamav_version,
                duration_ms=record.duration_ms,
            )
        )
        self._session.flush()
