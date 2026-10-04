from sqlalchemy.orm import Session

from file_security.application.ports import AuditRecord, CachedVerdict
from file_security.infrastructure.persistence.models import FileAudit, FileVerdict


class SqlVerdictRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def get(self, sha256: str, policy_version: str) -> CachedVerdict | None:
        row = self._session.get(FileVerdict, (sha256, policy_version))
        if row is None:
            return None
        return CachedVerdict(
            sha256=row.sha256,
            clean=row.clean,
            policy_version=row.policy_version,
            parser_version=row.parser_version,
            clamav_version=row.clamav_version,
        )

    def save(self, verdict: CachedVerdict) -> None:
        self._session.merge(
            FileVerdict(
                sha256=verdict.sha256,
                clean=verdict.clean,
                policy_version=verdict.policy_version,
                parser_version=verdict.parser_version,
                clamav_version=verdict.clamav_version,
            )
        )
        self._session.commit()

    def save_audit(self, record: AuditRecord) -> None:
        self._session.add(
            FileAudit(
                sha256=record.sha256,
                project=record.project,
                result=record.result,
                cache_hit=record.cache_hit,
            )
        )
        self._session.commit()
