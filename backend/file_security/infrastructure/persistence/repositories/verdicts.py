from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from file_security.application.dto.persistence import CachedVerdict
from file_security.domain.enums import InspectionMode
from file_security.infrastructure.persistence.models import FileVerdict


class SqlVerdictRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def get(self, sha256: str, policy_version: str, mode: InspectionMode) -> CachedVerdict | None:
        row = self._session.get(FileVerdict, (sha256, policy_version, mode.value))
        if row is None or not row.clean:
            return None
        return CachedVerdict(
            sha256=row.sha256,
            policy_version=row.policy_version,
            mode=mode,
            parser_version=row.parser_version,
            clamav_version=row.clamav_version,
            output_sha256=row.output_sha256,
            expires_at=row.expires_at,
        )

    def save(self, verdict: CachedVerdict) -> None:
        statement = insert(FileVerdict).values(
            sha256=verdict.sha256,
            clean=True,
            policy_version=verdict.policy_version,
            inspection_mode=verdict.mode.value,
            parser_version=verdict.parser_version,
            clamav_version=verdict.clamav_version,
            output_sha256=verdict.output_sha256,
            expires_at=verdict.expires_at,
        )
        excluded = statement.excluded
        self._session.execute(
            statement.on_conflict_do_update(
                index_elements=["sha256", "policy_version", "inspection_mode"],
                set_={
                    "clean": excluded.clean,
                    "parser_version": excluded.parser_version,
                    "clamav_version": excluded.clamav_version,
                    "output_sha256": excluded.output_sha256,
                    "expires_at": excluded.expires_at,
                },
            )
        )
