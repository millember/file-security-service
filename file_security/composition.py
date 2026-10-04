from contextlib import contextmanager

from file_security.application.use_case.inspect_file import InspectFileUseCase
from file_security.infrastructure.parser_adapter import LocalParser
from file_security.infrastructure.persistence.database import SessionLocal
from file_security.infrastructure.persistence.verdict_repository import (
    SqlVerdictRepository,
)


class InspectFileFactory:
    def __init__(self, scanner, policy_version: str) -> None:
        self._scanner = scanner
        self._policy_version = policy_version

    @contextmanager
    def create(self):
        with SessionLocal() as session:
            yield InspectFileUseCase(
                parser=LocalParser(),
                scanner=self._scanner,
                repository=SqlVerdictRepository(session),
                policy_version=self._policy_version,
            )
