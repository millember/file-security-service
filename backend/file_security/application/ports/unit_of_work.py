from types import TracebackType
from typing import Protocol, Self

from file_security.application.ports.persistence import (
    ApiKeyRepositoryPort,
    AuditRepositoryPort,
    ProjectRepositoryPort,
    VerdictRepositoryPort,
)


class UnitOfWorkPort(Protocol):
    @property
    def projects(self) -> ProjectRepositoryPort: ...

    @property
    def api_keys(self) -> ApiKeyRepositoryPort: ...

    @property
    def verdicts(self) -> VerdictRepositoryPort: ...

    @property
    def audits(self) -> AuditRepositoryPort: ...

    def __enter__(self) -> Self: ...

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None: ...

    def commit(self) -> None: ...
    def rollback(self) -> None: ...
