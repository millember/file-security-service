from collections.abc import Callable
from datetime import datetime

from file_security.application.dto.credentials import CreatedApiKey
from file_security.application.ports.unit_of_work import UnitOfWorkPort
from file_security.application.services.api_key_service import ApiKeyService


class CreateApiKeyUseCase:
    def __init__(
        self,
        *,
        uow_factory: Callable[[], UnitOfWorkPort],
        service: ApiKeyService,
    ) -> None:
        self._uow_factory = uow_factory
        self._service = service

    def execute(
        self,
        *,
        project_code: str,
        project_name: str,
        name: str,
        environment: str,
        scopes: frozenset[str],
        expires_at: datetime | None = None,
    ) -> CreatedApiKey:
        with self._uow_factory() as uow:
            created = self._service.create(
                uow,
                project_code=project_code,
                project_name=project_name,
                name=name,
                environment=environment,
                scopes=scopes,
                expires_at=expires_at,
            )
            uow.commit()
            return created
