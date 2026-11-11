from collections.abc import Callable
from uuid import UUID

from file_security.application.dto.credentials import CreatedApiKey
from file_security.application.ports.unit_of_work import UnitOfWorkPort
from file_security.application.services.api_key_service import ApiKeyService


class RotateApiKeyUseCase:
    def __init__(
        self,
        *,
        uow_factory: Callable[[], UnitOfWorkPort],
        service: ApiKeyService,
    ) -> None:
        self._uow_factory = uow_factory
        self._service = service

    def execute(self, key_id: UUID) -> CreatedApiKey:
        with self._uow_factory() as uow:
            created = self._service.rotate(uow, key_id)
            uow.commit()
            return created
