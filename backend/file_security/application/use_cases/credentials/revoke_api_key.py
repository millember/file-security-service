from collections.abc import Callable
from uuid import UUID

from file_security.application.ports.unit_of_work import UnitOfWorkPort
from file_security.application.services.api_key_service import ApiKeyService


class RevokeApiKeyUseCase:
    def __init__(
        self,
        *,
        uow_factory: Callable[[], UnitOfWorkPort],
        service: ApiKeyService,
    ) -> None:
        self._uow_factory = uow_factory
        self._service = service

    def execute(self, key_id: UUID) -> None:
        with self._uow_factory() as uow:
            self._service.revoke(uow, key_id)
            uow.commit()
