from collections.abc import Callable
from uuid import UUID

from file_security.application.dto.credentials import ApiKeyView
from file_security.application.ports.unit_of_work import UnitOfWorkPort
from file_security.application.services.api_key_service import ApiKeyService


class ListApiKeysUseCase:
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
        project_id: UUID | None = None,
    ) -> list[ApiKeyView]:
        with self._uow_factory() as uow:
            return [self._service.to_view(key) for key in uow.api_keys.list(project_id=project_id)]
