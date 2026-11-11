from collections.abc import Callable

from file_security.application.dto.auth import AuthenticatedProject
from file_security.application.ports.unit_of_work import UnitOfWorkPort
from file_security.application.services.api_key_authentication_service import (
    ApiKeyAuthenticationService,
)


class AuthenticateApiKeyUseCase:
    def __init__(
        self,
        *,
        uow_factory: Callable[[], UnitOfWorkPort],
        service: ApiKeyAuthenticationService,
    ) -> None:
        self._uow_factory = uow_factory
        self._service = service

    def execute(self, raw_key: str) -> AuthenticatedProject | None:
        with self._uow_factory() as uow:
            principal = self._service.authenticate(uow, raw_key)
            if principal is not None:
                uow.commit()
            return principal
