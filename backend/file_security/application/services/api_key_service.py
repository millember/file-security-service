from datetime import datetime
from uuid import UUID, uuid4

from file_security.application.dto.credentials import (
    ApiKeyRecord,
    ApiKeyView,
    CreatedApiKey,
    ProjectRecord,
)
from file_security.application.ports.security import (
    ClockPort,
    SecretGeneratorPort,
    SecretHasherPort,
)
from file_security.application.ports.unit_of_work import UnitOfWorkPort
from file_security.domain.errors import ApiKeyNotFoundError


class ApiKeyService:
    def __init__(
        self,
        *,
        hasher: SecretHasherPort,
        secret_generator: SecretGeneratorPort,
        clock: ClockPort,
    ) -> None:
        self._hasher = hasher
        self._secret_generator = secret_generator
        self._clock = clock

    def get_required(
        self,
        uow: UnitOfWorkPort,
        key_id: UUID,
    ) -> ApiKeyRecord:
        key = uow.api_keys.get_by_id(key_id)
        if key is None:
            raise ApiKeyNotFoundError(reason=f"api_key_id={key_id}")
        return key

    def get_or_create_project(
        self,
        uow: UnitOfWorkPort,
        *,
        code: str,
        name: str,
    ) -> ProjectRecord:
        project = uow.projects.get_by_code(code)
        if project is not None:
            return project

        return uow.projects.add(
            project_id=uuid4(),
            code=code,
            name=name,
        )

    def create(
        self,
        uow: UnitOfWorkPort,
        *,
        project_code: str,
        project_name: str,
        name: str,
        environment: str,
        scopes: frozenset[str],
        expires_at: datetime | None,
    ) -> CreatedApiKey:
        project = self.get_or_create_project(
            uow,
            code=project_code,
            name=project_name,
        )

        key_id = uuid4()
        secret_part = self._secret_generator.generate()
        prefix = f"fsk_{environment}_{key_id.hex[:12]}"
        full_secret = f"{prefix}.{secret_part}"

        row = uow.api_keys.add(
            key_id=key_id,
            project_id=project.id,
            name=name,
            environment=environment,
            key_prefix=prefix,
            secret_hash=self._hasher.hash(secret_part),
            scopes=scopes,
            expires_at=expires_at,
        )

        return CreatedApiKey(
            id=row.id,
            project_code=project.code,
            name=row.name,
            secret=full_secret,
            key_prefix=row.key_prefix,
            scopes=row.scopes,
            expires_at=row.expires_at,
        )

    def revoke(
        self,
        uow: UnitOfWorkPort,
        key_id: UUID,
    ) -> None:
        key = self.get_required(uow, key_id)
        if key.revoked_at is not None:
            return

        uow.api_keys.revoke(
            key_id=key.id,
            revoked_at=self._clock.now(),
        )

    def rotate(
        self,
        uow: UnitOfWorkPort,
        key_id: UUID,
    ) -> CreatedApiKey:
        old = self.get_required(uow, key_id)

        created = self.create(
            uow,
            project_code=old.project.code,
            project_name=old.project.name,
            name=f"{old.name}-rotated",
            environment=old.environment,
            scopes=old.scopes,
            expires_at=old.expires_at,
        )

        self.revoke(uow, old.id)
        return created

    @staticmethod
    def to_view(key: ApiKeyRecord) -> ApiKeyView:
        return ApiKeyView(
            id=key.id,
            project_code=key.project.code,
            name=key.name,
            key_prefix=key.key_prefix,
            scopes=tuple(sorted(key.scopes)),
            enabled=key.enabled,
            expires_at=key.expires_at,
            last_used_at=key.last_used_at,
            revoked_at=key.revoked_at,
        )
