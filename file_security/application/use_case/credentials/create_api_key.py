import secrets
from datetime import datetime
from uuid import uuid4

from file_security.domain.value_objects import CreatedApiKey
from file_security.infrastructure.persistence.models import ApiKey


class CreateApiKeyUseCase:
    def __init__(self, repository, hasher) -> None:
        self._repository = repository
        self._hasher = hasher

    def execute(
        self,
        *,
        project_code: str,
        project_name: str,
        name: str,
        environment: str,
        scopes: set[str],
        expires_at: datetime | None = None,
    ) -> CreatedApiKey:
        project = self._repository.get_project_by_code(project_code)
        if project is None:
            project = self._repository.create_project(
                code=project_code,
                name=project_name,
            )

        key_id = uuid4()
        secret_part = secrets.token_urlsafe(32)
        prefix = f"fsk_{environment}_{key_id.hex[:12]}"
        full_secret = f"{prefix}.{secret_part}"

        row = ApiKey(
            id=key_id,
            project_id=project.id,
            name=name,
            environment=environment,
            key_prefix=prefix,
            secret_hash=self._hasher.hash(secret_part),
            scopes=sorted(scopes),
            enabled=True,
            expires_at=expires_at,
        )
        self._repository.add_key(row)

        return CreatedApiKey(
            id=key_id,
            project_code=project.code,
            name=name,
            secret=full_secret,
            key_prefix=prefix,
            scopes=frozenset(scopes),
            expires_at=expires_at,
        )
