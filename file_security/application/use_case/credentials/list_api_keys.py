from dataclasses import dataclass
from datetime import datetime
from uuid import UUID


@dataclass(frozen=True, slots=True)
class ApiKeyView:
    id: UUID
    name: str
    key_prefix: str
    scopes: tuple[str, ...]
    enabled: bool
    expires_at: datetime | None
    last_used_at: datetime | None
    revoked_at: datetime | None


class ListApiKeysUseCase:
    def __init__(self, repository) -> None:
        self._repository = repository

    def execute(self) -> list[ApiKeyView]:
        return [
            ApiKeyView(
                id=row.id,
                name=row.name,
                key_prefix=row.key_prefix,
                scopes=tuple(row.scopes),
                enabled=row.enabled,
                expires_at=row.expires_at,
                last_used_at=row.last_used_at,
                revoked_at=row.revoked_at,
            )
            for row in self._repository.list_keys()
        ]
