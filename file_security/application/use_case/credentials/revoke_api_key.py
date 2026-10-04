from uuid import UUID


class RevokeApiKeyUseCase:
    def __init__(self, repository) -> None:
        self._repository = repository

    def execute(self, key_id: UUID) -> None:
        key = self._repository.get_key(key_id)
        if key is None:
            raise LookupError("api key not found")
        self._repository.revoke(key)
