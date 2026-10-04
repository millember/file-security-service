from uuid import UUID


class RotateApiKeyUseCase:
    def __init__(self, repository, creator) -> None:
        self._repository = repository
        self._creator = creator

    def execute(self, key_id: UUID):
        old = self._repository.get_key(key_id)
        if old is None:
            raise LookupError("api key not found")

        project = old.project

        created = self._creator.execute(
            project_code=project.code,
            project_name=project.name,
            name=f"{old.name}-rotated",
            environment=old.environment,
            scopes=set(old.scopes),
            expires_at=old.expires_at,
        )

        self._repository.revoke(old)
        return created
