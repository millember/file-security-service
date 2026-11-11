from file_security.application.dto.auth import AuthenticatedProject
from file_security.application.ports.security import ClockPort, SecretHasherPort
from file_security.application.ports.unit_of_work import UnitOfWorkPort


class ApiKeyAuthenticationService:
    def __init__(
        self,
        *,
        hasher: SecretHasherPort,
        clock: ClockPort,
    ) -> None:
        self._hasher = hasher
        self._clock = clock

    def authenticate(
        self,
        uow: UnitOfWorkPort,
        raw_key: str,
    ) -> AuthenticatedProject | None:
        prefix, separator, secret = raw_key.partition(".")
        if not separator or not prefix or not secret:
            return None

        key = uow.api_keys.get_by_prefix(prefix)
        if key is None:
            return None
        if not key.enabled or key.revoked_at is not None:
            return None

        now = self._clock.now()
        if key.expires_at is not None and key.expires_at <= now:
            return None
        if not key.project.enabled:
            return None
        if not self._hasher.verify(key.secret_hash, secret):
            return None

        uow.api_keys.touch_last_used(
            key_id=key.id,
            used_at=now,
        )

        return AuthenticatedProject(
            project_id=key.project.id,
            project_code=key.project.code,
            api_key_id=key.id,
            scopes=key.scopes,
        )
