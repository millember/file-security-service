import secrets


class TokenUrlSafeSecretGenerator:
    def __init__(self, size: int = 32) -> None:
        self._size = size

    def generate(self) -> str:
        return secrets.token_urlsafe(self._size)
