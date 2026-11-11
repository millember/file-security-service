from datetime import datetime
from typing import Protocol


class SecretHasherPort(Protocol):
    def hash(self, secret: str) -> str: ...

    def verify(self, secret_hash: str, secret: str) -> bool: ...


class SecretGeneratorPort(Protocol):
    def generate(self) -> str: ...


class ClockPort(Protocol):
    def now(self) -> datetime: ...
