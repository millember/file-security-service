from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from file_security.domain.value_objects import ParserResult


@dataclass(frozen=True, slots=True)
class CachedVerdict:
    sha256: str
    clean: bool
    policy_version: str
    parser_version: str
    clamav_version: str


@dataclass(frozen=True, slots=True)
class AuditRecord:
    sha256: str
    project: str
    result: str
    cache_hit: bool


class ParserPort(Protocol):
    def parse(self, path: Path, file_format) -> ParserResult: ...
    def version(self) -> str: ...


class VerdictRepositoryPort(Protocol):
    def get(self, sha256: str, policy_version: str) -> CachedVerdict | None: ...
    def save(self, verdict: CachedVerdict) -> None: ...
    def save_audit(self, record: AuditRecord) -> None: ...
