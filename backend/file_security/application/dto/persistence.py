from dataclasses import dataclass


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
