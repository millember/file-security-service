from dataclasses import dataclass
from uuid import UUID


@dataclass(frozen=True, slots=True)
class AuthenticatedProject:
    project_id: UUID
    project_code: str
    api_key_id: UUID
    scopes: frozenset[str]
