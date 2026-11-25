from dataclasses import dataclass
from uuid import UUID


@dataclass(frozen=True, slots=True)
class RequestContext:
    request_id: str
    project_id: UUID
    project_code: str
    api_key_id: UUID
