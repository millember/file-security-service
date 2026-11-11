from file_security.application.dto.credentials import ApiKeyRecord, ProjectRecord
from file_security.infrastructure.persistence.models import ApiKey, Project


def project_to_record(row: Project) -> ProjectRecord:
    return ProjectRecord(
        id=row.id,
        code=row.code,
        name=row.name,
        enabled=row.enabled,
    )


def api_key_to_record(row: ApiKey) -> ApiKeyRecord:
    return ApiKeyRecord(
        id=row.id,
        project=project_to_record(row.project),
        name=row.name,
        environment=row.environment,
        key_prefix=row.key_prefix,
        secret_hash=row.secret_hash,
        scopes=frozenset(str(scope) for scope in row.scopes),
        enabled=row.enabled,
        expires_at=row.expires_at,
        last_used_at=row.last_used_at,
        revoked_at=row.revoked_at,
    )
