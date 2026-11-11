from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Request

from file_security.application.dto.auth import AuthenticatedProject
from file_security.domain.scopes import ApiScope
from file_security.presentation.dependencies import require_scope
from file_security.presentation.schemas import (
    ApiKeyListItem,
    CreateApiKeyRequest,
    CreatedApiKeyResponse,
)

router = APIRouter(prefix="/v1/admin/api-keys", tags=["admin-api-keys"])


def _created_response(created) -> CreatedApiKeyResponse:
    return CreatedApiKeyResponse(
        id=created.id,
        project_code=created.project_code,
        name=created.name,
        api_key=created.secret,
        key_prefix=created.key_prefix,
        scopes=sorted(created.scopes),
        expires_at=created.expires_at,
    )


@router.post("", response_model=CreatedApiKeyResponse)
def create_api_key(
    payload: CreateApiKeyRequest,
    request: Request,
    _: Annotated[
        AuthenticatedProject,
        Depends(require_scope(ApiScope.ADMIN_API_KEYS_CREATE)),
    ],
) -> CreatedApiKeyResponse:
    created = request.app.state.container.create_api_key().execute(
        project_code=payload.project_code,
        project_name=payload.project_name,
        name=payload.name,
        environment=payload.environment.value,
        scopes=frozenset(scope.value for scope in payload.scopes),
        expires_at=payload.expires_at,
    )
    return _created_response(created)


@router.get("", response_model=list[ApiKeyListItem])
def list_api_keys(
    request: Request,
    _: Annotated[
        AuthenticatedProject,
        Depends(require_scope(ApiScope.ADMIN_API_KEYS_READ)),
    ],
) -> list[ApiKeyListItem]:
    return [
        ApiKeyListItem(
            id=item.id,
            project_code=item.project_code,
            name=item.name,
            key_prefix=item.key_prefix,
            scopes=list(item.scopes),
            enabled=item.enabled,
            expires_at=item.expires_at,
            last_used_at=item.last_used_at,
            revoked_at=item.revoked_at,
        )
        for item in request.app.state.container.list_api_keys().execute()
    ]


@router.post("/{key_id}/rotate", response_model=CreatedApiKeyResponse)
def rotate_api_key(
    key_id: UUID,
    request: Request,
    _: Annotated[
        AuthenticatedProject,
        Depends(require_scope(ApiScope.ADMIN_API_KEYS_ROTATE)),
    ],
) -> CreatedApiKeyResponse:
    created = request.app.state.container.rotate_api_key().execute(key_id)
    return _created_response(created)


@router.post("/{key_id}/revoke", status_code=204)
def revoke_api_key(
    key_id: UUID,
    request: Request,
    _: Annotated[
        AuthenticatedProject,
        Depends(require_scope(ApiScope.ADMIN_API_KEYS_REVOKE)),
    ],
) -> None:
    request.app.state.container.revoke_api_key().execute(key_id)
