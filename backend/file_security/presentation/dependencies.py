from collections.abc import Callable
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from file_security.application.dto.auth import AuthenticatedProject

bearer_auth = HTTPBearer(auto_error=False)


def require_project(
    request: Request,
    authorization: Annotated[
        HTTPAuthorizationCredentials | None,
        Depends(bearer_auth),
    ],
) -> AuthenticatedProject:
    if authorization is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="missing api key",
        )

    principal = request.app.state.container.authenticate_api_key().execute(
        authorization.credentials
    )
    if principal is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="invalid api key",
        )
    return principal


def require_scope(scope: str) -> Callable:
    def dependency(
        principal: Annotated[AuthenticatedProject, Depends(require_project)],
    ) -> AuthenticatedProject:
        if scope not in principal.scopes:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="insufficient scope",
            )
        return principal

    return dependency
