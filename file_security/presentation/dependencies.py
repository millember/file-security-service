import secrets
from typing import Annotated

from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

bearer_auth = HTTPBearer(auto_error=False)


def require_project(
    request: Request,
    authorization: Annotated[
        HTTPAuthorizationCredentials | None,
        Depends(bearer_auth),
    ],
) -> str:
    token = request.app.state.api_token
    if authorization is None or not secrets.compare_digest(authorization.credentials, token):
        raise HTTPException(status_code=401, detail="invalid token")
    return "default-project"
