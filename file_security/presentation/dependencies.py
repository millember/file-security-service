import secrets

from fastapi import Header, HTTPException, Request


def require_project(
        request: Request,
        authorization: str | None = Header(default=None),
) -> str:
    token = request.app.state.api_token
    expected = f"Bearer {token}"
    if authorization is None or not secrets.compare_digest(authorization, expected):
        raise HTTPException(status_code=401, detail="invalid token")
    return "default-project"
