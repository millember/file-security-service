from fastapi import Request
from fastapi.responses import JSONResponse

from file_security.domain.errors import FileSecurityError


async def file_security_error_handler(request: Request, exc: Exception) -> JSONResponse:
    if not isinstance(exc, FileSecurityError):
        raise exc
    return JSONResponse(
        status_code=exc.status_code,
        content={"code": exc.code, "detail": exc.public_message},
    )
