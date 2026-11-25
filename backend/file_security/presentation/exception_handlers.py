from collections.abc import Mapping

from fastapi import Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException

from file_security.domain.errors import FileSecurityError
from file_security.presentation.schemas import ErrorResponse

HTTP_ERRORS = {
    400: "bad_request",
    401: "authentication_required",
    403: "permission_denied",
    404: "not_found",
    405: "method_not_allowed",
    413: "file_too_large",
    415: "unsupported_media_type",
    422: "validation_error",
    429: "rate_limit_exceeded",
    503: "service_unavailable",
}


def error_response(
    request: Request,
    status: int,
    code: str,
    detail: str,
    headers: Mapping[str, str] | None = None,
) -> JSONResponse:
    payload = ErrorResponse(
        code=code,
        detail=detail,
        request_id=getattr(request.state, "request_id", None),
    )
    return JSONResponse(payload.model_dump(), status_code=status, headers=headers)


async def file_security_error_handler(request: Request, exc: Exception) -> JSONResponse:
    if not isinstance(exc, FileSecurityError):
        raise exc
    return error_response(request, exc.status_code, exc.code, exc.public_message)


async def http_error_handler(request: Request, exc: Exception) -> JSONResponse:
    if not isinstance(exc, HTTPException):
        raise exc
    return error_response(
        request,
        exc.status_code,
        HTTP_ERRORS.get(exc.status_code, "http_error"),
        str(exc.detail),
        headers=exc.headers,
    )


async def validation_error_handler(request: Request, exc: Exception) -> JSONResponse:
    if not isinstance(exc, RequestValidationError):
        raise exc
    return error_response(request, 422, "validation_error", "Некорректные параметры запроса.")
