from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from starlette.exceptions import HTTPException

from file_security.composition.container import ApplicationContainer
from file_security.domain.errors import FileSecurityError
from file_security.infrastructure.config import load_settings
from file_security.infrastructure.persistence.database import database_is_ready
from file_security.presentation.exception_handlers import (
    HTTP_ERRORS,
    file_security_error_handler,
    http_error_handler,
    validation_error_handler,
)
from file_security.presentation.middleware import RequestIdMiddleware
from file_security.presentation.routers.root import router
from file_security.presentation.schemas import ErrorResponse


def create_app() -> FastAPI:
    settings = load_settings()
    container = ApplicationContainer(settings)

    app = FastAPI(
        title="File Security Service",
        version="2.0.0",
        responses={status: {"model": ErrorResponse} for status in HTTP_ERRORS},
        root_path=settings.root_path,
    )
    app.state.container = container
    app.state.database_is_ready = database_is_ready
    app.add_exception_handler(FileSecurityError, file_security_error_handler)
    app.add_exception_handler(HTTPException, http_error_handler)
    app.add_exception_handler(RequestValidationError, validation_error_handler)
    app.add_middleware(RequestIdMiddleware)
    app.include_router(router)
    return app


app = create_app()
