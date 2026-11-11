from fastapi import FastAPI

from file_security.composition.container import ApplicationContainer
from file_security.domain.errors import FileSecurityError
from file_security.infrastructure.config import load_settings
from file_security.infrastructure.persistence.database import database_is_ready
from file_security.presentation.exception_handlers import file_security_error_handler
from file_security.presentation.routers.root import router


def create_app() -> FastAPI:
    settings = load_settings()
    container = ApplicationContainer(settings)

    app = FastAPI(
        title="File Security Service",
        version="1.5.0",
        root_path=settings.root_path,
    )
    app.state.container = container
    app.state.database_is_ready = database_is_ready
    app.add_exception_handler(FileSecurityError, file_security_error_handler)
    app.include_router(router)
    return app


app = create_app()
