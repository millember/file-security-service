import tempfile
from pathlib import Path

import clamd
from fastapi import FastAPI

from file_security.domain.errors import FileSecurityError
from file_security.infrastructure.clamav import ClamAVScanner
from file_security.infrastructure.config import load_settings
from file_security.infrastructure.files import LocalUploadStore
from file_security.presentation.exception_handlers import file_security_error_handler
from file_security.presentation.routes import router

settings = load_settings()
app = FastAPI(title="File Security Service", version="0.9.0")
app.state.api_token = settings.api_token
app.state.file_store = LocalUploadStore(Path(tempfile.gettempdir()) / "file-security-v02")
app.state.scanner = ClamAVScanner(
    clamd.ClamdNetworkSocket(host=settings.clamav_host, port=settings.clamav_port)
)
app.add_exception_handler(FileSecurityError, file_security_error_handler)
app.include_router(router)
