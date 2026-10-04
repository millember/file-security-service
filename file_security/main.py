import tempfile
from pathlib import Path

import clamd
from fastapi import FastAPI

from file_security.composition import InspectFileFactory
from file_security.domain.errors import FileSecurityError
from file_security.infrastructure.clamav import ClamAVScanner, DisabledScanner
from file_security.infrastructure.config import load_settings
from file_security.infrastructure.files import LocalUploadStore
from file_security.infrastructure.persistence.database import database_is_ready
from file_security.presentation.exception_handlers import file_security_error_handler
from file_security.presentation.routes import router

settings = load_settings()
app = FastAPI(
    title="File Security Service",
    version="1.2.3",
    root_path=settings.root_path,
)
app.state.api_token = settings.api_token
app.state.file_store = LocalUploadStore(Path(tempfile.gettempdir()) / "file-security-v02")
app.state.malware_scanning_enabled = settings.clamav_enabled
if settings.clamav_enabled:
    app.state.scanner = ClamAVScanner(
        clamd.ClamdNetworkSocket(host=settings.clamav_host, port=settings.clamav_port)
    )
else:
    app.state.scanner = DisabledScanner()
app.state.inspect_file_factory = InspectFileFactory(
    scanner=app.state.scanner,
    policy_version=settings.policy_version,
)
app.state.database_is_ready = database_is_ready
app.add_exception_handler(FileSecurityError, file_security_error_handler)
app.include_router(router)
