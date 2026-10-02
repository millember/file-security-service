from pathlib import Path
import tempfile
import clamd

from fastapi import FastAPI

from file_security.domain.errors import FileSecurityError
from file_security.infrastructure.files import LocalUploadStore
from file_security.infrastructure.clamav import ClamAVScanner
from file_security.presentation.exception_handlers import file_security_error_handler
from file_security.presentation.routes import router

app = FastAPI(title="File Security Service", version="0.7.0")
app.state.file_store = LocalUploadStore(Path(tempfile.gettempdir()) / "file-security-v02")
app.state.scanner = ClamAVScanner(clamd.ClamdNetworkSocket(host="clamav", port=3310))
app.add_exception_handler(FileSecurityError, file_security_error_handler)
app.include_router(router)


