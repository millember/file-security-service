from collections.abc import Iterator
from typing import Annotated

from fastapi import APIRouter, Depends, File, Request, UploadFile

from file_security.application.ports.inspection import StoredUploadPort
from file_security.domain.scopes import ApiScope
from file_security.presentation.dependencies import require_scope

router = APIRouter(prefix="/v1/files", tags=["diagnostics"])


def spooled_upload(
    request: Request, file: Annotated[UploadFile, File()]
) -> Iterator[StoredUploadPort]:
    store = request.app.state.container.upload_store
    upload = store.spool(stream=file.file, filename=file.filename or "", max_size=20 * 1024 * 1024)
    try:
        yield upload
    finally:
        store.cleanup(upload.path)


@router.post("/detect", dependencies=[Depends(require_scope(ApiScope.FILE_DETECT))])
def detect_format(
    request: Request, upload: Annotated[StoredUploadPort, Depends(spooled_upload)]
) -> dict[str, str]:
    result = request.app.state.container.detect_format().execute(
        path=upload.path, filename=upload.filename
    )
    return {"format": result.file_format.value}


@router.post("/antivirus", dependencies=[Depends(require_scope(ApiScope.FILE_ANTIVIRUS))])
def scan_malware(
    request: Request, upload: Annotated[StoredUploadPort, Depends(spooled_upload)]
) -> dict[str, bool | None]:
    result = request.app.state.container.scan_malware().execute(upload.path)
    return {"clean": result.clean, "scanned": result.scanned}
