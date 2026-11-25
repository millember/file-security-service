from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, File, Form, Request, UploadFile
from fastapi.responses import FileResponse
from starlette.background import BackgroundTask

from file_security.application.dto.auth import AuthenticatedProject
from file_security.domain.enums import InspectionMode, UploadProfile
from file_security.domain.scopes import ApiScope
from file_security.presentation.dependencies import request_context, require_scope

router = APIRouter(prefix="/v1", tags=["file-inspection"])


@router.post("/files/inspect", response_class=FileResponse)
def inspect_file(
    request: Request,
    file: Annotated[UploadFile, File()],
    profile: Annotated[UploadProfile, Form()],
    principal: Annotated[
        AuthenticatedProject,
        Depends(require_scope(ApiScope.FILE_INSPECT)),
    ],
    mode: Annotated[InspectionMode, Form()] = InspectionMode.FULL,
) -> FileResponse:
    container = request.app.state.container
    inspection = None
    try:
        with container.inspect_file() as use_case:
            inspection = use_case.execute(
                stream=file.file,
                filename=file.filename or "",
                profile=profile,
                requested_mode=mode,
                context=request_context(request, principal),
            )
    except Exception:
        if inspection is not None:
            container.upload_store.cleanup(*inspection.cleanup_paths)
        raise

    return FileResponse(
        path=inspection.path,
        filename=inspection.filename,
        media_type=inspection.mime,
        headers={
            "X-Malware-Scan": "enabled"
            if container.settings.clamav_enabled and inspection.malware_scan_requested
            else "disabled",
            "X-Detected-Format": inspection.file_format.value
            if inspection.file_format
            else "unknown",
            "X-Detected-Extension": inspection.extension,
            "X-Content-Type-Options": "nosniff",
            "X-Parser-Version": inspection.parser_version,
            "X-Transformed": "1" if inspection.transformed else "0",
        },
        background=BackgroundTask(
            container.upload_store.cleanup,
            *[Path(path) for path in inspection.cleanup_paths],
        ),
    )
