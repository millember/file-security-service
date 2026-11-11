from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, File, Form, Request, UploadFile
from fastapi.responses import FileResponse
from starlette.background import BackgroundTask

from file_security.application.dto.auth import AuthenticatedProject
from file_security.domain.enums import UploadProfile
from file_security.domain.scopes import ApiScope
from file_security.presentation.dependencies import require_scope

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
) -> FileResponse:
    container = request.app.state.container
    with container.inspect_file() as use_case:
        inspection = use_case.execute(
            stream=file.file,
            filename=file.filename or "",
            profile=profile,
            project_code=principal.project_code,
        )

    return FileResponse(
        path=inspection.path,
        filename=inspection.filename,
        media_type=inspection.mime,
        headers={
            "X-Malware-Scan": "enabled" if container.settings.clamav_enabled else "disabled",
            "X-Detected-Format": inspection.file_format.value,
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
