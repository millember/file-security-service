from pathlib import Path

from fastapi import APIRouter, Depends, File, Form, Request, UploadFile
from fastapi.responses import FileResponse
from starlette.background import BackgroundTask

from file_security.domain.enums import UploadProfile
from file_security.domain.errors import FileContentMismatchError, MalwareDetectedError
from file_security.domain.policies import PROFILE_MAX_SIZE, expected_format
from file_security.infrastructure.detector import detect_format
from file_security.infrastructure.files import LocalUploadStore
from file_security.infrastructure.parser import parse_file
from file_security.presentation.dependencies import require_project


router = APIRouter(prefix="/v1", tags=["file-inspection"])


@router.post("/files/inspect", response_class=FileResponse)
def inspect_file(
        request: Request,
        file: UploadFile = File(...),
        profile: UploadProfile = Form(...),
        project: str = Depends(require_project),
) -> FileResponse:
    store: LocalUploadStore = request.app.state.file_store
    upload = store.spool(
        stream=file.file,
        filename=file.filename or "",
        profile=profile,
        max_size=PROFILE_MAX_SIZE[profile],
    )
    try:
        _, expected = expected_format(upload.filename, profile)
        actual = detect_format(upload.path, upload.filename)
        if actual != expected:
            raise FileContentMismatchError(
                reason=f"expected={expected.value}, actual={actual.value}"
            )
        parsed = parse_file(upload.path, actual)
        scan = request.app.state.scanner.scan(parsed.path)
        if not scan.clean:
            raise MalwareDetectedError(reason=f"signature={scan.signature}")
        return FileResponse(
            path=parsed.path,
            filename=upload.filename,
            media_type=parsed.mime,
            headers={
                "X-Detected-Format": parsed.format.value,
                "X-Detected-Extension": upload.extension,
                "X-Content-Type-Options": "nosniff",
                "X-Parser-Version": parsed.parser_version,
                "X-Transformed": "1" if parsed.transformed else "0",
            },
            background=BackgroundTask(
                store.cleanup,
                Path(upload.path),
                Path(parsed.path),
            ),
        )
    except Exception:
        store.cleanup(upload.path)
        raise

@router.get("/health/live", include_in_schema=False)
def liveness() -> dict[str, str]:
    return {"status": "ok"}
