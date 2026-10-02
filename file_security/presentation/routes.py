from pathlib import Path

from fastapi import APIRouter, File, Form, Request, UploadFile
from fastapi.responses import FileResponse
from starlette.background import BackgroundTask

from file_security.domain.enums import UploadProfile
from file_security.domain.errors import FileContentMismatchError
from file_security.domain.policies import FORMAT_MIME, PROFILE_MAX_SIZE, expected_format
from file_security.infrastructure.detector import detect_format
from file_security.infrastructure.files import LocalUploadStore


router = APIRouter(prefix="/v1", tags=["file-inspection"])


@router.post("/files/inspect", response_class=FileResponse)
def inspect_file(
        request: Request,
        file: UploadFile = File(...),
        profile: UploadProfile = Form(...),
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
        return FileResponse(
            path=upload.path,
            filename=upload.filename,
            media_type=FORMAT_MIME[actual],
            headers={
                "X-Detected-Format": actual.value,
                "X-Detected-Extension": upload.extension,
                "X-Transformed": "0",
                "X-Content-Type-Options": "nosniff",
            },
            background=BackgroundTask(store.cleanup, Path(upload.path)),
        )
    except Exception:
        store.cleanup(upload.path)
        raise

@router.get("/health/live", include_in_schema=False)
def liveness() -> dict[str, str]:
    return {"status": "ok"}
