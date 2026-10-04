from pathlib import Path
from time import monotonic
from typing import Annotated

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, Response
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from starlette.background import BackgroundTask

from file_security.domain.enums import UploadProfile
from file_security.domain.errors import FileContentMismatchError, MalwareDetectedError
from file_security.domain.policies import PROFILE_MAX_SIZE, expected_format
from file_security.infrastructure.detector import detect_format
from file_security.infrastructure.files import LocalUploadStore
from file_security.infrastructure.parser import parse_file
from file_security.monitoring import INSPECTIONS, INSPECTIONS_SECONDS
from file_security.presentation.dependencies import require_project

router = APIRouter(prefix="/v1", tags=["file-inspection"])


@router.post("/files/inspect", response_class=FileResponse)
def inspect_file(
    request: Request,
    file: Annotated[UploadFile, File()],
    profile: Annotated[UploadProfile, Form()],
    project: Annotated[str, Depends(require_project)],
) -> FileResponse:
    store: LocalUploadStore = request.app.state.file_store
    upload = store.spool(
        stream=file.file,
        filename=file.filename or "",
        profile=profile,
        max_size=PROFILE_MAX_SIZE[profile],
    )
    started_at = monotonic()
    try:
        _, expected = expected_format(upload.filename, profile)
        actual = detect_format(upload.path, upload.filename)
        if actual != expected:
            raise FileContentMismatchError(
                reason=f"expected={expected.value}, actual={actual.value}"
            )
        with request.app.state.inspect_file_factory.create() as inspect_file:
            inspection = inspect_file.execute(upload.path, actual, project)
            parsed = inspection.parsed
        INSPECTIONS.labels(result="accepted", profile=profile.value).inc()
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
                "X-Malware-Scan": (
                    "enabled" if request.app.state.malware_scanning_enabled else "disabled"
                ),
            },
            background=BackgroundTask(
                store.cleanup,
                Path(upload.path),
                Path(parsed.path),
            ),
        )
    except Exception:
        INSPECTIONS.labels(result="rejected", profile=profile.value).inc()
        store.cleanup(upload.path)
        raise
    finally:
        INSPECTIONS_SECONDS.observe(monotonic() - started_at)


@router.get("/health/live", include_in_schema=False)
def liveness() -> dict[str, str]:
    return {"status": "ok"}


@router.get("/health/ready", include_in_schema=False)
def readiness(request: Request) -> dict[str, str]:
    scanner = getattr(request.app.state, "scanner", None)
    if scanner is None or not scanner.ping():
        raise HTTPException(status_code=503, detail="scanner unavailable")
    database_is_ready = getattr(request.app.state, "database_is_ready", None)
    if database_is_ready is None or not database_is_ready():
        raise HTTPException(status_code=503, detail="database unavailable")
    return {"status": "ok"}


@router.get("/metrics", include_in_schema=False)
def metrics() -> Response:
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)
