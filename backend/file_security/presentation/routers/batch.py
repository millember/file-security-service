from collections.abc import AsyncGenerator
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile
from starlette.formparsers import MultiPartException, MultiPartParser

from file_security.application.dto.auth import AuthenticatedProject
from file_security.application.dto.inspection import BatchItemResult, BatchUpload
from file_security.domain.enums import InspectionMode, UploadProfile
from file_security.domain.errors import BatchFileCountError, FileTooLargeError
from file_security.domain.scopes import ApiScope
from file_security.presentation.dependencies import request_context, require_scope
from file_security.presentation.schemas import BatchParameters

router = APIRouter(prefix="/v1", tags=["batch"])
MULTIPART_OVERHEAD_BYTES = 64 * 1024


async def bounded_body(request: Request, limit: int) -> AsyncGenerator[bytes, None]:
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > limit:
            raise FileTooLargeError()
        yield chunk


@router.post(
    "/files/inspect-batch",
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {
                "multipart/form-data": {
                    "schema": {
                        "type": "object",
                        "required": ["files", "profile"],
                        "properties": {
                            "files": {
                                "type": "array",
                                "items": {"type": "string", "format": "binary"},
                            },
                            "profile": {"type": "string", "enum": [p.value for p in UploadProfile]},
                            "mode": {"type": "string", "enum": [m.value for m in InspectionMode]},
                        },
                    },
                },
            },
        },
    },
)
async def inspect_batch(
    request: Request,
    principal: Annotated[AuthenticatedProject, Depends(require_scope(ApiScope.FILE_INSPECT_BATCH))],
) -> dict[str, tuple[BatchItemResult, ...]]:
    if (
        request.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        != "multipart/form-data"
    ):
        raise HTTPException(status_code=415, detail="multipart/form-data required")

    container = request.app.state.container
    settings = container.settings
    parser = MultiPartParser(
        request.headers,
        bounded_body(request, settings.batch_max_total_bytes + MULTIPART_OVERHEAD_BYTES),
        max_files=settings.batch_max_files,
        max_fields=2,
        max_part_size=1024,
    )
    try:
        form = await parser.parse()
    except MultiPartException as exc:
        raise HTTPException(status_code=400, detail="invalid multipart body") from exc

    try:
        uploads = [value for value in form.getlist("files") if isinstance(value, UploadFile)]
        if not uploads:
            raise BatchFileCountError()
        if sum(upload.size or 0 for upload in uploads) > settings.batch_max_total_bytes:
            raise FileTooLargeError()
        try:
            params = BatchParameters.model_validate(dict(form))
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail="invalid batch profile or mode") from exc
        result = await run_in_threadpool(
            container.inspect_batch().execute,
            [BatchUpload(upload.file, upload.filename or "") for upload in uploads],
            profile=params.profile,
            mode=params.mode,
            context=request_context(request, principal),
        )
        return {"items": result}
    finally:
        await form.close()
