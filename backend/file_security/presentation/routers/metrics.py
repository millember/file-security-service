from typing import Annotated

from fastapi import APIRouter, Depends
from fastapi.responses import Response
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

from file_security.application.dto.auth import AuthenticatedProject
from file_security.domain.scopes import ApiScope
from file_security.presentation.dependencies import require_scope

router = APIRouter(prefix="/v1", tags=["metrics"])


@router.get("/metrics", include_in_schema=False)
def metrics(
    _: Annotated[AuthenticatedProject, Depends(require_scope(ApiScope.METRICS_READ))],
) -> Response:
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)
