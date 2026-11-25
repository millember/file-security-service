from fastapi import APIRouter, HTTPException, Request

router = APIRouter(prefix="/v1", tags=["health"])


@router.get("/health/live", include_in_schema=False)
def liveness() -> dict[str, str]:
    return {"status": "ok"}


@router.get("/health/ready", include_in_schema=False)
def readiness(request: Request) -> dict[str, str]:
    container = request.app.state.container

    if not container.scanner.ping():
        raise HTTPException(status_code=503, detail="scanner unavailable")

    if not request.app.state.database_is_ready():
        raise HTTPException(status_code=503, detail="database unavailable")

    return {"status": "ok"}
