from fastapi import FastAPI, File, UploadFile
from fastapi.responses import Response

app = FastAPI(title="File Security Service", version="0.1.0")

@app.get("/health/live", include_in_schema=False)
def health_live() -> dict[str, str]:
    return {"status": "ok"}

@app.post("/v1/files/inspect")
def inspect_file(file: UploadFile = File(...)) -> Response:
    data = file.file.read()
    if not data:
        return Response(status_code=400, content=b"empty file")
    return Response(
        content=data,
        media_type="application/octet-stream",
        headers={
            "X-Original-Filename": file.filename or "",
            "X-Content-Type-Options": "nosniff",
        },
    )
