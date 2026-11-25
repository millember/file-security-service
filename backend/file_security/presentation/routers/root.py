from fastapi import APIRouter

from file_security.presentation.routers.admin_api_keys import router as admin_api_keys_router
from file_security.presentation.routers.batch import router as batch_router
from file_security.presentation.routers.diagnostics import router as diagnostics_router
from file_security.presentation.routers.files import router as files_router
from file_security.presentation.routers.health import router as health_router
from file_security.presentation.routers.metrics import router as metrics_router

router = APIRouter()
router.include_router(files_router)
router.include_router(health_router)
router.include_router(admin_api_keys_router)
router.include_router(diagnostics_router)
router.include_router(batch_router)
router.include_router(metrics_router)
