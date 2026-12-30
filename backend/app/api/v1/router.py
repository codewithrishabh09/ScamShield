from fastapi import APIRouter

from app.api.v1.auth import router as auth_router
from app.api.v1.dashboard import router as dashboard_router
from app.api.v1.feedback import router as feedback_router
from app.api.v1.scans import router as scans_router
from app.api.v1.threat_patterns import router as threat_patterns_router


api_router = APIRouter(
    prefix="/api/v1",
)


api_router.include_router(auth_router)
api_router.include_router(scans_router)
api_router.include_router(feedback_router)
api_router.include_router(dashboard_router)
api_router.include_router(threat_patterns_router)