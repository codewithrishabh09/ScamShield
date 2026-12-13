from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from sqlalchemy import text
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.api.v1.router import api_router
from app.core.exception_handlers import (
    http_exception_handler,
    scamshield_exception_handler,
    unhandled_exception_handler,
    validation_exception_handler,
)
from app.core.exceptions import ScamShieldException
from app.db.session import AsyncSessionLocal
from app.middleware.security_headers import (
    SecurityHeadersMiddleware,
)


app = FastAPI(
    title="ScamShield API",
    description=(
        "AI-powered digital scam detection and risk analysis platform. "
        "ScamShield combines deterministic rules, URL analysis, "
        "machine-learning signals, risk scoring, and explainability."
    ),
    version="0.1.0",
    contact={
        "name": "ScamShield API",
    },
    license_info={
        "name": "MIT",
    },
)


app.add_exception_handler(
    ScamShieldException,
    scamshield_exception_handler,
)

app.add_exception_handler(
    StarletteHTTPException,
    http_exception_handler,
)

app.add_exception_handler(
    RequestValidationError,
    validation_exception_handler,
)

app.add_exception_handler(
    Exception,
    unhandled_exception_handler,
)


app.add_middleware(
    SecurityHeadersMiddleware,
)


app.include_router(api_router)


@app.get("/health")
async def health_check() -> dict[str, str]:
    return {
        "status": "healthy",
        "service": "scamshield-api",
        "version": "0.1.0",
    }


@app.get("/health/database")
async def database_health_check() -> dict[str, str]:
    async with AsyncSessionLocal() as session:
        await session.execute(text("SELECT 1"))

    return {
        "status": "healthy",
        "database": "connected",
    }