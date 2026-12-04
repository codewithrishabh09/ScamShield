import httpx
import pytest
from fastapi import FastAPI

from app.middleware.security_headers import (
    SecurityHeadersMiddleware,
)


def create_test_app():
    app = FastAPI()

    app.add_middleware(
        SecurityHeadersMiddleware,
    )

    @app.get("/test")
    async def test_endpoint():
        return {"status": "ok"}

    return app


@pytest.mark.asyncio
async def test_security_headers_are_present():
    app = create_test_app()

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        response = await client.get("/test")

    assert response.status_code == 200

    assert response.headers[
        "X-Content-Type-Options"
    ] == "nosniff"

    assert response.headers[
        "X-Frame-Options"
    ] == "DENY"

    assert response.headers[
        "Referrer-Policy"
    ] == "strict-origin-when-cross-origin"

    assert response.headers[
        "Permissions-Policy"
    ] == (
        "camera=(), microphone=(), geolocation=()"
    )
