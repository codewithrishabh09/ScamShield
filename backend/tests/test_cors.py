import httpx
import pytest

from app.main import app


@pytest.mark.asyncio
async def test_allowed_frontend_origin_receives_cors_headers():
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        response = await client.get(
            "/health",
            headers={
                "Origin": "http://localhost:5173",
            },
        )

    assert response.status_code == 200
    assert (
        response.headers["access-control-allow-origin"]
        == "http://localhost:5173"
    )
    assert (
        response.headers["access-control-allow-credentials"]
        == "true"
    )


@pytest.mark.asyncio
async def test_second_allowed_frontend_origin_receives_cors_headers():
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        response = await client.get(
            "/health",
            headers={
                "Origin": "http://127.0.0.1:5173",
            },
        )

    assert response.status_code == 200
    assert (
        response.headers["access-control-allow-origin"]
        == "http://127.0.0.1:5173"
    )


@pytest.mark.asyncio
async def test_unknown_origin_is_not_allowed():
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        response = await client.get(
            "/health",
            headers={
                "Origin": "http://malicious.example.com",
            },
        )

    assert response.status_code == 200
    assert "access-control-allow-origin" not in response.headers


@pytest.mark.asyncio
async def test_cors_preflight_allows_frontend():
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        response = await client.options(
            "/api/v1/scans",
            headers={
                "Origin": "http://localhost:5173",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": (
                    "authorization,content-type"
                ),
            },
        )

    assert response.status_code == 200

    assert (
        response.headers["access-control-allow-origin"]
        == "http://localhost:5173"
    )

    assert (
        response.headers["access-control-allow-credentials"]
        == "true"
    )

    assert "POST" in response.headers[
        "access-control-allow-methods"
    ]

    assert "authorization" in response.headers[
        "access-control-allow-headers"
    ].lower()