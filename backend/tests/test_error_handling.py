import httpx
import pytest
import pytest_asyncio
from fastapi import FastAPI, HTTPException
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel

from app.core.exception_handlers import (
    http_exception_handler,
    unhandled_exception_handler,
    validation_exception_handler,
)
from app.main import app


class ValidationPayload(BaseModel):
    name: str


@pytest_asyncio.fixture
async def error_test_client():
    test_app = FastAPI()

    @test_app.get("/http-error")
    async def http_error():
        raise HTTPException(
            status_code=404,
            detail="Test resource not found.",
        )

    @test_app.post("/validation-error")
    async def validation_error(payload: ValidationPayload):
        return payload

    @test_app.get("/server-error")
    async def server_error():
        raise RuntimeError("Test internal failure.")

    test_app.add_exception_handler(
        HTTPException,
        http_exception_handler,
    )

    test_app.add_exception_handler(
        RequestValidationError,
        validation_exception_handler,
    )

    test_app.add_exception_handler(
        Exception,
        unhandled_exception_handler,
    )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(
            app=test_app,
            raise_app_exceptions=False,
            ),
            
        base_url="http://test",
    ) as client:
        yield client


def test_error_response_schema():
    response = httpx.Response(
        status_code=404,
        json={
            "error": {
                "code": "RESOURCE_NOT_FOUND",
                "message": "Scan not found.",
                "details": None,
            }
        },
    )

    data = response.json()

    assert "error" in data
    assert data["error"]["code"] == "RESOURCE_NOT_FOUND"
    assert data["error"]["message"] == "Scan not found."
    assert data["error"]["details"] is None


@pytest.mark.asyncio
async def test_http_exception_has_standard_error_shape(
    error_test_client,
):
    response = await error_test_client.get(
        "/http-error"
    )

    assert response.status_code == 404

    data = response.json()

    assert data == {
        "error": {
            "code": "RESOURCE_NOT_FOUND",
            "message": "Test resource not found.",
            "details": None,
        }
    }


@pytest.mark.asyncio
async def test_validation_error_has_standard_error_shape(
    error_test_client,
):
    response = await error_test_client.post(
        "/validation-error",
        json={},
    )

    assert response.status_code == 422

    data = response.json()

    assert data["error"]["code"] == "VALIDATION_ERROR"
    assert (
        data["error"]["message"]
        == "Request validation failed."
    )

    assert isinstance(
        data["error"]["details"],
        list,
    )

    assert data["error"]["details"]


@pytest.mark.asyncio
async def test_internal_error_does_not_expose_exception_details(
    error_test_client,
):
    response = await error_test_client.get(
        "/server-error"
    )

    assert response.status_code == 500

    data = response.json()

    assert data == {
        "error": {
            "code": "INTERNAL_SERVER_ERROR",
            "message": (
                "An unexpected internal server error occurred."
            ),
            "details": None,
        }
    }

    assert "Test internal failure" not in response.text


@pytest.mark.asyncio
async def test_existing_api_unauthorized_response_uses_standard_shape():
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        response = await client.get(
            "/api/v1/auth/me"
        )

    assert response.status_code == 401

    data = response.json()

    assert data["error"]["code"] == "AUTHENTICATION_REQUIRED"
    assert data["error"]["message"]
    assert data["error"]["details"] is None