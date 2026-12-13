from app.main import app


def test_openapi_contains_expected_api_metadata():
    schema = app.openapi()

    assert schema["info"]["title"] == "ScamShield API"
    assert schema["info"]["version"] == "0.1.0"

    assert (
        "AI-powered digital scam detection"
        in schema["info"]["description"]
    )


def test_openapi_contains_required_paths():
    schema = app.openapi()

    paths = schema["paths"]

    expected_paths = {
        "/api/v1/auth/register",
        "/api/v1/auth/login",
        "/api/v1/auth/me",
        "/api/v1/scans",
        "/api/v1/scans/{scan_id}",
        "/api/v1/feedback",
        "/api/v1/dashboard/summary",
    }

    assert expected_paths.issubset(paths.keys())


def test_openapi_contains_bearer_security_scheme():
    schema = app.openapi()

    security_schemes = (
        schema["components"]["securitySchemes"]
    )

    assert "HTTPBearer" in security_schemes

    bearer_scheme = security_schemes["HTTPBearer"]

    assert bearer_scheme["type"] == "http"
    assert bearer_scheme["scheme"] == "bearer"


def test_protected_endpoints_document_bearer_authentication():
    schema = app.openapi()

    protected_paths = [
        ("/api/v1/auth/me", "get"),
        ("/api/v1/scans", "post"),
        ("/api/v1/scans", "get"),
        ("/api/v1/scans/{scan_id}", "get"),
        ("/api/v1/feedback", "post"),
        ("/api/v1/dashboard/summary", "get"),
    ]

    for path, method in protected_paths:
        operation = schema["paths"][path][method]

        assert operation.get("security")
        assert any(
            "HTTPBearer" in requirement
            for requirement in operation["security"]
        )


def test_error_response_schema_is_documented():
    schema = app.openapi()

    schemas = schema["components"]["schemas"]

    assert "ErrorEnvelope" in schemas
    assert "ErrorResponse" in schemas

    error_envelope = schemas["ErrorEnvelope"]

    assert "error" in error_envelope["properties"]


def test_scan_create_documents_standard_errors():
    schema = app.openapi()

    operation = schema["paths"]["/api/v1/scans"]["post"]
    responses = operation["responses"]

    for status_code in (
        "401",
        "403",
        "404",
        "409",
        "422",
        "429",
        "500",
    ):
        assert status_code in responses


def test_scan_endpoints_have_documentation():
    schema = app.openapi()

    create_scan = schema["paths"]["/api/v1/scans"]["post"]
    list_scans = schema["paths"]["/api/v1/scans"]["get"]
    get_scan = schema["paths"]["/api/v1/scans/{scan_id}"]["get"]

    assert create_scan["summary"] == "Analyze a suspicious message or URL"
    assert list_scans["summary"] == "List scan history"
    assert get_scan["summary"] == "Get a scan"