from app.main import app


EXPECTED_PATHS = {
    "/api/v1/auth/register",
    "/api/v1/auth/login",
    "/api/v1/auth/me",
    "/api/v1/scans",
    "/api/v1/scans/{scan_id}",
    "/api/v1/dashboard/summary",
    "/api/v1/feedback",
    "/api/v1/threat-patterns",
    "/api/v1/threat-patterns/{pattern_id}",
    "/api/v1/threat-patterns/{pattern_id}/activate",
    "/api/v1/threat-patterns/{pattern_id}/deactivate",
    "/health",
    "/health/database",
}


def test_expected_api_paths_are_exposed():
    schema = app.openapi()

    paths = set(schema["paths"])

    missing_paths = EXPECTED_PATHS - paths

    assert not missing_paths, (
        f"Missing API paths: {sorted(missing_paths)}"
    )


def test_api_has_expected_metadata():
    schema = app.openapi()

    assert schema["info"]["title"] == "ScamShield API"
    assert schema["info"]["version"] == "0.1.0"


def test_api_has_authentication_scheme():
    schema = app.openapi()

    security_schemes = schema["components"]["securitySchemes"]

    assert "HTTPBearer" in security_schemes

    bearer_scheme = security_schemes["HTTPBearer"]

    assert bearer_scheme["type"] == "http"
    assert bearer_scheme["scheme"] == "bearer"


def test_threat_pattern_endpoints_are_documented():
    schema = app.openapi()

    paths = schema["paths"]

    assert "get" in paths["/api/v1/threat-patterns"]
    assert "post" in paths["/api/v1/threat-patterns"]

    pattern_path = "/api/v1/threat-patterns/{pattern_id}"

    assert "get" in paths[pattern_path]
    assert "patch" in paths[pattern_path]
    assert "delete" in paths[pattern_path]

    assert (
        "post"
        in paths[
            "/api/v1/threat-patterns/{pattern_id}/activate"
        ]
    )

    assert (
        "post"
        in paths[
            "/api/v1/threat-patterns/{pattern_id}/deactivate"
        ]
    )


def test_scan_api_is_documented():
    schema = app.openapi()

    scan_path = schema["paths"]["/api/v1/scans"]

    assert "post" in scan_path
    assert "get" in scan_path


def test_health_endpoints_are_public():
    schema = app.openapi()

    health_path = schema["paths"]["/health"]
    database_health_path = schema["paths"]["/health/database"]

    assert "get" in health_path
    assert "get" in database_health_path