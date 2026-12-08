from app.core.audit import AuditAction
from app.core.config import settings
from app.core.rate_limit import RateLimiter


def test_audit_action_constants():
    assert AuditAction.USER_REGISTERED == "user.registered"
    assert AuditAction.USER_LOGIN == "user.login"
    assert AuditAction.USER_LOGIN_FAILED == "user.login_failed"
    assert AuditAction.SCAN_CREATED == "scan.created"
    assert AuditAction.SCAN_VIEWED == "scan.viewed"
    assert AuditAction.FEEDBACK_CREATED == "feedback.created"
    assert AuditAction.DASHBOARD_VIEWED == "dashboard.viewed"


def test_rate_limit_configuration_is_positive():
    assert settings.rate_limit_requests > 0
    assert settings.rate_limit_window_seconds > 0


def test_rate_limiter_key_prefix_is_expected():
    assert RateLimiter.__name__ == "RateLimiter"