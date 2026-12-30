class AuditAction:
    USER_REGISTERED = "user.registered"
    USER_LOGIN = "user.login"
    USER_LOGIN_FAILED = "user.login_failed"

    SCAN_CREATED = "scan.created"
    SCAN_VIEWED = "scan.viewed"

    FEEDBACK_CREATED = "feedback.created"

    DASHBOARD_VIEWED = "dashboard.viewed"

    THREAT_PATTERN_CREATED = "threat_pattern.created"
    THREAT_PATTERN_UPDATED = "threat_pattern.updated"
    THREAT_PATTERN_ACTIVATED = "threat_pattern.activated"
    THREAT_PATTERN_DEACTIVATED = "threat_pattern.deactivated"
    THREAT_PATTERN_DELETED = "threat_pattern.deleted"