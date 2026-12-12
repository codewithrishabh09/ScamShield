from typing import Any


class ScamShieldException(Exception):
    """Base exception for expected ScamShield application errors."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "APPLICATION_ERROR",
        status_code: int = 400,
        details: Any = None,
    ) -> None:
        self.message = message
        self.code = code
        self.status_code = status_code
        self.details = details

        super().__init__(message)


class InvalidInputError(ScamShieldException):
    def __init__(
        self,
        message: str,
        *,
        details: Any = None,
    ) -> None:
        super().__init__(
            message,
            code="INVALID_INPUT",
            status_code=400,
            details=details,
        )


class AuthenticationError(ScamShieldException):
    def __init__(
        self,
        message: str = "Authentication is required.",
        *,
        details: Any = None,
    ) -> None:
        super().__init__(
            message,
            code="AUTHENTICATION_REQUIRED",
            status_code=401,
            details=details,
        )


class AuthorizationError(ScamShieldException):
    def __init__(
        self,
        message: str = "You are not authorized to perform this action.",
        *,
        details: Any = None,
    ) -> None:
        super().__init__(
            message,
            code="FORBIDDEN",
            status_code=403,
            details=details,
        )


class ResourceNotFoundError(ScamShieldException):
    def __init__(
        self,
        message: str = "Resource not found.",
        *,
        details: Any = None,
    ) -> None:
        super().__init__(
            message,
            code="RESOURCE_NOT_FOUND",
            status_code=404,
            details=details,
        )


class ConflictError(ScamShieldException):
    def __init__(
        self,
        message: str,
        *,
        details: Any = None,
    ) -> None:
        super().__init__(
            message,
            code="RESOURCE_CONFLICT",
            status_code=409,
            details=details,
        )


class RateLimitError(ScamShieldException):
    def __init__(
        self,
        message: str = "Rate limit exceeded. Please try again later.",
        *,
        details: Any = None,
    ) -> None:
        super().__init__(
            message,
            code="RATE_LIMIT_EXCEEDED",
            status_code=429,
            details=details,
        )