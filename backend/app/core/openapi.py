from app.schemas.error import ErrorEnvelope


COMMON_ERROR_RESPONSES = {
    401: {
        "model": ErrorEnvelope,
        "description": "Authentication is required or the authentication token is invalid.",
    },
    403: {
        "model": ErrorEnvelope,
        "description": "The authenticated user is not authorized to perform this action.",
    },
    404: {
        "model": ErrorEnvelope,
        "description": "The requested resource was not found.",
    },
    409: {
        "model": ErrorEnvelope,
        "description": "The request conflicts with an existing resource.",
    },
    422: {
        "model": ErrorEnvelope,
        "description": "Request validation failed.",
    },
    429: {
        "model": ErrorEnvelope,
        "description": "Rate limit exceeded.",
    },
    500: {
        "model": ErrorEnvelope,
        "description": "An unexpected internal server error occurred.",
    },
}