from __future__ import annotations

from typing import Any

from .envelope import ErrorEnvelope


def _entry(description: str) -> dict[str, Any]:
    return {"model": ErrorEnvelope, "description": description}


def media_response(
    description: str, *, text: tuple[str, ...] = (), binary: tuple[str, ...] = ()
) -> dict[str, Any]:
    return {
        "description": description,
        "content": {
            **{mime: {"schema": {"type": "string"}} for mime in text},
            **{
                mime: {"schema": {"type": "string", "format": "binary"}}
                for mime in binary
            },
        },
    }


AUTH_RESPONSES: dict[int | str, dict[str, Any]] = {
    401: _entry("Authentication required or invalid credentials."),
    429: _entry("Rate limit exceeded — retry after the Retry-After delay."),
    500: _entry("Internal server error."),
}

ADMIN_RESPONSES: dict[int | str, dict[str, Any]] = {
    401: _entry("Authentication required."),
    403: _entry("Admin role required."),
    429: _entry("Rate limit exceeded."),
    500: _entry("Internal server error."),
}

RESOURCE_RESPONSES: dict[int | str, dict[str, Any]] = {
    401: _entry("Authentication required."),
    403: _entry("Admin role required."),
    404: _entry("Resource not found."),
    429: _entry("Rate limit exceeded."),
    500: _entry("Internal server error."),
}

WRITE_RESPONSES: dict[int | str, dict[str, Any]] = {
    401: _entry("Authentication required."),
    403: _entry("Admin role required."),
    404: _entry("Resource not found."),
    409: _entry("Conflict with existing resource state."),
    422: _entry("Request body failed validation."),
    429: _entry("Rate limit exceeded."),
    500: _entry("Internal server error."),
}

PUBLIC_RESPONSES: dict[int | str, dict[str, Any]] = {
    422: _entry("Request failed validation."),
    429: _entry("Rate limit exceeded."),
    500: _entry("Internal server error."),
}

SETUP_FINALIZE_RESPONSES: dict[int | str, dict[str, Any]] = {
    403: _entry("CSRF token missing or mismatched."),
    422: _entry("Request failed validation."),
    429: _entry("Rate limit exceeded."),
    500: _entry("Restart process spawn failed — manual restart required."),
}
