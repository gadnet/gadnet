from fastapi import FastAPI, Request, WebSocket
from fastapi.exceptions import RequestValidationError, WebSocketRequestValidationError
from fastapi.responses import JSONResponse
from starlette.status import HTTP_422_UNPROCESSABLE_CONTENT, WS_1008_POLICY_VIOLATION

_MAX_ERRORS = 32
_MAX_LOCATION_DEPTH = 16
_MAX_LOCATION_LENGTH = 80
_MESSAGES = {
    "bool_parsing": "Expected a boolean.",
    "bool_type": "Expected a boolean.",
    "date_parsing": "Expected a valid date.",
    "datetime_parsing": "Expected a valid date and time.",
    "dict_type": "Expected an object.",
    "enum": "Value is outside the allowed choices.",
    "extra_forbidden": "This field is not allowed.",
    "float_parsing": "Expected a number.",
    "float_type": "Expected a number.",
    "greater_than": "Value is too small.",
    "greater_than_equal": "Value is too small.",
    "int_parsing": "Expected an integer.",
    "int_type": "Expected an integer.",
    "json_invalid": "Invalid JSON.",
    "less_than": "Value is too large.",
    "less_than_equal": "Value is too large.",
    "list_type": "Expected an array.",
    "literal_error": "Value is outside the allowed choices.",
    "missing": "Field required.",
    "model_attributes_type": "Expected an object.",
    "string_pattern_mismatch": "Value has an invalid format.",
    "string_too_long": "String is too long.",
    "string_too_short": "String is too short.",
    "string_type": "Expected a string.",
    "too_long": "Too many items.",
    "too_short": "Too few items.",
}


async def request_validation_error(
    _request: Request, error: RequestValidationError
) -> JSONResponse:
    detail = []
    for item in error.errors()[:_MAX_ERRORS]:
        kind = item.get("type", "invalid_value")
        location = [
            (
                part
                if isinstance(part, int)
                or (
                    isinstance(part, str)
                    and len(part) <= _MAX_LOCATION_LENGTH
                    and part.isprintable()
                )
                else "…"
            )
            for part in item.get("loc", ())[:_MAX_LOCATION_DEPTH]
        ]
        detail.append(
            {
                "loc": location,
                "msg": _MESSAGES.get(kind, "Invalid value."),
                "type": kind,
            }
        )
    return JSONResponse(
        {"detail": detail},
        status_code=HTTP_422_UNPROCESSABLE_CONTENT,
        headers={"Cache-Control": "no-store"},
    )


async def websocket_validation_error(
    websocket: WebSocket, _error: WebSocketRequestValidationError
) -> None:
    await websocket.close(
        code=WS_1008_POLICY_VIOLATION, reason="Invalid request parameters"
    )


def register_request_validation_errors(app: FastAPI) -> None:
    app.add_exception_handler(RequestValidationError, request_validation_error)
    app.add_exception_handler(
        WebSocketRequestValidationError, websocket_validation_error
    )
