from typing import TYPE_CHECKING

from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.requests import ClientDisconnect

from api.core.config import get_config

from ..http.client_ip import get_client_ip
from ..logging.logger_factory import get_module_logger
from . import body_size
from .csrf import is_csrf_exempt

if TYPE_CHECKING:
    from starlette.middleware.base import RequestResponseEndpoint
    from starlette.responses import Response


class SecurityMiddleware:

    def __init__(self):
        self.security_monitor = None
        self.request_validator = None
        self._is_secure_mode = False

        try:
            from api.security.monitor import security_monitor

            from ..validation.validators import (
                request_validator,
            )

            self.security_monitor = security_monitor
            self.request_validator = request_validator
            self._is_secure_mode = True
            get_module_logger(__name__).info(
                "Security middleware initialized with full security monitoring (new validators)"
            )
        except ImportError as e:
            get_module_logger(__name__).critical(
                f"SECURITY ALERT: Security dependencies not available: {e}"
            )
            if not get_config().debug_mode:
                get_module_logger(__name__).critical(
                    "Production mode requires all security dependencies - consider startup failure"
                )
            self._is_secure_mode = False

    async def __call__(
        self, request: Request, call_next: "RequestResponseEndpoint"
    ) -> "Response":
        path = request.url.path
        if path in {"/health", "/metrics"} or path.startswith(
            ("/static/", "/registration/admin/", "/captive-portal/")
        ):
            return await call_next(request)

        try:
            rejection, threat_count = await self._screen_request(request)
        except Exception as error:
            logger = get_module_logger(__name__)
            logger.error("Security monitoring middleware error: %s", error)
            config = get_config()
            if not config.debug_mode or config.security.FAIL_SECURE_ON_ERROR:
                logger.critical("Blocking request after security middleware failure")
                return JSONResponse(
                    content={
                        "success": False,
                        "error": "Security service temporarily unavailable",
                        "error_code": "SECURITY_SERVICE_ERROR",
                    },
                    status_code=503,
                    headers={"X-Security-Error": "middleware_failure"},
                )
            logger.warning("Debug mode: allowing request despite screening failure")
            return await call_next(request)

        if rejection is not None:
            return rejection
        response = await call_next(request)
        if self.request_validator:
            response.headers["X-Security-Score"] = "100"
        if threat_count:
            response.headers["X-Threats-Detected"] = str(threat_count)
        return response

    async def _screen_request(
        self, request: Request
    ) -> tuple[JSONResponse | None, int]:
        client_ip = get_client_ip(request)
        if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            rejection = await self._validate_request_body(request, client_ip)
            if rejection is not None:
                return rejection, 0

        monitor = self.security_monitor
        if monitor and monitor.is_ip_blocked(client_ip):
            if getattr(request.state, "cert_verified", False):
                get_module_logger(__name__).info(
                    "Bypassing IP block for certificate-authenticated admin: %s",
                    client_ip,
                )
            else:
                get_module_logger(__name__).warning(
                    "Blocked IP attempted access: %s", client_ip
                )
                return (
                    JSONResponse(
                        content={
                            "success": False,
                            "error": "Access denied",
                            "error_code": "SECURITY_IP_BLOCKED",
                        },
                        status_code=403,
                        headers={"X-Blocked-Reason": "Security threat detected"},
                    ),
                    0,
                )

        if self.request_validator:
            rejection = await self._validate_api_request(request, client_ip)
            if rejection is not None:
                return rejection, 0

        if not monitor:
            return None, 0
        threats = await monitor.analyze_request(
            client_ip,
            request.url.path,
            request.method,
            dict(request.headers),
            {"valid": True, "threats": []},
        )
        return None, len(threats) if threats else 0

    async def _validate_request_body(
        self, request: Request, client_ip: str
    ) -> JSONResponse | None:
        if not body_size.is_json_content_type(request.headers.get("content-type", "")):
            return None

        logger = get_module_logger(__name__)
        try:
            size_ok, size_error = await body_size.check_body_size(request)
            if not size_ok:
                logger.warning(
                    "Body size check failed from %s: %s", client_ip, size_error
                )
                return JSONResponse(
                    content={
                        "success": False,
                        "error": "Request body too large",
                        "error_code": "SECURITY_BODY_SIZE_EXCEEDED",
                    },
                    status_code=413,
                    headers={"X-Security-Block": "body_size_exceeded"},
                )

            body = await request.body()
            if not body:
                return None
            try:
                data = body_size.decode_request_json(body)
            except (ValueError, RecursionError):
                logger.warning("Invalid JSON from %s", client_ip)
                if get_config().security.STRICT_VALIDATION_ENABLED:
                    return JSONResponse(
                        content={
                            "success": False,
                            "error": "Invalid JSON format",
                            "error_code": "SECURITY_INVALID_JSON",
                        },
                        status_code=400,
                    )
                return None

            if self.request_validator:
                return await self._screen_json_body(data, client_ip)
        except ClientDisconnect:
            logger.debug(
                "Client %s disconnected before body could be read - skipping validation",
                client_ip,
            )
        except Exception as error:
            logger.error(
                "Input validation system failure from %s", client_ip, exc_info=error
            )
            return JSONResponse(
                content={
                    "success": False,
                    "error": "Input validation service unavailable",
                    "error_code": "SECURITY_VALIDATION_SERVICE_ERROR",
                },
                status_code=503,
                headers={"X-Security-Block": "sanitization_service_error"},
            )
        return None

    async def _screen_json_body(self, data, client_ip: str) -> JSONResponse | None:
        logger = get_module_logger(__name__)
        result = await self.request_validator.validate_user_input_sanitization(data)
        detected_threats = result.get("threats", [])
        if detected_threats:
            logger.warning(
                "Input threats detected from %s: %s", client_ip, detected_threats
            )
            severe_threats = [
                threat
                for threat in detected_threats
                if any(
                    keyword in threat.lower()
                    for keyword in ("injection", "script", "eval", "exec")
                )
            ]
            if severe_threats and get_config().security.STRICT_VALIDATION_ENABLED:
                if self.security_monitor:
                    await self.security_monitor.record_threat(
                        threat_type="malicious_input",
                        source_ip=client_ip,
                        details={"threats": severe_threats},
                    )
                return JSONResponse(
                    content={
                        "success": False,
                        "error": "Malicious input detected",
                        "error_code": "SECURITY_MALICIOUS_INPUT",
                    },
                    status_code=400,
                    headers={"X-Security-Block": "malicious_input"},
                )

        if sanitization_applied := result.get("sanitization_applied"):
            logger.info(
                "Input sanitization applied for %s: %s", client_ip, sanitization_applied
            )
        return None

    async def _validate_api_request(self, request: Request, client_ip: str):
        try:
            require_csrf = not is_csrf_exempt(request.url.path, request.method)

            validation_result = await self.request_validator.validate_api_request(
                request, require_csrf=require_csrf
            )

            request.state.validation_result = validation_result
            request.state.request_validated = True

            await self.request_validator.log_validation_result(
                request, validation_result
            )

            if (
                not validation_result["valid"]
                and get_config().security.STRICT_VALIDATION_ENABLED
            ):
                get_module_logger(__name__).warning(
                    f"Request validation failed from {client_ip}: {validation_result['threats']}"
                )
                return JSONResponse(
                    content={
                        "success": False,
                        "error": "Request validation failed",
                        "error_code": "SECURITY_VALIDATION_FAILED",
                    },
                    status_code=400,
                    headers={
                        "X-Validation-Errors": str(
                            len(validation_result.get("threats", []))
                        )
                    },
                )

        except Exception as e:
            get_module_logger(__name__).error(f"API request validation error: {e}")
