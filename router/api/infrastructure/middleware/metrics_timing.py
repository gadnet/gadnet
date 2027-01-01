from time import perf_counter

from fastapi import Request

from ...monitoring.metrics import http_request_duration_seconds
from ..logging.logger_factory import get_module_logger

_SKIP_PATHS = frozenset({"/metrics", "/admin/api/rum"})


class MetricsTimingMiddleware:

    def __init__(self) -> None:
        get_module_logger(__name__).info("MetricsTimingMiddleware initialized")

    async def __call__(self, request: Request, call_next):
        if request.url.path in _SKIP_PATHS:
            return await call_next(request)

        start = perf_counter()
        status_code = 500
        try:
            response = await call_next(request)
            status_code = response.status_code
            return response
        finally:
            duration = perf_counter() - start
            route = request.scope.get("route")
            template = getattr(route, "path", None) or "<unmatched>"
            http_request_duration_seconds.labels(
                route_template=template,
                method=request.method,
                status_class=f"{status_code // 100}xx",
            ).observe(duration)
