#!/usr/bin/env python3

from pydantic import BaseModel

from api.admin.dashboards.anomaly import anomaly_router
from api.admin.pwa import api_router

_PWA_TYPED = {
    "/admin/api/validate-setup-pin",
    "/admin/api/dashboard",
    "/admin/api/session-user",
    "/admin/api/discover-devices",
    "/admin/api/generate-setup-qr-initial",
    "/admin/api/generate-setup-qr",
    "/admin/api/setup/manual-token",
    "/admin/api/setup/manual-token-initial",
    "/admin/api/credentials/register",
    "/admin/api/credentials/register/complete",
    "/admin/api/credentials/{credential_id}",
    "/admin/api/credentials/stats",
    "/admin/api/session-policies/stats",
    "/admin/api/session-policies/active-sessions",
    "/admin/api/session-policies/active-sessions/{session_id}/terminate",
}

_PWA_RAW_RESPONSE = {
    "/admin/api/dashboard/live-metrics",
    "/admin/api/dashboard/aggregated",
}

_ANOMALY_TYPED = {
    "/admin/api/anomaly/alerts/{alert_id}/resolve",
    "/admin/api/anomaly/alerts/{alert_id}/feedback",
    "/admin/api/anomaly/trends",
    "/admin/api/anomaly/training/baseline",
    "/admin/api/anomaly/config",
    "/admin/api/anomaly/test/generate",
    "/admin/api/anomaly/ips/config",
    "/admin/api/anomaly/ips/blocked",
    "/admin/api/anomaly/ips/blocked/{mac}/release",
}


def _routes_by_path(router):
    out: dict[str, list] = {}
    for r in router.routes:
        if hasattr(r, "response_model"):
            out.setdefault(r.path, []).append(r)
    return out


def test_pwa_dict_routes_are_now_typed():
    by_path = _routes_by_path(api_router)
    for path in _PWA_TYPED:
        assert path in by_path, f"route vanished: {path}"
        for route in by_path[path]:
            rm = route.response_model
            assert isinstance(rm, type) and issubclass(
                rm, BaseModel
            ), f"{path} response_model is {rm!r}, expected a BaseModel subclass"


def test_credentials_list_route_is_typed():
    from api.admin.routes.credentials import credentials_router

    routes = [
        r
        for r in _routes_by_path(credentials_router).get("/credentials", [])
        if "GET" in r.methods
    ]
    assert routes, "route vanished: GET /admin/api/credentials"
    for route in routes:
        rm = route.response_model
        assert isinstance(rm, type) and issubclass(rm, BaseModel), rm


def test_pwa_response_only_routes_have_no_response_model():
    by_path = _routes_by_path(api_router)
    for path in _PWA_RAW_RESPONSE:
        assert path in by_path, f"route vanished: {path}"
        for route in by_path[path]:
            assert route.response_model is None, (
                f"{path} returns a raw Response — it must declare no response_model "
                f"(found {route.response_model!r}); a response_model here is docs-only "
                f"and trips the ORJSONResponse FastAPIDeprecationWarning"
            )


def test_anomaly_dict_routes_are_now_typed():
    by_path = _routes_by_path(anomaly_router)
    for path in _ANOMALY_TYPED:
        assert path in by_path, f"route vanished: {path}"
        for route in by_path[path]:
            rm = route.response_model
            assert isinstance(rm, type) and issubclass(
                rm, BaseModel
            ), f"{path} response_model is {rm!r}, expected a BaseModel subclass"
