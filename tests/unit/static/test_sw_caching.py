from __future__ import annotations

from pathlib import Path

import pytest

SW_PATH = Path(__file__).resolve().parents[3] / "router/api" / "static" / "sw.js"


@pytest.fixture(scope="module")
def sw_source() -> str:
    return SW_PATH.read_text(encoding="utf-8")


def test_sw_file_exists() -> None:
    assert SW_PATH.is_file(), f"sw.js missing at {SW_PATH}"


def test_swr_endpoints_listed(sw_source: str) -> None:
    expected = [
        "/admin/api/dashboard",
        "/admin/api/session-policies/stats",
        "/admin/api/devices/admin-device-info",
        "/admin/api/anomaly/stats",
        "/admin/security/metrics",
        "/admin/security/summary",
    ]
    for endpoint in expected:
        assert endpoint in sw_source, f"missing SWR endpoint: {endpoint}"


def test_never_cache_endpoints_listed(sw_source: str) -> None:
    sensitive = [
        "/auth/login",
        "/auth/logout",
        "/admin/api/sessions",
        "/admin/api/audit",
    ]
    for endpoint in sensitive:
        assert endpoint in sw_source, f"missing NEVER_CACHE endpoint: {endpoint}"


def test_swr_json_only_function_present(sw_source: str) -> None:
    assert "staleWhileRevalidateStrategyJsonOnly" in sw_source


def test_swr_router_calls_json_only_for_admin_api(sw_source: str) -> None:
    assert "url.pathname.startsWith('/admin/api/')" in sw_source
    assert "isStaleWhileRevalidateEndpoint" in sw_source
    assert "staleWhileRevalidateStrategyJsonOnly(request)" in sw_source


def test_isvalidresponse_rejects_non_json_admin_api(sw_source: str) -> None:
    assert "url.pathname.startsWith('/admin/api/')" in sw_source
    assert "application/json" in sw_source


def test_network_first_uses_isvalidresponse(sw_source: str) -> None:
    assert "isValidResponse(request, networkResponse)" in sw_source


def test_swr_json_only_serves_x_served_by_header(sw_source: str) -> None:
    assert "ServiceWorker-SWR" in sw_source


def test_cache_version_injected_at_serve_time(sw_source: str) -> None:
    assert "self.__SW_VERSION || '{{ SW_CACHE_VERSION }}'" in sw_source
    import re

    assert not re.search(
        r"__SW_VERSION\s*\|\|\s*'\d+\.\d+\.\d+'", sw_source
    ), "sw.js still pins a hardcoded CACHE_VERSION literal"
