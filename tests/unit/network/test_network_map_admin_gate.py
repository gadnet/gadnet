from fastapi import Depends

from api.auth.dependencies import require_admin, verify_csrf_token_state_changing
from api.network.ui.network_map import network_map_router


def _dependency_callables(router):
    return [d.dependency for d in router.dependencies]


def test_router_has_require_admin_at_router_level():
    deps = _dependency_callables(network_map_router)
    assert require_admin in deps, (
        "network_map_router must enforce admin role at the router level so "
        "every GET (devices, topology, stats, search) is admin-only. See "
        "audit-reports/network-map/security-2026-04-27.md CRITICAL-2."
    )


def test_router_keeps_csrf_at_router_level():
    deps = _dependency_callables(network_map_router)
    assert verify_csrf_token_state_changing in deps, (
        "CSRF defense-in-depth must remain on the router; never remove it "
        "while editing the admin gate."
    )


def test_router_prefix_unchanged():
    assert network_map_router.prefix == "/admin/api/network-map"


def test_admin_gate_listed_before_csrf():
    deps = _dependency_callables(network_map_router)
    assert deps.index(require_admin) < deps.index(verify_csrf_token_state_changing)
