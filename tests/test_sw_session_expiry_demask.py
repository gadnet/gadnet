from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
_SW = _REPO / "router/api" / "static" / "sw.js"
_SHARED_AUTH = _REPO / "router/api" / "static" / "js" / "shared-auth.js"


def _read(p: Path) -> str:
    return p.read_text(encoding="utf-8")


def _swr_then_body(src: str) -> str:
    fn = src.split("async function staleWhileRevalidateStrategyJsonOnly", 1)[1]
    return fn.split(".catch(error", 1)[0]


def test_swr_evicts_and_signals_on_revalidation_401():
    body = _swr_then_body(_read(_SW))
    assert "networkResponse.status === 401" in body
    assert "networkResponse.status === 403" in body
    assert "cache.delete(request)" in body
    assert "AUTH_EXPIRED" in body
    assert "self.clients.matchAll" in body
    assert "!_powerMaintenance" in body


def test_swr_does_not_act_in_catch():
    src = _read(_SW)
    fn = src.split("async function staleWhileRevalidateStrategyJsonOnly", 1)[1].split(
        "\n}", 1
    )[0]
    catch_body = fn.split(".catch(error", 1)[1] if ".catch(error" in fn else ""
    assert "AUTH_EXPIRED" not in catch_body
    assert "cache.delete" not in catch_body


def test_admin_device_info_is_never_cached_not_swr():
    src = _read(_SW)
    swr = src.split("STALE_WHILE_REVALIDATE_ENDPOINTS = [", 1)[1].split("]", 1)[0]
    never = src.split("NEVER_CACHE_ENDPOINTS = [", 1)[1].split("]", 1)[0]
    entry = "'/admin/api/devices/admin-device-info'"
    assert entry not in swr, "admin PII must not be an SWR list entry"
    assert entry in never


def test_dead_security_entries_removed_from_swr():
    src = _read(_SW)
    swr = src.split("STALE_WHILE_REVALIDATE_ENDPOINTS = [", 1)[1].split("]", 1)[0]
    assert "'/admin/security/metrics'" not in swr
    assert "'/admin/security/summary'" not in swr


def test_cache_version_injected_at_serve_time():
    src = _read(_SW)
    assert "'1.13.3'" not in src
    assert "__SW_VERSION || '{{ SW_CACHE_VERSION }}'" in src


def test_client_listens_for_auth_expired_and_reuses_keepalive_handler():
    src = _read(_SHARED_AUTH)
    assert "navigator.serviceWorker.addEventListener('message'" in src
    block = src.split("navigator.serviceWorker.addEventListener('message'", 1)[1]
    assert "AUTH_EXPIRED" in block
    assert "_onKeepaliveUnauthorized" in block


@pytest.mark.parametrize("path", [_SW, _SHARED_AUTH])
def test_changed_js_parses(path: Path):
    node = shutil.which("node")
    if node is None:
        pytest.skip("node not available")
    result = subprocess.run(
        [node, "--check", str(path)], capture_output=True, text=True
    )
    assert result.returncode == 0, result.stderr
