from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3] / "router/api" / "static" / "js"
PATCHES = ROOT / "admin-dashboard-patches.js"
INIT = ROOT / "admin-dashboard-init.js"


@pytest.fixture(scope="module")
def patches_src() -> str:
    return PATCHES.read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def init_src() -> str:
    return INIT.read_text(encoding="utf-8")


def test_patches_file_exists() -> None:
    assert PATCHES.is_file(), f"missing {PATCHES}"


def test_register_function_exposed_on_window(patches_src: str) -> None:
    assert "window.registerDashboardPatches" in patches_src
    assert "function registerDashboardPatches" in patches_src


@pytest.mark.parametrize(
    "event_name",
    [
        "device_added",
        "device_removed",
        "device_authorized",
        "device_blocked",
        "firewall_rule_added",
        "firewall_rule_removed",
        "cert_issued",
        "cert_revoked",
    ],
)
def test_handler_present_for_event(patches_src: str, event_name: str) -> None:
    assert (
        f"{event_name}(admin, payload)" in patches_src
    ), f"no handler defined for {event_name}"


def test_handlers_use_requirekeys_validation(patches_src: str) -> None:
    assert patches_src.count("requireKeys(payload") >= 8


def test_handlers_return_false_on_missing_keys(patches_src: str) -> None:
    assert patches_src.count("return false") >= 8


def test_init_uses_trypatch_with_debounced_fallback(init_src: str) -> None:
    assert "registerDashboardPatches" in init_src
    assert "tryPatch" in init_src
    assert "debouncedReload" in init_src


def test_init_keeps_zone_changed_audit_event_on_debounce(init_src: str) -> None:
    assert "'zone_changed'" in init_src
    assert "'audit_event'" in init_src


def test_init_no_longer_calls_loaddashboard_directly_per_event(init_src: str) -> None:
    assert "const dashboardRefresh" not in init_src


_BEHAVIOUR = r"""
const fs = require('fs');
const vm = require('vm');
const ctx = { window: {}, document: undefined };
vm.runInNewContext(fs.readFileSync(process.argv[1], 'utf8'), ctx);
const admin = { dashboardData: { device_stats: { total_devices: 3, online_devices: 2 } } };
const patches = ctx.window.registerDashboardPatches(null, admin);
const out = {};
for (const [name, payload] of [
    ['device_added', { total_devices: 4, online_devices: 3 }],
    ['device_removed', { total_devices: 3 }],
    ['device_authorized', { total_devices: 3 }],
    ['device_blocked', { blocked_today: 1 }],
    ['firewall_rule_added', { total_rules: 9 }],
    ['cert_issued', { total_active: 2 }],
]) {
    out[name] = patches.tryPatch(name, payload);
}
out.data = admin.dashboardData;
console.log(JSON.stringify(out));
"""


def test_handlers_request_reload_and_sync_renderer_keys() -> None:
    node = shutil.which("node")
    if node is None:
        pytest.skip("node not available")
    proc = subprocess.run(
        [node, "-e", _BEHAVIOUR, str(PATCHES)],
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    result = json.loads(proc.stdout)
    data = result.pop("data")
    assert all(v is False for v in result.values()), result
    assert data["device_stats"]["online_devices"] == 3
    assert data["device_stats"]["total_devices"] == 3
    assert "active_sessions" not in data["device_stats"]
    assert data["blocked_today"] == 1
