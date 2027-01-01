from __future__ import annotations

import ast
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from api.admin import dashboard_attention as att
from api.updates.state import UpdateState

_ROOT = Path(__file__).resolve().parents[3]


def _ids(items: list[dict]) -> list[str]:
    return [i["id"] for i in items]


def _patch_updates(monkeypatch, current: UpdateState, reboot: dict | None = None):
    from api.admin.routes import updates as routes
    from api.updates import state

    monkeypatch.setattr(state, "load", lambda _dir: current)
    monkeypatch.setattr(
        routes, "_reboot_status", lambda: reboot or {"reboot_pending": False}
    )


def test_rolled_back_update_is_critical(monkeypatch):
    _patch_updates(
        monkeypatch, UpdateState(phase="rolled_back", target_version="0.1.38")
    )
    items = att._updates()
    assert items[0]["id"] == "update_failed"
    assert items[0]["severity"] == "critical"
    assert items[0]["params"] == {"version": "0.1.38", "rolled_back": True}
    assert items[0]["href"] == "/admin/settings#updates"


def test_failed_package_run_names_its_result_and_reason(monkeypatch):
    _patch_updates(
        monkeypatch,
        UpdateState(
            phase="idle",
            apk_last_result="upgrade_failed",
            apk_last_error="apk add: unable to select packages: " + "x" * 300,
        ),
    )
    item = next(i for i in att._updates() if i["id"] == "packages_failed")
    assert item["severity"] == "warning"
    assert item["params"]["result"] == "upgrade_failed"
    assert item["params"]["error"].startswith("apk add: unable to select")
    assert len(item["params"]["error"]) == 200
    assert item["href"] == "/admin/settings#updates-packages-block"


def test_security_update_available_is_a_warning_feature_is_info(monkeypatch):
    _patch_updates(
        monkeypatch,
        UpdateState(available_version="0.1.38", available_kind="security"),
    )
    (item,) = att._updates()
    assert (item["id"], item["severity"]) == ("update_available", "warning")
    assert item["params"]["security"] is True

    _patch_updates(
        monkeypatch, UpdateState(available_version="0.1.38", available_kind="feature")
    )
    (item,) = att._updates()
    assert item["severity"] == "info"


def test_reboot_request_carries_its_time(monkeypatch):
    _patch_updates(
        monkeypatch,
        UpdateState(),
        reboot={"reboot_pending": True, "reboot_at": "2026-10-14T02:00:00+00:00"},
    )
    (item,) = att._updates()
    assert item["id"] == "reboot_pending"
    assert item["params"]["at"] == "2026-10-14T02:00:00+00:00"


def test_idle_router_with_nothing_pending_says_nothing(monkeypatch):
    _patch_updates(monkeypatch, UpdateState())
    assert att._updates() == []


def test_dns_fail_open_marker_is_critical(monkeypatch, tmp_path):
    marker = tmp_path / "dns-front-failopen"
    monkeypatch.setenv("DNS_FRONT_FAILOPEN_MARKER", str(marker))
    from api.infrastructure.notifications import alert_watch

    monkeypatch.setattr(alert_watch, "dns_filter_failed_open", lambda: marker.exists())
    assert att._dns_filter() == []
    marker.write_text("")
    (item,) = att._dns_filter()
    assert (item["id"], item["severity"]) == ("dns_failopen", "critical")


def test_fail_open_helper_reads_the_configured_marker(monkeypatch, tmp_path):
    from api.infrastructure.notifications import alert_watch

    marker = tmp_path / "marker"
    monkeypatch.setattr(
        "api.core.config._get_system_value",
        lambda key, default=None, *a: (
            str(marker) if key == "DNS_FRONT_FAILOPEN_MARKER" else default
        ),
    )
    assert alert_watch.dns_filter_failed_open() is False
    marker.write_text("")
    assert alert_watch.dns_filter_failed_open() is True


def _guard(monkeypatch, snapshot: dict) -> None:
    from api.admin.routes import maintenance

    monkeypatch.setattr(maintenance, "_service_guard", lambda: snapshot)


def test_guard_absent_is_not_an_error(monkeypatch):
    _guard(monkeypatch, {"available": False})
    assert att._service_guard() is None


def test_guard_down_restarted_and_reboot(monkeypatch):
    now = time.time()
    _guard(
        monkeypatch,
        {
            "available": True,
            "services": {
                "redis": {"action": "gave_up"},
                "unbound": {
                    "action": "restarted",
                    "restarts_last_hour": 2,
                    "last_restart": now - 60,
                },
                "dnsmasq": {
                    "action": "restarted",
                    "restarts_last_hour": 1,
                    "last_restart": now - 7200,
                },
            },
            "reboots": [{"at": int(now - 3600), "services": ["redis"]}],
        },
    )
    items = att._service_guard()
    assert _ids(items) == ["service_down", "service_restarted", "guard_reboot"]
    assert items[0]["severity"] == "critical"
    assert items[1]["params"] == {"service": "unbound", "count": 2}


def _backups(monkeypatch, snapshot: dict, stale_hours: int = 48) -> None:
    from api.admin.routes import maintenance

    monkeypatch.setattr(maintenance, "_backups", lambda: snapshot)
    monkeypatch.setattr(
        att, "_get_system_value", lambda key, default=None, *a: stale_hours
    )


def test_failed_nightly_backup(monkeypatch):
    _backups(
        monkeypatch,
        {"available": True, "nightly": {"at": time.time(), "ok": False}},
    )
    assert _ids(att._backups()) == ["backup_failed"]


def test_old_successful_backup_is_stale(monkeypatch):
    _backups(
        monkeypatch,
        {"available": True, "nightly": {"at": time.time() - 4 * 86400, "ok": True}},
    )
    (item,) = att._backups()
    assert item["id"] == "backup_stale"
    assert item["params"] == {"days": 4}


def test_fresh_backup_and_failed_restore_test(monkeypatch):
    _backups(
        monkeypatch,
        {
            "available": True,
            "nightly": {"at": time.time() - 3600, "ok": True},
            "restore_test": {"at": time.time(), "ok": False},
        },
    )
    assert _ids(att._backups()) == ["restore_test_failed"]


def test_offsite_copy_never_restore_tested(monkeypatch):
    _backups(
        monkeypatch,
        {
            "available": True,
            "nightly": {"at": time.time() - 3600, "ok": True},
            "restore_test": None,
            "restore_test_expected": True,
        },
    )
    (item,) = att._backups()
    assert (item["id"], item["severity"]) == ("restore_test_missing", "info")


def test_old_restore_test_is_stale(monkeypatch):
    _backups(
        monkeypatch,
        {
            "available": True,
            "nightly": {"at": time.time() - 3600, "ok": True},
            "restore_test": {"at": time.time() - 15 * 86400, "ok": True},
            "restore_test_expected": True,
        },
        stale_hours=10,
    )
    (item,) = att._backups()
    assert item["id"] == "restore_test_stale"
    assert item["params"] == {"days": 15}


def test_no_offsite_copy_means_no_restore_test_item(monkeypatch):
    _backups(
        monkeypatch,
        {
            "available": True,
            "nightly": {"at": time.time() - 3600, "ok": True},
            "restore_test": None,
            "restore_test_expected": False,
        },
    )
    assert att._backups() == []


def _offsite(**ages: tuple[bool, float | None]) -> dict:
    now = time.time()
    return {
        "available": True,
        "nightly": {"at": now - 3600, "ok": True},
        "offsite": {
            channel: {
                "configured": True,
                "attempt": {"at": now, "ok": ok},
                "success": None if age is None else {"at": now - age * 3600},
            }
            for channel, (ok, age) in ages.items()
        },
    }


@pytest.mark.parametrize(
    ("channels", "expected"),
    [
        ({"ssh": (True, 0.1), "s3": (True, 20)}, []),
        ({"ssh": (False, None)}, [("offsite_backup_failed", {"target": "SSH"})]),
        (
            {"ssh": (False, 90), "s3": (False, 90)},
            [("offsite_backup_failed", {"target": "SSH, S3"})],
        ),
        (
            {"s3": (True, 80)},
            [("offsite_backup_stale", {"target": "S3", "days": 3})],
        ),
        ({"ssh": (False, 1)}, []),
    ],
)
def test_offsite_copies_that_stopped_arriving(monkeypatch, channels, expected):
    _backups(monkeypatch, _offsite(**channels))
    monkeypatch.setattr(att, "_get_system_value", lambda key, default=None, *a: default)
    assert [(i["id"], i["params"]) for i in att._backups()] == expected


def test_offsite_channel_switched_off_is_not_reported(monkeypatch):
    snapshot = _offsite(ssh=(False, None))
    snapshot["offsite"]["ssh"]["configured"] = False
    _backups(monkeypatch, snapshot)
    assert att._backups() == []


@pytest.mark.asyncio
async def test_under_voltage_is_critical_and_heat_names_the_temperature(monkeypatch):
    from api.monitoring import hardware_health

    monkeypatch.setattr(hardware_health, "read_cpu_temperature", lambda: 83.4)

    async def _throttled():
        return hardware_health.decode_throttled(0b101)

    monkeypatch.setattr(hardware_health, "read_throttled", _throttled)
    items = await att._hardware()
    by_id = {i["id"]: i for i in items}
    assert by_id["under_voltage"]["severity"] == "critical"
    assert by_id["high_temperature"]["params"] == {"temperature": 83}
    assert "throttled" in by_id


@pytest.mark.asyncio
async def test_no_firmware_sensor_is_absent(monkeypatch):
    from api.monitoring import hardware_health

    monkeypatch.setattr(hardware_health, "read_cpu_temperature", lambda: None)

    async def _none():
        return None

    monkeypatch.setattr(hardware_health, "read_throttled", _none)
    assert await att._hardware() is None


@pytest.mark.asyncio
async def test_guardian_names_the_oldest_request(monkeypatch):
    from api.auth import guardian

    newest = SimpleNamespace(
        username="kuba", domain="tiktok.com", target_type="domain", target=""
    )
    oldest = SimpleNamespace(
        username="ola", domain="roblox.com", target_type="domain", target=""
    )

    async def _list(status=None, username=None):
        assert status == "pending"
        return [newest, oldest]

    monkeypatch.setattr(guardian, "list_requests", _list)
    (item,) = await att._guardian()
    assert item["params"] == {"count": 2, "username": "ola", "target": "roblox.com"}
    assert item["href"] == "/admin/users#guardian"


@pytest.mark.asyncio
async def test_ips_counts_devices_not_rules(monkeypatch):
    from api.network.firewall import FirewallAction, firewall_manager

    def rule(mac, by="ips_enforcer", action=FirewallAction.DROP):
        return SimpleNamespace(source_mac=mac, created_by=by, action=action)

    async def _rules():
        return [
            rule("aa:aa:aa:aa:aa:01"),
            rule("aa:aa:aa:aa:aa:01"),
            rule("aa:aa:aa:aa:aa:02"),
            rule("aa:aa:aa:aa:aa:03", by="admin"),
        ]

    monkeypatch.setattr(firewall_manager, "get_active_rules", _rules)
    (item,) = await att._ips()
    assert item["params"] == {"count": 2}


def test_certificate_thresholds(monkeypatch):
    from api.admin.routes import maintenance

    now = time.time()
    monkeypatch.setattr(
        maintenance,
        "listener_certificate_status",
        lambda: {
            "available": True,
            "expires": {
                "server": now + 3 * 86400,
                "household": now + 20 * 86400,
                "other": now + 90 * 86400,
            },
        },
    )
    items = att._certificates()
    assert [(i["params"]["name"], i["severity"]) for i in items] == [
        ("server", "critical"),
        ("household", "warning"),
    ]


@pytest.mark.asyncio
async def test_panel_ranks_by_severity_and_reports_sources(monkeypatch):
    async def _boom():
        raise RuntimeError("redis down")

    async def _none():
        return None

    async def _warn():
        return [att._item("backup_failed", "warning", "/x")]

    async def _info():
        return [att._item("update_available", "info", "/y", version="1")]

    async def _crit():
        return [att._item("dns_failopen", "critical", "/z")]

    monkeypatch.setattr(
        att,
        "_SOURCES",
        {
            "updates": _info,
            "backups": _warn,
            "dns_filter": _crit,
            "guardian": _boom,
            "hardware": _none,
        },
    )
    panel = await att.build_attention_panel()
    assert _ids(panel["items"]) == ["dns_failopen", "backup_failed", "update_available"]
    assert 0 < panel["checked_at"] <= time.time()
    assert panel["sources"] == {
        "updates": "ok",
        "backups": "ok",
        "dns_filter": "ok",
        "guardian": "error",
        "hardware": "absent",
    }


def test_same_severity_follows_household_impact():
    items = [
        att._item("backup_stale", "warning", "/"),
        att._item("guardian_requests", "warning", "/"),
        att._item("reboot_pending", "warning", "/"),
    ]
    items.sort(key=att._sort_key)
    assert _ids(items) == ["guardian_requests", "reboot_pending", "backup_stale"]


def test_panel_rides_the_encrypted_half_of_the_aggregated_payload():
    from api.admin import pwa

    assert "attention" in pwa._DASHBOARD_PII_FIELDS


def test_panel_is_gathered_and_unpacked_at_the_same_position():
    tree = ast.parse(
        (_ROOT / "router/api" / "admin" / "pwa.py").read_text(encoding="utf-8")
    )
    readers = next(
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == "_dashboard_panel_reads"
    )
    read_map = next(
        node.value
        for node in ast.walk(readers)
        if isinstance(node, ast.Return) and isinstance(node.value, ast.Dict)
    )
    assert all(isinstance(key, ast.Constant) for key in read_map.keys)
    gathered = [key.value for key in read_map.keys]
    compose = next(
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef)
        and node.name == "_compose_dashboard_payload"
    )
    unpack = next(
        node.targets[0]
        for node in ast.walk(compose)
        if isinstance(node, ast.Assign)
        and isinstance(node.value, ast.Name)
        and node.value.id == "results"
        and isinstance(node.targets[0], ast.Tuple)
    )
    names = [node.id for node in unpack.elts]
    names = ["_panel_health" if name == "panel_health" else name for name in names]
    assert gathered == names
    assert "attention" in names
