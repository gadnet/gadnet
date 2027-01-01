from __future__ import annotations

import fnmatch
from contextlib import nullcontext
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.core.exceptions import NetworkError
from api.network.infrastructure.dhcp_decline_watcher import DHCPDeclineWatcher
from api.network.zones.services.device_service import DeviceService
from api.network.zones.services.dhcp_service import DHCPService

MAC = "aa:bb:cc:dd:ee:ff"
MAC_CLEAN = "aabbccddeeff"
LEASE_IP = "192.168.1.20"

DEVICE_SERVICE_MOD = "api.network.zones.services.device_service"
DHCP_SERVICE_MOD = "api.network.zones.services.dhcp_service"


class _FakeDb:

    def __init__(self, store: dict | None = None) -> None:
        self.store: dict = store if store is not None else {}
        self.journal: list[tuple[str, str]] = []
        self.sets: dict[str, set] = {}
        self.fail_srem_on: set[str] = set()
        self.fail_set_on: set[str] = set()

    async def set(self, key, value, **kwargs):
        if key in self.fail_set_on:
            raise RuntimeError(f"injected SET failure for {key}")
        self.store[key] = value
        self.journal.append(("set", key))
        return True

    async def get(self, key, **kwargs):
        return self.store.get(key)

    async def delete(self, key, **kwargs):
        self.journal.append(("delete", key))
        return 1 if self.store.pop(key, None) is not None else 0

    async def set_durable(self, key, value):
        return await self.set(key, value) is True and await self.get(key) == value

    async def confirm_durable_value(self, key, value):
        return await self.get(key) == value

    async def scan(self, cursor=0, match="*", count=100, **kwargs):
        return (0, [k for k in list(self.store) if fnmatch.fnmatch(k, match)])

    async def keys(self, pattern="*", **kwargs):
        return [k for k in list(self.store) if fnmatch.fnmatch(k, pattern)]

    async def sadd(self, key, *members, **kwargs):
        self.journal.append(("sadd", key))
        s = self.sets.setdefault(key, set())
        before = len(s)
        s.update(members)
        return len(s) - before

    async def srem(self, key, *members, **kwargs):
        if key in self.fail_srem_on:
            raise RuntimeError(f"injected SREM failure for {key}")
        self.journal.append(("srem", key))
        s = self.sets.setdefault(key, set())
        before = len(s)
        s.difference_update(members)
        return before - len(s)

    async def smembers(self, key, **kwargs):
        return set(self.sets.get(key, set()))

    async def mget(self, keys, **kwargs):
        return [self.store.get(k) for k in keys]

    async def incr(self, key, amount=1, **kwargs):
        self.store[key] = int(self.store.get(key, 0)) + amount
        return self.store[key]


def _zone(zone_id: str) -> MagicMock:
    return MagicMock(
        zone_id=zone_id,
        zone_name=zone_id.title(),
        device_count=0,
        model_dump=lambda: {"zone_id": zone_id, "zone_name": zone_id.title()},
    )


def _mac_assignment(zone_id: str, mac: str = MAC, name: str = "laptop") -> dict:
    return {
        "assignment_id": f"{mac.replace(':', '')}_{zone_id}",
        "device_mac": mac,
        "device_name": name,
        "zone_id": zone_id,
        "assigned_by": "admin",
        "assigned_at": "2026-09-12T10:00:00+00:00",
        "expires_at": None,
        "is_active": True,
        "assignment_type": "mac",
    }


def _device_service(zone_ids=("trusted", "isolation", "guest")) -> DeviceService:
    return DeviceService({z: _zone(z) for z in zone_ids})


def _patch_device_service_env(fake_db: _FakeDb):
    fake_audit = MagicMock(log_security_event=AsyncMock())
    return (
        patch(f"{DEVICE_SERVICE_MOD}.db", fake_db),
        patch(f"{DEVICE_SERVICE_MOD}.audit_logger", fake_audit),
        patch.object(DeviceService, "apply_zone_network_effects", new=AsyncMock()),
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "device_id",
    [MAC, "AA-BB-CC-DD-EE-FF", "aabbccddeeff", f"{MAC_CLEAN}_trusted"],
)
async def test_nm04_move_by_bare_mac_resolves_and_completes(device_id):
    old_key = f"zone_assignment:{MAC_CLEAN}_trusted"
    new_key = f"zone_assignment:{MAC_CLEAN}_isolation"
    fake_db = _FakeDb({old_key: _mac_assignment("trusted")})
    svc = _device_service()
    p_db, p_audit, p_effects = _patch_device_service_env(fake_db)

    with p_db, p_audit, p_effects:
        result = await svc.move_device_to_zone(
            device_id=device_id,
            target_zone_id="isolation",
            admin_username="ips_enforcer",
        )

    assert result["source_zone"] == "trusted"
    assert result["target_zone"] == "isolation"
    assert new_key in fake_db.store, fake_db.store
    assert fake_db.store[new_key]["zone_id"] == "isolation"
    assert old_key not in fake_db.store
    assert ("set", new_key) in fake_db.journal
    assert ("delete", old_key) in fake_db.journal
    assert fake_db.journal.index(("set", new_key)) < fake_db.journal.index(
        ("delete", old_key)
    )


@pytest.mark.asyncio
async def test_nm04_update_flat_mode_dhcp_hosts_is_called_with_its_real_signature():
    old_key = f"zone_assignment:{MAC_CLEAN}_trusted"
    fake_db = _FakeDb({old_key: _mac_assignment("trusted")})
    svc = _device_service()
    p_db, p_audit, p_effects = _patch_device_service_env(fake_db)
    regen = AsyncMock()

    with p_db, p_audit, p_effects, patch.object(
        DeviceService, "_update_flat_mode_dhcp_hosts", new=regen
    ):
        await svc.move_device_to_zone(
            device_id=MAC, target_zone_id="isolation", admin_username="admin"
        )

    zones_regenerated = [call.args[0] for call in regen.await_args_list]
    assert "trusted" in zones_regenerated and "isolation" in zones_regenerated
    for call in regen.await_args_list:
        assert call.kwargs == {}, call.kwargs


@pytest.mark.asyncio
async def test_nm04_failure_after_create_leaves_device_with_an_assignment():
    old_key = f"zone_assignment:{MAC_CLEAN}_trusted"
    new_key = f"zone_assignment:{MAC_CLEAN}_isolation"
    fake_db = _FakeDb({old_key: _mac_assignment("trusted")})
    fake_db.fail_srem_on.add("index:zone_assignment")
    svc = _device_service()
    p_db, p_audit, p_effects = _patch_device_service_env(fake_db)

    with p_db, p_audit, p_effects:
        result = await svc.move_device_to_zone(
            device_id=MAC, target_zone_id="isolation", admin_username="admin"
        )

    assert result["target_zone"] == "isolation"
    live = [k for k in fake_db.store if k.startswith(f"zone_assignment:{MAC_CLEAN}_")]
    assert new_key in live, fake_db.store


@pytest.mark.asyncio
async def test_nm04_failure_during_create_keeps_the_source_assignment():
    old_key = f"zone_assignment:{MAC_CLEAN}_trusted"
    new_key = f"zone_assignment:{MAC_CLEAN}_isolation"
    fake_db = _FakeDb({old_key: _mac_assignment("trusted")})
    fake_db.fail_set_on.add(new_key)
    svc = _device_service()
    p_db, p_audit, p_effects = _patch_device_service_env(fake_db)

    with p_db, p_audit, p_effects, pytest.raises(NetworkError):
        await svc.move_device_to_zone(
            device_id=MAC, target_zone_id="isolation", admin_username="admin"
        )

    assert old_key in fake_db.store, "source record must survive a failed create"
    assert fake_db.store[old_key]["zone_id"] == "trusted"


@pytest.mark.asyncio
async def test_nm04_cert_move_does_not_delete_the_key_it_just_rewrote():
    serial = "ABCDEF0123456789"
    key = f"zone_assignment:cert:{serial}"
    fake_db = _FakeDb(
        {
            key: {
                "assignment_id": f"cert_{serial}_trusted",
                "device_mac": None,
                "certificate_serial": serial,
                "device_name": "phone",
                "zone_id": "trusted",
                "assigned_by": "admin",
                "assigned_at": "2026-09-12T10:00:00+00:00",
                "expires_at": None,
                "is_active": True,
                "assignment_type": "certificate",
            },
            "zone_certificates:trusted": [serial],
        }
    )
    svc = _device_service()
    p_db, p_audit, p_effects = _patch_device_service_env(fake_db)

    with p_db, p_audit, p_effects, patch.object(
        DeviceService, "_update_flat_mode_dhcp_hosts", new=AsyncMock()
    ):
        result = await svc.move_device_to_zone(
            device_id=serial, target_zone_id="guest", admin_username="admin"
        )

    assert result["target_zone"] == "guest"
    assert key in fake_db.store
    assert fake_db.store[key]["zone_id"] == "guest"
    assert ("delete", key) not in fake_db.journal
    assert serial not in fake_db.store["zone_certificates:trusted"]
    assert serial in fake_db.store["zone_certificates:guest"]


def _fake_dhcp_service(released: bool = True, nudge=None) -> MagicMock:
    inst = MagicMock()
    inst.reload_dnsmasq_debounced = AsyncMock(return_value=True)
    inst.release_and_remove_lease = AsyncMock(return_value=released)
    inst.nudge_client_redhcp = nudge or AsyncMock(return_value="arp")
    return inst


def _patch_effects_env(fake_db: _FakeDb, dhcp_inst: MagicMock):
    fake_audit = MagicMock(log_security_event=AsyncMock())
    return (
        patch(f"{DEVICE_SERVICE_MOD}.db", fake_db),
        patch(f"{DEVICE_SERVICE_MOD}.audit_logger", fake_audit),
        patch(f"{DHCP_SERVICE_MOD}.DHCPService", return_value=dhcp_inst),
        patch.object(DeviceService, "_update_flat_mode_dhcp_hosts", new=AsyncMock()),
        patch.object(DeviceService, "_apply_isolation_side_effects", new=AsyncMock()),
    )


@pytest.mark.asyncio
async def test_nm07_release_is_followed_by_redhcp_nudge_on_non_isolation_downgrade():
    fake_db = _FakeDb({f"dhcp_lease:{MAC}": {"ip_address": LEASE_IP}})
    dhcp_inst = _fake_dhcp_service()
    svc = _device_service()

    order: list[str] = []
    dhcp_inst.release_and_remove_lease.side_effect = lambda *a, **k: (
        order.append("release") or True
    )
    dhcp_inst.nudge_client_redhcp.side_effect = lambda *a, **k: (
        order.append("nudge") or "arp"
    )
    patches = _patch_effects_env(fake_db, dhcp_inst)

    with patches[0], patches[1], patches[2], patches[3], patches[4]:
        await svc.apply_zone_network_effects(
            device_mac=MAC,
            device_name="wired-desktop",
            zone_id="guest",
            assigned_by="admin",
            old_zone_ids=["trusted"],
        )

    dhcp_inst.release_and_remove_lease.assert_awaited_once_with(
        MAC, lease_ip_hint=LEASE_IP
    )
    dhcp_inst.nudge_client_redhcp.assert_awaited_once_with(MAC, LEASE_IP)
    assert order == ["release", "nudge"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "zone_id,old_zone_ids,released",
    [
        ("isolation", ["trusted"], True),
        ("guest", [], True),
        ("guest", ["trusted"], False),
    ],
)
async def test_nm07_nudge_is_gated(zone_id, old_zone_ids, released):
    fake_db = _FakeDb({f"dhcp_lease:{MAC}": {"ip_address": LEASE_IP}})
    dhcp_inst = _fake_dhcp_service(released=released)
    svc = _device_service()
    patches = _patch_effects_env(fake_db, dhcp_inst)

    expected = (
        nullcontext()
        if released
        else pytest.raises(NetworkError, match="release unconfirmed")
    )
    with patches[0], patches[1], patches[2], patches[3], patches[4], expected:
        await svc.apply_zone_network_effects(
            device_mac=MAC,
            device_name="dev",
            zone_id=zone_id,
            assigned_by="admin",
            old_zone_ids=old_zone_ids,
        )

    dhcp_inst.nudge_client_redhcp.assert_not_awaited()


@pytest.mark.asyncio
async def test_nm07_nudge_failure_is_logged_not_raised():
    fake_db = _FakeDb({f"dhcp_lease:{MAC}": {"ip_address": LEASE_IP}})
    dhcp_inst = _fake_dhcp_service(nudge=AsyncMock(side_effect=OSError("arping")))
    svc = _device_service()
    patches = _patch_effects_env(fake_db, dhcp_inst)

    with patches[0], patches[1], patches[2], patches[3], patches[4]:
        await svc.apply_zone_network_effects(
            device_mac=MAC,
            device_name="dev",
            zone_id="guest",
            assigned_by="admin",
            old_zone_ids=["trusted"],
        )

    dhcp_inst.nudge_client_redhcp.assert_awaited_once()
    isolation_calls = patches[4].new.await_args_list
    assert len(isolation_calls) == 2
    assert isolation_calls[0].kwargs["evict"] is False
    assert isolation_calls[1].kwargs["zone_changed"] is True


@pytest.mark.asyncio
async def test_nm07_no_lease_ip_known_means_no_nudge():
    fake_db = _FakeDb()
    dhcp_inst = _fake_dhcp_service()
    svc = _device_service()
    patches = _patch_effects_env(fake_db, dhcp_inst)

    with patches[0], patches[1], patches[2], patches[3], patches[4]:
        await svc.apply_zone_network_effects(
            device_mac=MAC,
            device_name="dev",
            zone_id="guest",
            assigned_by="admin",
            old_zone_ids=["trusted"],
        )

    dhcp_inst.release_and_remove_lease.assert_awaited_once_with(MAC, lease_ip_hint=None)
    dhcp_inst.nudge_client_redhcp.assert_not_awaited()


def test_nm28_comma_and_newline_in_hostname_are_neutralized():
    hostile = "evil,name\nset:zone_admin,11:22:33:44:55:66"
    line = DHCPService._dhcp_host_line("zone_trusted", MAC, LEASE_IP, hostile, "")
    assert (
        line
        == f"set:zone_trusted,{MAC},{LEASE_IP}  # evilnamesetzone_admin112233445566\n"
    )
    assert line.count("\n") == 1
    assert "set:zone_admin" not in line


def test_nm28_empty_sanitized_name_omits_the_field():
    line = DHCPService._dhcp_host_line(
        "zone_trusted", MAC, LEASE_IP, "!!! ,,,", ",600s"
    )
    assert line == f"set:zone_trusted,{MAC},{LEASE_IP},600s\n"
    assert ",," not in line


def test_nm28_hostname_truncated_to_63():
    assert DHCPService.sanitize_dhcp_hostname("a" * 80) == "a" * 63
    assert DHCPService.sanitize_dhcp_hostname(None) == ""
    assert DHCPService.sanitize_dhcp_hostname("Ok-Name_1.lan") == "Ok-Name_1.lan"


def test_nm28_comment_form_cannot_start_a_new_directive():
    line = DHCPService._dhcp_host_line(
        "zone_trusted", MAC, "", "x\nset:zone_admin,11:22:33:44:55:66", ""
    )
    assert line.count("\n") == 1
    assert line.startswith(f"set:zone_trusted,{MAC}")
    assert "\nset:" not in line


@pytest.mark.asyncio
async def test_nm28_generate_flat_mode_hosts_emits_only_sanitized_lines(
    tmp_path, monkeypatch
):
    hostile = "evil,name\nset:zone_admin,11:22:33:44:55:66"
    assignment_key = f"zone_assignment:{MAC_CLEAN}_trusted"
    fake_db = _FakeDb(
        {
            "network_zone:trusted": {
                "flat_mode_ip_start": "192.168.1.11",
                "flat_mode_ip_end": "192.168.1.50",
            },
            assignment_key: {
                **_mac_assignment("trusted", name=hostile),
                "static_ip": LEASE_IP,
            },
        }
    )
    fake_db.sets["index:zone_assignment"] = {assignment_key}
    monkeypatch.setattr(DHCPService, "DHCP_HOSTS_DIR", str(tmp_path))

    with (
        patch("api.core.database.db", fake_db),
        patch(
            f"{DHCP_SERVICE_MOD}._execute_validated_command",
            new=AsyncMock(return_value=(0, "", "")),
        ),
    ):
        changed = await DHCPService().generate_flat_mode_hosts("trusted")

    assert changed is True
    content = (tmp_path / "trusted.conf").read_text(encoding="utf-8")
    directives = [
        ln for ln in content.splitlines() if ln.strip() and not ln.startswith("#")
    ]
    assert directives == [
        f"set:zone_trusted,{MAC},{LEASE_IP}  # evilnamesetzone_admin112233445566"
    ]


def _system_value(overrides: dict):
    def _get(key, default=None, value_type=str):
        return overrides.get(key, default)

    return _get


def test_nm29_lease_file_follows_dhcp_lease_files_first_entry():
    with patch(
        f"{DHCP_SERVICE_MOD}._get_system_value",
        side_effect=_system_value(
            {
                "DHCP_LEASE_FILES": " /data/leases/main.leases , /data/leases/setup.leases"
            }
        ),
    ):
        assert DHCPService().DHCP_LEASE_FILE == "/data/leases/main.leases"

    with patch(f"{DHCP_SERVICE_MOD}._get_system_value", side_effect=_system_value({})):
        assert DHCPService().DHCP_LEASE_FILE == DHCPService.DHCP_LEASE_FILE_DEFAULT

    with patch(
        f"{DHCP_SERVICE_MOD}._get_system_value",
        side_effect=_system_value({"DHCP_LEASE_FILES": " , "}),
    ):
        assert DHCPService().DHCP_LEASE_FILE == DHCPService.DHCP_LEASE_FILE_DEFAULT


@pytest.mark.asyncio
async def test_nm29_dhcp_release_uses_bridge_from_system_conf():
    keep_line = "1757670000 11:22:33:44:55:66 192.168.1.77 other 01:11\n"
    lease_line = f"1757670000 {MAC} {LEASE_IP} laptop 01:{MAC}\n"
    captured: list[list[str]] = []
    writes: list[tuple] = []

    async def _exec(argv, ignore_errors=False):
        captured.append(list(argv))
        return (0, "", "")

    async def _write(path, data, **kwargs):
        writes.append((path, data))

    with (
        patch(
            f"{DHCP_SERVICE_MOD}._get_system_value",
            side_effect=_system_value({"BRIDGE_LAN": "br-custom"}),
        ),
        patch(
            f"{DHCP_SERVICE_MOD}.priv_read_async",
            new=AsyncMock(return_value=(keep_line + lease_line).encode()),
        ),
        patch(f"{DHCP_SERVICE_MOD}.priv_write_async", new=_write),
        patch(f"{DHCP_SERVICE_MOD}._execute_validated_command", new=_exec),
        patch("api.core.database.db", _FakeDb()),
    ):
        released = await DHCPService().release_and_remove_lease(MAC)

    assert released is True
    release_calls = [c for c in captured if c and c[0] == "dhcp_release"]
    assert release_calls == [["dhcp_release", "br-custom", LEASE_IP, MAC]], captured

    assert len(writes) == 1, writes
    written_path, written_data = writes[0]
    assert written_path == DHCPService.DHCP_LEASE_FILE_DEFAULT
    assert MAC not in written_data
    assert keep_line in written_data


def test_nm29_decline_watcher_log_path_from_system_conf():
    with patch(
        "api.network.infrastructure.dhcp_decline_watcher._get_system_value",
        side_effect=_system_value({"DHCP_LOG_PATH": "/data/log/dnsmasq.log"}),
    ):
        watcher = DHCPDeclineWatcher(reconciler=MagicMock())
        assert watcher._log_path == "/data/log/dnsmasq.log"
        explicit = DHCPDeclineWatcher(log_path="/tmp/x.log", reconciler=MagicMock())
        assert explicit._log_path == "/tmp/x.log"

    with patch(
        "api.network.infrastructure.dhcp_decline_watcher._get_system_value",
        side_effect=_system_value({}),
    ):
        assert (
            DHCPDeclineWatcher(reconciler=MagicMock())._log_path
            == DHCPDeclineWatcher.DEFAULT_LOG_PATH
        )
