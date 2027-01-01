from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Event
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, call, patch

import pytest
from _cov_zones_helpers import FakeDb, make_zone

from api.core.exceptions import NetworkError
from api.infrastructure.system.privileged import PrivilegedOperationError
from api.network.zones.services import dhcp_service as ds

SETUP_AP = "api.network.wireless.setup_ap"
MAC_A = "aa:bb:cc:dd:ee:01"
MAC_B = "aa:bb:cc:dd:ee:02"
MAC_C = "aa:bb:cc:dd:ee:03"


@pytest.fixture
def fake_db(monkeypatch):
    fake = FakeDb()
    monkeypatch.setattr("api.core.database.db", fake)
    return fake


@pytest.fixture
def svc(tmp_path, monkeypatch):
    service = ds.DHCPService()
    service.DHCP_HOSTS_DIR = str(tmp_path / "hosts")
    service.DHCP_CONFIG_DIR = str(tmp_path / "zones")
    service.DHCP_LEASE_FILE = str(tmp_path / "leases")
    (tmp_path / "hosts").mkdir()
    run = AsyncMock(return_value=(0, "", ""))
    monkeypatch.setattr(ds, "_execute_validated_command", run)
    monkeypatch.setattr(ds, "schedule_lbu_commit_debounced", MagicMock())
    service.run = run
    return service


def _flat_zone(zone_id="trusted", start="192.168.1.11", end="192.168.1.50", **kw):
    return make_zone(
        zone_id,
        subnet="192.168.1.0/24",
        bridge_name="br-lan",
        flat_mode_ip_start=start,
        flat_mode_ip_end=end,
        **kw,
    )


class TestDisassociate:
    @pytest.fixture(autouse=True)
    def _marker(self, monkeypatch):
        monkeypatch.setattr(
            "api.network.wireless.router_disassoc.mark_router_disassociation",
            AsyncMock(),
        )

    async def test_invalid_mac(self):
        assert await ds.disassociate_station("not-a-mac") is False

    @pytest.mark.parametrize(
        ("rc", "stdout", "expected"),
        [(0, "OK\n", True), (0, "FAIL", False), (1, "", False)],
    )
    async def test_reply_decides(self, rc, stdout, expected):
        result = SimpleNamespace(return_code=rc, stdout=stdout, stderr="no socket")
        with patch(
            "api.infrastructure.system.command_executor.CommandExecutor.execute_validated_command",
            AsyncMock(return_value=result),
        ) as run:
            assert await ds.disassociate_station(MAC_A) is expected
        assert run.await_args.kwargs["cmd"][:3] == ["hostapd_cli", "-i", "wlan0"]

    async def test_executor_error(self):
        with patch(
            "api.infrastructure.system.command_executor.CommandExecutor.execute_validated_command",
            AsyncMock(side_effect=OSError("missing")),
        ):
            assert await ds.disassociate_station(MAC_A) is False


def test_resolve_lease_file(monkeypatch):
    monkeypatch.setattr(ds, "_get_system_value", lambda k, d=None: " , /a/l1, /b")
    assert ds.DHCPService._resolve_lease_file() == "/a/l1"
    monkeypatch.setattr(ds, "_get_system_value", lambda k, d=None: " , ")
    assert (
        ds.DHCPService._resolve_lease_file() == ds.DHCPService.DHCP_LEASE_FILE_DEFAULT
    )


def test_sanitize_and_lease_parsing(svc):
    assert ds.DHCPService.sanitize_dhcp_hostname(None) == ""
    assert ds.DHCPService.sanitize_dhcp_hostname("a,b\nc d") == "abcd"
    assert len(ds.DHCPService.sanitize_dhcp_hostname("x" * 100)) == 63
    parse = ds.DHCPService._lease_time_to_seconds
    assert parse("12h") == 43200
    assert parse("90") == 90
    assert parse("1w") == 604800
    assert parse("infinite") is None
    assert parse("") is None
    assert parse("5x") is None
    assert parse("hh") is None
    assert svc._renewal_rebind_options("infinite") == ""
    opts = svc._renewal_rebind_options("8h", "zone_iot")
    assert "dhcp-option=tag:zone_iot,58,14400" in opts
    assert "dhcp-option=tag:zone_iot,59,25200" in opts


def test_zone_ipv6_subnet(svc):
    net = SimpleNamespace(IPV6_ENABLED=False, get_zone_ipv6_subnet=lambda z: "fd::/64")
    with patch("api.core.config.get_config", return_value=SimpleNamespace(network=net)):
        assert svc._get_zone_ipv6_subnet("iot") == ""
        net.IPV6_ENABLED = True
        assert svc._get_zone_ipv6_subnet("iot") == "fd::/64"
    with patch("api.core.config.get_config", side_effect=RuntimeError):
        assert svc._get_zone_ipv6_subnet("iot") == ""


@patch.object(ds.DHCPService, "_captive_api_trusted", return_value=True)
def test_vlan_config_isolation_with_ipv6(_trusted, svc):
    zone = make_zone("isolation", dhcp_lease_time="1h", dhcp_max_leases=7)
    with patch.object(svc, "_get_zone_ipv6_subnet", return_value="fd00:99::/64"):
        cfg = svc.generate_dhcp_config(zone)
    assert "interface=br-isolation" in cfg
    assert "dhcp-range=set:zone_isolation,10.20.0.100,10.20.0.106," in cfg
    assert "dhcp-lease-max" not in cfg
    assert "dhcp-option-force=tag:zone_isolation,tag:br-isolation,114," in cfg
    assert (
        "dhcp-range=set:zone_isolation,::,constructor:br-isolation,"
        "ra-stateless,64,1h" in cfg
    )
    assert "dhcp-option=tag:br-isolation,option6:dns-server,[fd00:99::1]" in cfg
    assert "dhcp-option=tag:br-isolation,option6:103," in cfg


def test_vlan_config_regular_zone(svc):
    zone = make_zone("iot", dhcp_range_start="bogus")
    with patch.object(svc, "_get_zone_ipv6_subnet", return_value="garbage"):
        cfg = svc.generate_dhcp_config(zone)
    assert "dhcp-lease-max" not in cfg
    assert "ra-only" in cfg
    assert "114" not in cfg
    zone2 = make_zone("guest")
    with patch.object(svc, "_get_zone_ipv6_subnet", return_value=""):
        cfg2 = svc.generate_dhcp_config(zone2)
    assert "dhcp-lease-max" not in cfg2 and "enable-ra" not in cfg2


@patch.object(ds.DHCPService, "_captive_api_trusted", return_value=True)
def test_flat_config_variants(_trusted, svc):
    trusted = _flat_zone("trusted")
    cfg = svc.generate_dhcp_config(trusted, flat_mode=True)
    assert "dhcp-range=tag:zone_trusted,192.168.1.11,192.168.1.50" in cfg
    assert "SLAAC disabled" in cfg

    iso = _flat_zone("isolation", "192.168.1.151", "192.168.1.250")
    pre = svc.generate_dhcp_config(iso, flat_mode=True, admin_configured=False)
    assert "Pre-admin" in pre and "tag-if=" not in pre
    post = svc.generate_dhcp_config(iso, flat_mode=True, admin_configured=True)
    assert "tag-if=set:zone_isolation" in post
    assert "dhcp-option-force=tag:zone_isolation,114," in post

    empty = make_zone("guest", dhcp_range_start=None, dhcp_range_end=None)
    assert "no flat mode IP range" in svc.generate_dhcp_config(empty, flat_mode=True)


def test_dhcp_host_line():
    line = ds.DHCPService._dhcp_host_line(
        "zone_a", MAC_A, "192.168.1.5", "My,PC", ",60s"
    )
    assert line == f"set:zone_a,{MAC_A},192.168.1.5,60s  # MyPC\n"
    assert ds.DHCPService._dhcp_host_line("zone_a", MAC_A, "", None, "") == (
        f"set:zone_a,{MAC_A}\n"
    )


async def test_generate_flat_mode_hosts_all_sources(
    svc, fake_db, tmp_path, monkeypatch
):
    monkeypatch.setattr(f"{SETUP_AP}.is_pre_admin_dnsmasq_active", lambda: False)
    fake_db.store["network_zone:admin"] = {
        "flat_mode_ip_start": "192.168.1.2",
        "flat_mode_ip_end": "192.168.1.10",
    }
    old = "2026-01-01T00:00:00"
    new = "2026-02-01T00:00:00"
    fake_db.store[f"mac_cert_binding:{MAC_C}"] = {
        "certificate_serial": "CERT1",
        "created_at": old,
        "zone": "admin",
        "username": "root",
    }
    fake_db.store[f"mac_cert_binding:{MAC_B}"] = {
        "certificate_serial": "CERT1",
        "created_at": new,
        "zone": "admin",
        "username": "root",
    }
    fake_db.store["mac_cert_binding:cid:01:aa"] = {"certificate_serial": "CERT1"}
    fake_db.store["mac_cert_binding:aa:bb:cc:dd:ee:09"] = {}
    fake_db.store["admin_static_ip:CERT1"] = {
        "ip_address": "192.168.1.7",
        "lease_time": 120,
        "mac_address": MAC_C,
    }
    fake_db.store[f"zone_assignment:{MAC_C}_admin"] = {
        "zone_id": "admin",
        "device_mac": MAC_C,
        "device_name": "old,phone",
    }
    fake_db.store[f"zone_assignment:{MAC_A}_admin"] = {
        "zone_id": "admin",
        "device_mac": MAC_A,
        "device_name": "laptop",
        "static_ip": "192.168.1.99",
    }
    fake_db.store["zone_assignment:inactive_admin"] = {
        "zone_id": "admin",
        "device_mac": "aa:bb:cc:dd:ee:0a",
        "is_active": False,
    }
    fake_db.store["zone_assignment:other"] = {"zone_id": "iot", "device_mac": "x"}
    fake_db.sets["index:zone_assignment"] = {
        f"zone_assignment:{MAC_C}_admin",
        f"zone_assignment:{MAC_A}_admin",
        "zone_assignment:inactive_admin",
        "zone_assignment:other",
        "zone_assignment:gone",
        "zone_assignment:cert:CERT2",
        "zone_assignment:cert:CERT3",
    }
    fake_db.store["zone_assignment:cert:CERT2"] = {
        "is_active": True,
        "zone_id": "admin",
        "certificate_serial": "CERT2",
        "device_name": "tablet",
    }
    fake_db.store["zone_assignment:cert:CERT3"] = {"zone_id": "iot"}
    future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
    past = (datetime.now(UTC) - timedelta(hours=1)).isoformat()
    fake_db.store["device_session:1"] = {
        "zone": "admin",
        "mac_address": "aa:bb:cc:dd:ee:05",
        "username": "guestuser",
        "expires_at": future,
    }
    fake_db.store["device_session:2"] = {
        "zone": "admin",
        "mac_address": "aa:bb:cc:dd:ee:06",
        "expires_at": past,
    }
    fake_db.store["device_session:3"] = {
        "zone": "admin",
        "mac_address": "aa:bb:cc:dd:ee:07",
        "expires_at": "not-a-date",
    }
    fake_db.store["device_session:4"] = {"zone": "iot"}

    svc._find_mac_for_cert = AsyncMock(return_value="aa:bb:cc:dd:ee:08")
    svc._lease_ip_for_mac = AsyncMock(return_value="192.168.1.7")
    svc.release_and_remove_lease = AsyncMock(return_value=True)

    assert await svc.generate_flat_mode_hosts("admin") is True

    content = (tmp_path / "hosts" / "admin.conf").read_text()
    assert f"set:zone_admin,{MAC_C}  # oldphone" in content
    assert f"set:zone_admin,{MAC_A}  # laptop" in content
    assert f"set:zone_admin,{MAC_B},192.168.1.7,120s  # root-device" in content
    assert "set:zone_admin,aa:bb:cc:dd:ee:08" in content
    assert "aa:bb:cc:dd:ee:05  # guestuser-session" in content
    assert "aa:bb:cc:dd:ee:07" in content
    assert "aa:bb:cc:dd:ee:06" not in content
    assert "zone_assignment:gone" not in fake_db.sets["index:zone_assignment"]
    svc.release_and_remove_lease.assert_awaited_once_with(
        MAC_C, lease_ip_hint="192.168.1.7"
    )
    assert fake_db.store["admin_static_ip:CERT1"]["mac_address"] == MAC_B

    assert await svc.generate_flat_mode_hosts("admin") is False


async def test_generate_flat_mode_hosts_scan_fallback_and_duplicates(svc, fake_db):
    fake_db.store[f"zone_assignment:{MAC_A}_iot"] = {
        "zone_id": "iot",
        "device_mac": MAC_A,
        "static_ip": "192.168.1.120",
    }
    fake_db.store[f"zone_assignment:{MAC_B}_iot"] = {
        "zone_id": "iot",
        "device_mac": MAC_B,
        "static_ip": "192.168.1.120",
    }
    assert await svc.generate_flat_mode_hosts("iot") is True
    assert len(fake_db.sets["index:zone_assignment"]) == 2
    with open(f"{svc.DHCP_HOSTS_DIR}/iot.conf") as fh:
        lines = [ln for ln in fh.read().splitlines() if ln.startswith("set:")]
    pinned = [ln for ln in lines if "192.168.1.120" in ln]
    assert len(lines) == 2 and len(pinned) == 1


async def test_generate_flat_mode_hosts_error(svc, fake_db):
    fake_db.keys = AsyncMock(side_effect=RuntimeError("redis"))
    assert await svc.generate_flat_mode_hosts("iot") is False


async def test_flat_hosts_batch_mac_assignments_and_sessions(svc, fake_db, tmp_path):
    for index in range(101):
        zone = "admin" if index == 100 else "guest"
        fake_db.store[f"zone_assignment:{index}"] = {
            "zone_id": zone,
            "device_mac": f"02:00:00:00:00:{index:02x}",
        }
        fake_db.store[f"device_session:{index}"] = {
            "zone": zone,
            "mac_address": f"02:00:00:00:01:{index:02x}",
        }
    with (
        patch.object(fake_db, "get", wraps=fake_db.get) as get,
        patch.object(fake_db, "mget", wraps=fake_db.mget) as mget,
    ):
        assert await svc.generate_flat_mode_hosts("admin", raise_on_error=True)

    assert [len(call.args[0]) for call in mget.await_args_list] == [100, 1, 100, 1]
    assert not any(
        call.args[0].startswith(("zone_assignment:", "device_session:"))
        for call in get.await_args_list
    )
    content = (tmp_path / "hosts" / "admin.conf").read_text()
    assert "set:zone_admin,02:00:00:00:00:64" in content
    assert "set:zone_admin,02:00:00:00:01:64" in content
    assert content.count("set:zone_admin,") == 2


@pytest.mark.parametrize("failure", ["short", "unreadable"])
async def test_flat_hosts_keep_existing_file_after_incomplete_read(
    svc, fake_db, tmp_path, failure
):
    key = "zone_assignment:valid"
    fake_db.store[key] = {"zone_id": "admin", "device_mac": MAC_A}
    assert await svc.generate_flat_mode_hosts("admin", raise_on_error=True)
    hosts_file = tmp_path / "hosts" / "admin.conf"
    previous = hosts_file.read_text()
    fake_db.mget = AsyncMock(return_value=[] if failure == "short" else [None])
    if failure == "unreadable":
        fake_db.get = AsyncMock(return_value=None)

    with pytest.raises(NetworkError, match="DHCP host configuration failed"):
        await svc.generate_flat_mode_hosts("admin", raise_on_error=True)
    assert hosts_file.read_text() == previous
    assert key in fake_db.sets["index:zone_assignment"]


async def test_strict_hosts_generation_distinguishes_unchanged_from_failure(
    svc, fake_db
):
    from api.core.exceptions import NetworkError

    await svc.generate_flat_mode_hosts("iot", raise_on_error=True)
    assert await svc.generate_flat_mode_hosts("iot", raise_on_error=True) is False
    fake_db.keys = AsyncMock(side_effect=RuntimeError("redis"))
    with pytest.raises(NetworkError, match="DHCP host configuration failed"):
        await svc.generate_flat_mode_hosts("iot", raise_on_error=True)


@pytest.mark.parametrize("newer_changes_file", [True, False])
async def test_older_hosts_render_cannot_overwrite_newer_publication(
    svc, fake_db, tmp_path, monkeypatch, newer_changes_file
):
    monkeypatch.setattr("api.auth.security_lock._lock_directory", lambda: tmp_path)
    key = "zone_assignment:device"
    hosts = tmp_path / "hosts" / "admin.conf"
    if newer_changes_file:
        hosts.write_text("# previous configuration\n")
    else:
        fake_db.store[key] = {"zone_id": "admin", "device_mac": MAC_B}
        assert await svc.generate_flat_mode_hosts("admin", raise_on_error=True)
    old_inode = hosts.stat().st_ino
    fake_db.store[key] = {"zone_id": "admin", "device_mac": MAC_A}
    older_rendered = asyncio.Event()
    resume_older = asyncio.Event()
    write_hosts = AsyncMock(wraps=svc._write_flat_host_file)

    async def delay_older_render(_db, state):
        if any(MAC_A in line for line in state.lines):
            older_rendered.set()
            await resume_older.wait()

    monkeypatch.setattr(svc, "_append_session_hosts", delay_older_render)
    monkeypatch.setattr(svc, "_write_flat_host_file", write_hosts)
    older = asyncio.create_task(
        svc.generate_flat_mode_hosts("admin", raise_on_error=True)
    )
    try:
        async with asyncio.timeout(5):
            await older_rendered.wait()
            fake_db.store[key] = {"zone_id": "admin", "device_mac": MAC_B}
            assert (
                await svc.generate_flat_mode_hosts("admin", raise_on_error=True)
                is newer_changes_file
            )
    finally:
        resume_older.set()
        (outcome,) = await asyncio.wait_for(
            asyncio.gather(older, return_exceptions=True), timeout=5
        )

    assert outcome is False
    assert MAC_B in hosts.read_text()
    assert MAC_A not in hosts.read_text()
    if not newer_changes_file:
        assert hosts.stat().st_ino == old_inode
    assert write_hosts.await_count == 2
    assert all(MAC_B in call.args[2] for call in write_hosts.await_args_list)


async def test_hosts_generation_stops_after_a_second_conflict(
    svc, fake_db, tmp_path, monkeypatch
):
    monkeypatch.setattr("api.auth.security_lock._lock_directory", lambda: tmp_path)
    fake_db.store["zone_assignment:device"] = {"zone_id": "admin", "device_mac": MAC_A}
    hosts = tmp_path / "hosts" / "admin.conf"
    previous = "# previous configuration\n"
    hosts.write_text(previous)
    release_leases = AsyncMock()
    revisions = MagicMock(side_effect=[(0, n, 0, 0, 0) for n in range(4)])
    monkeypatch.setattr(svc, "_flat_host_file_revision", revisions)
    monkeypatch.setattr(svc, "_release_superseded_leases", release_leases)

    with pytest.raises(NetworkError, match="changed during both generation attempts"):
        await svc.generate_flat_mode_hosts("admin", raise_on_error=True)

    assert hosts.read_text() == previous
    assert revisions.call_count == 4
    release_leases.assert_not_awaited()


async def test_cancelled_hosts_writer_finishes_before_next_publication(
    svc, fake_db, tmp_path, monkeypatch
):
    monkeypatch.setattr("api.auth.security_lock._lock_directory", lambda: tmp_path)
    key = "zone_assignment:device"
    fake_db.store[key] = {"zone_id": "admin", "device_mac": MAC_A}
    hosts = tmp_path / "hosts" / "admin.conf"
    writing = asyncio.Event()
    release = Event()
    loop = asyncio.get_running_loop()
    replace = ds.os.replace

    def delayed_replace(source, target):
        if Path(target) == hosts and MAC_A in Path(source).read_text():
            loop.call_soon_threadsafe(writing.set)
            if not release.wait(5):
                raise TimeoutError("test did not release the first write")
        replace(source, target)

    monkeypatch.setattr(ds.os, "replace", delayed_replace)
    first = asyncio.create_task(
        svc.generate_flat_mode_hosts("admin", raise_on_error=True)
    )
    second = None
    try:
        async with asyncio.timeout(5):
            await writing.wait()
            first.cancel()
            fake_db.store[key] = {"zone_id": "admin", "device_mac": MAC_B}
            second = asyncio.create_task(
                svc.generate_flat_mode_hosts("admin", raise_on_error=True)
            )
            with pytest.raises(TimeoutError):
                await asyncio.wait_for(asyncio.shield(second), timeout=0.05)
            assert not first.done()
            assert not hosts.exists()
    finally:
        release.set()
        tasks = [first, second] if second else [first]
        outcomes = await asyncio.wait_for(
            asyncio.gather(*tasks, return_exceptions=True), timeout=5
        )

    assert isinstance(outcomes[0], asyncio.CancelledError)
    assert outcomes[1] is True
    assert MAC_B in hosts.read_text()
    assert MAC_A not in hosts.read_text()


async def test_hosts_replace_failure_cleans_temporary_file(svc, tmp_path, monkeypatch):
    hosts = tmp_path / "hosts" / "admin.conf"
    hosts.write_text("# previous configuration\n")

    def refused(_source, _target):
        raise OSError("replace refused")

    monkeypatch.setattr(ds.os, "replace", refused)
    with pytest.raises(OSError, match="replace refused"):
        await svc._write_flat_host_file("admin", str(hosts), "# new configuration\n", 0)
    assert hosts.read_text() == "# previous configuration\n"
    assert list(hosts.parent.iterdir()) == [hosts]


async def test_release_and_reconcile_helpers_swallow_errors(svc, fake_db):
    svc._lease_ip_for_mac = AsyncMock(side_effect=[None, RuntimeError("x")])
    svc.release_and_remove_lease = AsyncMock()
    await svc._release_superseded_leases(
        [(MAC_A, "1.1.1.1", MAC_B)] * 2, {"1.1.1.1": MAC_B}
    )
    svc.release_and_remove_lease.assert_not_called()

    fake_db.store["admin_static_ip:C1"] = {"mac_address": MAC_A.upper()}
    fake_db.store["admin_static_ip:C2"] = "not-a-dict"
    fake_db.get = AsyncMock(
        side_effect=[{"mac_address": MAC_A.upper()}, "x", RuntimeError("redis")]
    )
    await svc._reconcile_reservation_macs(
        {"C1": (MAC_A, ""), "C2": (MAC_B, ""), "C3": (MAC_C, "")}
    )
    assert fake_db.store["admin_static_ip:C1"]["mac_address"] == MAC_A.upper()


LEASES = (
    f"1700000000 {MAC_A} 192.168.1.20 laptop *\n"
    f"1700000000 {MAC_B} 192.168.1.21 phone *\n"
    "short line\n"
    "1700000000 aa:bb:cc:dd:ee:0f fd00::5 v6 *\n"
)


async def test_lease_file_lookups(svc, fake_db, monkeypatch):
    monkeypatch.setattr(ds, "priv_read_async", AsyncMock(return_value=LEASES.encode()))
    assert await svc._lease_file_ip_for_mac(MAC_A.upper()) == "192.168.1.20"
    assert await svc._lease_file_ip_for_mac(MAC_C) is None
    holders = await svc.lease_file_holders()
    assert holders == {"192.168.1.20": MAC_A, "192.168.1.21": MAC_B}

    fake_db.store[f"dhcp_lease:{MAC_A}"] = {"ip_address": "192.168.1.99"}
    assert await svc.current_lease_ip(MAC_A) == "192.168.1.20"
    fake_db.store[f"dhcp_lease:{MAC_C}"] = {"ip_address": "192.168.1.98"}
    assert await svc._lease_ip_for_mac(MAC_C) == "192.168.1.98"
    fake_db.get = AsyncMock(side_effect=RuntimeError("redis"))
    assert await svc.current_lease_ip(MAC_C) is None

    monkeypatch.setattr(
        ds,
        "priv_read_async",
        AsyncMock(side_effect=PrivilegedOperationError("read", 1, "x")),
    )
    assert await svc._lease_file_ip_for_mac(MAC_A) is None
    assert await svc.lease_file_holders() == {}
    svc.DHCP_LEASE_FILE = ""
    assert await svc._lease_file_ip_for_mac(MAC_A) is None
    assert await svc.lease_file_holders() == {}


async def test_verify_admin_pin_present(svc, tmp_path):
    assert await svc.verify_admin_pin_present("") is False
    assert await svc.verify_admin_pin_present("   ") is False
    assert await svc.verify_admin_pin_present(MAC_A) is False
    (tmp_path / "hosts" / "admin.conf").write_text(
        "# comment\n\nset:zone_iot,aa:bb\nset:zone_admin\n"
        f"set:zone_admin,{MAC_A.upper()},192.168.1.7  # pc\n"
    )
    assert await svc.verify_admin_pin_present(MAC_A) is True
    assert await svc.verify_admin_pin_present(MAC_B) is False
    with patch("builtins.open", side_effect=PermissionError("denied")):
        assert await svc.verify_admin_pin_present(MAC_A) is False


async def test_ensure_admin_pin(svc):
    assert await svc.ensure_admin_pin("") is False
    svc.generate_flat_mode_hosts = AsyncMock(side_effect=RuntimeError("x"))
    svc.verify_admin_pin_present = AsyncMock(return_value=True)
    assert await svc.ensure_admin_pin(MAC_A) is True
    svc.verify_admin_pin_present.assert_awaited_once_with(MAC_A, "admin")


async def test_nudge_client_redhcp(svc, monkeypatch):
    monkeypatch.setattr(ds, "disassociate_station", AsyncMock(return_value=True))
    assert await svc.nudge_client_redhcp(MAC_A, "192.168.1.20") == "wifi"
    monkeypatch.setattr(ds, "disassociate_station", AsyncMock(return_value=False))
    net = SimpleNamespace(ROUTER_IP="192.168.1.1", ROUTER_INTERFACE="br-lan")
    exe = AsyncMock()
    with (
        patch("api.core.config.get_config", return_value=SimpleNamespace(network=net)),
        patch(
            "api.infrastructure.system.command_executor.CommandExecutor.execute_validated_command",
            exe,
        ),
    ):
        assert await svc.nudge_client_redhcp(MAC_A, "192.168.1.20") == "arp"
        assert exe.await_args.kwargs["cmd"][-1] == "192.168.1.20"
        exe.side_effect = RuntimeError("no arping")
        assert await svc.nudge_client_redhcp(MAC_A, "192.168.1.20") == "none"


async def test_flat_hosts_reuse_single_batched_mac_snapshot(svc, fake_db, tmp_path):
    for index in range(101):
        mac = f"02:00:00:00:00:{index:02x}"
        serial = "C1" if index < 2 else f"C{index}"
        fake_db.store[f"mac_cert_binding:{mac}"] = {
            "certificate_serial": serial,
            "created_at": f"2026-11-19T08:00:{index % 60:02d}+00:00",
        }
    fake_db.store["mac_cert_binding:cid:x"] = {"certificate_serial": "C1"}
    for serial in ("C1", "C2"):
        fake_db.store[f"zone_assignment:cert:{serial}"] = {
            "certificate_serial": serial,
            "zone_id": "admin",
            "is_active": True,
        }

    with (
        patch.object(fake_db, "keys", wraps=fake_db.keys) as keys,
        patch.object(fake_db, "mget", wraps=fake_db.mget) as mget,
    ):
        assert await svc.generate_flat_mode_hosts("admin", raise_on_error=True)

    assert [c.args[0] for c in keys.await_args_list].count("mac_cert_binding:*") == 1
    binding_batches = [
        c.args[0]
        for c in mget.await_args_list
        if c.args[0][0].startswith("mac_cert_binding:")
    ]
    assert [len(batch) for batch in binding_batches] == [100, 1]
    assert all("mac_cert_binding:cid:x" not in batch for batch in binding_batches)
    content = (tmp_path / "hosts" / "admin.conf").read_text()
    assert "set:zone_admin,02:00:00:00:00:01" in content
    assert "set:zone_admin,02:00:00:00:00:02" in content
    assert "set:zone_admin,02:00:00:00:00:00" not in content


async def test_find_mac_for_cert_sources(svc, fake_db, monkeypatch):
    fake_db.store[f"mac_cert_binding:{MAC_A}"] = {
        "certificate_serial": "C1",
        "created_at": "1",
    }
    fake_db.store[f"mac_cert_binding:{MAC_B}"] = {
        "certificate_serial": "C1",
        "created_at": "2",
    }
    fake_db.store["mac_cert_binding:cid:x"] = {"certificate_serial": "C1"}
    assert await svc._find_mac_for_cert("C1") == MAC_B

    fake_db.store["admin_static_ip:C2"] = {"ip_address": "192.168.1.7"}
    fake_db.store["dhcp_reservation:x"] = {
        "ip_address": "192.168.1.8",
        "mac_address": MAC_A,
    }
    fake_db.store["dhcp_reservation:y"] = {
        "ip_address": "192.168.1.7",
        "mac_address": MAC_C,
    }
    with patch.object(
        svc, "_get_reserved_ip_for_cert", wraps=svc._get_reserved_ip_for_cert
    ) as reserved:
        assert await svc._find_mac_for_cert("C2", newest_bindings={}) == MAC_C
    reserved.assert_awaited_once_with("C2")

    binding_mgr = MagicMock()
    monkeypatch.setattr(
        "api.certificates.network.ip_binding.cert_ip_binding_manager", binding_mgr
    )
    binding_mgr.get_binding = AsyncMock(
        return_value=SimpleNamespace(ip_address="192.168.1.30", mac_address=MAC_A)
    )
    assert await svc._find_mac_for_cert("C3") == MAC_A
    binding_mgr.get_binding = AsyncMock(
        return_value=SimpleNamespace(ip_address="192.168.1.30", mac_address=None)
    )
    fake_db.store["dhcp_lease:aa:bb:cc:dd:ee:0e"] = {"ip_address": "192.168.1.30"}
    assert await svc._find_mac_for_cert("C3") == "aa:bb:cc:dd:ee:0e"
    binding_mgr.get_binding = AsyncMock(side_effect=RuntimeError("x"))
    assert await svc._find_mac_for_cert("C3") is None


async def test_reserved_ip_and_lease_time_helpers(svc, fake_db):
    fake_db.store["admin_static_ip:C"] = {"ip_address": "1.2.3.4", "lease_time": 60}
    assert await svc._get_reserved_ip_for_cert("C") == "1.2.3.4"
    assert await svc._get_lease_time_for_cert("C") == 60
    assert await svc._get_reserved_ip_for_cert("none") is None
    fake_db.get = AsyncMock(side_effect=RuntimeError("x"))
    assert await svc._get_reserved_ip_for_cert("C") is None
    assert await svc._get_lease_time_for_cert("C") is None


BASE_CONF = (
    "interface=br-lan\n"
    "dhcp-range=192.168.1.11,192.168.1.50,255.255.255.0,2m\n"
    "dhcp-limit=br-lan,50\n"
)


async def test_update_base_dnsmasq_post_admin(svc, fake_db, tmp_path, monkeypatch):
    conf = tmp_path / "dnsmasq.conf"
    conf.write_text(BASE_CONF)
    monkeypatch.setattr(
        "api.core.config._get_system_value",
        lambda k, d=None: str(conf) if k == "DNSMASQ_CONFIG" else d,
    )
    written = {}

    async def fake_write(path, data, timeout=None, wait_for_exit_on_timeout=False):
        written[path] = data.decode()

    monkeypatch.setattr(ds, "priv_write_async", fake_write)
    svc.restart_dnsmasq = AsyncMock(return_value=True)
    fake_db.sets["index:network_zone"] = {b"network_zone:iot", "network_zone:bad"}
    fake_db.store["network_zone:iot"] = {
        "flat_mode_ip_start": "192.168.1.101",
        "flat_mode_ip_end": "192.168.1.150",
    }
    fake_db.store["network_zone:bad"] = {
        "flat_mode_ip_start": "x",
        "flat_mode_ip_end": "y",
    }
    assert await svc.update_base_dnsmasq_for_flat_mode(admin_configured=True) is True
    new = written[str(conf)]
    assert "dhcp-range=tag:zone_isolation,192.168.1.151,192.168.1.250" in new
    assert "dhcp-lease-max=50" in new
    assert "dhcp-limit" not in new
    assert "dhcp-authoritative" in new
    assert f"dhcp-hostsdir={svc.DHCP_HOSTS_DIR}" in new
    svc.restart_dnsmasq.assert_awaited_once()

    conf.write_text(new)
    written.clear()
    assert await svc.update_base_dnsmasq_for_flat_mode(admin_configured=True) is True
    assert written == {}


async def test_update_base_dnsmasq_pre_admin_and_failures(svc, tmp_path, monkeypatch):
    conf = tmp_path / "dnsmasq.conf"
    conf.write_text(
        "dhcp-range=tag:zone_isolation,192.168.1.151,192.168.1.250,255.255.255.0,12h\n"
        "dhcp-lease-max=10\ndhcp-authoritative\n"
    )
    monkeypatch.setattr(
        "api.core.config._get_system_value",
        lambda k, d=None: str(conf) if k == "DNSMASQ_CONFIG" else d,
    )
    monkeypatch.setattr(
        f"{SETUP_AP}.setup_ap_manager",
        SimpleNamespace(is_admin_configured=AsyncMock(return_value=False)),
    )
    write = AsyncMock()
    monkeypatch.setattr(ds, "priv_write_async", write)
    svc.restart_dnsmasq = AsyncMock(return_value=True)
    svc._calculate_flat_mode_aggregate_limit = AsyncMock(return_value=40)
    assert await svc.update_base_dnsmasq_for_flat_mode() is True
    data = write.await_args.args[1].decode()
    assert "dhcp-range=192.168.1.11,192.168.1.50,255.255.255.0,2m" in data
    assert "dhcp-lease-max=40" in data

    write.side_effect = RuntimeError("tee")
    conf.write_text(BASE_CONF)
    assert await svc.update_base_dnsmasq_for_flat_mode(admin_configured=True) is False

    conf.write_text("no range here\n")
    assert await svc.update_base_dnsmasq_for_flat_mode(admin_configured=True) is False
    conf.unlink()
    assert await svc.update_base_dnsmasq_for_flat_mode(admin_configured=True) is False

    monkeypatch.setattr(
        f"{SETUP_AP}.setup_ap_manager",
        SimpleNamespace(is_admin_configured=AsyncMock(side_effect=RuntimeError("x"))),
    )
    assert await svc.update_base_dnsmasq_for_flat_mode() is False


@pytest.mark.parametrize("conflict", [False, True])
async def test_restore_base_dnsmasq_preserves_original_bytes(
    svc, tmp_path, monkeypatch, conflict
):
    conf = tmp_path / "dnsmasq.conf"
    original = BASE_CONF.replace("\n", "\r\n").encode()
    conf.write_bytes(original)
    monkeypatch.setattr(
        "api.core.config._get_system_value",
        lambda k, d=None: str(conf) if k == "DNSMASQ_CONFIG" else d,
    )

    async def write(path, data, **options):
        assert options["wait_for_exit_on_timeout"] is True
        Path(path).write_bytes(data)

    monkeypatch.setattr(ds, "priv_write_async", write)
    saved = await svc.snapshot_base_dnsmasq()
    assert await svc.update_base_dnsmasq_for_flat_mode(
        admin_configured=True, apply=False, snapshot=saved
    )
    assert conf.read_bytes() == saved.prepared
    if conflict:
        external = b"# changed elsewhere\n"
        conf.write_bytes(external)
        with pytest.raises(NetworkError, match="changed after preparation"):
            await svc.restore_base_dnsmasq(saved)
        assert conf.read_bytes() == external
    else:
        await svc.restore_base_dnsmasq(saved)
        assert conf.read_bytes() == original


async def test_aggregate_limit(svc, fake_db):
    assert await svc._calculate_flat_mode_aggregate_limit() == 200
    fake_db.store["network_zone:a"] = {
        "dhcp_range_start": "10.0.0.1",
        "dhcp_range_end": "10.0.1.0",
    }
    fake_db.store["network_zone:b"] = {
        "dhcp_range_start": "10.0.2.1",
        "dhcp_range_end": "10.0.2.100",
    }
    fake_db.store["network_zone:c"] = "garbage"
    assert await svc._calculate_flat_mode_aggregate_limit() == 250
    fake_db.smembers = AsyncMock(side_effect=RuntimeError("x"))
    assert await svc._calculate_flat_mode_aggregate_limit() == 200


async def test_vlan_base_profile_scopes_existing_pool_and_can_return_to_flat(
    svc, tmp_path, monkeypatch
):
    conf = tmp_path / "dnsmasq.conf"
    original = (
        "interface=br-lan\r\n"
        "dhcp-range=tag:zone_isolation,192.168.1.151,192.168.1.250,255.255.255.0,12h\r\n"
        "dhcp-lease-max=200\r\n"
        "dhcp-range=::,constructor:br-lan,ra-only,64,12h\r\n"
        "dhcp-authoritative\r\n"
        f"dhcp-hostsdir={svc.DHCP_HOSTS_DIR}\r\n"
    ).encode()
    conf.write_bytes(original)
    monkeypatch.setattr(
        "api.core.config._get_system_value",
        lambda key, default=None: str(conf) if key == "DNSMASQ_CONFIG" else default,
    )

    async def write(path, data, **_kwargs):
        Path(path).write_bytes(data)

    monkeypatch.setattr(ds, "priv_write_async", AsyncMock(side_effect=write))
    svc.restart_dnsmasq = AsyncMock()
    snapshot = await svc.snapshot_base_dnsmasq()
    await svc.prepare_base_dnsmasq_for_vlan_mode(snapshot)
    vlan = original.replace(b"tag:zone_isolation,", b"tag:br-lan,").replace(
        b"dhcp-lease-max=200\r\n", b""
    )
    assert conf.read_bytes() == vlan
    await svc.prepare_base_dnsmasq_for_vlan_mode(await svc.snapshot_base_dnsmasq())
    ds.priv_write_async.assert_awaited_once()

    await svc.restore_base_dnsmasq(snapshot)
    assert conf.read_bytes() == original
    conf.write_bytes(vlan)
    assert await svc.update_base_dnsmasq_for_flat_mode(
        admin_configured=True, apply=False, zones=[]
    )
    assert b"dhcp-range=tag:zone_isolation," in conf.read_bytes()
    svc.restart_dnsmasq.assert_not_awaited()


async def test_base_profile_counts_only_target_dhcp_pools(svc, tmp_path, monkeypatch):
    conf = tmp_path / "dnsmasq.conf"
    conf.write_text(BASE_CONF, encoding="utf-8")
    monkeypatch.setattr(
        "api.core.config._get_system_value",
        lambda k, d=None: str(conf) if k == "DNSMASQ_CONFIG" else d,
    )
    write = AsyncMock()
    monkeypatch.setattr(ds, "priv_write_async", write)
    svc._calculate_flat_mode_aggregate_limit = AsyncMock(return_value=200)
    zones = [
        _flat_zone("guest", "192.168.1.51", "192.168.1.60"),
        _flat_zone("iot", "192.168.1.101", "192.168.1.150", dhcp_enabled=False),
    ]

    assert await svc.update_base_dnsmasq_for_flat_mode(True, apply=False, zones=zones)
    assert b"dhcp-lease-max=10\n" in write.await_args.args[1]
    svc._calculate_flat_mode_aggregate_limit.assert_not_awaited()


async def test_release_and_remove_lease_by_mac(svc, fake_db, monkeypatch):
    monkeypatch.setattr(ds, "priv_read_async", AsyncMock(return_value=LEASES.encode()))
    write = AsyncMock()
    monkeypatch.setattr(ds, "priv_write_async", write)
    fake_db.store[f"dhcp_lease:{MAC_A}"] = {"ip_address": "192.168.1.20"}
    assert await svc.release_and_remove_lease(MAC_A) is True
    assert MAC_A not in write.await_args.args[1]
    assert f"dhcp_lease:{MAC_A}" not in fake_db.store
    svc.run.assert_awaited_with(
        ["dhcp_release", "br-lan", "192.168.1.20", MAC_A], ignore_errors=True
    )
    assert (
        await svc.release_and_remove_lease(MAC_A, expected_ip="192.168.1.99") is False
    )


async def test_release_and_remove_lease_ip_fallback(svc, fake_db, monkeypatch):
    content = LEASES + "1700000000 zz:zz 192.168.1.40 bad *\n"
    monkeypatch.setattr(ds, "priv_read_async", AsyncMock(return_value=content.encode()))
    monkeypatch.setattr(ds, "priv_write_async", AsyncMock())
    svc.run.return_value = (1, "", "no such lease")
    assert (
        await svc.release_and_remove_lease(MAC_C, lease_ip_hint="192.168.1.21") is False
    )
    assert (
        await svc.release_and_remove_lease(MAC_C, lease_ip_hint="192.168.1.40") is False
    )
    assert await svc.release_and_remove_lease(MAC_C) is False


async def test_release_and_remove_lease_errors(svc, monkeypatch):
    monkeypatch.setattr(ds, "priv_read_async", AsyncMock(side_effect=FileNotFoundError))
    assert await svc.release_and_remove_lease(MAC_A) is False
    monkeypatch.setattr(
        ds,
        "priv_read_async",
        AsyncMock(side_effect=PrivilegedOperationError("read", 1, "x")),
    )
    assert await svc.release_and_remove_lease(MAC_A) is False
    monkeypatch.setattr(ds, "priv_read_async", AsyncMock(return_value=LEASES.encode()))
    monkeypatch.setattr(
        ds,
        "priv_write_async",
        AsyncMock(side_effect=PrivilegedOperationError("write", 1, "ro")),
    )
    assert await svc.release_and_remove_lease(MAC_A) is False
    monkeypatch.setattr(ds, "priv_read_async", AsyncMock(return_value=b"\xff"))
    monkeypatch.setattr(ds, "priv_write_async", AsyncMock(side_effect=RuntimeError))
    assert await svc.release_and_remove_lease(MAC_A) is False


async def test_reload_dnsmasq(svc, monkeypatch):
    monkeypatch.setattr(f"{SETUP_AP}.is_pre_admin_dnsmasq_active", lambda: True)
    assert await svc.reload_dnsmasq() is True
    assert await svc.reload_dnsmasq(allow_pre_admin_skip=False) is False
    svc.run.assert_not_called()
    monkeypatch.setattr(f"{SETUP_AP}.is_pre_admin_dnsmasq_active", lambda: False)
    assert await svc.reload_dnsmasq() is True
    svc.run.side_effect = [(1, "", ""), (0, "", "")]
    assert await svc.reload_dnsmasq() is True
    svc.run.side_effect = [(1, "", ""), (1, "", "")]
    assert await svc.reload_dnsmasq() is False
    svc.run.side_effect = RuntimeError("x")
    assert await svc.reload_dnsmasq() is False


async def test_reload_dnsmasq_debounced(svc, monkeypatch):
    monkeypatch.setattr(ds.DHCPService, "_last_reload_time", 0.0)
    monkeypatch.setattr(ds.DHCPService, "_last_reload_started_at", 0.0)
    monkeypatch.setattr(svc, "RELOAD_DEBOUNCE_SECONDS", 0.0)
    svc.reload_dnsmasq = AsyncMock(return_value=True)
    assert await svc.reload_dnsmasq_debounced() is True
    assert await svc.reload_dnsmasq_debounced() is True
    assert svc.reload_dnsmasq.await_count == 2


async def test_restart_dnsmasq_paths(svc, monkeypatch):
    monkeypatch.setattr(f"{SETUP_AP}.is_pre_admin_dnsmasq_active", lambda: True)
    assert await svc.restart_dnsmasq() is True
    monkeypatch.setattr(f"{SETUP_AP}.is_pre_admin_dnsmasq_active", lambda: False)
    noted = MagicMock()
    monkeypatch.setattr(ds, "note_dnsmasq_restarted", noted)
    svc._verify_dnsmasq_dns = AsyncMock(return_value=True)
    check = AsyncMock(return_value=(1, b"", b"bad option"))
    monkeypatch.setattr(ds, "run_command_with_timeout", check)

    assert await svc.restart_dnsmasq() is False
    svc.run.assert_not_called()

    check.return_value = (0, b"", b"")
    svc.run.side_effect = [(0, "", "")]
    assert await svc.restart_dnsmasq() is True
    noted.assert_called_once()

    svc.run.side_effect = [(1, "", "stale"), (0, "", ""), (0, "", "")]
    assert await svc.restart_dnsmasq() is True
    svc.run.side_effect = [
        (1, "", "stale"),
        (0, "", ""),
        (1, "", " * already running"),
    ]
    assert await svc.restart_dnsmasq() is False
    svc.run.side_effect = [(1, "", "x"), (0, "", ""), (1, "", "dead")]
    assert await svc.restart_dnsmasq() is False

    check.side_effect = RuntimeError("doas")
    assert await svc.restart_dnsmasq() is False
    svc._validate_dnsmasq_config = AsyncMock(side_effect=RuntimeError("x"))
    assert await svc.restart_dnsmasq() is False


async def test_verify_dnsmasq_dns(svc, monkeypatch):
    probe = MagicMock(return_value=True)
    monkeypatch.setattr(svc, "_dnsmasq_dns_responds", probe)
    assert await svc._verify_dnsmasq_dns() is True
    probe.assert_called_once()
    probe.reset_mock()
    probe.side_effect = OSError("refused")
    monkeypatch.setattr("asyncio.sleep", AsyncMock())
    assert await svc._verify_dnsmasq_dns() is False
    assert probe.call_count == 3


async def test_configure_dhcp_flat_writes_and_regenerates(svc, monkeypatch, tmp_path):
    monkeypatch.setattr(
        f"{SETUP_AP}.setup_ap_manager",
        SimpleNamespace(is_admin_configured=AsyncMock(side_effect=RuntimeError("x"))),
    )
    svc.generate_flat_mode_hosts = AsyncMock(return_value=False)
    svc.restart_dnsmasq = AsyncMock(return_value=True)
    zone = _flat_zone("isolation", "192.168.1.151", "192.168.1.250")
    await svc.configure_dhcp(zone, flat_mode=True)
    text = (tmp_path / "zones" / "isolation.conf").read_text()
    assert "tag-if=set:zone_isolation" in text
    ds.schedule_lbu_commit_debounced.assert_called_with("DHCP zone config write")
    svc.generate_flat_mode_hosts.assert_awaited_once_with(
        "isolation",
        raise_on_error=True,
        zone_range=("192.168.1.151", "192.168.1.250"),
        lease_changes="apply",
    )

    svc.restart_dnsmasq.reset_mock()
    ds.schedule_lbu_commit_debounced.reset_mock()
    svc.generate_flat_mode_hosts.side_effect = NetworkError("hosts unavailable")
    with pytest.raises(NetworkError, match="hosts unavailable"):
        await svc.configure_dhcp(zone, flat_mode=True, admin_configured=True)
    svc.restart_dnsmasq.assert_not_awaited()
    ds.schedule_lbu_commit_debounced.assert_not_called()

    svc.restart_dnsmasq = AsyncMock(return_value=False)
    with pytest.raises(NetworkError, match="restart failed"):
        await svc.configure_dhcp(make_zone("iot"))
    await svc.configure_dhcp(make_zone("iot"), skip_restart=True)
    svc.restart_dnsmasq.assert_awaited_once()

    await svc.configure_dhcp(make_zone("iot", dhcp_enabled=False))
    with patch.object(svc, "generate_dhcp_config", side_effect=ValueError("bad")):
        with pytest.raises(NetworkError, match="bad"):
            await svc.configure_dhcp(make_zone("iot"))


@pytest.mark.parametrize(
    ("static_ip", "kept"),
    [("192.168.1.55", True), ("192.168.1.155", False)],
)
async def test_configure_dhcp_hosts_use_fragment_range(
    svc, fake_db, tmp_path, static_ip, kept
):
    fake_db.store["network_zone:guest"] = {
        "flat_mode_ip_start": "192.168.1.151",
        "flat_mode_ip_end": "192.168.1.199",
    }
    fake_db.store["zone_assignment:guest-device"] = {
        "zone_id": "guest",
        "device_mac": MAC_A,
        "static_ip": static_ip,
    }
    fake_db.get = AsyncMock(wraps=fake_db.get)
    guest = _flat_zone("guest", "192.168.1.51", "192.168.1.100")

    await svc.configure_dhcp(
        guest, flat_mode=True, skip_restart=True, admin_configured=True
    )

    assert (
        "192.168.1.51,192.168.1.100" in (tmp_path / "zones" / "guest.conf").read_text()
    )
    hosts = (tmp_path / "hosts" / "guest.conf").read_text()
    assert MAC_A in hosts
    assert (static_ip in hosts) is kept
    assert call("network_zone:guest") not in fake_db.get.await_args_list


async def test_update_zone_dhcp(svc, fake_db, monkeypatch, tmp_path):
    svc.restart_dnsmasq = AsyncMock(return_value=True)
    fake_db.store["system:network_topology"] = {"mode": "flat"}
    monkeypatch.setattr(
        f"{SETUP_AP}.setup_ap_manager",
        SimpleNamespace(is_admin_configured=AsyncMock(side_effect=RuntimeError("x"))),
    )
    await svc.update_zone_dhcp(_flat_zone("guest", "192.168.1.51", "192.168.1.100"))
    assert "tag:zone_guest" in (tmp_path / "zones" / "guest.conf").read_text()
    fake_db.get = AsyncMock(side_effect=RuntimeError("redis"))
    await svc.update_zone_dhcp(make_zone("iot"))
    assert "interface=br-iot" in (tmp_path / "zones" / "iot.conf").read_text()
    await svc.update_zone_dhcp(make_zone("iot", dhcp_enabled=False))
    assert not (tmp_path / "zones" / "iot.conf").exists()
    assert svc.restart_dnsmasq.await_count == 3
    svc.restart_dnsmasq.side_effect = RuntimeError("rc")
    with pytest.raises(RuntimeError):
        await svc.update_zone_dhcp(make_zone("iot"), flat_mode=False)


async def test_zone_dhcp_replace_failure_preserves_active_config(
    svc, monkeypatch, tmp_path
):
    svc.restart_dnsmasq = AsyncMock(return_value=True)
    config_dir = tmp_path / "zones"
    config_dir.mkdir()
    path = config_dir / "iot.conf"
    previous = "interface=br-iot\n"
    path.write_text(previous, encoding="utf-8")

    def refuse_replace(source, target):
        assert target == path
        assert Path(source).read_text(encoding="utf-8") != previous
        raise OSError("replace refused")

    monkeypatch.setattr(ds.os, "replace", refuse_replace)
    with pytest.raises(OSError, match="replace refused"):
        await svc.update_zone_dhcp(make_zone("iot"), flat_mode=False)

    assert path.read_text(encoding="utf-8") == previous
    assert list(config_dir.iterdir()) == [path]
    svc.restart_dnsmasq.assert_not_awaited()


async def test_remove_zone_dhcp_can_defer_restart(svc, tmp_path):
    fragment = tmp_path / "zones" / "iot.conf"
    fragment.parent.mkdir()
    fragment.write_text("interface=br-iot\n", encoding="utf-8")
    svc.restart_dnsmasq = AsyncMock()
    assert await svc.remove_zone_dhcp("iot", skip_restart=True) == "interface=br-iot\n"
    assert not fragment.exists()
    svc.restart_dnsmasq.assert_not_awaited()


async def test_remove_and_restore_zone_dhcp(svc, tmp_path):
    svc.restart_dnsmasq = AsyncMock(return_value=True)
    assert await svc.remove_zone_dhcp("iot") is None
    await svc.restore_dhcp_config("iot", "interface=br-iot\n")
    assert (tmp_path / "zones" / "iot.conf").read_text() == "interface=br-iot\n"
    assert await svc.remove_zone_dhcp("iot") == "interface=br-iot\n"
    assert not (tmp_path / "zones" / "iot.conf").exists()
    with patch.object(Path, "read_text", side_effect=PermissionError("io")):
        with pytest.raises(PermissionError):
            await svc.read_zone_dhcp_config("iot")
        with pytest.raises(NetworkError):
            await svc.remove_zone_dhcp("iot")

    svc.restart_dnsmasq.return_value = False
    with pytest.raises(
        NetworkError, match=r"Restored DHCP configuration for iot was not applied"
    ):
        await svc.restore_dhcp_config("iot", "interface=br-iot\n")
    assert (tmp_path / "zones" / "iot.conf").read_text() == "interface=br-iot\n"

    svc.restart_dnsmasq.side_effect = RuntimeError("x")
    with pytest.raises(RuntimeError, match="x"):
        await svc.restore_dhcp_config("iot", "x")
    assert (tmp_path / "zones" / "iot.conf").read_text() == "x"


@pytest.mark.parametrize("old_first", [True, False])
@pytest.mark.parametrize("new_mac", [MAC_B, MAC_B.upper()])
@pytest.mark.parametrize("held_ip", ["192.168.1.7", "192.168.1.8", None])
async def test_explicit_old_mac_pin_cannot_take_certificate_reservation(
    svc, fake_db, tmp_path, old_first, new_mac, held_ip, monkeypatch
):
    monkeypatch.setattr(f"{SETUP_AP}.is_pre_admin_dnsmasq_active", lambda: False)
    ip = "192.168.1.7"
    fake_db.store["network_zone:admin"] = {
        "flat_mode_ip_start": "192.168.1.2",
        "flat_mode_ip_end": "192.168.1.10",
    }
    old_key, new_key = (
        f"zone_assignment:{MAC_A}_admin",
        f"zone_assignment:{MAC_B}_admin",
    )
    fake_db.store[old_key] = {"zone_id": "admin", "device_mac": MAC_A, "static_ip": ip}
    fake_db.store[new_key] = {"zone_id": "admin", "device_mac": new_mac}
    for mac, stamp in [(MAC_A, "2026-01-01"), (MAC_B, "2026-02-01")]:
        fake_db.store[f"mac_cert_binding:{mac}"] = {
            "certificate_serial": "CERT",
            "created_at": stamp,
            "zone": "admin",
        }
    fake_db.store["admin_static_ip:CERT"] = {"ip_address": ip}
    fake_db.smembers = AsyncMock(
        return_value=[old_key, new_key] if old_first else [new_key, old_key]
    )
    svc._lease_ip_for_mac = AsyncMock(return_value=held_ip)
    svc.release_and_remove_lease = AsyncMock(return_value=True)
    assert await svc.generate_flat_mode_hosts("admin") is True
    lines = [
        line
        for line in (tmp_path / "hosts" / "admin.conf").read_text().splitlines()
        if line.startswith("set:")
    ]
    assert not any(line.startswith(f"set:zone_admin,{MAC_A},{ip}") for line in lines)
    assert any(line.startswith(f"set:zone_admin,{new_mac},{ip}") for line in lines)
    assert len(lines) == 2
    if held_ip == ip:
        svc.release_and_remove_lease.assert_awaited_once_with(MAC_A, lease_ip_hint=ip)
    else:
        svc.release_and_remove_lease.assert_not_awaited()


def _seed_bound_explicit_pin(fake_db, address="192.168.1.4"):
    fake_db.store["network_zone:admin"] = {
        "flat_mode_ip_start": "192.168.1.2",
        "flat_mode_ip_end": "192.168.1.10",
    }
    key = f"zone_assignment:{MAC_A}_admin"
    fake_db.sets["index:zone_assignment"] = {key}
    fake_db.store[key] = {"zone_id": "admin", "device_mac": MAC_A, "static_ip": address}
    for mac, stamp in [(MAC_A, "2026-01-01"), (MAC_B, "2026-02-01")]:
        fake_db.store[f"mac_cert_binding:{mac}"] = {
            "certificate_serial": "CERT",
            "created_at": stamp,
            "zone": "admin",
        }


async def test_rotation_releases_lease_only_after_saved_file_and_reload(
    svc, fake_db, tmp_path, monkeypatch
):
    monkeypatch.setattr(f"{SETUP_AP}.is_pre_admin_dnsmasq_active", lambda: False)
    ip = "192.168.1.7"
    _seed_bound_explicit_pin(fake_db, ip)
    reservation = "admin_static_ip:CERT"
    fake_db.store[reservation] = {"ip_address": ip, "mac_address": MAC_A}
    svc._lease_ip_for_mac = AsyncMock(return_value=ip)
    svc.release_and_remove_lease = AsyncMock(return_value=True)
    svc.reload_dnsmasq = AsyncMock(side_effect=[False, True])
    hosts = tmp_path / "hosts" / "admin.conf"
    hosts.write_text("# previous hosts\n")

    with patch.object(
        svc, "_write_flat_host_file", AsyncMock(side_effect=OSError("disk unavailable"))
    ):
        with pytest.raises(NetworkError, match="disk unavailable"):
            await svc.generate_flat_mode_hosts("admin", raise_on_error=True)
    assert hosts.read_text() == "# previous hosts\n"

    svc.reload_dnsmasq.assert_not_awaited()
    svc.release_and_remove_lease.assert_not_awaited()
    assert fake_db.store[reservation]["mac_address"] == MAC_A

    with pytest.raises(NetworkError, match="reload failed before lease release"):
        await svc.generate_flat_mode_hosts("admin", raise_on_error=True)
    assert f"set:zone_admin,{MAC_B},{ip}" in hosts.read_text()
    svc.release_and_remove_lease.assert_not_awaited()
    assert fake_db.store[reservation]["mac_address"] == MAC_A

    assert await svc.generate_flat_mode_hosts("admin", raise_on_error=True) is False
    svc.release_and_remove_lease.assert_awaited_once_with(MAC_A, lease_ip_hint=ip)
    assert svc.reload_dnsmasq.await_count == 2
    assert fake_db.store[reservation]["mac_address"] == MAC_B


async def test_batch_configure_stages_rotated_pin_without_releasing_live_lease(
    svc, fake_db, tmp_path, monkeypatch
):
    from api.auth.services import ip_reconciler

    monkeypatch.setattr(f"{SETUP_AP}.is_pre_admin_dnsmasq_active", lambda: False)
    monkeypatch.setattr(ip_reconciler, "db", fake_db)
    ip = "192.168.1.7"
    _seed_bound_explicit_pin(fake_db, ip)
    reservation = "admin_static_ip:CERT"
    fake_db.store[reservation] = {"ip_address": ip, "mac_address": MAC_A}
    svc._lease_ip_for_mac = AsyncMock(return_value=ip)
    svc.release_and_remove_lease = AsyncMock(return_value=True)
    svc.reload_dnsmasq = AsyncMock(side_effect=[False, True, True])
    svc.restart_dnsmasq = AsyncMock(return_value=True)
    zone = _flat_zone("admin", "192.168.1.2", "192.168.1.10")
    assignment = fake_db.store[f"zone_assignment:{MAC_A}_admin"]
    zone_info = fake_db.store["network_zone:admin"]
    reconciler = ip_reconciler.IPReconciler()
    digest = reconciler._zone_assignment_digest([assignment], zone_info)
    hash_key = "reconciler:zone_hash:admin"
    fake_db.store[hash_key] = digest

    await svc.configure_dhcp(
        zone, flat_mode=True, skip_restart=True, admin_configured=True
    )

    assert (
        f"set:zone_admin,{MAC_B},{ip}"
        in (tmp_path / "hosts" / "admin.conf").read_text()
    )
    svc.restart_dnsmasq.assert_not_awaited()
    svc.reload_dnsmasq.assert_not_awaited()
    svc.release_and_remove_lease.assert_not_awaited()
    assert fake_db.store[reservation]["mac_address"] == MAC_A
    assert fake_db.store[hash_key] == "pending"

    await reconciler._reconcile_flat_zone_hosts(
        svc, {"admin": [assignment]}, {"admin": zone_info}
    )
    svc.release_and_remove_lease.assert_not_awaited()
    assert fake_db.store[hash_key] == "pending"

    await reconciler._reconcile_flat_zone_hosts(
        svc, {"admin": [assignment]}, {"admin": zone_info}
    )
    svc.release_and_remove_lease.assert_awaited_once_with(MAC_A, lease_ip_hint=ip)
    assert fake_db.store[reservation]["mac_address"] == MAC_B
    assert fake_db.store[hash_key] == digest


async def test_batch_configure_refuses_rotated_pin_when_retry_cannot_be_recorded(
    svc, fake_db, tmp_path
):
    ip = "192.168.1.7"
    _seed_bound_explicit_pin(fake_db, ip)
    fake_db.store["admin_static_ip:CERT"] = {"ip_address": ip, "mac_address": MAC_A}
    fake_db.set = AsyncMock(return_value=False)
    zone = _flat_zone("admin", "192.168.1.2", "192.168.1.10")
    hosts = tmp_path / "hosts" / "admin.conf"
    hosts.write_text("# previous hosts\n")

    with pytest.raises(NetworkError, match="Could not schedule DHCP reservation"):
        await svc.configure_dhcp(
            zone, flat_mode=True, skip_restart=True, admin_configured=True
        )

    assert hosts.read_text() == "# previous hosts\n"

    await svc.configure_dhcp(
        zone,
        flat_mode=True,
        skip_restart=True,
        admin_configured=True,
        schedule_lease_reconcile=False,
    )
    assert f"set:zone_admin,{MAC_B},{ip}" in hosts.read_text()
    fake_db.set.assert_awaited_once()


@pytest.mark.parametrize("replacement", [{}, {"192.168.1.7": MAC_B}])
async def test_rotation_does_not_release_without_active_replacement(
    svc, monkeypatch, replacement
):
    monkeypatch.setattr(f"{SETUP_AP}.is_pre_admin_dnsmasq_active", lambda: True)
    svc._lease_ip_for_mac = AsyncMock(return_value="192.168.1.7")
    svc.reload_dnsmasq = AsyncMock()
    svc.release_and_remove_lease = AsyncMock()
    await svc._release_superseded_leases([(MAC_A, "192.168.1.7", MAC_B)], replacement)
    assert svc._lease_ip_for_mac.await_count == bool(replacement)
    svc.reload_dnsmasq.assert_not_awaited()
    svc.release_and_remove_lease.assert_not_awaited()


@pytest.mark.parametrize("reservation", [None, {"ip_address": "192.168.1.7"}])
async def test_mac_specific_pin_is_preserved_when_not_certificate_reservation(
    svc, fake_db, tmp_path, reservation
):
    _seed_bound_explicit_pin(fake_db)
    if reservation is not None:
        fake_db.store["admin_static_ip:CERT"] = reservation
    svc.release_and_remove_lease = AsyncMock()
    svc._lease_ip_for_mac = AsyncMock(return_value=None)
    svc._get_lease_time_for_cert = AsyncMock(return_value=None)
    assert await svc.generate_flat_mode_hosts("admin") is True
    text = (tmp_path / "hosts" / "admin.conf").read_text()
    assert f"set:zone_admin,{MAC_A},192.168.1.4" in text
    svc.release_and_remove_lease.assert_not_awaited()


@pytest.mark.parametrize(
    "row",
    [
        "broken",
        {},
        {"ip_address": None},
        {"ip_address": "invalid"},
        {"ip_address": "2001:db8::1"},
    ],
)
async def test_unconfirmed_explicit_reservation_keeps_previous_file(
    svc, fake_db, tmp_path, row
):
    _seed_bound_explicit_pin(fake_db, "192.168.1.7")
    fake_db.store["admin_static_ip:CERT"] = row
    path = tmp_path / "hosts" / "admin.conf"
    path.write_text("# previous configuration\n")
    with pytest.raises(NetworkError):
        await svc.generate_flat_mode_hosts("admin", raise_on_error=True)
    assert path.read_text() == "# previous configuration\n"


async def test_explicit_reservation_lookup_failure_keeps_previous_file(
    svc, fake_db, tmp_path
):
    _seed_bound_explicit_pin(fake_db, "192.168.1.7")
    original_get = fake_db.get

    async def get(key):
        if key == "admin_static_ip:CERT":
            raise OSError("reservation unavailable")
        return await original_get(key)

    fake_db.get = get
    path = tmp_path / "hosts" / "admin.conf"
    path.write_text("# previous configuration\n")
    with pytest.raises(NetworkError):
        await svc.generate_flat_mode_hosts("admin", raise_on_error=True)
    assert path.read_text() == "# previous configuration\n"


async def test_explicit_pin_checks_reservation_once_per_certificate(svc, fake_db):
    _seed_bound_explicit_pin(fake_db, "192.168.1.7")
    new_key = f"zone_assignment:{MAC_B}_admin"
    fake_db.store[new_key] = {
        "zone_id": "admin",
        "device_mac": MAC_B,
        "static_ip": "192.168.1.7",
    }
    fake_db.sets["index:zone_assignment"].add(new_key)
    fake_db.store["admin_static_ip:CERT"] = {
        "ip_address": "192.168.1.7",
        "lease_time": 120,
    }
    fake_db.get = AsyncMock(wraps=fake_db.get)
    svc._lease_ip_for_mac = AsyncMock(return_value=None)
    svc._get_lease_time_for_cert = AsyncMock(return_value=None)
    assert await svc.generate_flat_mode_hosts("admin") is True
    reserved_reads = [
        call
        for call in fake_db.get.await_args_list
        if call.args == ("admin_static_ip:CERT",)
    ]
    assert (
        len(reserved_reads) == 2
    )
    svc._get_lease_time_for_cert.assert_not_awaited()


@pytest.mark.parametrize(
    "failure", [(1, "", "send failed"), OSError("command unavailable")]
)
async def test_release_command_failure_preserves_lease_for_retry(
    svc, fake_db, monkeypatch, failure
):
    monkeypatch.setattr(ds, "priv_read_async", AsyncMock(return_value=LEASES.encode()))
    write = AsyncMock()
    monkeypatch.setattr(ds, "priv_write_async", write)
    fake_db.store[f"dhcp_lease:{MAC_A}"] = {"ip_address": "192.168.1.20"}
    if isinstance(failure, Exception):
        svc.run.side_effect = failure
    else:
        svc.run.return_value = failure
    assert await svc.release_and_remove_lease(MAC_A) is False
    write.assert_not_awaited()
    assert f"dhcp_lease:{MAC_A}" in fake_db.store


async def test_ip_hint_cannot_release_another_mac(svc, fake_db, monkeypatch):
    monkeypatch.setattr(ds, "priv_read_async", AsyncMock(return_value=LEASES.encode()))
    write = AsyncMock()
    monkeypatch.setattr(ds, "priv_write_async", write)
    assert (
        await svc.release_and_remove_lease(MAC_C, lease_ip_hint="192.168.1.20") is False
    )
    write.assert_not_awaited()
    svc.run.assert_not_awaited()


@pytest.mark.parametrize("result", [None, "0", False])
async def test_release_unknown_command_result_preserves_metadata(
    svc, fake_db, monkeypatch, result
):
    monkeypatch.setattr(ds, "priv_read_async", AsyncMock(return_value=LEASES.encode()))
    write = AsyncMock()
    monkeypatch.setattr(ds, "priv_write_async", write)
    svc.run.return_value = (result, "", "")
    assert await svc.release_and_remove_lease(MAC_A) is False
    write.assert_not_awaited()


async def test_release_rechecks_target_before_writing(svc, fake_db, monkeypatch):
    moved = LEASES.replace("192.168.1.20", "192.168.1.99")
    monkeypatch.setattr(
        ds, "priv_read_async", AsyncMock(side_effect=[LEASES.encode(), moved.encode()])
    )
    write = AsyncMock()
    monkeypatch.setattr(ds, "priv_write_async", write)
    fake_db.store[f"dhcp_lease:{MAC_A}"] = {"ip_address": "192.168.1.99"}
    assert await svc.release_and_remove_lease(MAC_A) is False
    write.assert_not_awaited()
    assert fake_db.store[f"dhcp_lease:{MAC_A}"]["ip_address"] == "192.168.1.99"


async def test_release_cleanup_can_retry_after_file_row_removed(
    svc, fake_db, monkeypatch
):
    monkeypatch.setattr(ds, "priv_read_async", AsyncMock(return_value=b""))
    write = AsyncMock()
    monkeypatch.setattr(ds, "priv_write_async", write)
    key = f"dhcp_lease:{MAC_A}"
    fake_db.store[key] = {"ip_address": "192.168.1.20"}
    original = fake_db.execute_lua
    fake_db.execute_lua = AsyncMock(return_value=None)
    assert (
        await svc.release_and_remove_lease(MAC_A, lease_ip_hint="192.168.1.20") is False
    )
    assert key in fake_db.store
    fake_db.execute_lua = original
    assert (
        await svc.release_and_remove_lease(MAC_A, lease_ip_hint="192.168.1.20") is True
    )
    assert key not in fake_db.store
    write.assert_not_awaited()


async def test_release_preserves_successor_mirror_during_atomic_cleanup(
    svc, fake_db, monkeypatch
):
    monkeypatch.setattr(ds, "priv_read_async", AsyncMock(return_value=LEASES.encode()))
    monkeypatch.setattr(ds, "priv_write_async", AsyncMock())
    key = f"dhcp_lease:{MAC_A}"
    fake_db.store[key] = {"ip_address": "192.168.1.20"}
    original = fake_db.execute_lua

    async def replace_before_cleanup(script, keys, args):
        fake_db.store[key] = {"ip_address": "192.168.1.99"}
        return await original(script, keys, args)

    fake_db.execute_lua = replace_before_cleanup
    assert await svc.release_and_remove_lease(MAC_A) is True
    assert fake_db.store[key]["ip_address"] == "192.168.1.99"


async def test_unconfirmed_certificate_cannot_emit_dhcp_zone_tag(svc, fake_db):
    key = "zone_assignment:cert:S"
    fake_db.store[key] = {
        "zone_id": "admin",
        "is_active": True,
        "certificate_serial": "S",
    }
    fake_db.confirm_durable_value = AsyncMock(return_value=False)
    svc._find_mac_for_cert = AsyncMock(return_value=MAC_A)
    state = SimpleNamespace(zone_id="admin", lines=[])
    await svc._append_cert_hosts(fake_db, state, [key])
    svc._find_mac_for_cert.assert_not_awaited()
    assert state.lines == []


async def test_confirm_durable_certificate_copies_only_for_target_zone(fake_db):
    from api.network.zones.certificate_assignment import (
        active_zone_certificate_assignments,
    )

    prefix = "zone_assignment:cert:"
    for index in range(101):
        fake_db.store[f"{prefix}other-{index}"] = {
            "is_active": True,
            "zone_id": "guest",
        }
    active = {"is_active": True, "zone_id": "admin"}
    fake_db.store[f"{prefix}applied"] = {**active, "certificate_serial": "applied"}
    fake_db.store[f"{prefix}unconfirmed"] = active
    fake_db.store[f"{prefix}pending"] = {**active, "application_state": "pending"}
    fake_db.store[f"{prefix}expired"] = {
        **active,
        "expires_at": "2020-01-01T00:00:00+00:00",
    }
    fake_db.store[f"{prefix}wrong-key"] = {**active, "certificate_serial": "different"}
    fake_db.confirm_durable_value = AsyncMock(
        side_effect=lambda key, row: key.endswith(":applied")
    )
    with patch.object(fake_db, "mget", wraps=fake_db.mget) as mget:
        rows = await active_zone_certificate_assignments(
            fake_db, list(fake_db.store), "admin"
        )

    assert rows == [fake_db.store[f"{prefix}applied"]]
    assert [len(call.args[0]) for call in mget.await_args_list] == [100, 6]
    assert [call.args[0] for call in fake_db.confirm_durable_value.await_args_list] == [
        f"{prefix}applied",
        f"{prefix}unconfirmed",
    ]
