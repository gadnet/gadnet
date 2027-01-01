import time
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock

import pytest

from api.network import dhcp_verification as mod
from api.network.services.topology_detector import NetworkTopology

MAC = "aa:bb:cc:dd:ee:01"
IP = "192.168.1.60"


@pytest.mark.parametrize(
    "content,expected",
    [
        (f"set:zone_iot,{MAC}\n", "present"),
        (f"# set:zone_iot,{MAC}\n", "missing"),
        (f"set:zone_guest,{MAC}\n", "missing"),
        (f"set:zone_iot,{MAC}0\n", "missing"),
        (f" SET:ZONE_IOT,{MAC.upper()},192.168.1.60,printer,12h\n", "present"),
    ],
)
def test_host_file_evidence(tmp_path, content, expected):
    path = tmp_path / "iot.conf"
    path.write_text(content)
    assert mod.host_entry_status(path, MAC, "iot") == expected


def test_missing_and_unreadable_host_files_differ(tmp_path, monkeypatch):
    path = tmp_path / "iot.conf"
    assert mod.host_entry_status(path, MAC, "iot") == "missing"
    monkeypatch.setattr(
        type(path),
        "read_text",
        lambda *args, **kwargs: (_ for _ in ()).throw(PermissionError()),
    )
    assert mod.host_entry_status(path, MAC, "iot") == "unknown"


@pytest.mark.parametrize(
    "expiry,expected", [(101, IP), (100, None), (99, None), (0, IP)]
)
def test_only_current_leases_are_accepted(expiry, expected):
    assert (
        mod.current_lease_ip(f"{expiry} {MAC.upper()} {IP} printer *", MAC, 100)
        == expected
    )


@pytest.mark.parametrize(
    "content",
    [
        f"200 {MAC} {IP} printer *\n200 {MAC} 192.168.1.61 other *",
        f"invalid {MAC} {IP} printer *",
        f"-1 {MAC} {IP} printer *",
        f"200 {MAC} invalid printer *",
    ],
)
def test_bad_or_ambiguous_current_lease_is_not_verified(content):
    with pytest.raises(ValueError):
        mod.current_lease_ip(content, MAC, 100)


@pytest.mark.parametrize(
    "case,expected",
    [
        ("after", True),
        ("before", False),
        ("equal", None),
        ("future", None),
        ("wrong_ip", None),
        ("wrong_zone", None),
        ("failed", None),
        ("bad_time", None),
    ],
)
def test_lease_event_correlation(case, expected):
    now = datetime.now(UTC)
    info = {
        "zone": "iot",
        "zone_application": {
            "state": "configured",
            "desired_zone": "iot",
            "updated_at": (now - timedelta(minutes=2)).isoformat(),
        },
    }
    lease = {"ip_address": IP, "last_seen": (now - timedelta(minutes=1)).isoformat()}
    if case == "before":
        lease["last_seen"] = (now - timedelta(minutes=3)).isoformat()
    elif case == "equal":
        lease["last_seen"] = info["zone_application"]["updated_at"]
    elif case == "future":
        lease["last_seen"] = (now + timedelta(minutes=3)).isoformat()
    elif case == "wrong_ip":
        lease["ip_address"] = "192.168.1.61"
    elif case == "wrong_zone":
        info["zone"] = "guest"
    elif case == "failed":
        info["zone_application"]["state"] = "failed"
    elif case == "bad_time":
        lease["last_seen"] = "bad"
    assert mod.observed_after_configuration(info, lease, IP, "iot") is expected


@pytest.fixture
def live(monkeypatch, tmp_path):
    from api.core.database import db
    from api.network.zones.manager import zone_manager
    from api.network.zones.services.dhcp_service import DHCPService

    monkeypatch.setattr("api.core.config.IS_DEVELOPMENT", False)
    monkeypatch.setattr("api.core.config.IS_WINDOWS", False)
    (tmp_path / "iot.conf").write_text(f"set:zone_iot,{MAC}\n")
    monkeypatch.setattr(DHCPService, "DHCP_HOSTS_DIR", str(tmp_path))
    read = AsyncMock(
        return_value=f"{int(time.time()) + 3600} {MAC} {IP} printer *\n".encode()
    )
    monkeypatch.setattr("api.infrastructure.system.privileged.priv_read_async", read)
    get = AsyncMock(return_value={"mode": NetworkTopology.FLAT_NETWORK.value})
    monkeypatch.setattr(db, "get", get)
    now = datetime.now(UTC)
    info = {
        "zone": "iot",
        "zone_application": {
            "state": "configured",
            "desired_zone": "iot",
            "updated_at": (now - timedelta(minutes=2)).isoformat(),
        },
    }
    lease = {"ip_address": IP, "last_seen": (now - timedelta(minutes=1)).isoformat()}
    hook_records = AsyncMock(return_value=[info, lease])
    monkeypatch.setattr(db, "mget_primary", hook_records)
    zone = AsyncMock(return_value="iot")
    monkeypatch.setattr(zone_manager, "get_zone_for_ip", zone)
    monkeypatch.setattr(
        DHCPService, "_dnsmasq_dns_responds", staticmethod(lambda: True)
    )
    return read, get, zone, hook_records


@pytest.mark.asyncio
async def test_independent_observations(live):
    result = await mod.check_device_dhcp_dns(MAC.upper(), "iot", enforced=True)
    assert result.host_entry == "present"
    assert result.lease == "matches_zone"
    assert result.lease_ip == IP
    assert result.lease_after_configuration is True
    assert result.local_dns == "responds"
    assert result.scope == "host_file_current_lease_and_local_dns"
    assert "dhcp_lease_after_configuration" in mod.dhcp_dns_notes(result)


async def test_primary_redis_failure_preserves_lease_and_dns_but_not_event_order(live):
    live[3].side_effect = OSError("Redis unavailable")
    result = await mod.check_device_dhcp_dns(MAC, "iot", enforced=True)
    assert result.lease == "matches_zone"
    assert result.lease_after_configuration is None
    assert result.local_dns == "responds"


@pytest.mark.asyncio
async def test_lease_outside_requested_zone_is_not_success(live):
    live[2].return_value = "guest"
    result = await mod.check_device_dhcp_dns(MAC, "iot", enforced=True)
    assert result.lease == "outside_zone"
    assert "dhcp_lease_after_configuration" not in mod.dhcp_dns_notes(result)


@pytest.mark.asyncio
async def test_lease_read_failure_does_not_hide_other_evidence(live):
    live[0].side_effect = TimeoutError()
    result = await mod.check_device_dhcp_dns(MAC, "iot", enforced=True)
    assert result.host_entry == "present"
    assert result.lease == "unknown"
    assert result.local_dns == "responds"


@pytest.mark.asyncio
async def test_topology_failure_does_not_hide_other_evidence(live):
    live[1].side_effect = RuntimeError("storage unavailable")
    result = await mod.check_device_dhcp_dns(MAC, "iot", enforced=True)
    assert result.host_entry == "unknown"
    assert result.lease == "matches_zone"
    assert result.local_dns == "responds"


@pytest.mark.asyncio
async def test_no_current_lease_is_not_a_dns_failure(live):
    live[0].return_value = b""
    result = await mod.check_device_dhcp_dns(MAC, "iot", enforced=True)
    assert result.lease == "absent"
    assert result.local_dns == "responds"


@pytest.mark.asyncio
async def test_vlan_does_not_require_flat_host_file(live):
    live[1].return_value = {"mode": NetworkTopology.VLAN_MANAGED.value}
    result = await mod.check_device_dhcp_dns(MAC, "iot", enforced=True)
    assert result.host_entry == "not_applicable"
    assert result.lease == "matches_zone"


@pytest.mark.asyncio
@pytest.mark.parametrize("socket_error", [False, True])
async def test_dns_failure_does_not_hide_lease(live, monkeypatch, socket_error):
    from api.network.zones.services.dhcp_service import DHCPService

    def probe():
        if socket_error:
            raise OSError("DNS socket unavailable")
        return False

    monkeypatch.setattr(DHCPService, "_dnsmasq_dns_responds", staticmethod(probe))
    result = await mod.check_device_dhcp_dns(MAC, "iot", enforced=True)
    assert result.lease == "matches_zone"
    assert result.local_dns == "unavailable"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "case",
    [
        "setup",
        "development",
        "windows",
        "invalid_mac",
        "invalid_zone",
        "infrastructure",
    ],
)
async def test_inapplicable_checks_do_not_read_or_probe(live, monkeypatch, case):
    if case == "development":
        monkeypatch.setattr("api.core.config.IS_DEVELOPMENT", True)
    elif case == "windows":
        monkeypatch.setattr("api.core.config.IS_WINDOWS", True)
    mac = "invalid" if case == "invalid_mac" else MAC
    zone = (
        "../../tmp"
        if case == "invalid_zone"
        else "infrastructure" if case == "infrastructure" else "iot"
    )
    await mod.check_device_dhcp_dns(mac, zone, enforced=case != "setup")
    live[0].assert_not_awaited()
    live[1].assert_not_awaited()
