import json
from ipaddress import IPv4Address
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock
from uuid import uuid4

import pytest

from api.admin.voice import (
    connectivity_status,
    dispatcher,
    port_diagnostics,
    switch_port_status,
    wan_mtu,
    wired_port_status,
)
from api.admin.voice.command_intent import quick_plan_request
from api.admin.voice.status_reads import read_status
from api.core import config, database
from api.infrastructure.configuration.config_store import (
    DEFAULT_WIFI_SECURITY_MODES,
    get_config_store,
)
from api.network import firewall, netifaces_compat, zones
from api.network.ports import failover, link_settings, service, store, wan_config
from api.network.ports import inventory as port_inventory
from api.network.ports import zones as port_zones
from api.network.ports.inventory import Port
from api.network.switch import assignments as switch_assignments
from api.network.switch import inventory as switch_inventory
from api.network.switch import orchestrator
from api.network.switch.models import (
    PortSpeed,
    PortState,
    PortStatus,
    SwitchInfo,
    SwitchStatus,
    SwitchVlan,
    VlanAssignment,
)
from api.network.wireless import wifi_config
from api.network.wireless.wifi_config import wifi_config_manager


@pytest.mark.parametrize(
    ("prompt", "operation", "target"),
    [
        (
            "Dlaczego pojawia się komunikat o konfiguracji Wi-Fi?",
            "get_wifi_setup_prompt_status",
            None,
        ),
        (
            "Why does the Wi-Fi setup prompt appear?",
            "get_wifi_setup_prompt_status",
            None,
        ),
        (
            "Pokaż ustawienie system:default_timezone",
            "get_config_value",
            "system:default_timezone",
        ),
        (
            "Show setting system:default_timezone",
            "get_config_value",
            "system:default_timezone",
        ),
    ],
)
def test_wifi_setup_and_saved_config_intents(prompt, operation, target):
    command = quick_plan_request(prompt, "admin")
    assert (command.operation, command.target) == (operation, target)


async def test_setup_prompt_uses_safe_configuration_read(monkeypatch, tmp_path):
    hostapd = tmp_path / "hostapd.conf"
    monkeypatch.setattr(wifi_config_manager, "hostapd_config_path", hostapd)
    monkeypatch.setattr(wifi_config_manager, "_ready", True)
    priv_read = AsyncMock(
        return_value=b"ssid=private-ssid\nchannel=6\nwpa_passphrase=private-pass\n"
    )
    chmod = AsyncMock()
    monkeypatch.setattr(wifi_config, "priv_read_async", priv_read)
    monkeypatch.setattr(wifi_config, "priv_chmod_async", chmod)
    primary = SimpleNamespace(
        mget_primary=AsyncMock(
            side_effect=[
                [None],
                [{"modified_by": "private-user"}],
                ConnectionError("private-error"),
            ]
        ),
        absence_confirmed_primary=AsyncMock(return_value=True),
    )
    monkeypatch.setattr(wifi_config, "db", primary)
    operation = "get_wifi_setup_prompt_status"
    absent = await read_status(operation, "en")
    assert absent.success and absent.details["setup_prompt_eligible"] is True
    primary.mget_primary.assert_not_awaited()

    hostapd.write_bytes(b"fixture")
    hostapd.chmod(0o600)
    factory = await read_status(operation, "pl")
    assert factory.success and factory.details["setup_prompt_eligible"] is True
    configured = await read_status(operation, "en")
    assert configured.success and configured.details["setup_prompt_eligible"] is False
    assert "private" not in configured.model_dump_json()
    outage = await read_status(operation, "en")
    assert not outage.success and outage.details["setup_prompt_eligible"] is None

    hostapd.chmod(0o644)
    insecure = await read_status(operation, "pl")
    assert not insecure.success and insecure.details["setup_prompt_eligible"] is None
    chmod.assert_not_called()
    assert "private" not in insecure.model_dump_json()


async def test_saved_config_only_reads_allowlisted_primary_records(monkeypatch):
    primary = SimpleNamespace(
        mget_primary=AsyncMock(
            side_effect=[
                ["Europe/Warsaw"],
                [[{"value": "router", "label": "private label"}]],
                [None],
                [None],
                ConnectionError("private error"),
            ]
        ),
        absence_confirmed_primary=AsyncMock(side_effect=[True, False]),
    )
    monkeypatch.setattr(get_config_store(), "_get_db", AsyncMock(return_value=primary))
    operation = "get_config_value"
    secret = await read_status(operation, "en", target="security:jwt_secret")
    assert not secret.success and "jwt_secret" not in secret.message
    primary.mget_primary.assert_not_awaited()

    timezone = await read_status(operation, "en", target="system:default_timezone")
    assert timezone.success and timezone.details["value"] == "Europe/Warsaw"
    primary.mget_primary.assert_awaited_once_with(["config:system:default_timezone"])
    catalog = await read_status(operation, "pl", target="ui:device_types")
    assert (
        catalog.details["value"] == ["router"]
        and "private" not in catalog.model_dump_json()
    )

    missing = await read_status(operation, "en", target="ui:theme")
    assert not missing.success and "no saved value" in missing.message
    for _ in range(2):
        outage = await read_status(operation, "en", target="ui:theme")
        assert not outage.success and "could not be read" in outage.message
        assert "private" not in outage.message


@pytest.mark.parametrize(
    ("prompt", "operation", "target"),
    [
        ("Pokaż kraje w katalogu kanałów Wi-Fi", "get_wifi_channel_countries", None),
        ("List supported Wi-Fi countries", "get_wifi_channel_countries", None),
        ("Jakie kanały Wi-Fi są dostępne w Polsce?", "get_wifi_country_channels", "PL"),
        (
            "Which Wi-Fi channels are available for Poland?",
            "get_wifi_country_channels",
            "PL",
        ),
        ("Kanały Wi-Fi w Niemczech", "get_wifi_country_channels", "DE"),
        ("Wi-Fi channels for UK", "get_wifi_country_channels", "GB"),
        ("Wi-Fi channels for zz", "get_wifi_country_channels", "ZZ"),
        (
            "Jakie są dostępne tryby zabezpieczeń Wi-Fi?",
            "get_wifi_security_modes",
            None,
        ),
        ("Which Wi-Fi security modes are available?", "get_wifi_security_modes", None),
        ("What channel is Wi-Fi on?", "get_wifi_radio", None),
        ("Czy moje Wi-Fi używa WPA3?", "get_wifi_security", None),
    ],
)
def test_wifi_option_catalog_intents(prompt, operation, target):
    command = quick_plan_request(prompt, "admin")
    assert command is not None
    assert (command.operation, command.target) == (operation, target)


@pytest.mark.parametrize("language", ["pl", "en"])
async def test_wifi_channel_options_match_panel(language):
    from api.admin.routes.config import get_supported_countries, get_wifi_channels

    user = SimpleNamespace(username="admin")
    catalog = await read_status("get_wifi_channel_countries", language)
    assert catalog.success and catalog.details == await get_supported_countries(user)

    for country in get_config_store().get_supported_countries():
        answer = await read_status(
            "get_wifi_country_channels", language, target=country
        )
        assert answer.success and answer.details == await get_wifi_channels(
            country, user
        )
    unknown = await read_status("get_wifi_country_channels", language, target="ZZ")
    assert not unknown.success and unknown.details == {}


async def test_wifi_security_options_do_not_seed_or_use_fallback_data(monkeypatch):
    modes = [{"value": "custom", "label": "Custom", "extra": "omit"}]
    primary = AsyncMock(return_value=[modes])
    absent = AsyncMock(return_value=False)
    seed = AsyncMock()
    monkeypatch.setattr(get_config_store(), "seed_defaults", seed)
    monkeypatch.setattr(
        get_config_store(),
        "_get_db",
        AsyncMock(
            return_value=SimpleNamespace(
                mget_primary=primary, absence_confirmed_primary=absent
            )
        ),
    )
    saved = await read_status("get_wifi_security_modes", "en")
    assert saved.success and saved.details == {
        "mode_count": 1,
        "modes_preview": [{"value": "custom", "label": "Custom"}],
    }
    primary.assert_awaited_once_with(["config:ui:wifi_security_modes"])
    absent.assert_not_awaited()

    primary.return_value = [None]
    assert not (await read_status("get_wifi_security_modes", "pl")).success
    absent.return_value = True
    defaults = await read_status("get_wifi_security_modes", "pl")
    assert (
        defaults.success
        and defaults.details["modes_preview"] == DEFAULT_WIFI_SECURITY_MODES
    )
    primary.return_value = [[{"label": "Invalid"}]]
    assert not (await read_status("get_wifi_security_modes", "en")).success
    primary.side_effect = OSError("Redis unavailable")
    assert not (await read_status("get_wifi_security_modes", "en")).success
    seed.assert_not_awaited()


async def test_named_port_reads_kernel_and_saved_settings_without_resolving_redis_for_interface(
    monkeypatch,
):
    port = Port(
        "eth1",
        "02:00:00:00:00:01",
        "builtin",
        master="br-lan",
        carrier=True,
        admin_up=True,
        speed_mbps=1000,
        duplex="full",
        mtu=1500,
    )
    roles = {"WAN_IFACE": "eth0", "IFACE_DETECT_STATUS": "ok"}
    snapshot = AsyncMock(return_value=([port], roles, {}))
    monkeypatch.setattr(service, "snapshot", snapshot)
    monkeypatch.setattr(wired_port_status, "read_interface_roles", lambda: roles)
    saved = Mock(
        return_value={port.mac: link_settings.LinkSettings(mtu=1492, link="1000-full")}
    )
    monkeypatch.setattr(link_settings, "read_saved", saved)
    labels = AsyncMock()
    monkeypatch.setattr(wired_port_status, "_confirmed_labels", labels)

    answer = await read_status("get_wired_port_status", "pl", target="ETH1")
    assert answer.success and answer.details == {
        "state": "observed",
        "interface": "eth1",
        "role": service.effective_role(port, wan="eth0", pins={}, trunk=None),
        "bridge": "br-lan",
        "admin_up": True,
        "carrier": True,
        "speed_mbps": 1000,
        "duplex": "full",
        "mtu": 1500,
        "saved_link_mode": "1000-full",
        "saved_mtu": 1492,
    }
    assert "negocjacja ograniczona do 1000 Mb/s" in answer.message
    assert port.mac not in answer.model_dump_json()
    labels.assert_not_awaited()

    saved.side_effect = OSError("private config path")
    port.carrier = False
    answer = await read_status("get_wired_port_status", "en", target="eth1")
    assert answer.success and answer.details["saved_mtu"] is None
    assert answer.details["carrier"] is False and answer.details["speed_mbps"] is None
    assert answer.details["duplex"] is None and answer.details["mtu"] == 1500
    assert "private config path" not in answer.model_dump_json()
    assert "Saved MTU — unavailable" in answer.message


async def test_named_port_reads_fresh_alias_and_distinguishes_ambiguity_from_storage_failure(
    monkeypatch,
):
    first = Port("eth1", "02:00:00:00:00:01", "builtin", mtu=1500)
    second = Port("eth2", "02:00:00:00:00:02", "usb", mtu=9000)
    roles = {"WAN_IFACE": "eth0"}
    monkeypatch.setattr(
        service, "snapshot", AsyncMock(return_value=([first, second], roles, {}))
    )
    role_read = Mock(return_value=roles)
    monkeypatch.setattr(wired_port_status, "read_interface_roles", role_read)
    monkeypatch.setattr(link_settings, "read_saved", dict)
    labels = AsyncMock(
        side_effect=[
            [{first.mac: {"name": "Łącze biura", "description": "private label note"}}],
            [{first.mac: {"name": "Łącze biura"}, second.mac: {"name": "Lacze biura"}}],
            OSError("private Redis failure"),
            [None],
        ]
    )
    monkeypatch.setattr(
        wired_port_status,
        "get_db",
        lambda: SimpleNamespace(mget_confirmed_records=labels),
    )

    async def read():
        return await read_status("get_wired_port_status", "pl", target="LACZE BIURA")

    unique = await read()
    assert unique.success and unique.details["interface"] == "eth1"
    assert unique.details["saved_link_mode"] == "auto"
    assert "private label note" not in unique.model_dump_json()
    assert (await read()).details == {"state": "ambiguous"}
    assert (await read()).details == {"state": "labels_unavailable"}
    assert (await read()).details == {"state": "not_found"}
    assert labels.await_count == 4
    assert all(call.args == ([store.LABELS_KEY],) for call in labels.await_args_list)

    role_read.return_value = {"WAN_IFACE": "eth1"}
    invalidated = await read_status("get_wired_port_status", "en", target="eth1")
    assert invalidated.details == {"state": "unavailable"}


async def test_port_diagnostics_summarizes_checked_failures_without_raw_adapter_data(
    monkeypatch,
):
    observed = AsyncMock(
        return_value=[
            {
                "id": "usb2_bottleneck",
                "severity": "warning",
                "params": {"port": "eth2"},
            },
            {
                "id": "loop_blocked",
                "severity": "critical",
                "params": {"port": "eth1", "bridge": "br-lan"},
            },
            {
                "id": "no_driver",
                "severity": "warning",
                "params": {"usb_id": "private", "product": "untrusted description"},
            },
            {"id": "wan_rp_filter", "severity": "ok", "params": {"mode": 2}},
            {"id": "unmapped", "severity": "critical", "params": {"data": "private"}},
        ]
    )
    monkeypatch.setattr(port_diagnostics, "read_live_port_checks", observed)
    answer = await read_status("get_wired_port_diagnostics", "pl")
    assert answer.success and answer.details["issues"] == 3
    assert [row["id"] for row in answer.details["checks"]] == [
        "loop_blocked",
        "usb2_bottleneck",
        "no_driver",
        "wan_rp_filter",
    ]
    assert answer.message.startswith("Port eth1 jest w stanie blokowania")
    assert "private" not in answer.model_dump_json()
    assert "untrusted description" not in answer.model_dump_json()

    observed.return_value = [
        {"id": "wan_rp_filter", "severity": "ok", "params": {"mode": 2}}
    ]
    healthy = await read_status("get_wired_port_diagnostics", "en")
    assert healthy.success and healthy.details["issues"] == 0
    assert "reverse-path filtering mode — loose" in healthy.message

    observed.side_effect = OSError("private diagnostic error")
    unavailable = await read_status("get_wired_port_diagnostics", "en")
    assert not unavailable.success and "did not return usable" in unavailable.message
    assert "private" not in unavailable.model_dump_json()
    assert observed.await_count == 3


@pytest.mark.parametrize(
    "prompt",
    [
        "Czy most br-lan blokuje porty?",
        "Pokaż blokady portów mostu br-lan",
        "Show blocked ports on bridge br-lan",
    ],
)
def test_bridge_blocking_intent(prompt):
    command = quick_plan_request(prompt, "admin")
    assert command.operation == "get_loop_guard_status"
    assert command.target == "br-lan"


@pytest.mark.parametrize(
    "prompt,target",
    [
        ("Czy most br-lan działa?", "br-lan"),
        ("Pokaż porty mostu br-lan", "br-lan"),
        ("Is bridge br-Office up?", "br-Office"),
        ("Show interfaces on bridge br-lan", "br-lan"),
    ],
)
def test_named_bridge_intent(prompt, target):
    command = quick_plan_request(prompt, "admin")
    assert command.operation == "get_bridge_health"
    assert command.target == target


@pytest.mark.asyncio
async def test_named_bridge_reads_state_and_members_from_one_inventory(monkeypatch):
    read = AsyncMock(
        return_value=[
            {
                "ifname": "br-lan",
                "flags": ["UP", "LOWER_UP"],
                "linkinfo": {"info_kind": "bridge"},
                "address": "private",
            },
            {"ifname": "wlan0", "master": "br-lan"},
            {"ifname": "eth2.40", "master": "br-lan"},
            {"ifname": "eth1", "master": "br-other"},
        ]
    )
    monkeypatch.setattr(connectivity_status, "read_command_json_rows", read)
    result = await read_status("get_bridge_health", "pl", target="br-lan")
    assert result.success
    assert result.details == {
        "basis": "kernel_link_inventory",
        "bridge": "br-lan",
        "admin_up": True,
        "carrier": True,
        "member_count": 2,
        "members": ["eth2.40", "wlan0"],
    }
    assert "private" not in result.model_dump_json()
    read.assert_awaited_once_with(["ip", "-j", "-d", "link", "show"])


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "flags, admin_up, carrier",
    [([], False, None), (["UP"], True, False), (None, None, None)],
)
async def test_named_bridge_empty_members_and_separate_link_status(
    monkeypatch, flags, admin_up, carrier
):
    read = AsyncMock(
        return_value=[
            {"ifname": "br-lan", "flags": flags, "linkinfo": {"info_kind": "bridge"}}
        ]
    )
    monkeypatch.setattr(connectivity_status, "read_command_json_rows", read)
    result = await read_status("get_bridge_health", "en", target="br-lan")
    assert result.success
    assert result.details["admin_up"] is admin_up
    assert result.details["carrier"] is carrier
    assert result.details["member_count"] == 0


@pytest.mark.asyncio
async def test_named_bridge_distinguishes_unavailable_and_non_bridge(monkeypatch):
    read = AsyncMock(
        side_effect=[
            OSError("private"),
            [{"ifname": "eth2", "linkinfo": {"info_kind": "vlan"}}],
        ]
    )
    monkeypatch.setattr(connectivity_status, "read_command_json_rows", read)
    unavailable = await read_status("get_bridge_health", "en", target="eth2")
    assert not unavailable.success and "unavailable" in unavailable.message
    assert "private" not in unavailable.model_dump_json()
    absent = await read_status("get_bridge_health", "en", target="eth2")
    assert not absent.success and "No Linux bridge" in absent.message


@pytest.mark.asyncio
async def test_loop_guard_status_reports_partial_evidence(monkeypatch):
    from api.network.ports.loop_guard import loop_guard

    observation = AsyncMock(
        return_value={
            "mode": "alert",
            "running": True,
            "initial_recovery_complete": True,
            "bridges": [
                {
                    "bridge": "br-lan",
                    "unavailable_port_states": 1,
                    "blocking_ports": [
                        {
                            "port": "eth2",
                            "tracked_by_guard": False,
                            "release_pending": False,
                        }
                    ],
                    "unconfirmed_guard_blocks": ["eth3"],
                }
            ],
        }
    )
    monkeypatch.setattr(loop_guard, "observe", observation)
    operation = "get_loop_guard_status"
    answer = await read_status(operation, "en", target="br-lan")
    observation.assert_awaited_once_with("br-lan")
    assert answer.success and "br-lan / eth2" in answer.message
    assert "source of the block unconfirmed" in answer.message
    assert (
        "br-lan / eth3" in answer.message
        and "without confirmed kernel blocking" in answer.message
    )
    assert "Some port states are unavailable" in answer.message
    observation.side_effect = OSError("private sysfs path")
    unavailable = await read_status(operation, "pl")
    assert not unavailable.success and "niedostępny" in unavailable.message
    assert "private sysfs path" not in unavailable.model_dump_json()


@pytest.mark.parametrize(
    ("interface", "addresses", "ipv4_assigned"),
    [
        ("ppp0", (IPv4Address("192.0.2.9"),), True),
        ("ppp0", (), False),
        ("ppp0", None, None),
        ("old-wan", (IPv4Address("192.0.2.99"),), None),
    ],
)
async def test_wan_connection_keeps_credentials_and_unrelated_interfaces_out(
    monkeypatch, interface, addresses, ipv4_assigned
):
    port = Port("eth1", "02:00:00:00:00:01", "builtin", carrier=True)
    monkeypatch.setattr(
        service,
        "snapshot",
        AsyncMock(
            return_value=(
                [port],
                {
                    "WAN_IFACE": "eth1",
                    "WAN_L3_IFACE": "ppp0",
                    "WAN_STATE": "carrier-unapproved",
                },
                {},
            )
        ),
    )
    monkeypatch.setattr(service, "household_active", lambda: True)
    monkeypatch.setattr(
        wan_config,
        "read_config",
        lambda: wan_config.WanConfig(
            mode="pppoe",
            vlan_id=34,
            pppoe_user="private-user",
            mac_clone="private-mac",
        ),
    )
    password = AsyncMock(return_value="private-password")
    monkeypatch.setattr(wan_config, "stored_password", password)
    monkeypatch.setattr(
        dispatcher, "_read_local_wan_ipv4s", lambda: (interface, addresses)
    )

    result = await read_status("get_wan_connection_status", "en")

    assert result.success and result.details == {
        "configured_mode": "pppoe",
        "configured_vlan_id": 34,
        "physical_interface": "eth1",
        "carrier": True,
        "physical_link": {"speed_mbps": None, "duplex": None, "mtu": None},
        "wan_interface": "ppp0",
        "ipv4_assigned": ipv4_assigned,
        "wan_port_requires_approval": True,
    }
    assert "private" not in result.model_dump_json()
    assert "192.0.2." not in result.model_dump_json()
    assert "old-wan" not in result.model_dump_json()
    password.assert_not_awaited()


async def test_wan_connection_reads_only_active_physical_link_each_time(monkeypatch):
    active = Port(
        "eth1",
        "02:00:00:00:00:01",
        "builtin",
        carrier=True,
        speed_mbps=1000,
        duplex="full",
        mtu=1500,
    )
    standby = Port(
        "eth2",
        "02:00:00:00:00:02",
        "usb",
        carrier=True,
        speed_mbps=2500,
        duplex="half",
        mtu=9000,
    )
    roles = {
        "WAN_IFACE": active.name,
        "WAN_L3_IFACE": "ppp0",
        "WAN2_IFACE": standby.name,
    }
    snapshot = AsyncMock(
        side_effect=[
            ([active, standby], roles, {}),
            ([standby], roles, {}),
            ([active, standby], roles, {}),
        ]
    )
    monkeypatch.setattr(service, "snapshot", snapshot)
    monkeypatch.setattr(wan_config, "read_config", lambda: None)
    monkeypatch.setattr(dispatcher, "_read_local_wan_ipv4s", lambda: ("ppp0", ()))

    answer = await read_status("get_wan_connection_status", "pl")
    assert answer.details["physical_link"] == {
        "speed_mbps": 1000,
        "duplex": "full",
        "mtu": 1500,
    }
    assert "Prędkość łącza na porcie — 1000 Mb/s" in answer.message
    assert "Dupleks — pełny" in answer.message
    assert "MTU portu fizycznego — 1500 B" in answer.message

    missing = await read_status("get_wan_connection_status", "en")
    assert missing.details["physical_link"] == {
        "speed_mbps": None,
        "duplex": None,
        "mtu": None,
    }
    assert "Physical port link speed — unavailable" in missing.message
    assert "2500" not in missing.message and "9000" not in missing.message

    active.carrier = False
    down = await read_status("get_wan_connection_status", "en")
    assert down.details["physical_link"] == {
        "speed_mbps": None,
        "duplex": None,
        "mtu": 1500,
    }
    assert "no link detected" in down.message
    assert "Duplex — unavailable" in down.message
    assert "Physical port MTU — 1500 B" in down.message
    assert snapshot.await_count == 3


async def test_wan_mtu_reads_live_and_saved_values_on_each_request(monkeypatch):
    roles = {"WAN_IFACE": "eth1", "WAN_L3_IFACE": "ppp0", "IFACE_DETECT_STATUS": "ok"}
    rows = [
        {"ifname": "eth1", "ifindex": 2, "mtu": 1512},
        {"ifname": "ppp0", "ifindex": 3, "mtu": 1492},
        {"ifname": "eth2", "ifindex": 4, "mtu": 9000},
    ]
    mac = "02:00:00:00:00:01"
    monkeypatch.setattr(wan_mtu, "read_interface_roles", lambda: dict(roles))
    kernel = AsyncMock(return_value=rows)
    monkeypatch.setattr(wan_mtu, "read_command_json_rows", kernel)
    monkeypatch.setattr(
        port_inventory, "read_port", lambda name: Port(name, mac, "builtin", ifindex=2)
    )
    saved = Mock(
        return_value={store.LINK_KEY: f"{mac}=mtu:1516 02:00:00:00:00:02=mtu:9000"}
    )
    monkeypatch.setattr(config, "_find_system_conf_path", lambda: "test.conf")
    monkeypatch.setattr(config, "_read_system_conf", saved)

    answer = await read_status("get_wan_interface_mtu", "pl")
    assert answer.success and answer.details == {
        "state": "observed",
        "physical_interface": "eth1",
        "physical_mtu": 1512,
        "logical_interface": "ppp0",
        "logical_mtu": 1492,
        "saved_port_mtu": 1516,
        "saved_port_setting_checked": True,
    }
    assert "MTU interfejsu logicznego WAN (ppp0) — 1492 B" in answer.message
    assert mac not in answer.model_dump_json()
    assert "9000" not in answer.model_dump_json()
    kernel.assert_awaited_once_with(["ip", "-j", "link", "show"])
    saved.assert_called_once_with("test.conf")

    kernel.return_value = rows[:1]
    saved.return_value = {}
    unavailable_link = await read_status("get_wan_interface_mtu", "en")
    assert unavailable_link.details["logical_mtu"] is None
    assert "Logical WAN interface MTU (ppp0) — unavailable" in unavailable_link.message
    assert "Saved port MTU — no explicit setting" in unavailable_link.message
    assert kernel.await_count == saved.call_count == 2


async def test_wan_mtu_does_not_apply_saved_settings_to_replaced_port(monkeypatch):
    roles = {"WAN_IFACE": "eth1", "IFACE_DETECT_STATUS": "ok"}
    monkeypatch.setattr(wan_mtu, "read_interface_roles", lambda: roles)
    monkeypatch.setattr(
        wan_mtu,
        "read_command_json_rows",
        AsyncMock(return_value=[{"ifname": "eth1", "ifindex": 2, "mtu": 1500}]),
    )
    monkeypatch.setattr(
        port_inventory,
        "read_port",
        lambda name: Port(name, "02:00:00:00:00:01", "builtin", ifindex=4),
    )
    saved = Mock()
    monkeypatch.setattr(config, "_read_system_conf", saved)

    answer = await read_status("get_wan_interface_mtu", "en")
    assert answer.success and answer.details["saved_port_setting_checked"] is False
    assert answer.details["physical_mtu"] == answer.details["logical_mtu"] == 1500
    assert "Saved port MTU — unavailable" in answer.message
    saved.assert_not_called()


@pytest.mark.parametrize(
    ("roles", "subsequent", "state"),
    [
        ({"IFACE_DETECT_STATUS": "ok"}, None, "no_wan"),
        ({}, None, "unavailable"),
        (
            {"WAN_IFACE": "eth1", "WAN_L3_IFACE": "ppp0"},
            {"WAN_IFACE": "eth2", "WAN_L3_IFACE": "ppp1"},
            "unavailable",
        ),
    ],
)
async def test_wan_mtu_rejects_unconfirmed_role_evidence(
    monkeypatch, roles, subsequent, state
):
    mock_roles = Mock(side_effect=[roles, subsequent])
    monkeypatch.setattr(wan_mtu, "read_interface_roles", mock_roles)
    read = AsyncMock(return_value=[{"ifname": "ppp0", "mtu": 1492}])
    monkeypatch.setattr(wan_mtu, "read_command_json_rows", read)
    answer = await read_status("get_wan_interface_mtu", "pl")
    assert answer.details == {"state": state}
    assert answer.success is (state == "no_wan")
    assert read.await_count == int(subsequent is not None)


@pytest.mark.parametrize(
    "prompt",
    [
        "Pokaż adresy obu łączy WAN",
        "Jaki jest adres zapasowego łącza WAN?",
        "Które łącze WAN jest aktywne?",
        "What is the standby WAN IP?",
        "Which WAN uplink is active?",
    ],
)
def test_wan_uplink_questions_keep_device_and_generic_wan_intents_distinct(prompt):
    from api.admin.voice.assistant_session import direct_request

    conversation = uuid4()
    for question, operation in (
        ("Jaki mam adres IP?", "get_device"),
        ("Jaki jest adres WAN?", "get_wan_address"),
        ("Jaki jest mój adres WAN?", "get_wan_address"),
        (prompt, "get_wan_uplink_addresses"),
    ):
        intent = direct_request(question, "admin", conversation)
        assert intent is not None
        assert intent.operation == operation


@pytest.mark.parametrize(
    ("flags", "addresses", "expected"),
    [
        (
            ["UP", "BROADCAST"],
            [
                {"local": "198.51.100.70", "prefixlen": 26},
                {"local": "203.0.113.1", "prefixlen": 31},
                {"local": "198.51.100.1", "prefixlen": 24, "valid_life_time": 0},
            ],
            [
                {
                    "local": "198.51.100.70",
                    "subnet": "198.51.100.64/26",
                    "netmask": "255.255.255.192",
                    "peer": None,
                },
                {
                    "local": "203.0.113.1",
                    "subnet": "203.0.113.0/31",
                    "netmask": "255.255.255.254",
                    "peer": None,
                },
            ],
        ),
        (
            ["UP", "POINTOPOINT"],
            [{"local": "192.0.2.1", "address": "198.51.100.1", "prefixlen": 32}],
            [
                {
                    "local": "192.0.2.1",
                    "subnet": None,
                    "netmask": None,
                    "peer": "198.51.100.1/32",
                }
            ],
        ),
        (
            ["UP", "POINTOPOINT"],
            [{"local": "192.0.2.1", "prefixlen": 32}],
            [{"local": "192.0.2.1", "subnet": None, "netmask": None, "peer": None}],
        ),
        (["UP"], [], []),
    ],
)
async def test_wan_ipv4_subnet_reads_active_logical_assignment(
    monkeypatch, flags, addresses, expected
):
    roles = {
        "IFACE_DETECT_STATUS": "ok",
        "WAN_IFACE": "eth0",
        "WAN_L3_IFACE": "wanv43",
    }
    monkeypatch.setattr(config, "read_interface_roles", Mock(return_value=roles))
    payload = [
        {
            "ifname": "wanv43",
            "flags": flags,
            "addr_info": [
                {"family": "inet", "scope": "global", **address}
                for address in addresses
            ],
        }
    ]
    runner = AsyncMock(return_value=(0, json.dumps(payload).encode(), b""))
    monkeypatch.setattr(
        "api.infrastructure.system.subprocess_manager.run_command_with_timeout", runner
    )

    answer = await read_status("get_wan_ipv4_subnet", "pl")

    assert answer.success
    assert answer.details == {"wan_interface": "wanv43", "assignments": expected}
    runner.assert_awaited_once_with(
        ["ip", "-j", "-4", "address", "show", "dev", "wanv43"],
        timeout=0.8,
        quiet_timeout=True,
    )
    if "POINTOPOINT" in flags:
        assert "drugi koniec łącza punkt–punkt" in answer.message
        assert "maska" not in answer.message
    elif expected:
        assert "maska 255.255.255.192" in answer.message


@pytest.mark.parametrize("state", ["changing", "no_role", "unknown", "bad_prefix"])
async def test_wan_ipv4_subnet_distinguishes_unavailable_and_absent(monkeypatch, state):
    assigned = {"IFACE_DETECT_STATUS": "ok", "WAN_IFACE": "eth0"}
    samples = {
        "changing": [assigned, {**assigned, "WAN_IFACE": "eth1"}],
        "no_role": [{"IFACE_DETECT_STATUS": "ok"}],
        "unknown": [{}],
        "bad_prefix": [assigned, assigned],
    }
    monkeypatch.setattr(
        config, "read_interface_roles", Mock(side_effect=samples[state])
    )
    kernel = AsyncMock(
        return_value=[
            {
                "ifname": "eth0",
                "flags": [],
                "addr_info": [
                    {
                        "local": "198.51.100.7",
                        "prefixlen": 36,
                        "family": "inet",
                        "scope": "global",
                    }
                ],
            }
        ]
    )
    monkeypatch.setattr(dispatcher, "read_command_json_rows", kernel)

    answer = await read_status("get_wan_ipv4_subnet", "en")

    assert answer.success == (state == "no_role")
    if state == "no_role":
        assert answer.details["wan_interface"] is None
    else:
        assert not answer.details
    if state in {"unknown", "no_role"}:
        kernel.assert_not_awaited()


@pytest.mark.parametrize(
    "question",
    [
        "Jaka jest podsieć IPv4 na WAN-ie?",
        "Pokaż prefiks IPv4 na WAN",
        "What is my WAN subnet mask?",
        "What's the WAN IPv4 prefix length?",
    ],
)
def test_wan_subnet_intent_follows_device_and_wan_ip_questions(question):
    from api.admin.voice.assistant_session import direct_request

    conversation = uuid4()
    for prompt, operation in (
        ("Jaki mam adres IP?", "get_device"),
        ("Jaki jest adres WAN?", "get_wan_address"),
        (question, "get_wan_ipv4_subnet"),
    ):
        intent = direct_request(prompt, "admin", conversation)
        assert intent is not None
        assert intent.operation == operation


@pytest.mark.parametrize("role_state", ["stable", "single", "changing", "unreadable"])
async def test_wan_uplink_addresses_observe_recorded_l3_roles(monkeypatch, role_state):
    roles = {
        "IFACE_DETECT_STATUS": "ok",
        "WAN_IFACE": "eth0",
        "WAN_L3_IFACE": "wanv43",
    }
    if role_state != "single":
        roles.update(STANDBY_WAN_IFACE="eth1", STANDBY_WAN_L3_IFACE="eth1")
    next_roles = (
        {
            **roles,
            "WAN_IFACE": "eth1",
            "WAN_L3_IFACE": "eth1",
            "STANDBY_WAN_L3_IFACE": "wanv43",
        }
        if role_state == "changing"
        else roles
    )
    read_roles = Mock(side_effect=[roles, next_roles])
    monkeypatch.setattr(config, "read_interface_roles", read_roles)

    def local_ip(name):
        if name == "eth1" and role_state == "unreadable":
            raise OSError("interface disappeared")
        return {
            netifaces_compat.AF_INET: (
                [{"addr": "192.0.2.42"}, {"addr": "169.254.1.1"}]
                if name == "wanv43"
                else []
            )
        }

    read = Mock(side_effect=local_ip)
    monkeypatch.setattr(netifaces_compat, "ifaddresses", read)
    result = await read_status("get_wan_uplink_addresses", "pl")
    assert read_roles.call_count == 2
    assert [entry.args[0] for entry in read.call_args_list] == (
        ["wanv43"] if role_state == "single" else ["wanv43", "eth1"]
    )
    if role_state == "changing":
        assert not result.success and result.details == {}
        return
    assert result.success
    assert result.details["active"] == {
        "interface": "wanv43",
        "state": "assigned",
        "ipv4": ["192.0.2.42"],
    }
    expected = {
        "single": {"interface": None, "state": "no_role", "ipv4": None},
        "stable": {"interface": "eth1", "state": "unassigned", "ipv4": []},
        "unreadable": {"interface": "eth1", "state": "unavailable", "ipv4": None},
    }
    assert result.details["standby"] == expected[role_state]


@pytest.mark.parametrize("language", ["pl", "en"])
async def test_switch_port_keeps_live_and_saved_vlan_evidence_separate(
    monkeypatch, language
):
    switch = SwitchInfo(
        ip="192.0.2.19", mac="AA:00:00:00:00:01", model="Core", managed=True
    )
    observed_at = "2026-12-03T08:03:00+00:00"
    read = AsyncMock(
        side_effect=[
            SwitchStatus(
                switch=switch,
                connected=True,
                last_sync=observed_at,
                port_status=[
                    PortStatus(
                        port=3, state=PortState.UP, speed=PortSpeed.SPEED_1G, vlan_id=25
                    )
                ],
                vlans=[
                    SwitchVlan(vlan_id=25, ports=[VlanAssignment(port=3)]),
                    SwitchVlan(vlan_id=50, ports=[VlanAssignment(port=3, tagged=True)]),
                ],
            ),
            SwitchStatus(
                switch=switch, connected=False, error="private switch failure"
            ),
            SwitchStatus(
                switch=switch,
                connected=True,
                last_sync=observed_at,
                port_status=[PortStatus(port=3, state=PortState.DOWN)],
                vlan_error="private error",
            ),
        ]
    )
    inventory = AsyncMock(return_value=[switch])
    monkeypatch.setattr(
        orchestrator,
        "switch_orchestrator",
        SimpleNamespace(get_all_switches=inventory, get_switch_status=read),
    )
    saved = AsyncMock(
        side_effect=[
            [{switch.mac: {"ports": {"3": {"vlan_id": 42, "zone_id": "iot"}}}}],
            [{switch.mac: {"ports": {}}}],
            ConnectionError(),
        ]
    )
    monkeypatch.setattr(
        switch_assignments, "db", SimpleNamespace(mget_confirmed_records=saved)
    )

    both = await switch_port_status.managed_switch_port_snapshot(language, "core", 3)
    assert both.success
    assert both.details["saved"] == {"assigned": True, "vlan_id": 42, "zone_id": "iot"}
    assert both.details["observation"] == {
        "carrier": True,
        "observed_at": observed_at,
        "speed_mbps": 1000,
        "pvid": 25,
        "vlan_memberships": [
            {"vlan_id": 25, "tagged": False},
            {"vlan_id": 50, "tagged": True},
        ],
        "vlan_membership_count": 2,
    }
    saved_only = await switch_port_status.managed_switch_port_snapshot(
        language, switch.ip, 3
    )
    assert saved_only.success and saved_only.details["saved"] == {"assigned": False}
    assert (
        "observation" not in saved_only.details and "private" not in saved_only.message
    )
    live_only = await switch_port_status.managed_switch_port_snapshot(language, None, 3)
    assert live_only.success and live_only.details["observation"]["carrier"] is False
    assert (
        "vlan_memberships" not in live_only.details["observation"]
        and "saved" not in live_only.details
    )
    assert "private" not in live_only.message
    assert read.await_count == 3

    inventory.return_value = [
        switch,
        switch.model_copy(update={"ip": "192.0.2.20", "mac": "AA:00:00:00:00:02"}),
    ]
    ambiguous = await switch_port_status.managed_switch_port_snapshot(
        language, "Core", 3
    )
    unknown = await switch_port_status.managed_switch_port_snapshot(
        language, "192.0.2.99", 3
    )
    assert not ambiguous.success and not unknown.success
    assert read.await_count == saved.await_count == 3


@pytest.mark.parametrize("language", ["pl", "en"])
async def test_switch_status_separates_registration_sessions_and_observations(
    monkeypatch, language
):
    known = [SimpleNamespace(mac="aa:00:00:00:00:01", ip="192.0.2.19")]
    other = SimpleNamespace(mac="aa:00:00:00:00:02", name="private LLDP name")
    registry = AsyncMock(return_value=[{"private-mac": {"token": "private-secret"}}])
    inventory = AsyncMock(return_value=[*known, other, other])
    monkeypatch.setattr(
        database, "get_db", lambda: SimpleNamespace(mget_confirmed_records=registry)
    )
    monkeypatch.setattr(switch_inventory, "switch_inventory", inventory)
    monkeypatch.setattr(
        orchestrator,
        "switch_orchestrator",
        SimpleNamespace(
            get_all_switches=AsyncMock(return_value=known),
            connected_macs=lambda: {"AA:00:00:00:00:01"},
        ),
    )
    monkeypatch.setattr(orchestrator, "auto_sync_allowed", lambda: False)

    result = await read_status("get_managed_switch_status", language)

    assert result.success and result.details == {
        "known_switches": 1,
        "management_sessions": 1,
        "registered_by_address": 1,
        "other_observed_switches": 1,
        "auto_sync_allowed": False,
    }
    assert "private" not in result.model_dump_json()
    assert known[0].ip not in result.model_dump_json()
    registry.assert_awaited_once_with([orchestrator.SWITCH_REGISTERED_KEY])
    inventory.assert_awaited_once_with(known)


async def test_switch_status_distinguishes_empty_sources_from_unavailable(monkeypatch):
    registry = AsyncMock(side_effect=[[None], OSError("private error")])
    inventory = AsyncMock(side_effect=[[], OSError("private error")])
    monkeypatch.setattr(
        database, "get_db", lambda: SimpleNamespace(mget_confirmed_records=registry)
    )
    monkeypatch.setattr(switch_inventory, "switch_inventory", inventory)
    monkeypatch.setattr(
        orchestrator,
        "switch_orchestrator",
        SimpleNamespace(
            get_all_switches=AsyncMock(return_value=[]),
            connected_macs=set,
        ),
    )
    monkeypatch.setattr(orchestrator, "auto_sync_allowed", lambda: True)

    empty = await read_status("get_managed_switch_status", "en")
    unavailable = await read_status("get_managed_switch_status", "en")

    assert empty.details["registered_by_address"] == 0
    assert empty.details["other_observed_switches"] == 0
    assert unavailable.details["registered_by_address"] is None
    assert unavailable.details["other_observed_switches"] is None
    assert "unavailable" in unavailable.message
    assert "private" not in unavailable.model_dump_json()


async def test_wifi_health_probes_ap_interfaces_even_without_a_channel(monkeypatch):
    from api.infrastructure.system.command_executor import CommandExecutor
    from api.network.wireless import radio_status

    interfaces = b"""phy#0
    Interface wlan0
        type AP
    Interface wlan1
        type AP
        channel 36 (5180 MHz), width: 80 MHz
    Interface wlan2
        type AP
    Interface station0
        type managed
    Interface vlan_child
        type AP/VLAN
"""
    iw = AsyncMock(return_value=(0, interfaces, b""))
    monkeypatch.setattr(radio_status, "run_command_with_timeout", iw)
    service_read = AsyncMock(return_value="started")
    monkeypatch.setattr(wifi_config_manager, "hostapd_rc_status", service_read)

    async def execute(*, cmd, command_type, ignore_errors, timeout_seconds):
        readings = {
            "wlan0": "state=DFS\ncac_time_left_seconds=24\nssid[0]=private\n",
            "wlan1": "state=ENABLED\ncac_time_left_seconds=N/A\n",
            "wlan2": "state=DFS\nstate=DISABLED\n",
        }
        assert cmd[:2] == ["hostapd_cli", "-i"] and cmd[-1] == "status"
        assert (command_type, ignore_errors, timeout_seconds) == ("device", True, 1.5)
        return SimpleNamespace(return_code=0, stdout=readings[cmd[2]], stderr="")

    command = AsyncMock(side_effect=execute)
    monkeypatch.setattr(CommandExecutor, "execute_validated_command", command)

    result = await connectivity_status.wifi_health_snapshot("en")

    assert result.success
    assert result.details == {
        "openrc_hostapd_state": "started",
        "kernel_interfaces_available": True,
        "access_points": [
            {"interface": "wlan0", "state": "DFS", "cac_left_seconds": 24},
            {"interface": "wlan1", "state": "ENABLED", "cac_left_seconds": None},
            {"interface": "wlan2", "state": None, "cac_left_seconds": None},
        ],
    }
    assert "private" not in repr(result)
    assert "remaining: 24 s" in result.message
    assert "wlan2 — no state reading" in result.message
    assert command.await_count == 3
    service_read.assert_awaited_once_with(timeout=1.5)


@pytest.mark.parametrize(
    ("exit_code", "service_state", "success"),
    [(1, "", False), (1, "stopped", True), (0, "", True)],
)
async def test_wifi_health_keeps_failed_read_separate_from_no_interfaces(
    monkeypatch, exit_code, service_state, success
):
    from api.network.wireless import radio_status

    monkeypatch.setattr(
        radio_status,
        "run_command_with_timeout",
        AsyncMock(return_value=(exit_code, b"", b"")),
    )
    monkeypatch.setattr(
        wifi_config_manager, "hostapd_rc_status", AsyncMock(return_value=service_state)
    )
    result = await connectivity_status.wifi_health_snapshot("en")

    assert result.success is success
    assert result.details["kernel_interfaces_available"] is (exit_code == 0)
    assert ("no interfaces" in result.message) is (exit_code == 0)
    assert ("Kernel interface data is unavailable" in result.message) is (
        exit_code == 1
    )


@pytest.mark.parametrize(
    (
        "listed",
        "restricted",
        "iface",
        "hairpin_mode",
        "expected_zone",
        "expected_hairpin",
    ),
    [
        (True, False, "wlan0", "1", "allowed", True),
        (True, True, "wlan0", "0", "restricted", False),
        (False, True, "wlan0", "invalid", "absent", None),
        (True, False, "..", "1", "allowed", None),
    ],
)
async def test_guest_wifi_policy_projects_each_source(
    monkeypatch,
    tmp_path,
    listed,
    restricted,
    iface,
    hairpin_mode,
    expected_zone,
    expected_hairpin,
):
    from api.core.config import SYSTEM_CONFIG
    from api.network.wireless import radio_status
    from api.network.zones.manager import zone_manager

    zone_list = [SimpleNamespace(zone_id="guest")] if listed else []
    monkeypatch.setattr(zone_manager, "_initialized", True)
    monkeypatch.setattr(zone_manager, "list_zones", AsyncMock(return_value=zone_list))
    monkeypatch.setitem(
        SYSTEM_CONFIG, "ZONE_CLIENT_ISOLATION_ZONES", "guest,iot" if restricted else ""
    )
    config_read = AsyncMock(
        return_value=f"interface={iface}\nap_isolate=1\nssid=private\nbss=wlan1\nap_isolate=0\n"
    )
    monkeypatch.setattr(wifi_config_manager, "_read_hostapd_config_text", config_read)
    sysfs_net = tmp_path / "net"
    brport = sysfs_net / "wlan0" / "brport"
    brport.mkdir(parents=True)
    (brport / "hairpin_mode").write_text(hairpin_mode + "\n", encoding="ascii")
    if iface == "..":
        outside = tmp_path / "brport"
        outside.mkdir()
        (outside / "hairpin_mode").write_text("1\n", encoding="ascii")
    monkeypatch.setattr(radio_status, "_SYSFS_NET", sysfs_net)

    reply = await connectivity_status.guest_wifi_policy_snapshot("pl")

    assert reply.success
    assert reply.details == {
        "guest_zone_peer_policy": expected_zone,
        "saved_ap_client_isolation": True,
        "kernel_bridge_hairpin": expected_hairpin,
        "saved_isolation_without_bridge_hairpin": (
            None if expected_hairpin is None else not expected_hairpin
        ),
    }
    assert ("most nie odeśle" in reply.message) is (expected_hairpin is False)
    assert (
        "private" not in repr(reply) and "pozostaje niezweryfikowana" in reply.message
    )
    config_read.assert_awaited_once_with(repair_permissions=False)


async def test_guest_wifi_policy_reports_unavailable_sources(monkeypatch):
    from api.network.zones.manager import zone_manager

    monkeypatch.setattr(zone_manager, "_initialized", False)
    monkeypatch.setattr(
        wifi_config_manager, "get_saved_ap_isolation", AsyncMock(side_effect=OSError)
    )
    reply = await connectivity_status.guest_wifi_policy_snapshot("en")
    assert not reply.success
    assert reply.details == {
        "guest_zone_peer_policy": "unavailable",
        "saved_ap_client_isolation": None,
        "kernel_bridge_hairpin": None,
        "saved_isolation_without_bridge_hairpin": None,
    }


@pytest.mark.parametrize(
    ("language", "question", "expected_text"),
    [
        ("pl", "Czy izolacja klientów Wi-Fi działa?", "Jeśli punkt dostępowy"),
        ("pl", "Czy urządzenia w Wi-Fi widzą się nawzajem?", "Jeśli punkt dostępowy"),
        ("en", "Is Wi-Fi client isolation enabled?", "If the access point"),
        ("en", "Can Wi-Fi devices see each other?", "If the access point"),
    ],
)
async def test_ap_isolation_question_reads_bridge_without_guessing_guest_policy(
    monkeypatch, language, question, expected_text
):
    from api.admin.voice import assistant_session

    read = AsyncMock(return_value=(True, False))
    guest = AsyncMock()
    monkeypatch.setattr(connectivity_status, "_main_ap_isolation", read)
    monkeypatch.setattr(connectivity_status, "_guest_zone_policy", guest)
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    answer = await assistant_session.plan(
        None, question, uuid4(), None, SimpleNamespace(username="admin"), language
    )
    assert answer["success"]
    assert answer["details"]["results"][0]["data"] == {
        "saved_ap_client_isolation": True,
        "kernel_bridge_hairpin": False,
        "saved_isolation_without_bridge_hairpin": True,
    }
    assert expected_text in answer["message"]
    assert not answer.get("confirmation_token")
    read.assert_awaited_once()
    guest.assert_not_awaited()


async def test_kernel_vlan_reader_confirms_parent_and_bridge(tmp_path, monkeypatch):
    from api.infrastructure.system import subprocess_manager

    info = {"info_kind": "vlan", "info_data": {"id": 42}}
    output = json.dumps(
        [
            {},
            {"ifname": "p000003.42", "link": "eth2", "ifindex": 28, "linkinfo": info},
            {"ifname": "eth1.42", "link": "eth1", "ifindex": 26, "linkinfo": info},
        ]
    ).encode()
    run = AsyncMock(return_value=(0, output, b""))
    monkeypatch.setattr(subprocess_manager, "run_command_with_timeout", run)
    net = tmp_path / "class" / "net"
    device = net / "p000003.42"
    device.mkdir(parents=True)
    bridge = net / "br-guest"
    (bridge / "bridge").mkdir(parents=True)
    (net / "eth2").mkdir()
    (net / "eth2" / "ifindex").write_text("27\n")
    (device / "iflink").write_text("27\n")
    (device / "ifindex").write_text("28\n")
    (device / "flags").write_text("0x1002\n")
    (device / "master").symlink_to(bridge, target_is_directory=True)
    port = Port("eth2", "02:00:00:00:00:03", "usb", ifindex=27)

    assert await port_inventory.read_vlan_attachments(
        port, 42, sysfs_root=str(tmp_path)
    ) == [
        {
            "interface": "p000003.42",
            "vlan_id": 42,
            "master": "br-guest",
            "bridge": "br-guest",
            "admin_up": False,
        }
    ]
    run.assert_awaited_once_with(
        ["ip", "-j", "-d", "link", "show", "type", "vlan"],
        timeout=2,
        quiet_timeout=True,
    )
    assert (
        await port_inventory.read_vlan_attachments(port, 41, sysfs_root=str(tmp_path))
        == []
    )
    (device / "iflink").write_text("28\n")
    with pytest.raises(ValueError, match="parent changed"):
        await port_inventory.read_vlan_attachments(port, 42, sysfs_root=str(tmp_path))


@pytest.mark.parametrize(
    "observed", [[], [{"interface": "v42", "bridge": "br-guest"}], None]
)
async def test_port_vlan_kernel_result_is_separate_from_saved_configuration(
    monkeypatch, observed
):
    port = Port("eth2", "02:00:00:00:00:03", "usb")
    monkeypatch.setattr(
        service, "snapshot", AsyncMock(return_value=([port], {}, {port.mac: "trunk"}))
    )
    trunk = port_zones.TrunkConfig(native="none", tagged={"guest": 42})
    monkeypatch.setattr(
        connectivity_status,
        "_read_port_vlan_settings",
        lambda roles: ("vlan", "", {port.mac: trunk}),
    )
    read = (
        AsyncMock(return_value=observed)
        if observed is not None
        else AsyncMock(side_effect=PermissionError("private kernel error"))
    )
    monkeypatch.setattr(port_inventory, "read_vlan_attachments", read)

    result = await connectivity_status.port_vlan_snapshot("en", "eth2", vlan_id=42)

    assert result.success == (observed is not None)
    assert result.details["saved_layout"]["trunk"]["tagged"] == [
        {"zone": "guest", "vid": 42}
    ]
    assert result.details.get("observed_subinterfaces") == observed
    assert "private" not in result.message
    read.assert_awaited_once_with(port, 42)


@pytest.mark.parametrize("mode", ["flat", "vlan"])
async def test_port_vlan_layout_uses_saved_pins_and_tagged_ids(monkeypatch, mode):
    access = Port("eth1", "02:00:00:00:00:02", "builtin")
    trunk = Port("eth2", "02:00:00:00:00:03", "usb")
    base = Port("eth3", "02:00:00:00:00:04", "usb")
    load = AsyncMock(
        return_value=(
            [access, trunk, base],
            {"LAN_INTERFACES": "eth3"},
            {access.mac: "zone:guest", trunk.mac: "trunk"},
        )
    )
    monkeypatch.setattr(service, "snapshot", load)
    monkeypatch.setattr(firewall, "read_persisted_topology_verdict", lambda: mode)
    from api.core import config

    monkeypatch.setattr(config, "resolve_vlan_base_interface", lambda **kwargs: "eth3")
    monkeypatch.setattr(
        store, "read_conf", lambda key: f"{trunk.mac}=native:none;tagged:guest/42"
    )
    monkeypatch.setattr(port_zones, "zones", lambda: {"guest": {"vlan_id": 20}})
    labels = AsyncMock(return_value={trunk.mac: {"name": "Przełącznik sali"}})
    monkeypatch.setattr(store, "load_labels", labels)

    overview = await connectivity_status.port_vlan_snapshot("pl")
    named = await connectivity_status.port_vlan_snapshot("en", "Przełącznik sali")

    assert overview.success and named.success
    assert overview.details["reported_mode"] == mode
    assert overview.details["ports"] == [
        {"interface": "eth1", "access_zone": "guest", "zone_vlan_id": 20},
        {
            "interface": "eth2",
            "trunk": {"native": "none", "tagged": [{"zone": "guest", "vid": 42}]},
        },
        {"interface": "eth3", **({"vlan_base": True} if mode == "vlan" else {})},
    ]
    assert named.details["ports"] == [overview.details["ports"][1]]
    assert (
        "tryb płaski" in overview.message
        if mode == "flat"
        else "tryb płaski" not in overview.message
    )
    assert "02:00" not in overview.model_dump_json()
    labels.assert_awaited_once()


async def test_port_vlan_refuses_ambiguous_labels_before_reading_settings(monkeypatch):
    ports = [
        Port("eth1", "02:00:00:00:00:02", "builtin"),
        Port("eth2", "02:00:00:00:00:03", "usb"),
    ]
    monkeypatch.setattr(service, "snapshot", AsyncMock(return_value=(ports, {}, {})))
    monkeypatch.setattr(
        store,
        "load_labels",
        AsyncMock(return_value={port.mac: {"name": "Switch"} for port in ports}),
    )
    settings = Mock()
    monkeypatch.setattr(connectivity_status, "_read_port_vlan_settings", settings)
    result = await connectivity_status.port_vlan_snapshot("en", "Switch")
    assert not result.success and result.details == {}
    settings.assert_not_called()


@pytest.mark.parametrize("mode", ["flat", "vlan", None])
async def test_topology_reads_reported_mode_and_only_shows_vlan_in_vlan_mode(
    monkeypatch, mode
):
    load = AsyncMock(
        return_value=[
            SimpleNamespace(zone_id="trusted", bridge_name="br-trusted", vlan_id=20)
        ]
    )
    monkeypatch.setattr(
        zones, "zone_manager", SimpleNamespace(is_initialized=True, list_zones=load)
    )
    monkeypatch.setattr(firewall, "read_persisted_topology_verdict", lambda: mode)

    result = await connectivity_status.topology_snapshot("en")

    assert result.details.get("reported_mode") == mode
    expected = {"zone": "trusted", "bridge": "br-trusted"}
    if mode == "vlan":
        expected["vlan_id"] = 20
    assert result.details["zone_configuration"] == [expected]
    assert ("VLAN 20" in result.message) is (mode == "vlan")
    if mode is None:
        assert "unavailable" in result.message
    load.assert_awaited_once()


async def test_topology_does_not_read_zone_catalog_before_manager_is_ready(monkeypatch):
    load = AsyncMock()
    monkeypatch.setattr(
        zones, "zone_manager", SimpleNamespace(is_initialized=False, list_zones=load)
    )
    monkeypatch.setattr(firewall, "read_persisted_topology_verdict", lambda: None)
    result = await connectivity_status.topology_snapshot("en")
    assert not result.success
    assert result.details == {}
    load.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("state", ["started", "stopped", "unknown"])
async def test_wifi_reports_observed_service_state(state, monkeypatch):
    load = AsyncMock(
        return_value={
            "service_active": state == "started",
            "service_state": state,
            "connected_clients": 0,
            "ssid": "Network",
            "password": "do-not-show",
        }
    )
    monkeypatch.setattr(type(wifi_config_manager), "is_ready", True)
    monkeypatch.setattr(wifi_config_manager, "get_wifi_status", load)
    result = await connectivity_status.wifi_snapshot("en")
    assert result.success == (state != "unknown")
    assert result.details["service_state"] == state
    assert "do-not-show" not in result.model_dump_json()
    if state == "started":
        assert result.details["connected_clients"] == 0
    else:
        assert "ssid" not in result.details
    load.assert_awaited_once()


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (
            "wpa=2\nkey_mgmt=WPA-PSK\ngroup_cipher=CCMP\nrsn_pairwise_cipher=CCMP\n",
            {
                "mode": "wpa2",
                "key_management": ("WPA-PSK",),
                "group_cipher": "CCMP",
                "rsn_pairwise_ciphers": ("CCMP",),
            },
        ),
        ("wpa=2\nkey_mgmt=SAE\n", {"mode": "wpa3", "key_management": ("SAE",)}),
        (
            "wpa=2\nkey_mgmt=WPA-PSK SAE\n",
            {"mode": "wpa2_wpa3", "key_management": ("WPA-PSK", "SAE")},
        ),
        (
            "wpa=2\nkey_mgmt=WPA-PSK-SHA256 FT-SAE\n",
            {"mode": "wpa2_wpa3", "key_management": ("WPA-PSK-SHA256", "FT-SAE")},
        ),
        (
            "wpa=1\nkey_mgmt=WPA-PSK\ngroup_cipher=TKIP\nwpa_pairwise_cipher=CCMP TKIP\n",
            {
                "mode": None,
                "key_management": ("WPA-PSK",),
                "group_cipher": "TKIP",
                "wpa_pairwise_ciphers": ("CCMP", "TKIP"),
            },
        ),
        (
            "wpa=2\nkey_mgmt=WPA-EAP\n",
            {"mode": None, "key_management": ("WPA-EAP",)},
        ),
        (
            "wpa=2\nkey_mgmt=SAE secret\ngroup_cipher=CCMP\ngroup_cipher=TKIP\n"
            "rsn_pairwise_cipher=CCMP private\nwpa_pairwise_cipher=private\n",
            None,
        ),
        (
            "wpa=2\nkey_mgmt=OWE\ngroup_cipher=CCMP\ngroup_cipher=secret\n"
            "rsn_pairwise_cipher=GCMP-256 CCMP\n",
            {
                "mode": None,
                "key_management": ("OWE",),
                "rsn_pairwise_ciphers": ("GCMP-256", "CCMP"),
            },
        ),
        ("wpa=2\nkey_mgmt=WPA-PSK\nkey_mgmt=SAE\n", None),
        ("FAIL\n", None),
    ],
)
async def test_wifi_security_reports_loaded_authentication_without_secrets(
    monkeypatch, raw, expected
):
    from api.infrastructure.system.command_executor import CommandExecutor
    from api.network.wireless import security_status
    from api.network.wireless.radio_status import AccessPointRadio

    discovery = AsyncMock(
        return_value=[
            AccessPointRadio("wlan0", 44, 5220, "80"),
            AccessPointRadio("wlan1", 6, 2437, "20"),
        ]
    )
    monkeypatch.setattr(security_status, "read_ap_radios", discovery)

    async def execute(*, cmd, command_type, ignore_errors, timeout_seconds):
        assert command_type == "device" and ignore_errors and timeout_seconds == 1.5
        assert cmd[:2] == ["hostapd_cli", "-i"] and cmd[-1] == "get_config"
        if cmd[2] == "wlan1":
            return SimpleNamespace(return_code=1, stdout="", stderr="private error")
        assert cmd[2] == "wlan0"
        return SimpleNamespace(
            return_code=0,
            stdout=raw + "ssid=private ssid\npassphrase=secret\npsk=private key\n",
            stderr="",
        )

    run = AsyncMock(side_effect=execute)
    monkeypatch.setattr(CommandExecutor, "execute_validated_command", run)

    result = await connectivity_status.wifi_security_snapshot("en")

    assert result.success is (expected is not None)
    if expected is not None:
        assert result.details == {
            "interfaces": [
                {"interface": "wlan0", **expected},
                {"interface": "wlan1", "mode": None},
            ],
            "basis": "hostapd_get_config",
        }
        assert "mode unavailable" in result.message
        if "group_cipher" in expected:
            assert f"group cipher {expected['group_cipher']}" in result.message
        if "rsn_pairwise_ciphers" in expected:
            assert "RSN pairwise ciphers" in result.message
    else:
        assert result.details == {}
    assert "private" not in result.model_dump_json()
    assert "secret" not in result.model_dump_json()
    assert run.await_count == 2


async def test_wifi_radio_uses_kernel_channels_and_ignores_non_ap_interfaces(
    monkeypatch,
):
    from api.network.wireless import radio_status

    output = b"""phy#1
        Interface station0
                type managed
                channel 149 (5745 MHz), width: 80 MHz, center1: 5775 MHz
        Interface ap0
                addr 02:00:00:00:00:09
                ssid private-ssid
                type AP
                channel 100 (5500 MHz), width: 80 MHz, center1: 5530 MHz
        Interface vlan0
                type AP/VLAN
                channel 1 (2412 MHz), width: 20 MHz
phy#0
        Interface ap1
                type AP
        Unnamed/non-netdev interface
                type P2P-device
                channel 11 (2462 MHz), width: 20 MHz
        Interface setup0
                type AP
                channel 6 (2437 MHz), width: 20 MHz (no HT), center1: 2437 MHz
"""
    run = AsyncMock(return_value=(0, output, b""))
    monkeypatch.setattr(radio_status, "run_command_with_timeout", run)

    result = await connectivity_status.wifi_radio_snapshot("pl")

    assert result.success
    assert result.details == {
        "radios": [
            {
                "interface": "ap0",
                "channel": 100,
                "frequency_mhz": 5500,
                "width_mhz": "80",
                "band": "5 GHz",
            },
            {
                "interface": "setup0",
                "channel": 6,
                "frequency_mhz": 2437,
                "width_mhz": "20",
                "band": "2.4 GHz",
            },
        ]
    }
    assert "private-ssid" not in result.model_dump_json()
    assert "02:00:00:00:00:09" not in result.model_dump_json()
    run.assert_awaited_once_with(
        ["doas", "/usr/sbin/iw", "dev"], timeout=1.5, quiet_timeout=True
    )


@pytest.mark.parametrize(
    ("exit_code", "output", "expected"),
    [
        (0, b"", "reported no channel"),
        (1, b"", "reading is unavailable"),
    ],
)
async def test_wifi_radio_distinguishes_empty_kernel_read_from_failure(
    monkeypatch, exit_code, output, expected
):
    from api.network.wireless import radio_status

    run = AsyncMock(return_value=(exit_code, output, b"private-error"))
    monkeypatch.setattr(radio_status, "run_command_with_timeout", run)

    result = await connectivity_status.wifi_radio_snapshot("en")

    assert not result.success and result.details == {}
    assert expected in result.message
    assert "private-error" not in result.model_dump_json()


@pytest.mark.asyncio
async def test_ports_use_live_carrier_and_current_role(monkeypatch):
    ports = [
        Port("eth0", "02:00:00:00:00:01", "builtin", carrier=True, speed_mbps=1000),
        Port("eth1", "02:00:00:00:00:02", "builtin", carrier=None),
        Port("eth2", "02:00:00:00:00:03", "usb", carrier=False, speed_mbps=100),
    ]
    monkeypatch.setattr(
        service,
        "snapshot",
        AsyncMock(return_value=(ports, {"WAN_IFACE": "eth0"}, {ports[1].mac: "wan2"})),
    )
    result = await connectivity_status.wired_ports_snapshot("en")
    assert result.details["ports"] == [
        {"interface": "eth0", "role": "wan", "carrier": True, "speed_mbps": 1000},
        {"interface": "eth1", "role": "wan2", "carrier": None},
        {"interface": "eth2", "role": "new", "carrier": False},
    ]
    assert "02:00" not in result.model_dump_json()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("timestamp", "enabled", "expected"),
    [
        (995, True, "recent"),
        (800, True, "stale"),
        (1001, True, "not_reported"),
        (0, True, "not_reported"),
        (995, False, None),
    ],
)
async def test_failover_explicitly_bounds_probe_freshness(
    timestamp, enabled, expected, monkeypatch
):
    monkeypatch.setattr(connectivity_status, "time", SimpleNamespace(time=lambda: 1000))
    monkeypatch.setattr(
        failover,
        "read_settings",
        Mock(return_value=failover.FailoverSettings(enabled=enabled)),
    )
    monkeypatch.setattr(
        failover,
        "read_status",
        Mock(
            return_value={
                "ACTIVE_IFACE": "eth0",
                "ACTIVE_OK": "false",
                "STANDBY_IFACE": "eth1",
                "STANDBY_OK": "true",
                "CHECKED_AT": str(timestamp),
            }
        ),
    )

    result = await connectivity_status.failover_snapshot("en")

    assert result.details["enabled"] is enabled
    assert result.details.get("measurement_status") == expected
    if expected == "recent":
        assert result.details["measurement_age_seconds"] == 5
        assert result.details["active"]["probe"] == "false"
        assert result.details["standby"]["probe"] == "true"
    else:
        assert "active" not in result.details
        assert "standby" not in result.details


@pytest.mark.parametrize(
    ("raw", "status", "direction", "message"),
    [
        (
            {
                "LAST_SWAP_AT": "950",
                "LAST_SWAP_REASON": "active link down",
                "ON_BACKUP": "true",
            },
            "recorded",
            "unknown",
            "active link stopped responding to probes",
        ),
        (
            {
                "LAST_SWAP_AT": "101",
                "LAST_SWAP_REASON": "provider link back",
                "CHECKED_AT": "150",
            },
            "recorded",
            "to_primary",
            "switched WAN back to the primary link",
        ),
        (
            {"LAST_SWAP_AT": "2", "LAST_SWAP_REASON": "raw monitor text"},
            "recorded",
            "unknown",
            "does not identify the direction or reason",
        ),
        (
            {"LAST_SWAP_AT": "0"},
            "no_recorded_switch",
            None,
            "contains no completed automatic WAN switch",
        ),
        ({"LAST_SWAP_AT": "1001"}, "unavailable", None, "is unavailable"),
        ({"LAST_SWAP_AT": "garbage"}, "unavailable", None, "is unavailable"),
        ({}, "unavailable", None, "is unavailable"),
    ],
)
async def test_last_wan_failover_event_reports_retained_evidence(
    monkeypatch, raw, status, direction, message
):
    monkeypatch.setattr(connectivity_status, "time", SimpleNamespace(time=lambda: 1000))
    monitor = Mock(return_value=raw)
    monkeypatch.setattr(failover, "read_status", monitor)
    settings = Mock()
    monkeypatch.setattr(failover, "read_settings", settings)

    answer = await read_status("get_wan_failover_event", "en")

    monitor.assert_called_once_with()
    settings.assert_not_called()
    assert answer.success is (status != "unavailable")
    assert message in answer.message
    assert "raw monitor text" not in answer.model_dump_json()
    assert answer.details["event_status"] == status
    assert answer.details.get("transition") == direction
    assert "on_backup" not in answer.details
    if status == "recorded":
        assert answer.details["occurred_at"].endswith("+00:00")
        assert "UTC" in answer.message


@pytest.mark.parametrize(
    "question",
    [
        "Kiedy WAN przełączył się na łącze zapasowe?",
        "Kiedy było ostatnie automatyczne przełączenie WAN?",
        "Why did WAN fail over?",
        "When did WAN fail back?",
    ],
)
def test_last_wan_failover_intent_follows_device_and_current_wan_questions(question):
    from api.admin.voice.assistant_session import direct_request

    conversation = uuid4()
    for prompt, operation in (
        ("Jaki mam adres IP?", "get_device"),
        ("Jaki jest adres WAN?", "get_wan_address"),
        ("Czy działa łącze zapasowe?", "get_failover_status"),
        (question, "get_wan_failover_event"),
    ):
        intent = direct_request(prompt, "admin", conversation)
        assert intent is not None
        assert intent.operation == operation


@pytest.mark.parametrize(
    ("question", "expected"),
    [
        ("Ile urządzeń może połączyć się z Wi-Fi?", "get_wifi_client_limits"),
        (
            "Po jakim czasie Wi-Fi rozłącza bezczynne urządzenia?",
            "get_wifi_client_limits",
        ),
        ("How many devices can connect to Wi-Fi?", "get_wifi_client_limits"),
        ("What is the Wi-Fi inactivity timeout?", "get_wifi_client_limits"),
        ("Czy moja sieć Wi-Fi jest ukryta?", "get_wifi_ssid_visibility"),
        ("Czy Wi-Fi ma ukryty SSID?", "get_wifi_ssid_visibility"),
        ("Is my Wi-Fi network hidden?", "get_wifi_ssid_visibility"),
        ("Does my Wi-Fi broadcast its SSID?", "get_wifi_ssid_visibility"),
    ],
)
def test_wifi_saved_access_point_intents(question, expected):
    assert quick_plan_request(question, "admin").operation == expected


@pytest.mark.parametrize(
    ("language", "threshold", "configured"),
    [
        ("en", "Inactivity threshold", "broadcasts"),
        ("pl", "Próg bezczynności", "rozgłaszanie"),
    ],
)
async def test_wifi_saved_access_point_uses_only_explicit_directives(
    monkeypatch, language, threshold, configured
):
    from api.network.wireless.wifi_config import wifi_config_manager

    read = AsyncMock(
        return_value=(
            {
                "max_num_sta": "50",
                "ap_max_inactivity": "300",
                "ignore_broadcast_ssid": "0",
                "wpa_passphrase": "fixture",
            },
            {},
        )
    )
    monkeypatch.setattr(wifi_config_manager, "_read_primary_hostapd_settings", read)
    limits = await connectivity_status.wifi_client_limits_snapshot(language)
    visibility = await connectivity_status.wifi_ssid_visibility_snapshot(language)
    assert limits.success and threshold in limits.message
    assert (
        limits.details["max_clients"] == 50
        and limits.details["inactivity_seconds"] == 300
    )
    assert visibility.success and configured in visibility.message
    assert visibility.details["ssid_hidden"] is False
    assert "fixture" not in repr((limits, visibility))

    read.return_value = (
        {
            "max_num_sta": "2008",
            "ap_max_inactivity": "42",
            "ignore_broadcast_ssid": "2",
        },
        {},
    )
    limits = await connectivity_status.wifi_client_limits_snapshot(language)
    visibility = await connectivity_status.wifi_ssid_visibility_snapshot(language)
    assert limits.success and limits.details["max_clients"] is None
    assert limits.details["inactivity_seconds"] == 42
    assert visibility.success and visibility.details["ssid_hidden"] is True

    read.return_value = ({}, {})
    assert not (await connectivity_status.wifi_client_limits_snapshot(language)).success
    assert not (
        await connectivity_status.wifi_ssid_visibility_snapshot(language)
    ).success


@pytest.mark.parametrize(
    "question",
    [
        "Jaka jest moc nadawania Wi-Fi?",
        "Sprawdź moc nadajnika Wi-Fi",
        "Ile dBm ma Wi-Fi?",
        "What is the Wi-Fi transmit power?",
        "Show my Wi-Fi TX power",
        "What transmit power does my Wi-Fi use?",
    ],
)
def test_wifi_transmit_power_intent(question):
    assert quick_plan_request(question, "admin").operation == "get_wifi_transmit_power"


@pytest.mark.parametrize(
    ("language", "automatic"),
    [("pl", "automatyczna"), ("en", "automatic")],
)
async def test_wifi_transmit_power_separates_saved_from_current(
    monkeypatch, language, automatic
):
    from api.network.wireless import radio_status
    from api.network.wireless.wifi_config import wifi_config_manager

    read = AsyncMock(
        return_value=(
            0,
            b"phy#0\n\tInterface wlan0\n\t\ttype AP\n\t\ttxpower 31.00 dBm\n"
            b"\tInterface wlan1\n\t\ttype managed\n\t\ttxpower 20.00 dBm\n"
            b"\tInterface wlan2\n\t\ttype AP\n\t\ttxpower -1.50 dBm\n"
            b"\tInterface wlan3\n\t\ttype AP\n\t\ttxpower 7 dBm\n\t\ttxpower 8 dBm\n"
            b"\tInterface wlan4\n\t\ttype AP\n\t\ttxpower unknown\n",
            b"",
        )
    )
    saved = AsyncMock(return_value=({}, {"gadnet-tx-power-dbm": "0"}))
    monkeypatch.setattr(radio_status, "run_command_with_timeout", read)
    monkeypatch.setattr(wifi_config_manager, "_read_primary_hostapd_settings", saved)

    reply = await connectivity_status.wifi_transmit_power_snapshot(language)
    assert (
        reply.success
        and automatic in reply.message
        and "wlan0 — 31 dBm" in reply.message
    )
    assert reply.details == {
        "saved_tx_power_dbm": 0,
        "access_points": [
            {"interface": "wlan0", "driver_power_dbm": 31.0},
            {"interface": "wlan2", "driver_power_dbm": -1.5},
            {"interface": "wlan3", "driver_power_dbm": None},
            {"interface": "wlan4", "driver_power_dbm": None},
        ],
    }
    read.assert_awaited_once_with(
        ["doas", "/usr/sbin/iw", "dev"],
        timeout=1.5,
        quiet_timeout=True,
    )

    saved.return_value = ({}, {"gadnet-tx-power-dbm": "17"})
    read.return_value = (1, b"", b"iw failed")
    saved_only = await connectivity_status.wifi_transmit_power_snapshot(language)
    assert saved_only.success and "17 dBm" in saved_only.message
    assert saved_only.details == {"saved_tx_power_dbm": 17, "access_points": None}

    saved.return_value = ({}, {"gadnet-tx-power-dbm": "invalid"})
    read.return_value = (0, b"", b"")
    empty = await connectivity_status.wifi_transmit_power_snapshot(language)
    assert not empty.success
    assert empty.details == {"saved_tx_power_dbm": None, "access_points": []}


@pytest.mark.parametrize(
    "question",
    [
        "Jaki kraj jest ustawiony dla Wi-Fi?",
        "Sprawdź domenę regulacyjną Wi-Fi",
        "Jaka jest domena regulacyjna Wi-Fi?",
        "What regulatory domain is Wi-Fi using?",
        "What Wi-Fi country is configured?",
        "What country is my Wi-Fi set to?",
    ],
)
def test_wifi_regulatory_intent(question):
    assert quick_plan_request(question, "admin").operation == "get_wifi_regulatory"


@pytest.mark.parametrize("language", ["pl", "en"])
async def test_wifi_regulatory_separates_saved_global_and_driver_evidence(
    monkeypatch, language
):
    from api.network.wireless import radio_status
    from api.network.wireless.wifi_config import wifi_config_manager

    read = AsyncMock(
        return_value=(
            0,
            (
                b"global\ncountry PL: DFS-ETSI\n"
                b"phy#0\ncountry 99: DFS-UNSET\n"
                b"phy#1 (self-managed)\ncountry 00: DFS-UNSET\n"
                b"phy#2\ncountry US: DFS-FCC\ncountry PL: DFS-ETSI\n"
                b"phy#3\ncountry 98: DFS-UNSET\n"
            ),
            b"",
        )
    )
    monkeypatch.setattr(radio_status, "run_command_with_timeout", read)
    saved = AsyncMock(return_value=({"country_code": "DE"}, {}))
    monkeypatch.setattr(wifi_config_manager, "_read_primary_hostapd_settings", saved)

    reply = await connectivity_status.wifi_regulatory_snapshot(language)
    assert reply.success
    assert reply.details == {
        "saved_country": "DE",
        "kernel_domains": [
            {"scope": "global", "code": "PL", "self_managed": False},
            {"scope": "phy#0", "code": "99", "self_managed": False},
            {"scope": "phy#1", "code": "00", "self_managed": True},
            {"scope": "phy#3", "code": "98", "self_managed": False},
        ],
    }
    assert "phy#0 — 99" in reply.message and "phy#2" not in reply.message
    read.assert_awaited_once_with(
        ["/usr/sbin/iw", "reg", "get"], timeout=1.5, quiet_timeout=True
    )
    saved.return_value = ({"country_code": "?"}, {})
    assert (await connectivity_status.wifi_regulatory_snapshot(language)).details[
        "saved_country"
    ] is None
    read.return_value = (1, b"", b"iw failed")
    unavailable = await connectivity_status.wifi_regulatory_snapshot(language)
    assert not unavailable.success
    assert unavailable.details == {"saved_country": None, "kernel_domains": []}


@pytest.mark.parametrize(
    ("reading", "expected", "success"),
    [
        (("optional", "auto"), "opcjonalna", True),
        (("required", "disabled"), "wymagana", True),
        ((None, "auto"), "nieustalona", False),
        (None, "Brak odczytu", False),
    ],
)
async def test_wifi_pmf_reports_the_saved_policy_and_its_scope(
    monkeypatch, reading, expected, success
):
    from api.network.wireless import security_status
    from api.network.wireless.wifi_config import wifi_config_manager

    read = AsyncMock(return_value=reading)
    monkeypatch.setattr(wifi_config_manager, "get_saved_pmf_policy", read)
    monkeypatch.setattr(
        security_status, "read_ap_pmf_counts", AsyncMock(return_value=None)
    )
    reply = await connectivity_status.wifi_pmf_snapshot("pl")

    assert reply.success is success
    assert expected in reply.message
    assert "Brak bieżącego odczytu PMF" in reply.message
    if reading:
        assert reply.details == {
            "basis": "saved_hostapd_config",
            "policy": reading[0],
            "preference": reading[1],
        }
        assert "niezweryfikowana" in reply.message
    read.assert_awaited_once_with()


@pytest.mark.parametrize(
    ("station_table", "protected", "unprotected"),
    [
        (
            "02:00:00:00:00:01\nflags=[ASSOC][AUTHORIZED][MFP]\n"
            "02:00:00:00:00:02\nflags=[ASSOC][AUTHORIZED]\n"
            "02:00:00:00:00:03\nflags=[ASSOC][MFP]\n",
            1,
            1,
        ),
        ("", 0, 0),
    ],
)
async def test_wifi_pmf_reports_live_connections_with_partial_ap_coverage(
    monkeypatch, station_table, protected, unprotected
):
    from api.network.wireless import security_status
    from api.network.wireless.radio_status import AccessPointRadio
    from api.network.wireless.wifi_config import wifi_config_manager

    monkeypatch.setattr(
        wifi_config_manager, "get_saved_pmf_policy", AsyncMock(side_effect=OSError)
    )
    monkeypatch.setattr(
        security_status,
        "read_ap_radios",
        AsyncMock(
            return_value=[
                AccessPointRadio("wlan0", 1, 2412, "20"),
                AccessPointRadio("wlan1", 36, 5180, "80"),
            ]
        ),
    )
    read_hostapd = AsyncMock(
        side_effect=[station_table, "'STA-FIRST' command timed out."]
    )
    monkeypatch.setattr(security_status, "read_hostapd", read_hostapd)

    reply = await connectivity_status.wifi_pmf_snapshot("en")

    assert reply.success
    assert reply.details == {
        "current_connections": {
            "protected": protected,
            "unprotected": unprotected,
            "interfaces_read": 1,
            "interfaces_unavailable": 1,
        },
    }
    assert f"{protected} with PMF and {unprotected} without PMF" in reply.message
    assert "main access point is unavailable" in reply.message
    assert "policy currently loaded by the access point is unverified" in reply.message
    assert "02:00:00" not in reply.message
    assert read_hostapd.await_count == 2


@pytest.mark.parametrize(
    "question",
    [
        "Kto jest połączony z Wi-Fi?",
        "Pokaż urządzenia w Wi-Fi",
        "Co jest podłączone do Wi-Fi?",
        "Ile urządzeń jest połączonych z Wi-Fi?",
        "Who is connected to Wi-Fi?",
        "What's connected to Wi-Fi?",
        "List Wi-Fi clients",
        "How many devices are connected to my Wi-Fi?",
    ],
)
def test_wifi_clients_selects_live_association_instead_of_inventory(question):
    assert quick_plan_request(question, "admin").operation == "get_wifi_clients"


async def test_wifi_clients_merge_authorized_tables_and_resolve_only_live_names(
    monkeypatch,
):
    from api.devices import identity
    from api.network.wireless import security_status
    from api.network.wireless.radio_status import AccessPointRadio

    alice = "02:00:00:00:00:01"
    unnamed = "02:00:00:00:00:02"
    associating = "02:00:00:00:00:03"
    radios = [
        AccessPointRadio(interface, 1, 2412, "20")
        for interface in ("wlan0", "wlan1", "wlan2")
    ]
    monkeypatch.setattr(
        security_status, "read_ap_radios", AsyncMock(return_value=radios)
    )
    monkeypatch.setattr(
        security_status,
        "read_hostapd",
        AsyncMock(
            side_effect=[
                f"{alice}\nflags=[ASSOC][AUTHORIZED]\n{associating}\nflags=[ASSOC]\n",
                f"{alice}\nflags=[ASSOC][AUTHORIZED]\n{unnamed}\nflags=[ASSOC][AUTHORIZED]\n",
                "FAIL",
            ]
        ),
    )
    read_identity = AsyncMock(
        return_value={
            alice: identity.build_identity(alice, {}, {"name": "Laptop"}),
            unnamed: identity.build_identity(unnamed, {}, {}),
        }
    )
    monkeypatch.setattr(identity, "resolve_identities", read_identity)

    reply = await read_status("get_wifi_clients", "pl")
    assert reply.success
    assert reply.details == {
        "confirmed_clients": 2,
        "device_names": ["Laptop"],
        "unnamed_clients": 1,
        "names_truncated": False,
        "interfaces_read": 2,
        "interfaces_unavailable": 1,
    }
    assert "Niedostępne listy" in reply.message
    assert "02:00:00" not in reply.model_dump_json()
    read_identity.assert_awaited_once_with({alice, unnamed})


@pytest.mark.parametrize(("reading", "expected"), [(None, None), ((set(), 1, 0), 0)])
async def test_wifi_clients_distinguishes_unavailable_and_empty_tables(
    monkeypatch, reading, expected
):
    from api.devices import identity
    from api.network.wireless import security_status

    monkeypatch.setattr(
        security_status, "read_ap_client_ids", AsyncMock(return_value=reading)
    )
    monkeypatch.setattr(identity, "resolve_identities", AsyncMock(return_value={}))
    reply = await read_status("get_wifi_clients", "en")
    assert reply.success is (expected is not None)
    assert reply.details.get("confirmed_clients") == expected


def test_wifi_question_does_not_consume_a_following_change():
    plan = quick_plan_request(
        'Sprawdź stan Wi-Fi i zablokuj urządzenie "Laptop"', "admin"
    )
    assert [step.operation for step in plan.steps] == [
        "get_wifi_status",
        "block_device",
    ]
