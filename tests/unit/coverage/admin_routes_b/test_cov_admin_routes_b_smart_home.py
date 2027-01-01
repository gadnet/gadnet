from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
from _cov_admin_routes_b_helpers import (
    FakeDeviceService,
    MemoryDb,
    admin_user,
    module,
    patch_audit,
)
from fastapi import HTTPException

import api.admin.routes.smart_home as sh

TV = "aa:bb:cc:11:22:01"
PHONE = "aa:bb:cc:11:22:02"


class Assignment(SimpleNamespace):
    def model_dump(self, mode=None):
        return dict(vars(self))


def _dev(mac, zone, receiver=False, discoverer=False):
    return Assignment(
        assignment_id="as-" + (mac or "none")[-2:],
        device_mac=mac,
        device_name="snap",
        zone_id=zone,
        is_active=True,
        cast_receiver=receiver,
        cast_discoverer=discoverer,
    )


@pytest.fixture
def env(monkeypatch, tmp_path):
    svc = FakeDeviceService(
        {
            "iot": [_dev(TV, "iot", receiver=True), _dev("", "iot", receiver=True)],
            "trusted": [
                _dev(PHONE, "trusted", discoverer=True),
                _dev("aa:bb:cc:11:22:03", "trusted"),
            ],
        }
    )
    zm = SimpleNamespace(
        device_service=svc,
        firewall_service=object(),
        zones={
            "iot": SimpleNamespace(bridge_name="br-iot"),
            "trusted": SimpleNamespace(bridge_name="br-trusted"),
        },
    )
    monkeypatch.setattr(module("api.network.zones.manager"), "zone_manager", zm)
    config_mod = module("api.core.config")
    override = tmp_path / "cfg" / "mdns_reflector_enabled"
    monkeypatch.setattr(
        config_mod, "_get_mdns_reflector_override_path", lambda: str(override)
    )
    conf: dict = {}
    monkeypatch.setattr(
        config_mod, "_get_system_value", lambda k, d=None, *a: conf.get(k, d)
    )
    knobs = tmp_path / "knobs" / "mdns_knobs.json"
    monkeypatch.setenv("MDNS_KNOBS_OVERRIDE_PATH", str(knobs))

    async def resolve_identities(macs):
        from api.core.database_keys import DatabaseKeys

        return {
            DatabaseKeys.normalize_mac_for_key(m): SimpleNamespace(name="Live TV")
            for m in macs
            if m == TV
        }

    monkeypatch.setattr(
        module("api.devices.identity"), "resolve_identities", resolve_identities
    )
    db = MemoryDb()
    monkeypatch.setattr(module("api.core.database"), "db", db)
    caps = module("api.network.smart_home.capabilities")
    calls = []
    result = {"value": (True, "applied"), "error": None}

    async def reapply(**kwargs):
        calls.append(("reapply", kwargs["reason"]))
        if result["error"]:
            raise result["error"]
        return result["value"]

    async def disable(**kwargs):
        calls.append(("disable", kwargs["reason"]))
        if result["error"]:
            raise result["error"]
        return (True, "disabled")

    monkeypatch.setattr(caps, "reapply_smart_home_artefacts", reapply)
    monkeypatch.setattr(caps, "disable_smart_home_artefacts", disable)
    audit = patch_audit(monkeypatch, sh)
    return SimpleNamespace(
        svc=svc,
        zm=zm,
        override=override,
        conf=conf,
        knobs=knobs,
        db=db,
        calls=calls,
        result=result,
        audit=audit,
        u=admin_user(),
        tmp=tmp_path,
    )


def test_status_source_resolution(env):
    assert sh._resolve_status_with_source() == {"enabled": False, "source": "default"}
    env.conf["MDNS_REFLECTOR_ENABLED"] = "TRUE"
    assert sh._resolve_status_with_source() == {
        "enabled": True,
        "source": "system.conf",
    }
    env.override.parent.mkdir(parents=True)
    env.override.write_text("off")
    assert sh._resolve_status_with_source() == {"enabled": False, "source": "override"}


def test_single_bridge(env):
    assert sh._single_bridge() is False
    env.zm.zones = {
        "a": SimpleNamespace(bridge_name="br-lan"),
        "b": SimpleNamespace(bridge_name="br-lan"),
    }
    assert sh._single_bridge() is True


async def test_status_counts(env):
    out = await sh.get_status(current_user=env.u)
    counts = {
        c.zone_id: (c.receiver_count, c.discoverer_count) for c in out.counts_by_zone
    }
    assert counts == {"iot": (1, 0), "trusted": (0, 1)}
    assert (out.total_receivers, out.total_discoverers, out.single_bridge) == (
        1,
        1,
        False,
    )


async def test_list_devices_with_live_names(env, monkeypatch):
    out = await sh.list_devices(candidates=True, current_user=env.u)
    names = {d.device_mac: d.device_name for d in out.devices}
    assert names == {TV: "Live TV", PHONE: "snap", "aa:bb:cc:11:22:03": "snap"}

    async def broken(macs):
        raise RuntimeError("x")

    monkeypatch.setattr(module("api.devices.identity"), "resolve_identities", broken)
    out = await sh.list_devices(candidates=False, current_user=env.u)
    assert [d.device_name for d in out.devices] == ["snap", "snap"]
    env.zm.device_service = None
    assert (await sh.list_devices(candidates=True, current_user=env.u)).devices == []
    assert await sh._find_assignment_by_mac(TV) == (None, None)


async def test_set_capability(env):
    req = sh.CapabilityUpdateRequest(cast_receiver=False, cast_discoverer=True)
    out = await sh.set_device_capability(req, device_mac=TV.upper(), current_user=env.u)
    assert out.cast_discoverer is True
    stored = await env.db.get("zone_assignment:as-01")
    assert stored["cast_discoverer"] is True
    assert "zone_assignment:as-01" in env.db.sets["index:zone_assignment"]
    assert env.calls == [("reapply", f"capability_change:{TV.upper()}")]
    ev = env.audit.events("log_security_event")[0]
    assert ev["event_type"] == "smart_home:capability_changed"

    env.result["error"] = RuntimeError("avahi")
    out = await sh.set_device_capability(req, device_mac=TV, current_user=env.u)
    assert out.success is True

    with pytest.raises(HTTPException) as exc:
        await sh.set_device_capability(
            req, device_mac="00:00:00:00:00:00", current_user=env.u
        )
    assert exc.value.status_code == 404


async def test_set_capability_failures(env, monkeypatch):
    req = sh.CapabilityUpdateRequest(cast_receiver=True, cast_discoverer=False)

    async def broken(key, value, expire=None, *, durable=True):
        raise ConnectionError("redis")

    monkeypatch.setattr(env.db, "set", broken)
    with pytest.raises(HTTPException) as exc:
        await sh.set_device_capability(req, device_mac=TV, current_user=env.u)
    assert exc.value.status_code == 500
    env.zm.firewall_service = None
    with pytest.raises(HTTPException) as exc:
        await sh.set_device_capability(req, device_mac=TV, current_user=env.u)
    assert exc.value.status_code == 500


async def test_toggle_reflector(env):
    out = await sh.toggle_reflector(
        sh.ReflectorToggleRequest(enabled=True), current_user=env.u
    )
    assert (out.success, out.message) == (True, "applied")
    assert env.override.read_text() == "1"
    out = await sh.toggle_reflector(
        sh.ReflectorToggleRequest(enabled=False), current_user=env.u
    )
    assert out.message == "disabled"
    assert env.override.read_text() == "0"
    assert [c[0] for c in env.calls] == ["reapply", "disable"]
    env.result["error"] = RuntimeError("avahi crashed")
    with pytest.raises(HTTPException) as exc:
        await sh.toggle_reflector(
            sh.ReflectorToggleRequest(enabled=True), current_user=env.u
        )
    assert exc.value.status_code == 500


async def test_toggle_reflector_refusals(env, monkeypatch):
    config_mod = module("api.core.config")
    blocker = env.tmp / "blocker"
    blocker.write_text("x")
    monkeypatch.setattr(
        config_mod, "_get_mdns_reflector_override_path", lambda: str(blocker / "f")
    )
    with pytest.raises(HTTPException) as exc:
        await sh.toggle_reflector(
            sh.ReflectorToggleRequest(enabled=True), current_user=env.u
        )
    assert exc.value.status_code == 422
    env.zm.device_service = None
    with pytest.raises(HTTPException) as exc:
        await sh.toggle_reflector(
            sh.ReflectorToggleRequest(enabled=True), current_user=env.u
        )
    assert exc.value.status_code == 500


def _knobs(**kw):
    data = {
        "avahi_log_level": "Notice",
        "mdns_filter_drop_log_limit": "5/min",
        "cast_receiver_tcp_ports": "8008, 8009",
        "cast_receiver_udp_ports": "1900",
    }
    data.update(kw)
    return sh.SmartHomeKnobsUpdate(**data)


async def test_knobs_roundtrip(env):
    out = await sh.update_knobs(_knobs(), current_user=env.u)
    assert (out.avahi_log_level, out.cast_receiver_tcp_ports, out.source) == (
        "notice",
        "8008,8009",
        "override",
    )
    assert json.loads(env.knobs.read_text())["cast_receiver_udp_ports"] == "1900"
    got = await sh.get_knobs(current_user=env.u)
    assert got.source == "override"
    assert got.avahi_log_level == "notice"


@pytest.mark.parametrize(
    "kwargs",
    [
        {"avahi_log_level": "loud"},
        {"mdns_filter_drop_log_limit": "5 per minute"},
        {"cast_receiver_tcp_ports": "80,abc"},
        {"cast_receiver_udp_ports": "0"},
        {"cast_receiver_tcp_ports": "70000"},
    ],
)
async def test_knobs_validation(env, kwargs):
    with pytest.raises(HTTPException) as exc:
        await sh.update_knobs(_knobs(**kwargs), current_user=env.u)
    assert exc.value.status_code == 422


async def test_knobs_write_failure(env, monkeypatch):
    blocker = env.tmp / "blk"
    blocker.write_text("x")
    monkeypatch.setenv("MDNS_KNOBS_OVERRIDE_PATH", str(blocker / "knobs.json"))
    with pytest.raises(HTTPException) as exc:
        await sh.update_knobs(_knobs(), current_user=env.u)
    assert exc.value.status_code == 500
