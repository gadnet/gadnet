from __future__ import annotations

from types import SimpleNamespace

import pytest
from _cov_admin_routes_b_helpers import (
    FakeDeviceService,
    FakeHashRedis,
    admin_user,
    module,
    patch_audit,
    redis_db,
)
from fastapi import HTTPException

import api.admin.routes.printing as pr

PRINTER = "aa:bb:cc:00:00:01"
LAPTOP = "aa:bb:cc:00:00:02"


def _dev(mac, *, target=False, consumer=False, ip="10.0.3.9", name="Dev"):
    return SimpleNamespace(
        device_mac=mac,
        device_name=name,
        zone_id="iot",
        is_active=True,
        printer_target=target,
        printer_consumer=consumer,
        current_ip=ip,
    )


class FakeMgr:
    def __init__(self, ok=True):
        self.ok = ok
        self.mode = "privacy"
        self.reapplied = []
        self.accepting_jobs = True

    def current_mode(self):
        return self.mode

    async def apply_mode_transition(self, target, actor, reason):
        return (True, "switched") if self.ok else (False, "printer offline")

    async def reapply(self, reason):
        self.reapplied.append(reason)


def _net_cfg():
    return SimpleNamespace(
        network=SimpleNamespace(
            PRINTER_JOB_RETENTION_HOURS=24,
            PRINTER_DAILY_PAGE_QUOTA=100,
            PRINTER_DAILY_BYTES_QUOTA=1000,
            PRINTER_DRAIN_TIMEOUT_SEC=30,
            AIRPRINT_ADVERTISED_NAME="GADNET Printer",
            IPP_LISTEN_PORT=631,
            PRINTER_PINHOLE_PORTS="631,9100",
        )
    )


@pytest.fixture
def env(monkeypatch, tmp_path):
    svc = FakeDeviceService(
        {
            "iot": [
                _dev(PRINTER, target=True, name=PRINTER),
                _dev(LAPTOP, consumer=True),
                _dev("", target=True),
                _dev("aa:bb:cc:00:00:03"),
            ]
        }
    )
    mgr = FakeMgr()
    zm = SimpleNamespace(
        device_service=svc, zones={"iot": None}, _print_mode_manager=mgr
    )
    monkeypatch.setattr(module("api.network.zones.manager"), "zone_manager", zm)
    audit = patch_audit(monkeypatch, pr)

    overlay_dir = tmp_path / "overlay"
    monkeypatch.setattr(
        pr, "_printing_overlay_path", lambda name: str(overlay_dir / name)
    )
    config_mod = module("api.core.config")
    monkeypatch.setattr(
        config_mod,
        "_read_overlay_text",
        lambda name: (
            (overlay_dir / name).read_text() if (overlay_dir / name).is_file() else None
        ),
    )
    conf = {"PRINT_MODE": "audit"}
    monkeypatch.setattr(
        config_mod, "_get_system_value", lambda k, d=None: conf.get(k, d)
    )
    monkeypatch.setattr(pr, "get_config", _net_cfg)
    monkeypatch.setattr(config_mod, "get_config", _net_cfg)

    async def resolve_identities(macs):
        from api.core.database_keys import DatabaseKeys

        return {
            DatabaseKeys.normalize_mac_for_key(m): SimpleNamespace(
                name="Live " + m[-2:]
            )
            for m in macs
        }

    monkeypatch.setattr(
        module("api.devices.identity"), "resolve_identities", resolve_identities
    )
    redis = FakeHashRedis()
    monkeypatch.setattr(module("api.core.database"), "get_db", lambda: redis_db(redis))
    return SimpleNamespace(
        svc=svc,
        mgr=mgr,
        zm=zm,
        audit=audit,
        overlay_dir=overlay_dir,
        conf=conf,
        redis=redis,
    )


def test_resolve_mode_sources(env):
    assert pr._resolve_mode_with_source() == {"mode": "audit", "source": "system.conf"}
    env.overlay_dir.mkdir()
    (env.overlay_dir / "print_mode").write_text("privacy", encoding="utf-8")
    assert pr._resolve_mode_with_source() == {"mode": "privacy", "source": "override"}
    (env.overlay_dir / "print_mode").write_text("junk", encoding="utf-8")
    env.conf["PRINT_MODE"] = "junk"
    assert pr._resolve_mode_with_source() == {"mode": "disabled", "source": "default"}


async def test_status_counts_and_in_flight(env, monkeypatch):
    async def in_flight():
        return 3

    monkeypatch.setattr(
        module("api.network.printing.ipp_proxy"), "in_flight_count", in_flight
    )
    out = await pr.get_status(current_user=admin_user())
    assert (out.mode, out.target_count, out.consumer_count, out.in_flight_jobs) == (
        "audit",
        1,
        1,
        3,
    )


async def test_status_in_flight_failure_is_zero(env, monkeypatch):
    async def broken():
        raise RuntimeError("no proxy")

    monkeypatch.setattr(
        module("api.network.printing.ipp_proxy"), "in_flight_count", broken
    )
    out = await pr.get_status(current_user=admin_user())
    assert out.in_flight_jobs == 0


async def test_list_devices_overlays_live_names(env):
    out = await pr.list_devices(candidates=True, current_user=admin_user())
    assert [d.device_name for d in out.devices] == ["Live 01", "Live 02", "Live 03"]
    flagged = await pr.list_devices(candidates=False, current_user=admin_user())
    assert len(flagged.devices) == 2


async def test_overlay_names_failure_keeps_snapshot(env, monkeypatch):
    async def broken(macs):
        raise RuntimeError("identity store down")

    monkeypatch.setattr(module("api.devices.identity"), "resolve_identities", broken)
    out = await pr.list_devices(candidates=False, current_user=admin_user())
    assert out.devices[0].device_name == PRINTER


async def test_no_device_service(env):
    env.zm.device_service = None
    assert await pr._collect_printer_devices() == []
    assert await pr._find_assignment_by_mac(PRINTER) == (None, None)


async def test_set_capability_paths(env, monkeypatch):
    u = admin_user()
    req = pr.PrintingCapabilityUpdateRequest(
        printer_target=False, printer_consumer=True
    )
    with pytest.raises(HTTPException) as exc:
        await pr.set_capability(req, device_mac="00:00:00:00:00:00", current_user=u)
    assert exc.value.status_code == 404
    out = await pr.set_capability(req, device_mac=PRINTER.upper(), current_user=u)
    assert out.printer_consumer is True
    assert env.svc.saved[0][1].printer_consumer is True
    assert env.mgr.reapplied
    assert env.audit.event_types() == ["printing:capability_changed"]
    env.svc.fail_save = True
    with pytest.raises(HTTPException) as exc:
        await pr.set_capability(req, device_mac=PRINTER, current_user=u)
    assert exc.value.status_code == 500

    async def fake_find(mac):
        return ("iot", _dev(PRINTER))

    monkeypatch.setattr(pr, "_find_assignment_by_mac", fake_find)
    env.zm.device_service = None
    with pytest.raises(HTTPException) as exc:
        await pr.set_capability(req, device_mac=PRINTER, current_user=u)
    assert exc.value.status_code == 500


async def test_set_mode_paths(env):
    u = admin_user()
    req = pr.PrintingModeUpdateRequest(mode="audit")
    out = await pr.set_mode(req, current_user=u)
    assert (out.mode, out.previous_mode, out.message) == (
        "audit",
        "privacy",
        "switched",
    )
    env.mgr.ok = False
    with pytest.raises(HTTPException) as exc:
        await pr.set_mode(req, current_user=u)
    assert exc.value.status_code == 422
    env.zm._print_mode_manager = None
    with pytest.raises(HTTPException) as exc:
        await pr.set_mode(req, current_user=u)
    assert exc.value.status_code == 500


async def test_get_and_update_config(env):
    u = admin_user()
    out = await pr.get_printing_config(current_user=u)
    assert out.pinhole_ports == "631,9100"
    req = pr.PrintingConfigUpdateRequest(
        retention_hours=12,
        daily_page_quota=5,
        daily_bytes_quota=10,
        drain_timeout_sec=60,
        airprint_advertised_name="Office",
    )
    out = await pr.update_printing_config(req, current_user=u)
    assert out.ipp_listen_port == 631
    assert (out.daily_page_quota, out.daily_bytes_quota) == (5, 10)
    assert await pr.get_printing_config(current_user=u) == out
    assert (env.overlay_dir / "printer_job_retention_hours").read_text() == "12\n"
    assert (env.overlay_dir / "airprint_advertised_name").read_text() == "Office\n"
    assert env.audit.event_types().count("printing:config_changed") == 5
    assert env.mgr.reapplied == ["config knobs updated via admin UI"]


async def test_update_config_write_failure(env, monkeypatch):
    async def broken(path, content):
        raise OSError("read-only")

    monkeypatch.setattr(pr, "atomic_write", broken)
    with pytest.raises(HTTPException) as exc:
        await pr.update_printing_config(
            pr.PrintingConfigUpdateRequest(retention_hours=2), current_user=admin_user()
        )
    assert exc.value.status_code == 500


async def test_list_jobs_decodes_and_sorts(env, monkeypatch):
    env.redis.sets["printing:jobs"] = {b"j1", "j2"}
    env.redis.hashes["printing:job:j1"] = {
        b"owner_mac": b"aa",
        b"bytes": b"10",
        b"page_count": b"2",
        b"upstream_status": b"200",
        b"latency_ms": b"5",
        b"created_at": b"2026-01-01",
    }
    env.redis.hashes["printing:job:j2"] = {"state": "done", "created_at": "2026-02-01"}
    out = await pr.list_jobs(current_user=admin_user())
    assert [j.job_id for j in out.jobs] == ["j2", "j1"]
    j1 = out.jobs[1]
    assert (j1.bytes, j1.page_count, j1.upstream_status, j1.latency_ms) == (
        10,
        2,
        200,
        5,
    )
    monkeypatch.setattr(module("api.core.database"), "get_db", lambda: redis_db(None))
    assert (await pr.list_jobs(current_user=admin_user())).jobs == []


async def test_cancel_job_paths(env, monkeypatch):
    u = admin_user()
    with pytest.raises(HTTPException) as exc:
        await pr.cancel_job(job_id="nope", current_user=u)
    assert exc.value.status_code == 404
    env.redis.hashes["printing:job:j1"] = {"state": "queued"}
    out = await pr.cancel_job(job_id="j1", current_user=u)
    assert out == {"success": True, "job_id": "j1"}
    assert env.redis.hashes["printing:job:j1"]["state"] == "cancelled"
    monkeypatch.setattr(module("api.core.database"), "get_db", lambda: redis_db(None))
    with pytest.raises(HTTPException) as exc:
        await pr.cancel_job(job_id="j1", current_user=u)
    assert exc.value.status_code == 404
