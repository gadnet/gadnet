from __future__ import annotations

from types import SimpleNamespace

import pytest
from _cov_admin_routes_b_helpers import admin_user, module, patch_audit
from fastapi import HTTPException

import api.admin.routes.cameras as cam
from api.network.cameras.models import (
    CameraCapabilities,
    CameraProfile,
    DiscoveredCamera,
)

MAC = "aa:bb:cc:dd:ee:01"
MAC2 = "aa:bb:cc:dd:ee:02"


def _device(mac, *, target=False, recorder=False, zone="iot", name="Cam"):
    return SimpleNamespace(
        device_mac=mac,
        device_name=name,
        zone_id=zone,
        is_active=True,
        camera_target=target,
        camera_recorder=recorder,
        current_ip="10.0.0.5",
    )


class FakeDeviceService:
    def __init__(self, devices_by_zone):
        self.devices_by_zone = devices_by_zone
        self.saved = []
        self.fail_save = False

    async def get_zone_devices(self, zone_id):
        return list(self.devices_by_zone.get(zone_id, []))

    async def save_zone_device(self, zone_id, assignment):
        if self.fail_save:
            raise RuntimeError("redis down")
        self.saved.append((zone_id, assignment))


class FakeModeManager:
    def __init__(self, mode="preview", ok=True):
        self.mode = mode
        self.ok = ok
        self.reapplied = []
        self.transitions = []

    def current_mode(self):
        return self.mode

    async def apply_mode_transition(self, mode, actor, reason):
        self.transitions.append((mode, actor, reason))
        if self.ok:
            self.mode = mode
            return True, "switched"
        return False, "hostapd busy"

    async def reapply(self, reason):
        self.reapplied.append(reason)


class FakePreview:
    def __init__(self):
        self.viewer_notes = 0
        self.pollers = []
        self.live = None
        self.frames = {}
        self.ages = {}
        self.keepalives = []
        self.open_result = (None, "busy")
        self.stream_result = None
        self.close_result = True

    def live_session(self):
        return self.live

    def note_viewer(self):
        self.viewer_notes += 1

    async def ensure_pollers(self, macs):
        self.pollers.append(list(macs))

    def frame_ages(self):
        return self.ages

    def frame(self, mac):
        return self.frames.get(mac)

    async def open_live(self, mac, actor):
        return self.open_result

    def keepalive(self, session_id):
        self.keepalives.append(session_id)
        return bool(self.live and self.live.session_id == session_id)

    async def stream(self, session):
        return self.stream_result

    async def close_live(self, reason, session_id):
        return self.close_result


@pytest.fixture
def env(monkeypatch, tmp_path):
    devices = {
        "iot": [
            _device(MAC, target=True),
            _device(MAC2, recorder=True, name="NVR"),
            _device("", target=True),
            _device("aa:bb:cc:dd:ee:03"),
        ]
    }
    svc = FakeDeviceService(devices)
    manager = FakeModeManager()
    zm = SimpleNamespace(
        device_service=svc,
        zones={"iot": SimpleNamespace(bridge_name="br-iot")},
        _camera_mode_manager=manager,
    )
    monkeypatch.setattr(module("api.network.zones.manager"), "zone_manager", zm)
    preview = FakePreview()
    monkeypatch.setattr(cam, "camera_preview_service", preview)
    audit = patch_audit(monkeypatch, cam)

    config_mod = module("api.core.config")
    overlay = tmp_path / "camera_mode"
    monkeypatch.setattr(config_mod, "_printing_overlay_path", lambda n: str(overlay))
    conf_values = {"CAMERA_MODE": "preview"}
    monkeypatch.setattr(
        config_mod, "_get_system_value", lambda k, d=None: conf_values.get(k, d)
    )
    monkeypatch.setattr(
        config_mod,
        "get_config",
        lambda: SimpleNamespace(
            network=SimpleNamespace(
                CAMERA_GRID_MAX=1, CAMERA_WS_DISCOVERY_TIMEOUT_SEC=0.1
            )
        ),
    )

    stored: dict = {}

    async def load(mac):
        return stored.get(mac.lower(), (None, None))

    async def save(camera, caps):
        stored[camera.mac.lower()] = (camera, caps)

    async def load_many(macs):
        return {m: stored[m] for m in macs if m in stored}

    monkeypatch.setattr(cam.store, "load", load)
    monkeypatch.setattr(cam.store, "save", save)
    monkeypatch.setattr(cam.store, "load_many", load_many)
    from unittest.mock import AsyncMock

    from api.devices import identity

    monkeypatch.setattr(identity, "resolve_identities", AsyncMock(return_value={}))
    return SimpleNamespace(
        svc=svc,
        manager=manager,
        zm=zm,
        preview=preview,
        audit=audit,
        overlay=overlay,
        conf=conf_values,
        stored=stored,
    )


def test_resolve_mode_sources(env):
    assert cam._resolve_mode_with_source() == {
        "mode": "preview",
        "source": "system.conf",
    }
    env.overlay.write_text("discover\n", encoding="utf-8")
    assert cam._resolve_mode_with_source() == {"mode": "discover", "source": "override"}
    env.overlay.write_text("bogus", encoding="utf-8")
    env.conf["CAMERA_MODE"] = "weird"
    assert cam._resolve_mode_with_source() == {"mode": "disabled", "source": "default"}


async def test_collect_devices_without_service(env):
    env.zm.device_service = None
    assert await cam._collect_camera_devices() == []
    assert await cam._find_assignment_by_mac(MAC) == ("", None)


async def test_status_counts_and_live_session(env):
    env.preview.live = SimpleNamespace(
        closed=False,
        session_id="s1",
        mac=MAC,
        transport="mjpeg",
        idle_sec=lambda: 1.234,
    )
    out = await cam.get_status(current_user=admin_user())
    assert out.mode == "preview"
    assert out.camera_count == 1
    assert out.recorder_count == 1
    assert out.grid_max == 1
    assert out.live_session == {
        "session_id": "s1",
        "device_mac": MAC,
        "transport": "mjpeg",
        "idle_sec": 1.2,
    }


async def test_set_mode_success_failure_and_not_ready(env):
    req = cam.CameraModeUpdateRequest(mode="discover")
    out = await cam.set_mode(req, current_user=admin_user())
    assert (out.success, out.mode, out.previous_mode) == (True, "discover", "preview")
    env.manager.ok = False
    out = await cam.set_mode(
        cam.CameraModeUpdateRequest(mode="preview"), current_user=admin_user()
    )
    assert out.success is False
    assert "hostapd busy" in out.message
    env.zm._camera_mode_manager = None
    with pytest.raises(HTTPException) as exc:
        await cam.set_mode(req, current_user=admin_user())
    assert exc.value.status_code == 500


async def test_list_devices_with_candidates(env):
    flagged = await cam.list_devices(
        include_candidates=False, current_user=admin_user()
    )
    assert [d.device_mac for d in flagged.devices] == [MAC, MAC2]
    allc = await cam.list_devices(include_candidates=True, current_user=admin_user())
    assert len(allc.devices) == 3


async def test_camera_devices_report_zone_policy_and_current_lease(env):
    from unittest.mock import AsyncMock

    env.zm.zones["iot"].zone_name = "IoT devices"
    env.zm.zones["iot"].zone_type = "iot"
    env.zm.zones["iot"].internet_access = True
    env.zm.firewall_service = SimpleNamespace(
        lease_ips_by_mac=AsyncMock(return_value={MAC: "10.0.0.99"})
    )
    devices = await cam._collect_camera_devices()
    assert devices[0].current_ip == "10.0.0.99"
    assert devices[0].zone_name == "IoT devices"
    assert devices[0].zone_internet_access is True
    assert env.svc.devices_by_zone["iot"][0].current_ip == "10.0.0.5"
    env.zm.firewall_service.lease_ips_by_mac.assert_awaited_once()
    env.zm.firewall_service.lease_ips_by_mac.reset_mock()
    await cam.get_status(current_user=admin_user())
    env.zm.firewall_service.lease_ips_by_mac.assert_not_awaited()


async def test_role_save_does_not_claim_firewall_success(env):
    from unittest.mock import AsyncMock

    env.manager.reapply = AsyncMock(return_value=(False, "restore failed"))
    result = await cam.set_capability(
        cam.CameraCapabilityUpdateRequest(camera_target=True, camera_recorder=False),
        device_mac=MAC,
        current_user=admin_user(),
    )
    assert result.success is False
    assert result.camera_target is True
    assert "saved" in result.message


async def test_status_exposes_service_readiness(env):
    env.zm._camera_mode_manager = None
    result = await cam.get_status(current_user=admin_user())
    assert result.service_ready is False


async def test_set_capability_paths(env):
    u = admin_user()
    both = cam.CameraCapabilityUpdateRequest(camera_target=True, camera_recorder=True)
    with pytest.raises(HTTPException) as exc:
        await cam.set_capability(both, device_mac=MAC, current_user=u)
    assert exc.value.status_code == 422

    req = cam.CameraCapabilityUpdateRequest(camera_target=False, camera_recorder=True)
    with pytest.raises(HTTPException) as exc:
        await cam.set_capability(req, device_mac="00:00:00:00:00:00", current_user=u)
    assert exc.value.status_code == 404

    out = await cam.set_capability(req, device_mac=MAC.upper(), current_user=u)
    assert out.camera_recorder is True
    zone, saved = env.svc.saved[0]
    assert zone == "iot" and saved.camera_recorder is True
    assert env.manager.reapplied
    assert env.audit.event_types() == ["cameras:capability_changed"]

    env.svc.fail_save = True
    with pytest.raises(HTTPException) as exc:
        await cam.set_capability(req, device_mac=MAC, current_user=u)
    assert exc.value.status_code == 500


async def test_set_capability_without_service_after_lookup(env, monkeypatch):
    async def fake_find(mac):
        return ("iot", _device(MAC))

    monkeypatch.setattr(cam, "_find_assignment_by_mac", fake_find)
    env.zm.device_service = None
    req = cam.CameraCapabilityUpdateRequest(camera_target=True, camera_recorder=False)
    with pytest.raises(HTTPException) as exc:
        await cam.set_capability(req, device_mac=MAC, current_user=admin_user())
    assert exc.value.status_code == 500


async def test_discover_merges_and_keeps_onvif_url(env, monkeypatch):
    seen = {}

    async def fake_probe(bridge_names, timeout):
        seen["bridges"] = bridge_names
        return ["match"]

    def fake_merge(assignments, ws_matches, **identity_data):
        seen["assignments"] = len(assignments)
        return [DiscoveredCamera(mac=MAC, ip="10.0.0.5")]

    monkeypatch.setattr(cam, "probe_ws_discovery", fake_probe)
    monkeypatch.setattr(cam, "merge_camera_evidence", fake_merge)
    env.stored[MAC] = (
        DiscoveredCamera(mac=MAC, onvif_service_url="http://10.0.0.5/onvif"),
        CameraCapabilities(model="X1"),
    )
    out = await cam.discover(current_user=admin_user())
    assert out.found == 1
    assert seen == {"bridges": ["br-iot"], "assignments": 4}
    saved_cam, saved_caps = env.stored[MAC]
    assert saved_cam.onvif_service_url == "http://10.0.0.5/onvif"
    assert saved_caps.model == "X1"
    assert env.audit.event_types() == ["cameras:discovery_sweep"]


async def test_list_uses_reported_onvif_brand_without_turning_role_into_type(
    env, monkeypatch
):
    from unittest.mock import AsyncMock

    from api.devices import identity

    monkeypatch.setattr(
        identity,
        "resolve_identities",
        AsyncMock(
            return_value={
                MAC: SimpleNamespace(
                    name="Front door",
                    name_source="custom",
                    vendor="NIC supplier",
                    device_type="unknown",
                    identity_source="oui",
                )
            }
        ),
    )
    env.stored[MAC] = (
        DiscoveredCamera(
            mac=MAC, ip="10.0.0.5", model="Scope model", evidence=["ws_discovery"]
        ),
        CameraCapabilities(
            manufacturer="Actual camera brand", model="Actual camera model"
        ),
    )
    out = await cam.list_devices(include_candidates=True, current_user=admin_user())
    camera = out.devices[0]
    assert (camera.device_name, camera.manufacturer, camera.model) == (
        "Front door",
        "Actual camera brand",
        "Actual camera model",
    )
    assert camera.detected_type == "camera" and camera.type_source == "ws_discovery"
    assert camera.manufacturer_source == "onvif"
    assert out.devices[1].camera_recorder is True
    assert out.devices[1].detected_type == "unknown"


async def test_old_probe_is_not_presented_for_a_changed_ip(env):
    env.stored[MAC] = (
        DiscoveredCamera(mac=MAC, ip="10.0.0.99"),
        CameraCapabilities(manufacturer="Old brand"),
    )
    out = await cam.list_devices(include_candidates=True, current_user=admin_user())
    assert out.devices[0].manufacturer == ""


async def test_web_panel_checks_current_assignment_and_reports_failure(
    env, monkeypatch
):
    from unittest.mock import AsyncMock

    from api.network.cameras import web_panel

    probe = AsyncMock(return_value="http://10.0.0.5/")
    monkeypatch.setattr(web_panel, "find_web_panel", probe)
    result = await cam.check_web_panel(device_mac=MAC, current_user=admin_user())
    assert result["success"] is True and result["url"] == "http://10.0.0.5/"
    probe.assert_awaited_once_with("10.0.0.5", None)
    env.svc.devices_by_zone["iot"][0].current_ip = None
    result = await cam.check_web_panel(device_mac=MAC, current_user=admin_user())
    assert result["success"] is False and result["url"] is None
    assert probe.await_count == 1


async def test_discover_refusals(env):
    env.manager.mode = "disabled"
    with pytest.raises(HTTPException) as exc:
        await cam.discover(current_user=admin_user())
    assert exc.value.status_code == 422
    env.manager.mode = "discover"
    env.zm.device_service = None
    with pytest.raises(HTTPException) as exc:
        await cam.discover(current_user=admin_user())
    assert exc.value.status_code == 500


async def test_probe_paths(env, monkeypatch):
    u = admin_user()
    env.manager.mode = "discover"
    with pytest.raises(HTTPException) as exc:
        await cam.probe(device_mac=MAC, current_user=u)
    assert exc.value.status_code == 422
    env.manager.mode = "preview"
    with pytest.raises(HTTPException) as exc:
        await cam.probe(device_mac=MAC, current_user=u)
    assert exc.value.status_code == 404

    env.stored[MAC] = (DiscoveredCamera(mac=MAC), None)
    out = await cam.probe(device_mac=MAC, current_user=u)
    assert out.success is False and out.capabilities is None

    env.stored[MAC] = (
        DiscoveredCamera(mac=MAC, ip="10.0.0.5", onvif_service_url="http://127.0.0.1/"),
        None,
    )
    monkeypatch.setattr(cam, "probe_camera", None)
    out = await cam.probe(device_mac=MAC, current_user=u)
    assert out.success is False

    env.stored[MAC] = (
        DiscoveredCamera(mac=MAC, ip="10.0.0.5", onvif_service_url="http://10.0.0.5/"),
        None,
    )

    async def fake_cred(mac):
        return ("user", "pw")

    async def fake_probe_camera(base_url, credential):
        assert credential == ("user", "pw")
        return CameraCapabilities(model="Z", mjpeg="yes")

    monkeypatch.setattr(cam.credential_vault, "get", fake_cred)
    monkeypatch.setattr(cam, "probe_camera", fake_probe_camera)
    out = await cam.probe(device_mac=MAC, current_user=u)
    assert out.success is True
    assert out.capabilities["model"] == "Z"
    assert env.stored[MAC][1].model == "Z"


async def test_credentials_describe_store_delete(env, monkeypatch):
    calls = []

    async def describe(mac):
        return {"configured": 1, "username": "viewer"}

    async def store(mac, user, pw, actor):
        calls.append(("store", mac, user, actor))
        return len(calls) == 1

    async def delete(mac, actor):
        calls.append(("delete", mac, actor))

    monkeypatch.setattr(cam.credential_vault, "describe", describe)
    monkeypatch.setattr(cam.credential_vault, "store", store)
    monkeypatch.setattr(cam.credential_vault, "delete", delete)
    u = admin_user()
    out = await cam.get_credentials(device_mac=MAC, current_user=u)
    assert (out.configured, out.username) == (True, "viewer")
    req = cam.CameraCredentialRequest(username="viewer", password="secret")
    out = await cam.put_credentials(req, device_mac=MAC, current_user=u)
    assert out.configured is True
    assert "secret" not in out.model_dump_json()
    with pytest.raises(HTTPException) as exc:
        await cam.put_credentials(req, device_mac=MAC, current_user=u)
    assert exc.value.status_code == 500
    out = await cam.delete_credentials(device_mac=MAC, current_user=u)
    assert out.configured is False
    assert calls[-1] == ("delete", MAC, "admin")


async def test_grid_tiles_and_truncation(env):
    env.svc.devices_by_zone["iot"].append(_device("aa:bb:cc:dd:ee:09", target=True))
    out = await cam.get_grid(current_user=admin_user())
    assert out.truncated is True
    assert out.tiles[0].probe_error == "not probed yet"
    assert env.preview.viewer_notes == 1
    assert env.preview.pollers == [[MAC]]

    caps = CameraCapabilities(
        manufacturer="Acme",
        model="M",
        profiles=[CameraProfile(token="p", encoding="H264")],
        mjpeg="yes",
    )
    env.stored[MAC] = (DiscoveredCamera(mac=MAC), caps)
    env.preview.ages = {MAC: 2.26}
    env.conf["CAMERA_MODE"] = "discover"
    out = await cam.get_grid(current_user=admin_user())
    tile = out.tiles[0]
    assert (tile.vendor, tile.has_frame, tile.frame_age_sec) == ("Acme", True, 2.3)
    assert tile.encodings == ["H264"]
    assert env.preview.viewer_notes == 1


async def test_frame_found_and_missing(env):
    with pytest.raises(HTTPException) as exc:
        await cam.get_frame(device_mac=MAC, current_user=admin_user())
    assert exc.value.status_code == 404
    env.preview.frames[MAC] = SimpleNamespace(data=b"\xff\xd8jpeg", etag='"e1"')
    resp = await cam.get_frame(device_mac=MAC, current_user=admin_user())
    assert resp.body == b"\xff\xd8jpeg"
    assert resp.headers["etag"] == '"e1"'
    assert resp.headers["cache-control"] == "no-store, max-age=0"


async def test_open_live_paths(env):
    u = admin_user()
    env.manager.mode = "discover"
    with pytest.raises(HTTPException):
        await cam.open_live(device_mac=MAC, current_user=u)
    env.manager.mode = "preview"
    out = await cam.open_live(device_mac=MAC, current_user=u)
    assert (out.success, out.transport, out.message) == (False, "none", "busy")
    env.preview.open_result = (SimpleNamespace(session_id="s9", transport="rtsp"), "")
    out = await cam.open_live(device_mac=MAC, current_user=u)
    assert (out.success, out.session_id, out.transport) == (True, "s9", "rtsp")


async def test_live_stream_keepalive_close(env):
    u = admin_user()
    with pytest.raises(HTTPException) as exc:
        await cam.live_stream("s1", current_user=u)
    assert exc.value.status_code == 404
    env.preview.live = SimpleNamespace(closed=False, session_id="s1")
    with pytest.raises(HTTPException) as exc:
        await cam.live_stream("s1", current_user=u)
    assert exc.value.status_code == 500

    async def frames():
        yield b"--frame"

    env.preview.stream_result = ("multipart/x-mixed-replace; boundary=frame", frames())
    resp = await cam.live_stream("s1", current_user=u)
    assert resp.media_type.startswith("multipart/x-mixed-replace")
    assert env.preview.keepalives == ["s1", "s1"]

    ok = await cam.live_keepalive("s1", current_user=u)
    gone = await cam.live_keepalive("other", current_user=u)
    assert (ok.success, gone.success) == (True, False)

    closed = await cam.close_live("s1", current_user=u)
    env.preview.close_result = False
    again = await cam.close_live("s1", current_user=u)
    assert (closed.success, again.success) == (True, False)
