from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
from _cov_admin_routes_b_helpers import MemoryDb, admin_user, module, patch_audit
from fastapi import HTTPException, Response
from starlette.requests import Request

import api.admin.routes.wifi as wf
from api.admin.models.requests import WiFiConfigRequest, WiFiConnectionProfileRequest
from api.network.wireless import radio_profile


def _request(ip="10.0.0.7", state=None):
    scope = {
        "type": "http",
        "method": "PUT",
        "path": "/",
        "headers": [(b"x-csrf-token", b"abcdefghijkl")],
        "client": (ip, 5555),
        "query_string": b"",
        "state": state or {},
    }
    return Request(scope)


class Cfg(SimpleNamespace):
    def to_dict(self):
        return {
            "ssid": self.ssid,
            "channel": 36,
            "band": "5ghz",
            "effective_channel_width": "80",
        }


class FakeWifiManager:
    def __init__(self, tmp_path):
        self.is_ready = True
        self.current = Cfg(
            ssid="Home", modified_by="admin", hidden=False, security_mode="wpa2_wpa3"
        )
        self.save_result = (True, "ok", self.current, None)
        self.saved_kwargs = None
        self.password = "s3cret-pass"
        self.hostapd_config_path = tmp_path / "hostapd.conf"
        self.config_metadata_key = "wifi:config:meta"
        self.stations = [
            {
                "ip_address": "10.0.0.7",
                "is_online": True,
                "mac": "aa:bb",
                "hostname": "phone",
            }
        ]
        self.fail_config = False
        self.fail_status = False

    async def get_he_capability(self):
        return SimpleNamespace(
            interface="wlan0",
            phy="phy0",
            he_ap_bands={"5ghz"},
            hostapd_he=True,
            reason=None,
        )

    async def resolve_he_bands(self):
        return {radio_profile.BAND_5}

    async def get_current_config(self):
        if self.fail_config:
            raise RuntimeError("redis down")
        return self.current

    async def resolve_auto_channel(self, band, country):
        return 11

    async def save_config_only(self, **kwargs):
        self.saved_kwargs = kwargs
        return self.save_result

    async def restart_hostapd_safe(self):
        return True

    async def get_wifi_status(self):
        if self.fail_status:
            raise RuntimeError("hostapd_cli missing")
        return {"active": True}

    async def get_connected_stations(self):
        if isinstance(self.stations, Exception):
            raise self.stations
        return self.stations

    def generate_random_credentials(self):
        return "GADNET-1234", "generated-password"

    async def get_password_for_qr(self):
        return self.password


class FakeStore:
    async def get(self, key):
        return {"country_code": "PL", "max_clients": 30}

    def get_wifi_channels(self, cc):
        return {"2ghz": [1, 6, 11], "5ghz": [36, 52, 100]}

    async def get_wifi_security_modes(self):
        return ["wpa2", "wpa3"]


@pytest.fixture
def env(monkeypatch, tmp_path):
    mgr = FakeWifiManager(tmp_path)
    monkeypatch.setattr(wf, "wifi_config_manager", mgr)
    monkeypatch.setattr(wf, "get_config_store", lambda: FakeStore())
    net = SimpleNamespace(
        WIFI_DFS_AP_ENABLED=False,
        WIFI_80211AX_ENABLED="auto",
        WIFI_DEFAULT_CHANNEL_WIDTH="auto",
        WIFI_DEFAULT_TX_POWER_DBM=20,
        WIFI_DEFAULT_BEACON_INTERVAL=100,
        WIFI_DEFAULT_DTIM_PERIOD=2,
        WIFI_DEFAULT_AP_MAX_INACTIVITY=300,
        AP_ISOLATION=True,
    )
    cfg = SimpleNamespace(
        network=net, security=SimpleNamespace(WIFI_WPA3_SAE_AP_ENABLED=True)
    )
    monkeypatch.setattr(wf, "get_config", lambda: cfg)
    db = MemoryDb()
    users = {}

    async def get_user_safe(key):
        return users.get(key)

    db.get_user_safe = get_user_safe
    monkeypatch.setattr(wf, "db", db)
    spawned = []

    def spawn(coro, name):
        coro.close()
        spawned.append(name)

    monkeypatch.setattr(wf, "_spawn_bg", spawn)
    lbu = []
    monkeypatch.setattr(
        module("api.infrastructure.system.lbu_debounce"),
        "schedule_lbu_commit_debounced",
        lbu.append,
    )
    mtls = {"active": False}
    monkeypatch.setattr(
        module("api.certificates.mtls_mode"), "mtls_active", lambda: mtls["active"]
    )
    kind = {"value": "certificate"}

    async def admin_kind(db_, row):
        if isinstance(kind["value"], Exception):
            raise kind["value"]
        return kind["value"]

    monkeypatch.setattr(
        module("api.auth.services.admin_authenticator"),
        "admin_authenticator_kind",
        admin_kind,
    )
    audit = patch_audit(monkeypatch)
    u = admin_user()
    u.uuid = "uuid-admin"
    return SimpleNamespace(
        mgr=mgr,
        net=net,
        db=db,
        users=users,
        spawned=spawned,
        lbu=lbu,
        mtls=mtls,
        kind=kind,
        audit=audit,
        u=u,
    )


async def test_defaults_filters_dfs_and_reports_capabilities(env):
    out = await wf.get_wifi_defaults(current_user=env.u)
    assert out["channels_5ghz"] == [36]
    assert out["max_clients"] == 30
    detail = {d["channel"]: d for d in out["channels_detail"]}
    assert detail[52]["dfs"] is True and detail[52]["selectable"] is False
    assert detail[36]["band"] == radio_profile.BAND_5
    assert out["capabilities"]["wifi6_bands"] == [radio_profile.BAND_5]
    assert out["bands"][1]["label"].endswith("/ax)")
    assert out["radio_defaults"]["ap_isolation"] is True


async def test_get_config_variants(env):
    out = await wf.get_wifi_config(current_user=env.u)
    assert out["configured"] is True and out["config"]["ssid"] == "Home"
    env.mgr.current = None
    out = await wf.get_wifi_config(current_user=env.u)
    assert out["configured"] is False


def _cfg_req(**kw):
    data = {"ssid": "HomeNet", "password": "supersecret123", "country_code": "PL"}
    data.update(kw)
    return WiFiConfigRequest(**data)


async def test_update_config_success_schedules_restart(env):
    out = await wf.update_wifi_config(
        request=_cfg_req(), http_request=_request(), current_user=env.u
    )
    assert out["restart_pending"] is True
    assert out["channel"] == 36 and out["band"] == "5ghz"
    assert env.spawned == ["hostapd_restart_safe"]
    assert env.lbu == ["wifi config change"]
    assert env.mgr.saved_kwargs["username"] == "admin"


async def test_update_config_auto_channel(env):
    env.mgr.save_result = (True, "ok", None, None)
    out = await wf.update_wifi_config(
        request=_cfg_req(auto_channel=True), http_request=_request(), current_user=env.u
    )
    assert env.mgr.saved_kwargs["channel"] == 11
    assert out["channel"] == 11


@pytest.mark.parametrize(
    "kind,code", [("ratelimit", 429), ("infra", 500), ("input", 422)]
)
async def test_update_config_failures(env, kind, code):
    env.mgr.save_result = (False, "nope", None, kind)
    with pytest.raises(HTTPException) as exc:
        await wf.update_wifi_config(
            request=_cfg_req(), http_request=_request(), current_user=env.u
        )
    assert exc.value.status_code == code
    assert env.spawned == []


async def test_update_refused_for_certificate_admin_without_cert(env):
    env.mtls["active"] = True
    env.users["uuid-admin"] = {"username": "admin"}
    resp = await wf.update_wifi_config(
        request=_cfg_req(),
        http_request=_request(state={"tls_cert_verified": False}),
        current_user=env.u,
    )
    assert resp.status_code == 409
    assert json.loads(resp.body)["error"] == "certificate_not_presented"
    assert env.mgr.saved_kwargs is None


async def test_certificate_gate_pass_through_cases(env):
    env.mtls["active"] = True
    assert (
        await wf._refuse_without_presented_certificate(
            _request(state={"tls_cert_verified": True}), env.u
        )
        is None
    )
    env.users["uuid-admin"] = {"username": "admin"}
    env.kind["value"] = "passkey"
    assert (
        await wf._refuse_without_presented_certificate(
            _request(state={"tls_cert_verified": False}), env.u
        )
        is None
    )
    env.kind["value"] = RuntimeError("redis")
    resp = await wf._refuse_without_presented_certificate(
        _request(state={"tls_cert_verified": False}), env.u
    )
    assert resp.status_code == 409


async def test_status_and_stations(env):
    assert (await wf.get_wifi_status(current_user=env.u))["status"] == {"active": True}
    out = await wf.get_wifi_stations(current_user=env.u)
    assert out["count"] == 1
    env.mgr.is_ready = False
    for call in (
        wf.get_wifi_status(current_user=env.u),
        wf.get_wifi_stations(current_user=env.u),
    ):
        with pytest.raises(HTTPException) as exc:
            await call
        assert exc.value.status_code == 503


async def test_debug_popup_state(env):
    env.mgr.hostapd_config_path.write_bytes(b"ssid=Home\n")
    await env.db.set("wifi:config:meta", {"ssid": "Home"})
    out = await wf.debug_wifi_popup_state(current_user=env.u)
    assert out["hostapd_conf_exists"] is True
    assert out["hostapd_conf_size_bytes"] == len("ssid=Home\n")
    assert out["redis_metadata_value"] == {"ssid": "Home"}
    assert out["wifi_config_endpoint_would_return"]["configured"] is True
    assert out["wifi_status"] == {"active": True}

    env.mgr.current.modified_by = None
    expected = await wf.get_wifi_config(current_user=env.u)
    diagnostic = await wf.debug_wifi_popup_state(current_user=env.u)
    assert diagnostic["wifi_config_endpoint_would_return"] == expected

    env.mgr.fail_config = True
    env.mgr.fail_status = True
    out = await wf.debug_wifi_popup_state(current_user=env.u)
    assert out["current_config_error"].startswith("RuntimeError")
    assert out["wifi_status_error"].startswith("RuntimeError")
    assert out["raw_current_config"] is None


async def test_generate_credentials_audits_without_password(env):
    resp = await wf.generate_wifi_credentials(request=_request(), current_user=env.u)
    body = json.loads(resp.body)
    assert body == {"ssid": "GADNET-1234", "password": "generated-password"}
    assert resp.headers["cache-control"].startswith("no-store")
    ev = env.audit.events("log_security_event")[0]
    assert ev["event_type"] == "wifi_password_generated"
    assert "generated-password" not in json.dumps(ev["details"])


async def test_qr_code_and_password(env):
    resp = Response()
    out = await wf.get_wifi_qr_code(response=resp, current_user=env.u)
    assert out.ssid == "Home" and out.password is None
    assert out.qr_image.startswith("data:image/png;base64,")
    assert resp.headers["pragma"] == "no-cache"
    pw = await wf.get_wifi_password(response=Response(), current_user=env.u)
    assert pw.password == "s3cret-pass"
    assert env.audit.event_types() == ["wifi_password_retrieved"]

    env.mgr.current = None
    with pytest.raises(HTTPException) as exc:
        await wf.get_wifi_qr_code(response=Response(), current_user=env.u)
    assert exc.value.status_code == 404
    env.mgr.password = None
    for call in (
        wf.get_wifi_qr_code(response=Response(), current_user=env.u),
        wf.get_wifi_password(response=Response(), current_user=env.u),
    ):
        with pytest.raises(HTTPException) as exc:
            await call
        assert exc.value.status_code == 404


async def test_client_link(env):
    out = await wf.get_wifi_client_link(
        request=_request("10.0.0.7"), response=Response(), current_user=env.u
    )
    assert (out.via_wifi, out.mac, out.hostname) == (True, "aa:bb", "phone")
    out = await wf.get_wifi_client_link(
        request=_request("10.0.0.8"), response=Response(), current_user=env.u
    )
    assert out.via_wifi is False
    env.mgr.stations = RuntimeError("iw failed")
    out = await wf.get_wifi_client_link(
        request=_request("10.0.0.7"), response=Response(), current_user=env.u
    )
    assert out.via_wifi is False


async def test_connection_profile(env):
    req = WiFiConnectionProfileRequest(
        ssid="HomeNet",
        password="supersecret123",
        security_mode="wpa2",
        platform="linux",
    )
    out = await wf.create_wifi_connection_profile(
        request=req,
        response=Response(),
        http_request=_request("10.0.0.7"),
        current_user=env.u,
    )
    assert out.platform == "linux"
    assert out.device_recognize_url is None
    assert "HomeNet" in out.content
    ev = env.audit.events("log_security_event")[0]
    assert ev["details"] == {
        "ssid": "HomeNet",
        "platform": "linux",
        "security_mode": "wpa2",
        "device_identity": False,
    }
