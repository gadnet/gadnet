from __future__ import annotations

import json
from html.parser import HTMLParser
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_admin_dash_helpers import install_fake_cache, make_request, make_user

from api.admin import pwa
from api.core.exceptions import HTTPGoneError, HTTPNotFoundError

NONCE = "cov-nonce-123"

PAGE_HANDLERS = [
    (pwa.session_policies_page, "session-policies"),
    (pwa.connection_rules_page, "connection-rules"),
    (pwa.active_sessions_page, "sessions"),
    (pwa.credentials_page, "credentials"),
    (pwa.certificates_page, "certificates"),
    (pwa.smart_home_page, "smart-home"),
    (pwa.printing_page, "printing"),
    (pwa.cameras_page, "cameras"),
    (pwa.zones_page, "zones"),
    (pwa.network_map_page, "network-map"),
    (pwa.devices_page, "devices"),
    (pwa.traffic_destinations_page, "traffic-destinations"),
    (pwa.users_page, "users"),
    (pwa.roles_page, "roles"),
    (pwa.dns_filter_page, "dns-filter"),
    (pwa.network_access_page, "network-access"),
    (pwa.privacy_page, "privacy"),
    (pwa.ai_access_page, "ai-access"),
    (pwa.sni_mode_page, "sni-mode"),
    (pwa.audit_logs_page, "audit-logs"),
    (pwa.anomaly_page, "anomaly"),
    (pwa.push_protection_page, "push-protection"),
    (pwa.wifi_page, "wifi"),
    (pwa.ports_page, "ports"),
    (pwa.internet_access_page, "internet-access"),
    (pwa.remote_network_page, "remote-network"),
    (pwa.settings_page, "settings"),
]


def _req(path="/admin/", **kw):
    req = make_request(path=path, **kw)
    req.state.csp_nonce = NONCE
    return req


def _aura(query_string=b"", **kw):
    extra = b"&" + query_string if query_string else b""
    return _req(query_string=b"view=aura" + extra, **kw)


class _VoiceTags(HTMLParser):
    def __init__(self, html):
        super().__init__()
        self.tags = {}
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if values.get("id") in {"gnVoiceBar", "voiceControls", "voiceSettings"}:
            self.tags[values["id"]] = values


async def test_dashboard_bootstraps_from_cache_only_on_full_navigation(monkeypatch):
    from api.cache.advanced_cache import CacheLevel, advanced_cache

    cache = install_fake_cache(monkeypatch)
    monkeypatch.setattr(pwa, "_admin_not_ready_response", AsyncMock(return_value=None))
    cached = {
        "device_stats": {"online_devices": 7},
        "environment": {"hostname": "</script>"},
        "user": {"username": "excluded-user"},
    }
    key = pwa._DASHBOARD_SHARED_DISPLAY_KEY
    await cache.set(key, {"data": cached})
    cache_get = AsyncMock(wraps=cache.get)
    monkeypatch.setattr(advanced_cache, "get", cache_get)
    user = make_user()

    full = await pwa.admin_dashboard(request=_aura(), current_user=user)
    html = full.body.decode()
    assert full.headers["cache-control"] == "private, no-store"
    assert f'data-aura-cache-scope="{user.uuid}"' in html
    json_text = html.split('id="aura-initial-snapshot"', 1)[1]
    json_text = json_text.split(">", 1)[1].split("</script>", 1)[0]
    assert json.loads(json_text) == {
        "device_stats": cached["device_stats"],
        "environment": cached["environment"],
    }
    cache_get.assert_awaited_once_with(key, CacheLevel.MEMORY)

    fragment = await pwa.admin_dashboard(
        request=_aura(headers={"X-Requested-With": pwa._ADMIN_ROUTER_XRW}),
        current_user=user,
    )
    assert "aura-initial-snapshot" not in fragment.body.decode()
    assert "data-aura-cache-scope" not in fragment.body.decode()
    assert all(call.args[0] != key for call in cache_get.await_args_list[1:])

    cache.store.pop(key)
    cold = await pwa.admin_dashboard(request=_aura(), current_user=user)
    assert "aura-initial-snapshot" not in cold.body.decode()


@pytest.mark.parametrize("enabled", [True, False])
async def test_dashboard_renders_persisted_assistant_state_before_javascript(
    enabled, monkeypatch
):
    from api.admin.routes import voice

    monkeypatch.setattr(pwa, "_admin_not_ready_response", AsyncMock(return_value=None))
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: enabled)
    response = await pwa.admin_dashboard(request=_aura(), current_user=make_user())
    tags = _VoiceTags(response.body.decode()).tags
    assert tags["gnVoiceBar"]["data-assistant-enabled"] == str(enabled).lower()
    assert ("hidden" in tags["voiceSettings"]) is enabled
    assert ("hidden" in tags["voiceControls"]) is not enabled


async def test_dashboard_shell_cache_tracks_assistant_toggle(monkeypatch):
    from api.admin.routes import voice

    cache = install_fake_cache(monkeypatch)
    monkeypatch.setattr(pwa, "_shell_cache_enabled", lambda: True)
    monkeypatch.setattr(pwa, "_admin_not_ready_response", AsyncMock(return_value=None))
    for enabled in [False, True]:
        monkeypatch.setattr(voice, "_is_voice_enabled", lambda: enabled)
        response = await pwa.admin_dashboard(
            request=_aura(headers={"X-Requested-With": pwa._ADMIN_ROUTER_XRW}),
            current_user=make_user(),
        )
        assert (
            _VoiceTags(response.body.decode()).tags["gnVoiceBar"][
                "data-assistant-enabled"
            ]
            == str(enabled).lower()
        )
    assert len(cache.store) == 2


@pytest.fixture
def ready(monkeypatch):
    from api.monitoring import admin_readiness

    monkeypatch.setattr(
        admin_readiness,
        "collect_admin_readiness",
        AsyncMock(
            return_value=admin_readiness.AdminReadiness(
                ready=True, issues=[], health_status="healthy", process_pid=1
            )
        ),
    )


@pytest.mark.parametrize(("handler", "page"), PAGE_HANDLERS)
async def test_page_renders_real_template(monkeypatch, handler, page):
    recorded: list[dict] = []
    real = pwa.templates.TemplateResponse

    def _spy(*, request, name, context, **kw):
        recorded.append({"name": name, "context": context})
        return real(request=request, name=name, context=context, **kw)

    monkeypatch.setattr(pwa.templates, "TemplateResponse", _spy)
    request = _aura() if handler is pwa.admin_dashboard else _req()
    resp = await handler(request=request, current_user=make_user())

    assert resp.status_code == 200
    body = resp.body.decode()
    assert f'nonce="{NONCE}"' in body
    assert recorded[0]["context"]["current_page"] == page
    assert recorded[0]["context"]["csp_nonce"] == NONCE


@pytest.mark.parametrize("handler", [pwa.settings_page, pwa.admin_dashboard])
async def test_admin_pages_render_installed_versions_before_javascript(
    monkeypatch, handler
):
    monkeypatch.setattr(pwa, "_admin_not_ready_response", AsyncMock(return_value=None))
    monkeypatch.setattr(
        pwa.system_info_collector,
        "get_versions",
        AsyncMock(
            return_value={"alpine_version": "3.24", "kernel_version": "6.18.64-0-rpi"}
        ),
    )
    request = _aura() if handler is pwa.admin_dashboard else _req()
    response = await handler(request=request, current_user=make_user())

    body = response.body.decode()
    assert f'<dd data-field="backend">{pwa.BACKEND_VERSION}</dd>' in body
    assert f'<dd data-field="frontend">{pwa.FRONTEND_VERSION}</dd>' in body
    assert '<dd data-field="alpine">3.24</dd>' in body
    assert '<dd data-field="kernel">6.18.64-0-rpi</dd>' in body


async def test_network_map_allows_https_frames():
    req = _req()
    await pwa.network_map_page(request=req, current_user=make_user())
    assert req.state.csp_frame_extra == "https:"


async def test_dashboard_renders_when_ready(ready):
    resp = await pwa.admin_dashboard(request=_aura(), current_user=make_user())
    assert resp.status_code == 200
    assert f'nonce="{NONCE}"' in resp.body.decode()


async def test_dashboard_withheld_while_not_ready(monkeypatch):
    from api.monitoring import admin_readiness

    readiness = admin_readiness.AdminReadiness(
        ready=False,
        health_status="degraded",
        process_pid=1,
        issues=[
            admin_readiness.ReadinessIssue(
                code="restart_in_progress", blocking=True, heal="none"
            )
        ],
    )
    monkeypatch.setattr(
        admin_readiness,
        "collect_admin_readiness",
        AsyncMock(return_value=readiness),
    )
    resp = await pwa.admin_dashboard(request=_aura(), current_user=make_user())
    assert resp.status_code == 503
    assert resp.headers["Cache-Control"] == "no-store"
    assert resp.headers["X-Gadnet-Readiness"] == "not-ready"

    forced = await pwa.admin_dashboard(
        request=_aura(query_string=b"force=1"), current_user=make_user()
    )
    assert forced.status_code == 200


async def test_readiness_probe_failure_fails_open(monkeypatch):
    from api.monitoring import admin_readiness

    monkeypatch.setattr(
        admin_readiness,
        "collect_admin_readiness",
        AsyncMock(side_effect=RuntimeError("probe broke")),
    )
    assert await pwa._admin_not_ready_response(_req()) is None


async def test_recovery_and_pqc_pages_render(monkeypatch):
    from api.admin.routes import pqc_status

    monkeypatch.setattr(
        pqc_status, "peek_cached_pqc_payload", lambda: {"verdict": "<ACTIVE>"}
    )
    resp = await pwa.pqc_status_page(request=_req(), current_user=make_user())
    assert resp.status_code == 200
    body = resp.body.decode()
    assert "\\u003cACTIVE\\u003e" in body

    def _boom():
        raise RuntimeError("cache down")

    monkeypatch.setattr(pqc_status, "peek_cached_pqc_payload", _boom)
    resp = await pwa.pqc_status_page(request=_req(), current_user=make_user())
    assert resp.status_code == 200

    rec = await pwa.recovery_page(request=_req(), current_user=make_user("rootadm"))
    assert rec.status_code == 200
    assert "rootadm" in rec.body.decode()


async def test_shell_cache_hit_and_store_on_fragment(monkeypatch):
    cache = install_fake_cache(monkeypatch)
    monkeypatch.setattr(pwa, "_shell_cache_enabled", lambda: True)
    req = _req(headers={"X-Requested-With": pwa._ADMIN_ROUTER_XRW})

    first = await pwa.users_page(request=req, current_user=make_user())
    key = pwa._shell_cache_key("users")
    assert cache.store[key] == first.body.decode()
    _, _, kwargs = cache.set_calls[-1]
    assert kwargs["encrypt"] is False
    assert kwargs["tags"] == ["admin-shell", "admin-shell:users"]

    cache.store[key] = "<html>cached-shell</html>"
    second = await pwa.users_page(request=req, current_user=make_user())
    assert second.body == b"<html>cached-shell</html>"


async def test_shell_cache_skips_oversized_body(monkeypatch):
    cache = install_fake_cache(monkeypatch)
    monkeypatch.setattr(pwa, "_shell_cache_enabled", lambda: True)
    monkeypatch.setattr(pwa, "_shell_cache_max_bytes", lambda: 10)
    req = _req(headers={"X-Requested-With": pwa._ADMIN_ROUTER_XRW})
    resp = await pwa.zones_page(request=req, current_user=make_user())
    assert resp.status_code == 200
    assert cache.set_calls == []


async def test_shell_cache_get_error_still_renders(monkeypatch):
    from api.cache.advanced_cache import advanced_cache

    monkeypatch.setattr(pwa, "_shell_cache_enabled", lambda: True)
    monkeypatch.setattr(advanced_cache, "get", AsyncMock(side_effect=OSError("x")))
    monkeypatch.setattr(advanced_cache, "set", AsyncMock(side_effect=OSError("y")))
    req = _req(headers={"X-Requested-With": pwa._ADMIN_ROUTER_XRW})
    resp = await pwa.devices_page(request=req, current_user=make_user())
    assert resp.status_code == 200
    assert len(resp.body) > 1000


async def test_bulk_admin_shells_renders_every_sidebar_route(monkeypatch, ready):
    cache = install_fake_cache(monkeypatch)
    monkeypatch.setattr(pwa, "_shell_cache_enabled", lambda: True)

    async def _broken(request, current_user):
        raise RuntimeError("template exploded")

    monkeypatch.setattr(
        pwa,
        "_SIDEBAR_SHELL_HANDLERS",
        [*pwa._SIDEBAR_SHELL_HANDLERS, ("/admin/broken", _broken)],
    )
    req = _req()
    resp = await pwa.bulk_admin_shells(request=req, current_user=make_user())
    payload = json.loads(resp.body)
    assert set(payload["shells"]) == {p for p, _ in pwa._SIDEBAR_SHELL_HANDLERS} - {
        "/admin/broken"
    }
    assert payload["asset_version"] == pwa._server_asset_version()
    assert req.state._force_shell_cache is True
    assert len([k for k in cache.store if k.startswith("admin-shell:")]) == len(
        payload["shells"]
    )


async def test_view_runbook(monkeypatch, tmp_path):
    (tmp_path / "boot-check.md").write_text(
        "# Boot check\n\n| a | b |\n|---|---|\n| 1 | 2 |\n", encoding="utf-8"
    )
    monkeypatch.setattr(pwa, "_runbooks_root", lambda: tmp_path.resolve())
    user = make_user()

    resp = await pwa.view_runbook("boot-check", request=_req(), _current_user=user)
    body = resp.body.decode()
    assert resp.status_code == 200
    assert "<table>" in body and "Boot check" in body

    for slug in ("Bad_Slug", "../etc", "missing-one"):
        with pytest.raises(HTTPNotFoundError):
            await pwa.view_runbook(slug, request=_req(), _current_user=user)


def test_runbooks_root_points_at_repo_docs_in_development():
    root = pwa._runbooks_root()
    assert root.name == "runbooks"
    assert (root / "boot-smoke-test.md").is_file()


async def test_onboarding_redirect(monkeypatch):
    from api.onboarding import hosting

    monkeypatch.setattr(hosting, "onboarding_host", lambda: "onboarding.gadnet.lan")
    resp = await pwa.onboarding_page_redirect(request=_req(), current_user=make_user())
    assert resp.status_code == 302
    assert resp.headers["location"].startswith("https://onboarding.gadnet.lan:")


async def test_manifest():
    manifest = json.loads((await pwa.get_manifest()).body)
    assert manifest["start_url"] == "/admin/"
    assert manifest["scope"] == "/admin/"
    assert [i["sizes"] for i in manifest["icons"]] == ["192x192", "512x512"]


async def test_legacy_service_worker():
    sw = await pwa.get_service_worker()
    assert sw.media_type == "application/javascript"
    assert b"self.registration.unregister()" in sw.body


@pytest.fixture
def setup_mocks(monkeypatch):
    sm = SimpleNamespace(get_setup_status=AsyncMock())
    pin = SimpleNamespace(
        is_pin_validated=AsyncMock(return_value=True),
        get_validated_ip=AsyncMock(return_value="192.168.1.50"),
        validate_pin=AsyncMock(),
        build_validation_response=lambda **kw: (
            {"success": kw["success"], "message": kw["message"]},
            200 if kw["success"] else 401,
        ),
        get_pin_status=AsyncMock(),
    )
    monkeypatch.setattr(pwa, "setup_manager", sm)
    monkeypatch.setattr(pwa, "setup_pin_manager", pin)
    monkeypatch.setattr(pwa, "get_client_ip", lambda request: "192.168.1.50")
    return sm, pin


SETUP_ID = "a" * 32


async def test_device_setup_page_branches(setup_mocks):
    sm, pin = setup_mocks

    sm.get_setup_status.return_value = None
    with pytest.raises(HTTPNotFoundError):
        await pwa.device_setup_page(SETUP_ID, _req())

    sm.get_setup_status.return_value = {"is_expired": True}
    with pytest.raises(HTTPGoneError):
        await pwa.device_setup_page(SETUP_ID, _req())

    sm.get_setup_status.return_value = {"is_expired": False}
    page = await pwa.device_setup_page(SETUP_ID, _req())
    assert page.status_code == 200
    assert SETUP_ID in page.body.decode()

    for validated, ip in ((False, "192.168.1.50"), (True, None), (True, "10.9.9.9")):
        pin.is_pin_validated.return_value = validated
        pin.get_validated_ip.return_value = ip
        redirect = await pwa.device_setup_page(SETUP_ID, _req())
        assert redirect.status_code == 302
        assert redirect.headers["location"].endswith("/captive-portal/portal")


async def test_validate_setup_pin(setup_mocks):
    _sm, pin = setup_mocks
    body = pwa.SetupPinValidationRequest(setup_id=SETUP_ID, pin="123456")

    pin.validate_pin.return_value = (True, "ok", None)
    assert await pwa.validate_setup_pin(_req(), body) == {
        "success": True,
        "message": "ok",
    }
    pin.validate_pin.assert_awaited_with(
        setup_id=SETUP_ID, entered_pin="123456", client_ip="192.168.1.50"
    )

    pin.validate_pin.return_value = (False, "wrong", 30)
    resp = await pwa.validate_setup_pin(_req(), body)
    assert resp.status_code == 401
    assert json.loads(resp.body)["message"] == "wrong"

    pin.validate_pin.side_effect = RuntimeError("redis gone")
    resp = await pwa.validate_setup_pin(_req(), body)
    assert resp.status_code == 500


async def test_pin_status(setup_mocks):
    from datetime import UTC, datetime

    _sm, pin = setup_mocks
    pin.get_pin_status.return_value = None
    resp = await pwa.get_pin_status(SETUP_ID)
    assert resp.status_code == 404

    when = datetime(2026, 10, 13, 12, 0, tzinfo=UTC)
    pin.get_pin_status.return_value = {"expires_at": when, "remaining_seconds": 42}
    assert json.loads((await pwa.get_pin_status(SETUP_ID)).body) == {
        "expires_at": when.isoformat(),
        "remaining_seconds": 42,
    }

    pin.get_pin_status.return_value = {"expires_at": None, "remaining_seconds": 0}
    assert json.loads((await pwa.get_pin_status(SETUP_ID)).body)["expires_at"] is None

    pin.get_pin_status.side_effect = RuntimeError("x")
    assert (await pwa.get_pin_status(SETUP_ID)).status_code == 500


async def test_setup_completion_status(setup_mocks):
    from datetime import UTC, datetime

    sm, _pin = setup_mocks
    sm.get_setup_status.return_value = None
    resp = await pwa.get_setup_completion_status(SETUP_ID)
    assert resp.status_code == 404
    assert json.loads(resp.body)["completed"] is False

    when = datetime(2026, 10, 13, tzinfo=UTC)
    sm.get_setup_status.return_value = {
        "completed": 1,
        "is_expired": 0,
        "expires_at": when,
    }
    assert json.loads((await pwa.get_setup_completion_status(SETUP_ID)).body) == {
        "setup_id": SETUP_ID,
        "completed": True,
        "is_expired": False,
        "expires_at": when.isoformat(),
    }

    sm.get_setup_status.side_effect = RuntimeError("x")
    assert (await pwa.get_setup_completion_status(SETUP_ID)).status_code == 500


def test_isoformat_or_none():
    assert pwa._isoformat_or_none(None) is None
    assert pwa._isoformat_or_none("2026-01-01") == "2026-01-01"
    assert pwa._isoformat_or_none(12) == "12"


async def test_ports_page_draws_switch_sockets_below_router_ports(monkeypatch):
    from api.network.switch import inventory
    from api.network.switch.models import NetworkSwitch

    monkeypatch.setattr(
        inventory,
        "switch_inventory",
        AsyncMock(
            return_value=[
                NetworkSwitch(
                    mac="6C:4C:BC:00:53:30",
                    name="TP-Link TL-SG105E",
                    router_port="eth1",
                    ports=5,
                )
            ]
        ),
    )
    response = await pwa.ports_page(
        request=_req(path="/admin/ports"), current_user=make_user()
    )
    body = response.body.decode()
    assert (
        body.index('id="ports-chassis"')
        < body.index('id="ports-detail"')
        < body.index('id="ports-device-switch-6c4cbc005330"')
    )
    assert body.count('class="port role-off" role="listitem"') == 5


async def test_admin_root_serves_the_home_hub_as_a_full_page(monkeypatch):
    monkeypatch.setattr(pwa, "_admin_not_ready_response", AsyncMock(return_value=None))
    user = make_user()
    resp = await pwa.admin_dashboard(request=_req(), current_user=user)
    html = resp.body.decode()
    assert resp.headers["cache-control"] == "private, no-store"
    assert "dashboard-hub.js" in html
    assert f'data-hub-cache-scope="{user.uuid}"' in html
    assert f"dashboard-hub.js?v={pwa._server_asset_version()}" in html
    assert 'data-hub-preview="false"' in html
    assert f'nonce="{NONCE}"' in html
    assert "/admin" not in {path for path, _ in pwa._SIDEBAR_SHELL_HANDLERS}
