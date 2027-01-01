from __future__ import annotations

import hashlib
import json
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest

PAYLOAD = b"fake-apk-bytes"
SHA = hashlib.sha256(PAYLOAD).hexdigest()
FILENAME = "gadnet-browser-1.2.0.apk"


@pytest.fixture(scope="module")
def app():
    from api.core.startup_state import StartupPhase, get_startup_state_manager

    manager = get_startup_state_manager()
    for phase in (
        StartupPhase.ENV_LOADING,
        StartupPhase.ENV_LOADED,
        StartupPhase.CONFIG_INITIALIZING,
        StartupPhase.CONFIG_READY,
    ):
        try:
            manager.set_phase(phase)
        except Exception:
            pass

    from api.app_factory import create_app

    return create_app()


def _seed(root: Path) -> None:
    target = root / "android" / SHA[:16]
    target.mkdir(parents=True)
    (target / FILENAME).write_bytes(PAYLOAD)
    (root / "index.json").write_text(
        json.dumps(
            {
                "android": [
                    {
                        "platform": "android",
                        "version": "1.2.0",
                        "filename": FILENAME,
                        "sha256": SHA,
                        "size": len(PAYLOAD),
                        "signer_fingerprint": "ab" * 32,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )


@pytest.fixture
def apps_dir(tmp_path):
    _seed(tmp_path)
    with patch("api.onboarding.client_apps.client_apps_dir", return_value=tmp_path):
        yield tmp_path


@pytest.fixture
def stage2():
    with (
        patch("api.core.admin_state.household_surface_active", return_value=True),
        patch(
            "api.onboarding.routes.is_admin_configured", AsyncMock(return_value=True)
        ),
        patch("api.onboarding.routes._limited", AsyncMock(return_value=False)),
        patch("api.onboarding.routes._root_ca_sha256", return_value="cd" * 32),
    ):
        yield


@pytest.fixture
def https_client(stage2, apps_dir):
    from fastapi.testclient import TestClient

    from api.browser.listener import create_browser_api_app

    return TestClient(
        create_browser_api_app(),
        base_url="https://onboarding.gadnet.lan:8445",
        client=(TRUSTED_IP, 50000),
        raise_server_exceptions=False,
    )


@pytest.fixture
def admin_port_client(app, stage2, apps_dir):
    from fastapi.testclient import TestClient

    with (
        patch("api.core.config.IS_WINDOWS", False),
        patch(
            "api.auth.middleware.ValidationUtils.validate_network_access_async",
            AsyncMock(return_value=True),
        ),
    ):
        yield TestClient(
            app,
            base_url="https://onboarding.gadnet.lan:8443",
            client=(TRUSTED_IP, 50000),
            raise_server_exceptions=False,
        )


@pytest.fixture
def http80_client(stage2, apps_dir):
    from fastapi.testclient import TestClient

    from api.network.captive_portal.http_app import http_captive_app

    return TestClient(
        http_captive_app,
        base_url="http://onboarding.gadnet.lan",
        client=(TRUSTED_IP, 50000),
        raise_server_exceptions=False,
    )


ANDROID_UA = "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 Chrome/128"


@pytest.mark.parametrize("client_name", ["https_client", "http80_client"])
def test_page_offers_the_verified_installer(request, client_name):
    client = request.getfixturevalue(client_name)
    response = client.get("/", headers={"User-Agent": ANDROID_UA})

    assert response.status_code == 200, response.text[:300]
    body = response.text
    assert f"/browser-install/apps/android/{FILENAME}" in body
    assert "gadnet-browser://setup?" in body
    assert "CDCD" in body


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "host", ["www.msftconnecttest.com", "ipv6.msftconnecttest.com"]
)
async def test_windows_probe_opens_onboarding_until_browser_is_paired(
    stage2, apps_dir, host
):
    from httpx import ASGITransport, AsyncClient

    from api.network.browser import onboarding
    from api.network.captive_portal.http_app import http_captive_app

    with (
        patch.object(
            onboarding, "windows_onboarding_state", AsyncMock(return_value="onboarding")
        ) as state,
        patch(
            "api.onboarding.hosting.isolated_device_source",
            AsyncMock(return_value=False),
        ),
        patch(
            "api.onboarding.routes.isolated_device_source",
            AsyncMock(return_value=False),
        ),
        patch("api.network.captive_portal.portal._is_setup_mode", return_value=False),
    ):
        transport = ASGITransport(app=http_captive_app, client=(TRUSTED_IP, 50000))
        async with AsyncClient(
            transport=transport, base_url=f"http://{host}"
        ) as client:
            probe = await client.get("/connecttest.txt")
            assert probe.status_code == 302
            assert probe.headers["location"] == "/captive-portal/portal"
            for path in (probe.headers["location"], "/redirect"):
                page = await client.get(path)
                assert page.status_code == 200
                assert "/ca.crt" in page.text
                assert f"/browser-install/apps/android/{FILENAME}" in page.text
            installer = await client.get(f"/browser-install/apps/android/{FILENAME}")
            assert installer.content == PAYLOAD
            state.return_value = "paired"
            probe = await client.get("/connecttest.txt")
            assert probe.content == b"Microsoft Connect Test"
            assert probe.headers["content-type"] == "text/plain"


@pytest.mark.asyncio
@pytest.mark.parametrize("probe", ["/generate_204", "/gen_204"])
async def test_android_probe_links_to_household_onboarding_only_until_paired(
    stage2, apps_dir, probe
):
    from httpx import ASGITransport, AsyncClient

    from api.network.browser import onboarding
    from api.network.captive_portal.http_app import http_captive_app
    from api.onboarding.hosting import onboarding_http_url

    with (
        patch.object(
            onboarding, "browser_onboarding_state", AsyncMock(return_value="onboarding")
        ) as state,
        patch(
            "api.onboarding.hosting.isolated_device_source",
            AsyncMock(return_value=False),
        ),
        patch("api.network.captive_portal.portal._is_setup_mode", return_value=False),
    ):
        transport = ASGITransport(app=http_captive_app, client=(TRUSTED_IP, 50000))
        async with AsyncClient(
            transport=transport, base_url="http://connectivitycheck.gstatic.com"
        ) as client:
            response = await client.get(probe)
            assert response.status_code == 302
            assert response.headers["location"] == onboarding_http_url()
            state.return_value = "paired"
            response = await client.get(probe)
            assert response.status_code == 204
            assert not response.content
            state.return_value = None
            assert (await client.get(probe)).status_code == 404


@pytest.mark.parametrize("client_name", ["https_client", "http80_client"])
def test_installer_download_is_typed_and_cacheable(request, client_name):
    client = request.getfixturevalue(client_name)
    response = client.get(f"/apps/android/{FILENAME}")

    assert response.status_code == 200, response.text[:300]
    assert response.content == PAYLOAD
    assert response.headers["content-type"] == "application/vnd.android.package-archive"
    assert "attachment" in response.headers["content-disposition"]
    assert response.headers["etag"] == f'"{SHA}"'

    again = client.get(
        f"/apps/android/{FILENAME}", headers={"If-None-Match": f'"{SHA}"'}
    )
    assert again.status_code == 304


@pytest.mark.parametrize("client_name", ["https_client", "http80_client"])
def test_only_indexed_files_resolve(request, client_name):
    client = request.getfixturevalue(client_name)
    assert client.get("/apps/android/other.apk").status_code == 404
    assert client.get("/apps/windows/" + FILENAME).status_code == 404
    assert client.get("/apps/linux/" + FILENAME).status_code in (404, 422)


def test_latest_json_names_the_installer_and_the_setup_data(https_client):
    response = https_client.get("/apps/latest.json")

    assert response.status_code == 200
    data = response.json()
    assert data["apps"]["android"]["version"] == "1.2.0"
    assert data["apps"]["android"]["url"] == f"/browser-install/apps/android/{FILENAME}"
    assert data["setup"]["ca_sha256"] == "cd" * 32
    assert isinstance(data["setup"]["api_port"], int)


def test_the_host_cannot_reach_the_admin_panel(https_client):
    response = https_client.get("/admin/", follow_redirects=False)
    assert response.status_code == 404


def test_the_admin_port_sends_the_host_to_the_household_listener(admin_port_client):
    response = admin_port_client.get("/", follow_redirects=False)
    assert response.status_code == 308
    assert response.headers["location"] == "https://onboarding.gadnet.lan:8445/"
    deep = admin_port_client.get(
        f"/browser-install/apps/android/{FILENAME}?x=1", follow_redirects=False
    )
    assert deep.headers["location"] == (
        f"https://onboarding.gadnet.lan:8445/apps/android/{FILENAME}?x=1"
    )


def test_stage1_sends_the_host_to_the_portal(http80_client, admin_port_client):
    for client in (http80_client, admin_port_client):
        with patch("api.core.admin_state.household_surface_active", return_value=False):
            response = client.get("/", follow_redirects=False)
        assert response.status_code == 302
        assert response.headers["location"].endswith("/captive-portal/portal")


def test_push_page_and_its_api_keep_their_paths_on_the_host(https_client):
    from api.onboarding.hosting import rewrite_household_onboarding_scope

    for path in ("/notifications", "/sw.js", "/api/v1/push/vapid", "/ca.crt"):
        scope = {"path": path}
        rewrite_household_onboarding_scope(scope)
        assert scope["path"] == path
    for path, moved in (
        ("/", "/browser-install/"),
        ("/apps/latest.json", "/browser-install/apps/latest.json"),
    ):
        scope = {"path": path}
        rewrite_household_onboarding_scope(scope)
        assert scope["path"] == moved
    page = https_client.get("/notifications", follow_redirects=False)
    assert page.status_code != 404, page.text[:200]


def test_the_old_push_path_redirects_to_the_onboarding_host(stage2):
    from fastapi.testclient import TestClient

    from api.browser.listener import create_browser_api_app

    client = TestClient(create_browser_api_app(), base_url="https://gadnet.lan:8445")
    response = client.get("/onboarding", follow_redirects=False)
    assert response.status_code == 301
    assert response.headers["location"] == (
        "https://onboarding.gadnet.lan:8445/notifications"
    )


def test_only_the_http_page_offers_the_secure_address(https_client, http80_client):
    secure = https_client.get("/", headers={"User-Agent": ANDROID_UA}).text
    plain = http80_client.get("/", headers={"User-Agent": ANDROID_UA}).text
    assert 'href="https://onboarding.gadnet.lan:8445/"' not in secure
    assert 'href="https://onboarding.gadnet.lan:8445/"' in plain
    assert secure.count('class="portal-step ') == secure.count(
        'class="portal-step-content'
    )


ISOLATION_IP = "192.168.1.210"
TRUSTED_IP = "192.168.1.20"


def _port80(source_ip: str, host: str = "gadnet"):
    from fastapi.testclient import TestClient

    from api.network.captive_portal.http_app import http_captive_app

    return TestClient(
        http_captive_app,
        base_url=f"http://{host}",
        client=(source_ip, 50000),
        raise_server_exceptions=False,
    )


def test_the_port80_portal_is_untouched_for_its_own_audience(stage2, apps_dir):
    response = _port80(ISOLATION_IP).get("/some/unknown/path", follow_redirects=False)
    assert response.status_code == 302
    assert response.headers["location"] == "/captive-portal/portal"


def test_an_isolated_device_waits_for_approval_instead_of_the_setup_wizard(
    stage2, apps_dir
):
    with patch(
        "api.network.captive_portal.pending_approval.held_by_protection",
        AsyncMock(return_value=False),
    ):
        page = _port80(ISOLATION_IP).get("/captive-portal/portal")
    assert page.status_code == 200
    assert 'id="pending-approval"' in page.text
    assert "The administrator has to accept your connection" in page.text
    assert ISOLATION_IP in page.text
    assert "no-store" in page.headers["cache-control"]
    for wizard_marker in (
        "setup-id-field",
        "csrf-token-field",
        "pin-status",
        "<script",
    ):
        assert wizard_marker not in page.text
    assert "csrf_token" not in page.cookies
    assert "<a " not in page.text
    assert "//onboarding" not in page.text


@pytest.mark.parametrize("ip", ["192.168.1.210", "192.168.10.7"])
def test_an_isolated_device_gets_nothing_of_the_onboarding_surface(
    stage2, apps_dir, ip
):
    onboarding = _port80(ip, host="onboarding.gadnet.lan")
    for path in ("/", "/ca.crt", "/ca.pem", "/apps/latest.json", "/notifications"):
        response = onboarding.get(path, follow_redirects=False)
        assert response.status_code == 404, path
        assert response.headers["cache-control"] == "no-store", path

    portal = _port80(ip)
    for path in ("/browser-install/", "/ca.crt"):
        response = portal.get(path, follow_redirects=False)
        assert response.status_code == 404, path
        assert response.headers["cache-control"] == "no-store", path

    assert portal.get("/health").status_code == 200
    assert portal.get("/static/css/setup-portal.css").status_code == 200
    with patch(
        "api.network.captive_portal.pending_approval.held_by_protection",
        AsyncMock(return_value=False),
    ):
        assert portal.get("/captive-portal/portal").status_code == 200


def test_stage1_does_not_gate_the_isolation_range():
    with patch("api.core.admin_state.household_surface_active", return_value=False):
        onboarding = _port80(ISOLATION_IP, host="onboarding.gadnet.lan")
        response = onboarding.get("/", follow_redirects=False)
        assert response.status_code == 302
        assert response.headers["location"] == "/captive-portal/portal"
        ca = _port80(ISOLATION_IP).get("/ca.crt", follow_redirects=False)
        assert not (ca.status_code == 404 and ca.content == b"")


@pytest.mark.parametrize(
    "ip,expected",
    [
        ("192.168.1.210", True),
        ("192.168.10.7", True),
        ("::ffff:192.168.1.210", True),
        ("192.168.1.5", False),
        ("192.168.1.20", False),
        ("192.168.1.60", False),
        ("192.168.25.7", False),
        ("192.168.100.5", False),
        ("192.168.1.1", False),
        ("fd00::7", False),
        ("", False),
        (None, False),
        ("testclient", False),
    ],
)
def test_isolation_source(ip, expected):
    from api.onboarding.hosting import isolation_source

    assert isolation_source(ip) is expected


def test_isolation_source_reads_the_ipv6_isolation_subnet():
    from api.onboarding import hosting

    real = hosting._get_system_value

    def fake(key, default=""):
        if key == "IPV6_ISOLATION_SUBNET":
            return "fd00:10::/64"
        return real(key, default)

    with patch.object(hosting, "_get_system_value", side_effect=fake):
        assert hosting.isolation_source("fd00:10::7") is True
        assert hosting.isolation_source("fd00:20::7") is False


def test_the_waiting_page_says_when_network_protection_held_the_device(
    stage2, apps_dir
):
    with patch(
        "api.network.captive_portal.pending_approval.held_by_protection",
        AsyncMock(return_value=True),
    ):
        page = _port80(ISOLATION_IP).get("/captive-portal/portal")
    assert "This connection is on hold" in page.text


def test_the_admin_range_is_sent_to_the_panel_not_the_waiting_page(stage2, apps_dir):
    response = _port80("192.168.1.5").get(
        "/captive-portal/portal", follow_redirects=False
    )
    assert response.status_code == 302
    assert response.headers["location"].startswith("https://admin.")


@pytest.mark.parametrize(
    "method,path",
    [
        ("post", "/validate-pin"),
        ("get", "/pin-status"),
        ("post", "/captive-portal/validate-pin-form"),
        ("get", "/get-session-token"),
        ("get", "/qr-codes"),
        ("get", "/registration/certificate/setup"),
    ],
)
def test_the_setup_pin_routes_are_gone_once_an_admin_exists(
    stage2, apps_dir, method, path
):
    for source in (ISOLATION_IP, TRUSTED_IP, "192.168.1.5"):
        request = getattr(_port80(source), method)
        response = (
            request(path, json={}, follow_redirects=False)
            if method == "post" and path == "/validate-pin"
            else request(path, follow_redirects=False)
        )
        assert response.status_code == 410, (source, path)
        assert response.headers["cache-control"] == "no-store"


def test_stage1_keeps_the_pin_routes_and_the_wizard():
    with patch("api.core.admin_state.household_surface_active", return_value=False):
        client = _port80(ISOLATION_IP)
        assert client.get("/pin-status").status_code == 200
        page = client.get("/captive-portal/portal")
    assert page.status_code == 200
    assert 'id="pending-approval"' not in page.text
    assert "setup-id-field" in page.text


def test_probes_answer_not_captive_after_setup_even_with_the_setup_ap_up():
    from types import SimpleNamespace

    from api.network.captive_portal import portal

    running = SimpleNamespace(status=SimpleNamespace(value="running"))
    with patch("api.network.wireless.setup_ap.setup_ap_manager.ap_info", running):
        with patch("api.core.admin_state.household_surface_active", return_value=True):
            assert portal._is_setup_mode() is False
        with patch("api.core.admin_state.household_surface_active", return_value=False):
            assert portal._is_setup_mode() is True


def test_the_https_pin_routes_refuse_once_the_household_is_active():
    from fastapi import HTTPException

    from api.core import admin_state

    with patch("api.core.admin_state.household_surface_active", return_value=True):
        with pytest.raises(HTTPException) as refused:
            admin_state.refuse_when_household_active()
    assert refused.value.status_code == 410
    with patch("api.core.admin_state.household_surface_active", return_value=False):
        assert admin_state.refuse_when_household_active() is None


def test_other_zones_reach_onboarding_and_the_ca_but_not_the_portal(stage2, apps_dir):
    onboarding = _port80(TRUSTED_IP, host="onboarding.gadnet.lan")
    page = onboarding.get("/", headers={"User-Agent": ANDROID_UA})
    assert page.status_code == 200
    assert f"/browser-install/apps/android/{FILENAME}" in page.text
    assert onboarding.get(f"/apps/android/{FILENAME}").status_code == 200

    portal = _port80(TRUSTED_IP)
    assert (
        portal.get("/captive-portal/portal", follow_redirects=False).status_code == 404
    )
    assert portal.get("/some/unknown/path", follow_redirects=False).status_code == 404
    assert portal.get("/health").status_code == 200
    assert portal.get("/static/css/setup-portal.css").status_code == 200


def test_the_download_page_links_the_ca_and_the_push_opt_in(stage2, apps_dir):
    onboarding = _port80(TRUSTED_IP, host="onboarding.gadnet.lan")
    body = onboarding.get("/", headers={"User-Agent": ANDROID_UA}).text
    assert 'href="/ca.crt"' in body
    assert "https://onboarding.gadnet.lan:8445/notifications" in body
    assert 'href="gadnet-browser://setup?host=gadnet' in body
    assert 'href="https://gadnet.lan:8445/auth/member-login"' in body
    ca = onboarding.get("/ca.crt")
    assert ca.status_code in (200, 404, 503)
    assert "browser-install" not in ca.headers.get("location", "")


def test_the_certificate_has_its_own_section_before_everything_else(stage2, apps_dir):
    onboarding = _port80(TRUSTED_IP, host="onboarding.gadnet.lan")
    body = onboarding.get("/", headers={"User-Agent": ANDROID_UA}).text
    section = body.index('id="certificate"')
    following = body.index('id="https-title"')
    assert section < following
    assert body.index('href="/ca.crt"', section) < following


def test_an_unknown_path_on_the_onboarding_host_is_a_404_not_a_loop(stage2, apps_dir):
    onboarding = _port80(TRUSTED_IP, host="onboarding.gadnet.lan")
    for path in ("/favicon.ico", "/captive-portal/portal", "/no/such/page"):
        response = onboarding.get(path, follow_redirects=False)
        assert response.status_code == 404, path


SETUP_PHONE_IP = "192.168.1.195"


@pytest.fixture
def device_markers(tmp_path):
    import api.core.config as config_module
    from api.core import admin_state

    real = config_module._get_system_value
    paths = {
        "STAGE2_MARKER_PATH": str(tmp_path / ".stage2-active"),
        "SETUP_COMPLETE_MARKER": str(tmp_path / ".setup-complete"),
    }

    def fake(key, default=None):
        return paths[key] if key in paths else real(key, default)

    saved = admin_state.admin_at_process_start()
    with patch.object(config_module, "_get_system_value", side_effect=fake):
        yield tmp_path
    admin_state._ADMIN_AT_PROCESS_START = saved


def test_stage1_port80_answers_the_setup_phone(device_markers):
    from api.core import admin_state

    (device_markers / ".stage2-active").touch()
    admin_state.record_admin_at_process_start(False)
    assert admin_state.is_stage2_active() is True
    assert admin_state.household_surface_active() is False

    client = _port80(SETUP_PHONE_IP)
    with patch("api.network.captive_portal.portal._is_setup_mode", return_value=True):
        probe = client.get("/generate_204", follow_redirects=False)
        root = client.get("/", follow_redirects=False)
        ca = client.get("/pki/root_ca.crt", follow_redirects=False)
    assert probe.status_code == 302
    assert probe.headers["location"].endswith("/captive-portal/portal")
    assert root.status_code != 404
    assert not (ca.status_code == 404 and ca.content == b"")


def test_after_restart_the_gate_keeps_the_portal_to_its_audience(
    device_markers, apps_dir
):
    from api.core import admin_state

    (device_markers / ".stage2-active").touch()
    (device_markers / ".setup-complete").touch()
    admin_state.record_admin_at_process_start(True)

    assert _port80(SETUP_PHONE_IP).get("/", follow_redirects=False).status_code == 404
    with (
        patch("api.onboarding.routes._limited", AsyncMock(return_value=False)),
        patch("api.onboarding.routes._root_ca_sha256", return_value="cd" * 32),
        patch(
            "api.onboarding.routes.is_admin_configured", AsyncMock(return_value=True)
        ),
    ):
        page = _port80(SETUP_PHONE_IP, host="onboarding.gadnet.lan").get(
            "/", headers={"User-Agent": ANDROID_UA}
        )
    assert page.status_code == 200


@pytest.mark.parametrize(
    "setup_complete,started_with_admin,expected",
    [
        (False, True, False),
        (True, False, False),
        (True, None, True),
        (True, True, True),
    ],
)
def test_household_surface_active(
    device_markers, setup_complete, started_with_admin, expected
):
    from api.core import admin_state

    if setup_complete:
        (device_markers / ".setup-complete").touch()
    admin_state._ADMIN_AT_PROCESS_START = started_with_admin
    assert admin_state.household_surface_active() is expected


@pytest.mark.parametrize(
    "ip,expected",
    [
        (ISOLATION_IP, True),
        ("192.168.1.5", True),
        (TRUSTED_IP, False),
        ("192.168.1.60", False),
        ("192.168.10.7", True),
        ("192.168.25.7", True),
        ("192.168.20.7", False),
        ("192.168.30.7", False),
        ("", False),
        ("testclient", False),
    ],
)
def test_portal_audience(ip, expected):
    from api.onboarding.hosting import portal_audience

    assert portal_audience(ip) is expected


@pytest.mark.parametrize("ip", [TRUSTED_IP, "192.168.1.60", "192.168.25.7"])
def test_the_page_carries_the_hidden_passkey_steps_for_approved_zones(
    stage2, apps_dir, ip
):
    body = (
        _port80(ip, host="onboarding.gadnet.lan")
        .get("/", headers={"User-Agent": ANDROID_UA})
        .text
    )
    assert 'id="enrol-steps"' in body
    assert 'data-enrol-base="https://gadnet.lan:8445/auth/enrol/"' in body
    section = body[
        body.index('id="enrol-steps"') - 120 : body.index('id="enrol-steps"') + 200
    ]
    assert " hidden" in section
    assert 'id="enrol-continue"' in body


def test_plain_http_leads_to_the_secure_address_before_any_sign_in(http80_client):
    body = http80_client.get("/", headers={"User-Agent": ANDROID_UA}).text
    assert 'id="account-title"' not in body
    assert "Sign in with my passkey" not in body
    cert = body.index('id="certificate"')
    https = body.index('id="https-title"')
    assert cert < https < body.index('id="enrol-steps"')


def test_the_secure_address_offers_the_sign_in_and_no_https_banner(https_client):
    body = https_client.get("/", headers={"User-Agent": ANDROID_UA}).text
    assert 'id="https-title"' not in body
    assert body.index('id="enrol-steps"') < body.index('id="account-title"')


def test_onboarding_js_turns_only_a_well_formed_fragment_into_the_button():
    import json
    import shutil
    import subprocess

    if shutil.which("node") is None:
        pytest.skip("node required")
    root = Path(__file__).resolve().parents[3]
    out = subprocess.run(
        ["node", str(root / "tests" / "js" / "onboarding_enrol_harness.js"), str(root)],
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    ).stdout
    r = json.loads(out)
    assert r["with_token"] == {
        "hidden": False,
        "href": r["base"] + r["token"],
        "focused": True,
    }
    for case in ("no_fragment", "injected", "other_fragment", "non_https_base"):
        assert r[case]["hidden"] is True, case
        assert r[case]["href"] == r["sign_in"], case


def _permissions(response) -> dict[str, str]:
    header = response.headers.get("permissions-policy", "")
    return dict(part.strip().split("=", 1) for part in header.split(",") if "=" in part)


def test_the_secure_page_offers_the_scanner_and_opens_the_camera(https_client):
    page = https_client.get("/", headers={"User-Agent": ANDROID_UA})
    assert page.status_code == 200
    assert 'id="qr-scan-open"' in page.text
    assert 'id="qr-scan-dialog"' in page.text
    assert "/static/js/onboarding-scan.js" in page.text
    assert "/static/images/icons/24/scan-qr-code.png" in page.text
    entry = page.text[page.text.index('id="qr-scan-entry"') :][:40]
    assert "hidden" in entry
    hosts = page.text.split('data-allowed-hosts="', 1)[1].split('"', 1)[0].split()
    assert "onboarding.gadnet.lan" in hosts and "gadnet.lan" in hosts
    assert _permissions(page)["camera"] == "(self)"
    assert _permissions(page)["microphone"] == "()"


def test_the_camera_stays_closed_on_every_other_page(https_client):
    seen = 0
    for path in ("/ca.crt", "/auth/member-login", "/static/js/onboarding-scan.js"):
        policy = _permissions(https_client.get(path, follow_redirects=False))
        if policy:
            seen += 1
            assert policy["camera"] == "()", path
    assert seen, "no page carried a Permissions-Policy to check"


def test_the_plain_http_page_has_no_scanner(http80_client):
    page = http80_client.get("/", headers={"User-Agent": ANDROID_UA})
    assert page.status_code == 200
    assert "qr-scan" not in page.text
    assert "/static/js/onboarding-scan.js" not in page.text
    assert "also work only on the secure address" in page.text


def test_the_scanner_assets_are_vendored_with_their_licence():
    static = Path(__file__).resolve().parents[3] / "router/api" / "static"
    assert (static / "js" / "jsqr.js").stat().st_size > 100_000
    assert (static / "js" / "onboarding-scan.js").is_file()
    assert "Apache License" in (static / "licenses" / "jsqr-LICENSE.txt").read_text(
        encoding="utf-8"
    )
    assert "jsqr.js" in (static / "licenses" / "README.md").read_text(encoding="utf-8")
    for size in ("16", "18", "24", "32"):
        assert (static / "images" / "icons" / size / "scan-qr-code.png").is_file()


def test_a_scanned_code_is_followed_only_to_the_router():
    import json
    import shutil
    import subprocess

    if shutil.which("node") is None:
        pytest.skip("node required")
    root = Path(__file__).resolve().parents[3]
    out = subprocess.run(
        ["node", str(root / "tests" / "js" / "onboarding_scan_harness.js"), str(root)],
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    ).stdout
    r = json.loads(out)
    token = r["token"]
    assert r["enrol_http"] == {"kind": "enrol", "fragment": "#enrol=" + token}
    assert r["enrol_https"] == {"kind": "enrol", "fragment": "#enrol=" + token}
    assert r["https_link"] == {
        "kind": "navigate",
        "url": "https://gadnet.lan:8445/auth/enrol/" + token,
    }
    assert r["host_case"]["kind"] == "navigate"
    for case in (
        "plain_http_link",
        "foreign_host",
        "foreign_enrol",
        "lookalike_host",
        "userinfo",
        "wifi",
        "javascript",
        "app_scheme",
        "garbage",
        "empty",
    ):
        assert r[case] == {"kind": "reject"}, case
    assert r["applied"] == {
        "opened": True,
        "hidden": False,
        "href": "https://gadnet.lan:8445/auth/enrol/" + token,
        "secure": f"https://onboarding.gadnet.lan:8445/#enrol={token}",
    }
    assert r["applied_bad"]["opened"] is False
    assert r["applied_bad"]["hidden"] is True
    assert r["applied_bad"]["secure"] == "https://onboarding.gadnet.lan:8445/"
