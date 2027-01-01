from __future__ import annotations

import asyncio
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

PAYLOAD = b"fake-apk-bytes"
SHA = hashlib.sha256(PAYLOAD).hexdigest()
FILENAME = "gadnet-browser-1.2.0.apk"
ANDROID_UA = "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 Chrome/128"
REFUSAL = "This device cannot download the GADNET Browser yet"

FLAT_GUEST = "192.168.1.60"
FLAT_ISOLATION = "192.168.1.210"
FLAT_ADMIN = "192.168.1.5"
FLAT_TRUSTED = "192.168.1.20"
FLAT_IOT = "192.168.1.120"
VLAN_GUEST = "192.168.25.7"
VLAN_ISOLATION = "192.168.10.7"
SETUP_AP = "192.168.100.5"
VLAN_ADMIN = "192.168.5.7"
VLAN_TRUSTED = "192.168.20.7"
VLAN_IOT = "192.168.30.7"

REFUSED = [FLAT_GUEST, FLAT_ISOLATION, VLAN_GUEST, VLAN_ISOLATION, SETUP_AP]
ALLOWED = [FLAT_ADMIN, FLAT_TRUSTED, FLAT_IOT, VLAN_ADMIN, VLAN_TRUSTED, VLAN_IOT]


@pytest.mark.parametrize(
    "ip,expected",
    [(ip, True) for ip in REFUSED]
    + [(ip, False) for ip in ALLOWED]
    + [("", True), ("testclient", True), ("::ffff:192.168.1.60", True)],
)
def test_download_refused_for(ip, expected):
    from api.onboarding.hosting import download_refused_for

    assert download_refused_for(ip) is expected


def test_the_admin_range_is_refused_the_portal_but_not_the_download():
    from api.onboarding.hosting import download_refused_for, portal_audience

    for ip in (FLAT_ADMIN, VLAN_ADMIN):
        assert portal_audience(ip) is True
        assert download_refused_for(ip) is False


def _seed(root: Path, size: int | None = None) -> None:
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
                        "size": len(PAYLOAD) if size is None else size,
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


def _port80(source_ip: str):
    from fastapi.testclient import TestClient

    from api.network.captive_portal.http_app import http_captive_app

    return TestClient(
        http_captive_app,
        base_url="http://onboarding.gadnet.lan",
        client=(source_ip, 50000),
        raise_server_exceptions=False,
    )


@pytest.fixture(scope="module")
def main_app():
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


def _https(main_app, source_ip: str):
    from fastapi.testclient import TestClient

    return TestClient(
        main_app,
        base_url="https://gadnet:8443",
        client=(source_ip, 50000),
        raise_server_exceptions=False,
    )


def _listener(source_ip: str):
    from fastapi.testclient import TestClient

    from api.browser.listener import create_browser_api_app

    return TestClient(
        create_browser_api_app(),
        base_url="https://gadnet:8445",
        client=(source_ip, 50000),
    )


def _assert_refused(response):
    assert response.status_code == 404, response.text[:200]
    assert response.headers["cache-control"] == "no-store"


ISOLATED = [FLAT_ISOLATION, VLAN_ISOLATION]
PAGE_WITHOUT_INSTALLERS = [ip for ip in REFUSED if ip not in ISOLATED]


@pytest.mark.parametrize("ip", ISOLATED)
def test_port80_refuses_an_isolated_address_everything(stage2, apps_dir, ip):
    client = _port80(ip)
    for path in (
        "/",
        "/ca.crt",
        "/apps/latest.json",
        f"/apps/android/{FILENAME}",
        f"/apps/android/{FILENAME}.sig.json",
    ):
        _assert_refused(client.get(path, headers={"User-Agent": ANDROID_UA}))


@pytest.mark.parametrize("ip", PAGE_WITHOUT_INSTALLERS)
def test_port80_refuses_installers_to_unapproved_addresses(stage2, apps_dir, ip):
    client = _port80(ip)
    _assert_refused(client.get(f"/apps/android/{FILENAME}"))
    _assert_refused(client.get(f"/apps/android/{FILENAME}.sig.json"))
    _assert_refused(client.get("/apps/latest.json"))

    page = client.get("/", headers={"User-Agent": ANDROID_UA})
    assert page.status_code == 200
    assert REFUSAL in page.text
    assert f"/browser-install/apps/android/{FILENAME}" not in page.text
    assert 'href="/ca.crt"' in page.text
    assert "https://onboarding.gadnet.lan:8445/notifications" in page.text


@pytest.mark.parametrize("ip", ALLOWED)
def test_port80_serves_installers_to_approved_addresses(stage2, apps_dir, ip):
    client = _port80(ip)
    response = client.get(f"/apps/android/{FILENAME}")
    assert response.status_code == 200
    assert response.content == PAYLOAD
    assert client.get("/apps/latest.json").status_code == 200
    page = client.get("/", headers={"User-Agent": ANDROID_UA})
    assert REFUSAL not in page.text
    assert f"/browser-install/apps/android/{FILENAME}" in page.text


def test_port80_ca_is_unchanged_for_a_guest(stage2, apps_dir):
    ca = _port80(FLAT_GUEST).get("/ca.crt", follow_redirects=False)
    assert not (ca.status_code == 404 and ca.content == b"")


@pytest.fixture
def https_env(stage2):
    with (
        patch("api.core.config.IS_WINDOWS", False),
        patch(
            "api.auth.middleware.ValidationUtils.validate_network_access_async",
            AsyncMock(return_value=True),
        ),
    ):
        yield


def test_https_refuses_a_guest_and_serves_the_admin(main_app, https_env, apps_dir):
    prefix = "/browser-install"
    _assert_refused(
        _https(main_app, VLAN_GUEST).get(f"{prefix}/apps/android/{FILENAME}")
    )
    _assert_refused(_https(main_app, SETUP_AP).get(f"{prefix}/apps/latest.json"))

    admin = _https(main_app, FLAT_ADMIN)
    assert admin.get(f"{prefix}/apps/android/{FILENAME}").status_code == 200
    data = admin.get(f"{prefix}/apps/latest.json").json()
    assert data["setup_uri"].startswith("gadnet-browser://setup?")
    assert data["setup"]["ca_sha256"] == "cd" * 32


def test_listener_refuses_an_unpaired_guest(stage2, apps_dir):
    client = _listener(FLAT_GUEST)
    with patch(
        "api.browser.listener.resolve_certificate", AsyncMock(return_value=None)
    ):
        _assert_refused(client.get("/browser/apps/latest.json"))
        _assert_refused(client.get(f"/browser/apps/android/{FILENAME}"))
        with patch(
            "api.browser.store.verify_tunnel_token", AsyncMock(return_value=None)
        ):
            _assert_refused(
                client.get(
                    "/browser/apps/latest.json",
                    headers={"Authorization": "Bearer not-a-token"},
                )
            )


@pytest.mark.parametrize("ip", ISOLATED)
def test_listener_refuses_an_isolated_address_every_page(stage2, apps_dir, ip):
    from fastapi.testclient import TestClient

    from api.browser.listener import create_browser_api_app

    app = create_browser_api_app()
    for base in ("https://gadnet.lan:8445", "https://onboarding.gadnet.lan:8445"):
        client = TestClient(app, base_url=base, client=(ip, 50000))
        for path in (
            "/",
            "/ca.crt",
            "/browser-install/",
            "/auth/enrol/" + "a" * 32,
            "/auth/member-login",
            "/browser/pair",
            "/notifications",
            "/member/",
            "/sw.js",
            "/static/js/onboarding.js",
            "/api/v1/push/vapid-public-key",
        ):
            response = client.get(path, follow_redirects=False)
            assert response.status_code == 404, (base, path)
            assert response.headers["cache-control"] == "no-store", (base, path)
        assert client.post("/browser/pair/redeem", json={}).status_code == 404, base


def test_listener_keeps_the_app_protocol_for_an_isolated_paired_browser(
    stage2, apps_dir
):
    client = _listener(FLAT_ISOLATION)
    with patch(
        "api.browser.listener.resolve_certificate", AsyncMock(return_value=None)
    ):
        assert client.get("/browser/policy").status_code == 401


def test_listener_pages_are_unchanged_for_a_guest(stage2, apps_dir):
    from fastapi.testclient import TestClient

    from api.browser.listener import create_browser_api_app

    client = TestClient(
        create_browser_api_app(),
        base_url="https://onboarding.gadnet.lan:8445",
        client=(FLAT_GUEST, 50000),
    )
    page = client.get("/", headers={"User-Agent": ANDROID_UA})
    assert page.status_code == 200
    assert REFUSAL in page.text


def test_https_refuses_an_isolated_address_the_page(main_app, https_env, apps_dir):
    _assert_refused(_https(main_app, FLAT_ISOLATION).get("/browser-install/"))
    assert _https(main_app, FLAT_ADMIN).get("/browser-install/").status_code == 200


def test_listener_serves_a_paired_browser_by_certificate(stage2, apps_dir):
    session = {"username": "kid", "session_id": "s1"}
    client = _listener(FLAT_ISOLATION)
    with patch(
        "api.browser.listener.resolve_certificate", AsyncMock(return_value=session)
    ):
        assert client.get("/browser/apps/latest.json").status_code == 200
        response = client.get(f"/browser/apps/android/{FILENAME}")
    assert response.status_code == 200
    assert response.content == PAYLOAD


def test_listener_serves_a_paired_browser_by_tunnel_token(stage2, apps_dir):
    client = _listener(VLAN_GUEST)
    verify = AsyncMock(return_value={"username": "kid", "session_id": "s1"})
    with (
        patch("api.browser.listener.resolve_certificate", AsyncMock(return_value=None)),
        patch("api.browser.store.verify_tunnel_token", verify),
    ):
        response = client.get(
            f"/browser/apps/android/{FILENAME}",
            headers={"Authorization": "Bearer good-token"},
        )
    assert response.status_code == 200
    assert verify.await_args.args == ("good-token", VLAN_GUEST)


def test_listener_serves_a_trusted_device_without_credentials(stage2, apps_dir):
    assert _listener(FLAT_TRUSTED).get("/browser/apps/latest.json").status_code == 200


def test_stage1_serves_nothing_from_any_address(apps_dir):
    with patch(
        "api.onboarding.routes.is_admin_configured", AsyncMock(return_value=False)
    ):
        for ip in (FLAT_TRUSTED, FLAT_GUEST):
            assert _listener(ip).get("/browser/apps/latest.json").status_code == 404
            assert (
                _listener(ip).get(f"/browser/apps/android/{FILENAME}").status_code
                == 404
            )


def _updates_cfg(site: str = "", manifest: str = "", channel: str = "stable"):
    return SimpleNamespace(
        updates=SimpleNamespace(SITE_URL=site, MANIFEST_URL=manifest, CHANNEL=channel)
    )


def test_page_links_the_public_record_built_from_config(stage2, apps_dir):
    cfg = _updates_cfg(
        manifest="https://updates.example.test/v1/manifest.json", channel="beta"
    )
    with patch("api.updates.site.get_config", return_value=cfg):
        page = _port80(FLAT_TRUSTED).get("/", headers={"User-Agent": ANDROID_UA})
    assert 'href="https://updates.example.test/apps/beta/android/1.2.0"' in page.text
    assert "Check this file on updates.example.test" in page.text
    assert "publicly trusted HTTPS connection" in page.text


def test_site_url_overrides_the_manifest_origin():
    from api.updates.site import client_app_page_url

    cfg = _updates_cfg(
        site="https://releases.example.test/",
        manifest="https://cdn.example.test/v1/manifest.json",
    )
    with patch("api.updates.site.get_config", return_value=cfg):
        assert (
            client_app_page_url("windows", "0.2.0")
            == "https://releases.example.test/apps/stable/windows/0.2.0"
        )
    with patch("api.updates.site.get_config", return_value=_updates_cfg()):
        assert client_app_page_url("windows", "0.2.0") is None


def test_the_shipped_config_points_at_the_public_site():
    from api.updates.site import client_app_page_url

    assert client_app_page_url("android", "0.2.0") == (
        "https://updates.gadnet.pl/apps/stable/android/0.2.0"
    )


def test_a_size_mismatch_counts_as_missing(tmp_path):
    from api.onboarding import client_apps

    _seed(tmp_path, size=len(PAYLOAD) + 5)
    assert client_apps.latest_apps(tmp_path) == {}
    assert client_apps.installer_file("android", FILENAME, tmp_path) is None


def test_sync_downloads_again_when_the_size_does_not_match(tmp_path):
    from api.onboarding import client_apps
    from api.updates.models import Manifest

    _seed(tmp_path)
    (tmp_path / "android" / SHA[:16] / FILENAME).write_bytes(PAYLOAD[:3])

    class _Client:
        calls = 0

        async def download_client_app(self, app, destination, max_bytes):
            type(self).calls += 1
            destination.write_bytes(PAYLOAD)
            return destination

    manifest = Manifest.model_validate(
        {
            "schema": 1,
            "generated": "2026-09-29T00:00:00Z",
            "channel": "stable",
            "client_apps": [
                {
                    "platform": "android",
                    "version": "1.2.0",
                    "path": f"apps/android/{FILENAME}",
                    "filename": FILENAME,
                    "sha256": SHA,
                    "size": len(PAYLOAD),
                    "signer_fingerprint": "AB:" * 31 + "AB",
                }
            ],
        }
    )
    with (
        patch.object(client_apps, "client_apps_enabled", return_value=True),
        patch.object(client_apps, "client_apps_dir", return_value=tmp_path),
    ):
        out = asyncio.run(client_apps.sync_client_apps(_Client(), manifest, "0.1.22"))
    assert out == {"android": "fetched 1.2.0"}
    assert _Client.calls == 1
    assert client_apps.installer_file("android", FILENAME, tmp_path) is not None


def test_client_app_is_fsynced_before_rename_and_dir_after(tmp_path):
    from api.updates import manifest as manifest_module
    from api.updates.models import ClientApp

    app = ClientApp.model_validate(
        {
            "platform": "android",
            "version": "1.2.0",
            "path": f"apps/android/{FILENAME}",
            "filename": FILENAME,
            "sha256": SHA,
            "size": len(PAYLOAD),
            "signer_fingerprint": "AB:" * 31 + "AB",
        }
    )
    events: list[str] = []
    real_replace = Path.replace

    def _replace(self, target):
        events.append("rename")
        return real_replace(self, target)

    client = manifest_module.UpdateClient.__new__(manifest_module.UpdateClient)

    async def _stream(url, max_bytes, destination):
        with destination.open("wb") as handle:
            handle.write(PAYLOAD)
            manifest_module._flush_to_disk(handle)
        return SHA, len(PAYLOAD)

    client._stream_to_file = _stream  # type: ignore[method-assign]
    client._base_url = lambda: "https://updates.example.test/v1/"  # type: ignore[method-assign]
    destination = tmp_path / FILENAME
    with (
        patch.object(
            manifest_module.os, "fsync", side_effect=lambda fd: events.append("fsync")
        ),
        patch.object(
            manifest_module,
            "_fsync_dir",
            side_effect=lambda d: events.append(f"dir:{Path(d).name}"),
        ),
        patch.object(Path, "replace", _replace),
    ):
        asyncio.run(client.download_client_app(app, destination, 10**6))

    assert destination.read_bytes() == PAYLOAD
    assert events == ["fsync", "rename", f"dir:{tmp_path.name}"]


def test_stream_to_file_fsyncs_what_it_wrote(tmp_path):
    from api.updates import manifest as manifest_module

    class _Content:
        async def iter_chunked(self, size):
            yield PAYLOAD

    class _Response:
        status = 200
        reason = "ok"
        headers: dict = {}
        content = _Content()

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return None

    class _Session:
        def get(self, url, allow_redirects=False, timeout=None):
            return _Response()

    client = manifest_module.UpdateClient.__new__(manifest_module.UpdateClient)
    client._session = _Session()
    client._reject_bad_response = lambda *a: None  # type: ignore[method-assign]
    fsynced: list[int] = []
    with patch.object(manifest_module.os, "fsync", side_effect=fsynced.append):
        digest, size = asyncio.run(
            client._stream_to_file("https://x.test/a", 10**6, tmp_path / "a.part")
        )
    assert (digest, size) == (SHA, len(PAYLOAD))
    assert len(fsynced) == 1
