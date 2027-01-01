from __future__ import annotations

import asyncio
import hashlib
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

from api.onboarding import client_apps
from api.updates.manifest import MAX_SIGNATURE_BYTES, UpdateClient
from api.updates.models import ClientApp, Manifest

INSTALLER = b"MZ not really an installer"
NAME = "gadnet-browser-0.2.1-setup.exe"
SIGNATURE = (
    b'{"format": "gadnet-release-signature",\r\n "version": 1,'
    b' "statement": "e30=", "note": "\xc3\xa9"}  \n'
)

ENTRY = {
    "platform": "windows",
    "version": "0.2.1",
    "path": f"apps/windows/{NAME}",
    "sha256": hashlib.sha256(INSTALLER).hexdigest(),
    "size": len(INSTALLER),
    "signer_fingerprint": "cd" * 32,
}


def _manifest() -> Manifest:
    return Manifest.model_validate(
        {
            "schema": 1,
            "generated": "2026-09-29T00:00:00Z",
            "channel": "stable",
            "client_apps": [ENTRY],
        }
    )


class _Client:
    def __init__(self, signature: bytes | Exception) -> None:
        self.signature = signature
        self.asked: list[str] = []

    async def download_client_app(self, app, destination: Path, max_bytes: int):
        destination.write_bytes(INSTALLER)
        return destination

    async def fetch_client_app_signature(self, app) -> bytes:
        self.asked.append(app.path)
        if isinstance(self.signature, Exception):
            raise self.signature
        return self.signature


@pytest.fixture
def apps_dir(tmp_path):
    with (
        patch.object(client_apps, "client_apps_enabled", return_value=True),
        patch.object(client_apps, "client_apps_dir", return_value=tmp_path),
    ):
        yield tmp_path


@pytest.fixture
def listener_client():
    from api.browser.listener import create_browser_api_app

    return TestClient(
        create_browser_api_app(),
        base_url="https://gadnet:8445",
        client=("192.168.1.20", 50000),
    )


def _sync(client) -> dict[str, str]:
    return asyncio.run(client_apps.sync_client_apps(client, _manifest(), "0.1.22"))


@contextmanager
def _stage2():
    with (
        patch(
            "api.onboarding.routes.is_admin_configured", AsyncMock(return_value=True)
        ),
        patch("api.onboarding.routes._limited", AsyncMock(return_value=False)),
    ):
        yield


def test_signature_is_kept_beside_the_installer_verbatim(apps_dir):
    assert _sync(_Client(SIGNATURE)) == {"windows": "fetched 0.2.1"}
    on_disk = client_apps.signature_file("windows", NAME, apps_dir)
    assert on_disk is not None
    assert on_disk.read_bytes() == SIGNATURE
    assert (
        on_disk.parent
        == client_apps.installer_file("windows", NAME, apps_dir)[0].parent
    )


def test_household_listener_serves_the_exact_bytes(apps_dir, listener_client):
    _sync(_Client(SIGNATURE))
    with _stage2():
        response = listener_client.get(f"/browser/apps/windows/{NAME}.sig.json")
        latest = listener_client.get("/browser/apps/latest.json")
        installer = listener_client.get(f"/browser/apps/windows/{NAME}")
    assert response.status_code == 200
    assert response.content == SIGNATURE
    assert response.headers["content-type"].startswith("application/json")
    assert response.headers["cache-control"] == "no-cache"
    assert installer.status_code == 200 and installer.content == INSTALLER
    entry = latest.json()["apps"]["windows"]
    assert entry["signature_url"].endswith(f"/apps/windows/{NAME}.sig.json")


def test_unknown_signature_and_stage_one_answer_404(apps_dir, listener_client):
    _sync(_Client(RuntimeError("HTTP 404 Not Found")))
    with _stage2():
        assert listener_client.get(f"/browser/apps/windows/{NAME}").status_code == 200
        missing = listener_client.get(f"/browser/apps/windows/{NAME}.sig.json")
        other = listener_client.get("/browser/apps/windows/other.exe.sig.json")
        latest = listener_client.get("/browser/apps/latest.json")
    assert missing.status_code == 404 and other.status_code == 404
    assert "signature_url" not in latest.json()["apps"]["windows"]
    _sync(_Client(SIGNATURE))
    with patch(
        "api.onboarding.routes.is_admin_configured", AsyncMock(return_value=False)
    ):
        stage1 = listener_client.get(f"/browser/apps/windows/{NAME}.sig.json")
    assert stage1.status_code == 404


def test_a_resigned_statement_replaces_the_copy_a_failed_fetch_keeps_it(apps_dir):
    _sync(_Client(SIGNATURE))
    resigned = SIGNATURE.replace(b'"version": 1', b'"version": 1, "rotated": true')
    assert _sync(_Client(resigned)) == {"windows": "current"}
    assert (
        client_apps.signature_file("windows", NAME, apps_dir).read_bytes() == resigned
    )
    _sync(_Client(RuntimeError("transport error")))
    assert (
        client_apps.signature_file("windows", NAME, apps_dir).read_bytes() == resigned
    )


def test_update_client_resolves_the_signature_beside_the_installer():
    client = UpdateClient(
        manifest_url="https://updates.example/releases/stable/manifest.json",
        pubkey_path="/nonexistent.pem",
    )
    app = ClientApp.model_validate(ENTRY)
    with patch.object(client, "_get_bytes", AsyncMock(return_value=SIGNATURE)) as get:
        assert asyncio.run(client.fetch_client_app_signature(app)) == SIGNATURE
    get.assert_awaited_once_with(
        f"https://updates.example/releases/stable/apps/windows/{NAME}.sig.json",
        MAX_SIGNATURE_BYTES,
    )
