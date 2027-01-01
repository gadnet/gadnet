from __future__ import annotations

import asyncio
import hashlib
from pathlib import Path
from unittest.mock import patch

import pytest

from api.onboarding import client_apps
from api.updates.models import Manifest

GOOD = {
    "platform": "android",
    "version": "1.2.0",
    "path": "apps/android/gadnet-browser-1.2.0.apk",
    "sha256": "a" * 64,
    "size": 10,
    "signer_fingerprint": "AB:" * 31 + "AB",
}


def _manifest(entries: list) -> Manifest:
    return Manifest.model_validate(
        {
            "schema": 1,
            "generated": "2026-09-27T00:00:00Z",
            "channel": "stable",
            "client_apps": entries,
        }
    )


def test_an_older_manifest_without_the_section_still_parses():
    manifest = Manifest.model_validate(
        {"schema": 1, "generated": "2026-09-27T00:00:00Z", "channel": "stable"}
    )
    assert manifest.valid_client_apps() == []


def test_one_bad_or_future_entry_never_fails_the_manifest():
    manifest = _manifest(
        [
            GOOD,
            {**GOOD, "platform": "macos", "path": "apps/macos/x.dmg"},
            {**GOOD, "path": "../../etc/passwd"},
            {**GOOD, "platform": "windows"},
            "not-an-object",
        ]
    )
    apps = manifest.valid_client_apps()
    assert [a.platform for a in apps] == ["android"]
    assert apps[0].signer_fingerprint == "ab" * 32


def test_pick_respects_min_router_version_and_takes_the_newest():
    manifest = _manifest(
        [
            GOOD,
            {**GOOD, "version": "1.10.0", "path": "apps/android/b-1.10.0.apk"},
            {
                **GOOD,
                "version": "2.0.0",
                "path": "apps/android/c-2.0.0.apk",
                "min_router_version": "9.0.0",
            },
        ]
    )
    chosen = client_apps.pick_client_apps(manifest.valid_client_apps(), "0.1.22")
    assert chosen["android"].version == "1.10.0"


class _FakeClient:
    def __init__(self, payload: bytes, fail: bool = False) -> None:
        self.payload = payload
        self.fail = fail
        self.calls = 0

    async def download_client_app(self, app, destination: Path, max_bytes: int):
        self.calls += 1
        if self.fail:
            raise RuntimeError("digest mismatch")
        destination.write_bytes(self.payload)
        return destination


def _run(coro):
    return asyncio.run(coro)


def test_sync_is_off_unless_enabled(tmp_path):
    with (
        patch.object(client_apps, "client_apps_enabled", return_value=False),
        patch.object(client_apps, "client_apps_dir", return_value=tmp_path),
    ):
        assert (
            _run(
                client_apps.sync_client_apps(
                    _FakeClient(b""), _manifest([GOOD]), "0.1.22"
                )
            )
            == {}
        )
    assert not (tmp_path / "index.json").exists()


def test_sync_fetches_indexes_keeps_two_and_skips_current(tmp_path):
    def entry(version: str, payload: bytes) -> dict:
        return {
            **GOOD,
            "version": version,
            "path": f"apps/android/gb-{version}.apk",
            "sha256": hashlib.sha256(payload).hexdigest(),
            "size": len(payload),
        }

    with (
        patch.object(client_apps, "client_apps_enabled", return_value=True),
        patch.object(client_apps, "client_apps_dir", return_value=tmp_path),
    ):
        for version in ("1.0.0", "1.1.0", "1.2.0"):
            payload = version.encode()
            out = _run(
                client_apps.sync_client_apps(
                    _FakeClient(payload), _manifest([entry(version, payload)]), "0.1.22"
                )
            )
            assert out == {"android": f"fetched {version}"}

        fake = _FakeClient(b"1.2.0")
        out = _run(
            client_apps.sync_client_apps(
                fake, _manifest([entry("1.2.0", b"1.2.0")]), "0.1.22"
            )
        )
        assert out == {"android": "current"} and fake.calls == 0

        index = client_apps.load_index(tmp_path)
        assert [e["version"] for e in index["android"]] == ["1.2.0", "1.1.0"]
        assert len(list((tmp_path / "android").iterdir())) == 2
        assert client_apps.latest_apps(tmp_path)["android"]["version"] == "1.2.0"
        assert (
            client_apps.installer_file("android", "gb-1.1.0.apk", tmp_path) is not None
        )
        assert client_apps.installer_file("android", "gb-1.0.0.apk", tmp_path) is None


def test_a_failed_fetch_leaves_the_index_alone(tmp_path):
    with (
        patch.object(client_apps, "client_apps_enabled", return_value=True),
        patch.object(client_apps, "client_apps_dir", return_value=tmp_path),
    ):
        out = _run(
            client_apps.sync_client_apps(
                _FakeClient(b"", fail=True), _manifest([GOOD]), "0.1.22"
            )
        )
    assert out["android"].startswith("failed")
    assert client_apps.load_index(tmp_path) == {}


@pytest.mark.parametrize(
    "path",
    [
        "apps/android/../x.apk",
        "/apps/android/x.apk",
        "apps/android/x.sh",
        "lists/a/b.txt",
    ],
)
def test_path_shape_is_enforced(path):
    manifest = _manifest([{**GOOD, "path": path}])
    assert manifest.valid_client_apps() == []


def test_installers_are_on_when_system_conf_has_no_line():
    with patch.object(
        client_apps, "_get_system_value", side_effect=lambda _k, d=None, *_a: d
    ):
        assert client_apps.client_apps_enabled() is True
    with patch.object(client_apps, "_get_system_value", return_value="false"):
        assert client_apps.client_apps_enabled() is False
