from __future__ import annotations

import asyncio
import hashlib
import importlib.util
import json
from pathlib import Path
from unittest.mock import patch

import pytest

from api.onboarding import client_apps
from api.updates import planner
from api.updates.models import Manifest

_PATH = (
    Path(__file__).resolve().parents[3] / "image" / "build-lib" / "bake_client_apps.py"
)
_spec = importlib.util.spec_from_file_location("bake_client_apps", _PATH)
assert _spec and _spec.loader
bake_client_apps = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bake_client_apps)

SIGNER = "24" * 32


def _entry(platform: str, version: str, payload: bytes, **extra) -> dict:
    ext = "apk" if platform == "android" else "exe"
    return {
        "platform": platform,
        "version": version,
        "path": f"apps/{platform}/gadnet-browser-{version}.{ext}",
        "sha256": hashlib.sha256(payload).hexdigest(),
        "size": len(payload),
        "signer_fingerprint": SIGNER,
        "min_router_version": "0.1.22",
        "released": "2026-09-30",
        "notes_i18n": {"en": f"GADNET Browser {version}"},
        **extra,
    }


def _release(tmp_path: Path, entries: list[tuple[dict, bytes]]) -> Path:
    releases = tmp_path / "releases" / "stable"
    for entry, payload in entries:
        target = releases / entry["path"]
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(payload)
    manifest = {
        "schema": 1,
        "generated": "2026-09-30T00:00:00Z",
        "channel": "stable",
        "client_apps": [e for e, _ in entries],
    }
    (releases / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return releases


def _bake(releases: Path, dest: Path, version: str = "0.1.23", platforms=None):
    return bake_client_apps.bake(
        releases / "manifest.json",
        releases,
        dest,
        version,
        platforms or ["android"],
    )


def test_bakes_the_newest_entry_the_router_accepts(tmp_path):
    old = _entry("android", "0.2.0", b"old")
    new = _entry("android", "0.2.1", b"new")
    future = _entry("android", "0.3.0", b"future", min_router_version="9.0.0")
    releases = _release(tmp_path, [(old, b"old"), (new, b"new"), (future, b"future")])
    dest = tmp_path / "client-apps"

    lines = _bake(releases, dest)

    assert lines == ["baked android 0.2.1 (0.0 MB, sha " + new["sha256"][:16] + ")"]
    index = json.loads((dest / "index.json").read_text(encoding="utf-8"))
    assert [e["version"] for e in index["android"]] == ["0.2.1"]
    assert (
        dest / "android" / new["sha256"][:16] / "gadnet-browser-0.2.1.apk"
    ).read_bytes() == b"new"


def test_platforms_not_asked_for_are_left_out(tmp_path):
    apk = _entry("android", "0.2.1", b"apk")
    exe = _entry("windows", "0.2.1", b"exe")
    releases = _release(tmp_path, [(apk, b"apk"), (exe, b"exe")])
    dest = tmp_path / "client-apps"

    _bake(releases, dest)

    assert set(json.loads((dest / "index.json").read_text())) == {"android"}
    assert not (dest / "windows").exists()


@pytest.mark.parametrize("field", ["sha256", "size"])
def test_a_file_that_does_not_match_the_manifest_is_refused(tmp_path, field):
    entry = _entry("android", "0.2.1", b"signed")
    releases = _release(tmp_path, [(entry, b"signed")])
    (releases / entry["path"]).write_bytes(
        b"tamper" if field == "sha256" else b"longer payload"
    )
    with pytest.raises(
        RuntimeError, match={"sha256": "sha256", "size": "bytes"}[field]
    ):
        _bake(releases, tmp_path / "client-apps")
    assert not (tmp_path / "client-apps" / "index.json").exists()


def test_a_missing_file_is_refused(tmp_path):
    entry = _entry("android", "0.2.1", b"x")
    releases = _release(tmp_path, [(entry, b"x")])
    (releases / entry["path"]).unlink()
    with pytest.raises(FileNotFoundError):
        _bake(releases, tmp_path / "client-apps")


def test_an_invalid_entry_is_skipped_like_the_router_skips_it(tmp_path):
    good = _entry("android", "0.2.0", b"good")
    traversal = {**_entry("android", "0.9.0", b"bad"), "path": "../../etc/passwd"}
    wrong_platform = {**_entry("android", "0.8.0", b"bad"), "platform": "windows"}
    releases = _release(tmp_path, [(good, b"good")])
    manifest = json.loads((releases / "manifest.json").read_text())
    manifest["client_apps"] += [traversal, wrong_platform, "not-an-object"]
    (releases / "manifest.json").write_text(json.dumps(manifest))

    _bake(releases, tmp_path / "client-apps")

    index = json.loads((tmp_path / "client-apps" / "index.json").read_text())
    assert index["android"][0]["version"] == "0.2.0"


def test_release_signature_travels_with_the_installer(tmp_path):
    entry = _entry("android", "0.2.1", b"apk")
    releases = _release(tmp_path, [(entry, b"apk")])
    (releases / (entry["path"] + ".sig.json")).write_text('{"sig": 1}')
    dest = tmp_path / "client-apps"

    _bake(releases, dest)

    assert client_apps.signature_file("android", "gadnet-browser-0.2.1.apk", dest)


def test_nothing_for_this_router_writes_no_index(tmp_path):
    entry = _entry("android", "0.2.1", b"apk", min_router_version="9.0.0")
    releases = _release(tmp_path, [(entry, b"apk")])
    assert _bake(releases, tmp_path / "client-apps") == [
        "android: nothing for router 0.1.23"
    ]
    assert not (tmp_path / "client-apps" / "index.json").exists()


@pytest.mark.parametrize(
    "a,b",
    [
        ("0.2.1", "0.2.0"),
        ("0.2.10", "0.2.9"),
        ("1.0.0", "1.0.0-rc2"),
        ("1.0.0-rc2", "1.0.0-rc1"),
        ("1.0.0.1", "1.0.0"),
    ],
)
def test_version_order_is_the_routers(a, b):
    assert bake_client_apps.parse_version(a) == planner._parse_version(a)
    assert bake_client_apps.parse_version(a) > bake_client_apps.parse_version(b)


def test_baked_tree_is_served_and_the_first_sync_finds_it_current(tmp_path):
    old = _entry("android", "0.2.0", b"old apk")
    new = _entry("android", "0.2.1", b"new apk")
    releases = _release(tmp_path, [(old, b"old apk"), (new, b"new apk")])
    dest = tmp_path / "client-apps"
    _bake(releases, dest)

    latest = client_apps.latest_apps(dest)
    assert latest["android"]["version"] == "0.2.1"
    found = client_apps.installer_file("android", "gadnet-browser-0.2.1.apk", dest)
    assert found is not None and found[0].read_bytes() == b"new apk"

    class _NoDownload:
        async def download_client_app(self, *args, **kwargs):
            raise AssertionError("a baked installer must not be fetched again")

    manifest = Manifest.model_validate(
        json.loads((releases / "manifest.json").read_text(encoding="utf-8"))
    )
    with (
        patch.object(client_apps, "client_apps_enabled", return_value=True),
        patch.object(client_apps, "client_apps_dir", return_value=dest),
    ):
        outcome = asyncio.run(
            client_apps.sync_client_apps(_NoDownload(), manifest, "0.1.23")
        )
    assert outcome == {"android": "current"}


def test_cli_exit_codes(tmp_path, capsys):
    entry = _entry("android", "0.2.1", b"apk")
    releases = _release(tmp_path, [(entry, b"apk")])
    args = [
        "--manifest",
        str(releases / "manifest.json"),
        "--releases",
        str(releases),
        "--dest",
        str(tmp_path / "out"),
        "--router-version",
        "0.1.23",
    ]
    assert bake_client_apps.main(args) == 0
    assert "baked android 0.2.1" in capsys.readouterr().out
    assert bake_client_apps.main(args + ["--platforms", "macos"]) == 2
    (releases / entry["path"]).write_bytes(b"other")
    assert bake_client_apps.main(args) == 1
    (releases / "manifest.json").write_text("{")
    assert bake_client_apps.main(args) == 2
