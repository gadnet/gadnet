from __future__ import annotations

import json
import re
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient  # noqa: TC002
from tests.unit.updates.test_updates_routes import client  # noqa: F401

from api.admin.routes import updates as updates_module
from api.updates import offline, state
from api.updates.models import DesktopTool, Manifest, Release, UpdatePhase
from api.updates.state import UpdateState

SHA = "a" * 64


def _tool(platform: str, version: str = "0.1.52") -> dict:
    name = f"gadnet-card-updater-{platform}" + (
        ".exe" if platform.startswith("windows") else ""
    )
    return {
        "name": "card-updater",
        "version": version,
        "platform": platform,
        "path": f"tools/card-updater/{version}/{name}",
        "sha256": SHA,
        "size": 9_000_000,
    }


def _manifest(*, tools: list[dict] | None = None, image: bool = True) -> Manifest:
    release = {
        "version": "2.0.1",
        "released": "2026-10-19",
        "kind": "security",
        "artifact": {"path": "bundles/gadnet-2.0.1.tar.gz", "sha256": SHA, "size": 10},
    }
    if image:
        release["image"] = {
            "path": "images/gadnet-2.0.1.img.gz",
            "sha256": "b" * 64,
            "size": 800 * 1024 * 1024,
            "bmap_path": "images/gadnet-2.0.1.bmap",
            "bmap_sha256": "c" * 64,
        }
    return Manifest.model_validate(
        {
            "schema": 1,
            "generated": "2026-10-19T00:00:00Z",
            "channel": "stable",
            "releases": [release],
            "tools": (
                tools
                if tools is not None
                else [
                    _tool(p)
                    for p in (
                        "windows-amd64",
                        "windows-arm64",
                        "macos-arm64",
                        "linux-amd64",
                    )
                ]
            ),
        }
    )


def _offer(**kw) -> offline.OfflineOffer:
    m = _manifest(**kw)
    return offline.offer_from_manifest(
        m.releases[0], m, "https://updates.example.invalid/v1/manifest.json"
    )


def test_older_manifests_still_parse_and_newer_fields_are_read() -> None:
    m = _manifest()
    assert m.releases[0].image is not None
    assert m.releases[0].image.bmap_path == "images/gadnet-2.0.1.bmap"
    assert [t.platform for t in m.valid_tools()] == [
        "windows-amd64",
        "windows-arm64",
        "macos-arm64",
        "linux-amd64",
    ]
    old = Release.model_validate(
        {
            "version": "2.0.0",
            "released": "x",
            "kind": "feature",
            "artifact": {"path": "b/x", "sha256": SHA, "size": 1},
        }
    )
    assert old.image is None


@pytest.mark.parametrize("field", ["path", "bmap_path"])
def test_image_paths_cannot_leave_the_channel(field: str) -> None:
    image = {
        "path": "images/x.img.gz",
        "sha256": SHA,
        "size": 1,
        "bmap_path": "images/x.bmap",
        "bmap_sha256": SHA,
    }
    image[field] = "../../etc/passwd"
    with pytest.raises(ValueError):
        Release.model_validate(
            {
                "version": "2.0.1",
                "released": "x",
                "kind": "feature",
                "artifact": {"path": "b/x", "sha256": SHA, "size": 1},
                "image": image,
            }
        )


def test_a_tool_entry_that_does_not_match_its_path_is_skipped() -> None:
    bad = _tool("linux-amd64") | {"platform": "macos-arm64"}
    m = _manifest(tools=[bad, _tool("linux-arm64"), {"name": "something-else"}])
    assert [t.platform for t in m.valid_tools()] == ["linux-arm64"]
    with pytest.raises(ValueError):
        DesktopTool.model_validate(
            _tool("windows-amd64")
            | {"path": "tools/card-updater/0.1.52/gadnet-card-updater-windows-amd64"}
        )


def test_offer_round_trips(tmp_path: Path) -> None:
    offer = _offer()
    offline.save_offer(tmp_path, offer)
    loaded = offline.load_offer(tmp_path)
    assert loaded is not None and loaded.version == "2.0.1"
    assert loaded.image is not None and loaded.image.size == 800 * 1024 * 1024
    assert loaded.tool_for("linux-amd64").sha256 == SHA
    offline.save_offer(tmp_path, None)
    assert offline.load_offer(tmp_path) is None


def test_an_unreadable_offer_is_no_offer(tmp_path: Path) -> None:
    (tmp_path / offline.OFFER_FILE).write_text("{not json")
    assert offline.load_offer(tmp_path) is None


def _guide(offer: offline.OfflineOffer) -> str:
    return offline.render_guide(
        offer, installed_version="2.0.0", hostname="gadnet.lan", language="en"
    )


def test_guide_is_self_contained_and_names_this_release() -> None:
    html = _guide(_offer())
    assert "2.0.0" in html and "2.0.1" in html and "gadnet.lan" in html
    assert "800 MB" in html
    assert not re.search(r"""(src|href)=["']https?://""", html)
    assert "<link" not in html and "@import" not in html
    assert 'src="data:image/png;base64,' in html
    assert "gadnet-update-2.0.1-windows-*.exe" in html and "Unblock-File" in html
    assert (
        "xattr -d com.apple.quarantine gadnet-card-updater gadnet-2.0.1.gadnet-package"
        in html
    )
    assert "gadnet-update-2.0.1-linux-*" in html
    assert "sudo ./gadnet-card-updater" in html
    assert "No internet is needed" in html
    assert "Download the program alone" in html
    assert "updates.example.invalid" not in html and "/tools/" not in html
    assert "gadnet-card-updater.exe" in html
    assert html.count(SHA) == 4


def test_guide_without_tools_or_image_says_so() -> None:
    html = _guide(_offer(tools=[], image=False))
    assert "does not publish an SD-card image" in html
    assert "/tools/" not in html
    assert "Without the package" not in html


def test_a_system_without_a_build_gets_no_commands() -> None:
    html = _guide(_offer(tools=[_tool("windows-amd64")]))
    assert "<strong>Windows</strong>" in html
    assert "<strong>macOS</strong>" not in html


@pytest.fixture
def offline_client(
    client: TestClient, tmp_path: Path, monkeypatch
) -> TestClient:  # noqa: F811
    monkeypatch.setattr(updates_module, "router_hostname", lambda: "gadnet.lan")
    monkeypatch.setattr(updates_module.audit_logger, "log_security_event", AsyncMock())
    state.save(
        tmp_path,
        UpdateState(
            phase=UpdatePhase.PENDING_APPROVAL.value,
            available_version="2.0.1",
            available_kind="security",
            requires_offline_update=True,
        ),
    )
    return client


def test_status_exposes_the_offline_offer(
    offline_client: TestClient, tmp_path: Path
) -> None:
    pending = offline_client.get("/updates/status").json()["pending"]
    assert pending["offline_image_available"] is False
    offline.save_offer(tmp_path, _offer())
    pending = offline_client.get("/updates/status").json()["pending"]
    assert pending["requires_offline_update"] is True
    assert pending["offline_image_available"] is True
    assert pending["offline_image_size"] == 800 * 1024 * 1024
    assert pending["offline_tool_available"] is True


def test_an_offer_for_another_release_is_not_shown(
    offline_client: TestClient, tmp_path: Path
) -> None:
    m = _manifest()
    offer = offline.offer_from_manifest(
        m.releases[0], m, "https://x.invalid/v1/manifest.json"
    )
    offline.save_offer(
        tmp_path, offline.OfflineOffer(**{**offer.__dict__, "version": "1.9.9"})
    )
    assert (
        offline_client.get("/updates/status").json()["pending"][
            "offline_image_available"
        ]
        is False
    )
    assert offline_client.get("/updates/offline/guide").status_code == 404


def test_guide_download(offline_client: TestClient, tmp_path: Path) -> None:
    assert offline_client.get("/updates/offline/guide").status_code == 404
    offline.save_offer(tmp_path, _offer())
    r = offline_client.get("/updates/offline/guide")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/html")
    assert (
        r.headers["content-disposition"]
        == 'attachment; filename="gadnet-offline-update-2.0.1.html"'
    )
    assert r.headers["cache-control"] == "no-store"
    assert "gadnet.lan" in r.text
    updates_module.audit_logger.log_security_event.assert_awaited()


def test_offer_file_is_plain_json(tmp_path: Path) -> None:
    offline.save_offer(tmp_path, _offer())
    raw = json.loads((tmp_path / offline.OFFER_FILE).read_text())
    assert raw["image"]["path"] == "images/gadnet-2.0.1.img.gz"
    assert len(raw["tools"]) == 4


def test_guide_renders_in_polish(tmp_path: Path) -> None:
    from api.i18n import translator

    translator.init_i18n()
    translator.set_language("pl")
    try:
        html = offline.render_guide(
            _offer(), installed_version="2.0.0", hostname="gadnet.lan", language="pl"
        )
    finally:
        translator.set_language("en")
    assert '<html lang="pl">' in html
    assert "Zaktualizuj router z karty SD" in html
    assert "Zapisz ustawienia i wyłącz router" in html
    (tmp_path / "guide-pl.html").write_text(html, encoding="utf-8")
