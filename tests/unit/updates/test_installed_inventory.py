from __future__ import annotations

import json
from pathlib import Path

import pytest

from api.updates import checker, sbom_local
from api.updates.manifest import UpdateFetchError
from api.updates.models import ReleaseInventory, SbomComponent

IMAGE = "0.1.0"
RUNNING = "0.1.1"


def _inventory(version: str, name: str) -> ReleaseInventory:
    return ReleaseInventory(
        version=version,
        generated="2026-09-22T18:40:25Z",
        components=[
            SbomComponent(
                purl=f"pkg:apk/alpine/{name}@1.0-r0",
                name=name,
                version="1.0-r0",
                surface="alpine",
            )
        ],
    )


def _image_file(tmp_path: Path) -> Path:
    path = tmp_path / "components.json"
    path.write_text(
        json.dumps(_inventory(IMAGE, "from-image").model_dump(mode="json")),
        encoding="utf-8",
    )
    return path


class _Client:
    def __init__(self, inventory: ReleaseInventory | None) -> None:
        self.inventory = inventory
        self.asked: list[str] = []

    async def fetch_sbom(self, version: str) -> ReleaseInventory:
        self.asked.append(version)
        if self.inventory is None:
            raise UpdateFetchError("404")
        return self.inventory


def test_the_image_file_is_used_until_an_inventory_is_stored(tmp_path: Path) -> None:
    staging = tmp_path / "updates"
    inv = sbom_local.load_running_inventory(_image_file(tmp_path), staging, RUNNING)
    assert [c.name for c in inv.components] == ["from-image"]


def test_runtime_inventory_excludes_unshipped_build_tools_but_retains_image_dependencies(
    tmp_path,
):
    inv = sbom_local.load_inventory(_image_file(tmp_path))
    from dataclasses import replace

    build = SbomComponent(
        purl="pkg:npm/build-tool@1.0", name="build-tool", version="1.0", surface="pwa"
    )
    image_dependency = build.model_copy(update={"surface": "alpine"})
    mixed = replace(inv, components=(*inv.components, build, image_dependency))
    runtime = sbom_local.runtime_inventory(mixed)
    assert runtime.total == 2
    assert runtime.excluded_build_components == 1
    assert image_dependency in runtime.components
    assert build not in runtime.components
    assert mixed.total == 3


def test_an_ota_does_not_replace_the_system_surfaces(tmp_path: Path) -> None:
    staging = tmp_path / "updates"
    sbom_local.store_installed_inventory(staging, _inventory(RUNNING, "from-release"))
    inv = sbom_local.load_running_inventory(_image_file(tmp_path), staging, RUNNING)
    assert [c.name for c in inv.components] == ["from-image"]
    assert inv.version == RUNNING
    assert inv.scanned_purls == frozenset({"pkg:apk/alpine/from-release@1.0-r0"})


def test_ota_delivered_surfaces_come_from_the_release(tmp_path: Path) -> None:
    staging = tmp_path / "updates"
    release = _inventory(RUNNING, "from-release")
    release.components.append(
        SbomComponent(
            purl="pkg:generic/gadnet@0.1.1",
            name="gadnet",
            version="0.1.1",
            surface=sbom_local.APP_SURFACE,
        )
    )
    sbom_local.store_installed_inventory(staging, release)
    inv = sbom_local.load_running_inventory(_image_file(tmp_path), staging, RUNNING)
    assert sorted((c.name, c.surface) for c in inv.components) == [
        ("from-image", "alpine"),
        ("gadnet", sbom_local.APP_SURFACE),
    ]


def test_an_image_of_the_running_release_is_used_as_is(tmp_path: Path) -> None:
    staging = tmp_path / "updates"
    image = tmp_path / "components.json"
    image.write_text(
        json.dumps(_inventory(RUNNING, "from-image").model_dump(mode="json")),
        encoding="utf-8",
    )
    sbom_local.store_installed_inventory(staging, _inventory(RUNNING, "from-release"))
    inv = sbom_local.load_running_inventory(image, staging, RUNNING)
    assert [c.name for c in inv.components] == ["from-image"]
    assert inv.scanned_purls is None


def test_an_unscanned_image_package_is_unknown_not_clean(tmp_path: Path) -> None:
    from datetime import UTC, datetime

    from api.updates.cve_correlator import correlate
    from api.updates.models import CveReport

    staging = tmp_path / "updates"
    sbom_local.store_installed_inventory(staging, _inventory(RUNNING, "from-release"))
    inv = sbom_local.load_running_inventory(_image_file(tmp_path), staging, RUNNING)
    report = CveReport.model_validate(
        {
            "schema": 1,
            "generated": datetime(2026, 9, 22, tzinfo=UTC).isoformat(),
            "version": RUNNING,
            "vulnerabilities": {},
        }
    )
    result = correlate(inv, report)
    assert result.matched_purls == 0
    assert [c.name for c in result.unknown] == ["from-image"]


def test_an_inventory_for_another_version_is_ignored(tmp_path: Path) -> None:
    staging = tmp_path / "updates"
    sbom_local.store_installed_inventory(staging, _inventory("0.1.2", "from-newer"))
    inv = sbom_local.load_running_inventory(_image_file(tmp_path), staging, RUNNING)
    assert [c.name for c in inv.components] == ["from-image"]


@pytest.mark.asyncio
async def test_the_check_fetches_the_running_release_once(tmp_path: Path) -> None:
    staging = str(tmp_path / "updates")
    client = _Client(_inventory(RUNNING, "from-release"))

    await checker._refresh_installed_inventory(client, RUNNING, staging)
    await checker._refresh_installed_inventory(client, RUNNING, staging)

    assert client.asked == [RUNNING], "a stored inventory must not be re-fetched"
    assert sbom_local.installed_inventory_version(staging) == RUNNING


@pytest.mark.asyncio
async def test_an_unavailable_inventory_keeps_the_fallback(tmp_path: Path) -> None:
    staging = tmp_path / "updates"
    await checker._refresh_installed_inventory(_Client(None), RUNNING, str(staging))

    assert sbom_local.installed_inventory_version(staging) is None
    inv = sbom_local.load_running_inventory(_image_file(tmp_path), staging, RUNNING)
    assert [c.name for c in inv.components] == ["from-image"]
