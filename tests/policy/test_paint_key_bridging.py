from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
JS = REPO / "router/api" / "static" / "js"

BRIDGED = {
    "admin-dashboard.js": ("dashboard:aggregated", "dashboard:aggregated:resp"),
    "admin-settings-page.js": ("settings:sections", "settings:sections:resp"),
    "devices.js": ("devices:list", "devices:list:resp"),
}

UNIFIED = {"audit:recent", "users:list"}


def _read(rel: Path) -> str:
    if not rel.exists():
        pytest.skip(f"{rel} missing")
    return rel.read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def manifest() -> str:
    return _read(JS / "core" / "data-prefetch-manifest.js")


class TestInstantCacheExposesTheBridge:
    def test_hydrate_first_exists_and_is_exported(self):
        src = _read(JS / "core" / "instant-cache.js")
        assert "function hydrateFirst(" in src
        assert "hydrateFirst: hydrateFirst" in src, (
            "hydrateFirst must be on the public InstantCache API or pages "
            "cannot call it"
        )

    def test_read_stays_fresh_only(self):
        src = _read(JS / "core" / "instant-cache.js")
        body = src.split("function read(key, opts)", 1)[1].split("}", 1)[0]
        assert "!entry.stale" in body


@pytest.mark.parametrize(("module", "keys"), sorted(BRIDGED.items()))
def test_page_can_paint_from_the_prefetched_key(module: str, keys: tuple[str, str]):
    paint_key, swr_key = keys
    src = _read(JS / module)
    assert paint_key in src, f"{module} lost its paint key {paint_key}"
    assert swr_key in src, (
        f"{module} paints from {paint_key} but never reads {swr_key}, so the "
        f"route prefetch cannot feed its first paint"
    )


def test_unified_keys_are_the_page_paint_keys(manifest: str):
    for key in UNIFIED:
        assert f"swrKey: '{key}'" in manifest, (
            f"manifest no longer warms {key}; the page that paints from it "
            f"reverts to skeleton-then-network on a first visit"
        )


def test_users_list_prefetch_matches_the_page_storage_backend(manifest: str):
    row = re.search(r"\{[^}]*swrKey: 'users:list'[^}]*\}", manifest, re.DOTALL)
    assert row is not None, "users:list row missing from the manifest"
    assert "storage: 'session'" in row.group(0), (
        "users.js reads users:list with {storage:'session'}; the prefetch must "
        "write the same backend or it lands in a store the page never reads"
    )
