#!/usr/bin/env python3

from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
JS = REPO / "router/api" / "static" / "js"
MANIFEST = JS / "core" / "data-prefetch-manifest.js"

AUDIT_ROUTE = "/admin/audit-logs"
AUDIT_PATH = "/admin/api/audit/logs?limit=50&offset=0"
AUDIT_KEY = "audit:recent"


def _read(rel: Path) -> str:
    if not rel.exists():
        pytest.skip(f"{rel} missing")
    return rel.read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def manifest_src() -> str:
    return _read(MANIFEST)


@pytest.fixture(scope="module")
def page_sources() -> dict[str, str]:
    return {
        path.relative_to(REPO).as_posix(): path.read_text(encoding="utf-8")
        for path in JS.rglob("*.js")
        if path != MANIFEST
    }


def _swr_keys(src: str) -> list[str]:
    return re.findall(r"swrKey:\s*'([^']+)'", src)


def _has_reader(key: str, sources: dict[str, str]) -> bool:
    candidates = {key}
    if key.endswith(":resp"):
        candidates.add(key[: -len(":resp")])
    return any(
        f"'{candidate}'" in src or f'"{candidate}"' in src
        for src in sources.values()
        for candidate in candidates
    )


class TestManifestKeysAreRead:
    def test_every_swr_key_has_a_reader(self, manifest_src, page_sources):
        keys = _swr_keys(manifest_src)
        assert keys, "manifest parsed to zero entries - the regex has drifted"
        orphans = [key for key in keys if not _has_reader(key, page_sources)]
        assert not orphans, f"swrKey with no reader in api/static/js: {orphans}"


class TestAuditRouteIsWarmed:
    def test_route_present(self, manifest_src):
        assert f"'{AUDIT_ROUTE}'" in manifest_src

    def test_path_matches_the_page_literal_byte_for_byte(self, manifest_src):
        page = _read(JS / "audit-logs.js")
        assert AUDIT_PATH in manifest_src
        assert f"DEFAULT_VIEW_PATH = '{AUDIT_PATH}'" in page

    def test_cache_key_and_storage_agree(self, manifest_src):
        page = _read(JS / "audit-logs.js")
        row = manifest_src[manifest_src.index(f"'{AUDIT_ROUTE}'") :][:400]
        assert f"swrKey: '{AUDIT_KEY}'" in row
        assert "storage: 'session'" in row
        assert "absolute: true" in row
        assert f"CACHE_KEY = '{AUDIT_KEY}'" in page
        assert "CACHE_OPTS = { storage: 'session' }" in page

    def test_page_uses_apiclient_with_the_shared_key(self):
        page = _read(JS / "audit-logs.js")
        assert "window.APIClient.get(url, opts)" in page
        assert "opts.swrKey = CACHE_KEY;" in page

    def test_page_does_not_await_a_csrf_token_on_get(self):
        page = _read(JS / "audit-logs.js")
        assert "getCSRFToken" not in page
