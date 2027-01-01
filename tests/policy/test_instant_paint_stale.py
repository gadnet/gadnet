#!/usr/bin/env python3

from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
JS = REPO / "router/api" / "static" / "js"
CONF = REPO / "config" / "system.conf"
PWA = REPO / "router/api" / "admin" / "pwa.py"


def _read(rel: Path) -> str:
    if not rel.exists():
        pytest.skip(f"{rel} missing")
    return rel.read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def cache_src() -> str:
    return _read(JS / "core" / "instant-cache.js")


class TestReadStaysFreshOnly:

    def test_read_delegates_to_readentry_and_rejects_stale(self, cache_src):
        body = _function_body(cache_src, "read")
        assert "readEntry" in body, "read() should reuse readEntry's parsing"
        assert (
            "!entry.stale" in body or "entry.stale ===" in body
        ), "read() must reject an entry flagged stale"

    def test_read_does_not_consult_the_stale_ceiling(self, cache_src):
        body = _function_body(cache_src, "read")
        assert "staleMaxAge" not in body, (
            "read() must not consult the stale ceiling - doing so would let a "
            "cached entry suppress APIClient's revalidating fetch for the whole "
            "stale window"
        )

    def test_api_client_floor_uses_read_not_readentry(self):
        src = _read(JS / "core" / "api-client.js")
        assert "InstantCache.read(" in src
        assert "InstantCache.readEntry(" not in src, (
            "the swrKey network-suppression floor must stay on the fresh-only "
            "read(); readEntry() is age-tolerant and belongs to the paint path"
        )


def _function_body(src: str, name: str) -> str:
    match = re.search(r"\n    function " + re.escape(name) + r"\s*\(", src)
    assert match, f"function {name} not found"
    start = match.start()
    depth = 0
    seen = False
    for idx in range(start, len(src)):
        if src[idx] == "{":
            depth += 1
            seen = True
        elif src[idx] == "}":
            depth -= 1
            if seen and depth == 0:
                return src[start : idx + 1]
    raise AssertionError(f"unterminated function {name}")


class TestStalePaintPath:
    def test_readentry_is_exported(self, cache_src):
        assert "readEntry: readEntry" in cache_src

    def test_readentry_returns_age_and_stale_flag(self, cache_src):
        body = _function_body(cache_src, "readEntry")
        for field in ("payload:", "ts:", "ageSeconds:", "stale:"):
            assert field in body, f"readEntry must expose {field}"

    def test_readentry_bounded_by_stale_ceiling(self, cache_src):
        body = _function_body(cache_src, "readEntry")
        assert "staleMaxAge(opts)" in body, (
            "readEntry must stop painting past the stale ceiling - an unbounded "
            "horizon would show arbitrarily old data as if it were current"
        )

    def test_hydrate_forwards_freshness_meta_to_render(self, cache_src):
        body = _function_body(cache_src, "hydrate")
        assert "readEntry" in body
        for field in ("stale:", "ageSeconds:", "ts:"):
            assert field in body, f"hydrate must forward {field} to the renderer"

    def test_sensitive_ceiling_selected_by_session_storage(self, cache_src):
        body = _function_body(cache_src, "staleMaxAge")
        assert "instantStaleTtlSensitiveSec" in body
        assert "'session'" in body, (
            "PII pages are identified by their sessionStorage backend so there "
            "is no second per-page list to keep in sync"
        )

    def test_stale_ceiling_never_below_fresh_horizon(self, cache_src):
        body = _function_body(cache_src, "staleMaxAge")
        assert "Math.max" in body, (
            "a ceiling below the fresh horizon would make readEntry drop "
            "entries that read() still considers fresh"
        )


class TestHorizonsAreOperatorTunable:
    @pytest.mark.parametrize(
        "knob",
        [
            "UI_INSTANT_MAX_AGE_SEC",
            "UI_INSTANT_STALE_TTL_SEC",
            "UI_INSTANT_STALE_TTL_SENSITIVE_SEC",
        ],
    )
    def test_knob_declared_in_system_conf(self, knob):
        assert f"export {knob}=" in _read(CONF)

    @pytest.mark.parametrize(
        "field,knob",
        [
            ("instantMaxAgeSec", "UI_INSTANT_MAX_AGE_SEC"),
            ("instantStaleTtlSec", "UI_INSTANT_STALE_TTL_SEC"),
            ("instantStaleTtlSensitiveSec", "UI_INSTANT_STALE_TTL_SENSITIVE_SEC"),
        ],
    )
    def test_knob_published_to_window_ui_perf(self, field, knob):
        src = _read(PWA)
        assert f'"{field}"' in src, f"{field} missing from _ui_perf_config()"
        assert knob in src, f"{field} must read {knob} via _get_system_value"

    def test_no_page_hardcodes_a_paint_horizon(self):
        offenders = []
        for path in sorted(JS.rglob("*.js")):
            if path.name in ("instant-cache.js", "mock-data-service.js"):
                continue
            for lineno, line in enumerate(
                path.read_text(encoding="utf-8").splitlines(), 1
            ):
                if re.search(r"maxAgeSeconds:\s*\d+", line):
                    offenders.append(
                        f"{path.relative_to(REPO)}:{lineno}: {line.strip()}"
                    )
        assert not offenders, "hardcoded paint horizon(s):\n" + "\n".join(offenders)
