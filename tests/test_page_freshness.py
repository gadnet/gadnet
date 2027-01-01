#!/usr/bin/env python3

import gettext
import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
JS = REPO / "router/api" / "static" / "js"
CSS = REPO / "router/api" / "static" / "css"
TPL = REPO / "router/api" / "templates"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


class TestSharedFreshnessInfrastructure:
    def test_driver_exposes_mark_and_bind(self):
        src = _read(JS / "core" / "page-freshness.js")
        assert "global.PageFreshness = {" in src
        for member in ("mark: mark", "bind: bind", "markStale: markStale"):
            assert member in src, f"PageFreshness must export {member}"
        assert "_('common.lastUpdated', 'Last updated:')" in src
        assert "GadnetFormat" in src

    def test_partial_renders_slot_and_skeleton(self):
        src = _read(TPL / "partials" / "page_freshness.html")
        assert "data-page-freshness" in src
        assert "page-freshness" in src
        assert "skeleton skeleton-text" in src

    def test_base_html_loads_format_then_freshness_globally(self):
        src = _read(TPL / "base.html")
        fmt = src.index("core/format.js")
        fresh = src.index("core/page-freshness.js")
        assert fmt != -1 and fresh != -1
        assert fmt < fresh


class TestSkeletonKeyframeConsolidation:

    def test_canonical_keyframe_present(self):
        assert "@keyframes skeleton-loading" in _read(CSS / "design-system.css")

    def test_no_global_skeleton_pulse_alias(self):
        assert "@keyframes skeleton-pulse" not in _read(CSS / "design-system.css")

    def test_admin_pages_has_no_duplicate_shimmer_keyframe(self):
        assert "@keyframes skeleton-shimmer" not in _read(CSS / "admin-pages.css")

    def test_network_map_repointed_to_canonical(self):
        src = _read(CSS / "network-map.css")
        assert "@keyframes shimmer" not in src
        assert "animation: skeleton-loading" in src

    def test_dns_filter_pulse_uniquely_renamed(self):
        src = _read(CSS / "dns-filter.css")
        assert "@keyframes skeleton-pulse" not in src
        assert "@keyframes dns-skeleton-fade" in src

    def test_single_shimmer_keyframe_across_css(self):
        names = []
        for css in CSS.glob("*.css"):
            names += re.findall(
                r"@keyframes\s+(skeleton-loading|skeleton-shimmer|shimmer)\b",
                _read(css),
            )
        assert set(names) == {"skeleton-loading"}, names


class TestFreshnessLabelI18n:
    def test_key_in_pot(self):
        assert 'msgid "common.lastUpdated"' in _read(
            REPO / "router/locale" / "messages.pot"
        )

    def test_polish_translation_active_in_compiled_mo(self):
        tr = gettext.translation(
            "messages", str(REPO / "router/locale"), languages=["pl"]
        )
        assert tr.gettext("common.lastUpdated") == "Ostatnia aktualizacja:"

    def test_failed_label_is_translated_in_compiled_mo(self):
        tr = gettext.translation(
            "messages", str(REPO / "router/locale"), languages=["pl"]
        )
        assert tr.gettext("common.updateFailed") == "Nie udało się zaktualizować"


def _pages_with_slot():
    return sorted(
        p.name for p in TPL.glob("*.html") if "partials/page_freshness.html" in _read(p)
    )


PAGES_WITH_SLOT = _pages_with_slot()


def _scripts_for(page: str) -> list[str]:
    html = _read(TPL / page)
    sources = []
    for name in re.findall(r"/static/js/([A-Za-z0-9_\-/]+)\.js", html):
        js = REPO / "router/api/static/js" / f"{name}.js"
        if js.exists():
            sources.append(_read(js))
        sibling_dir = REPO / "router/api/static/js" / name
        if sibling_dir.is_dir():
            sources.extend(_read(f) for f in sorted(sibling_dir.glob("*.js")))
    return sources


class TestPagesUseSharedSlot:
    @pytest.mark.parametrize("page", PAGES_WITH_SLOT)
    def test_template_includes_partial(self, page):
        assert "partials/page_freshness.html" in _read(TPL / page)

    @pytest.mark.parametrize("page", PAGES_WITH_SLOT)
    def test_slot_is_paired_with_a_page_freshness_call(self, page):
        sources = _scripts_for(page)
        assert sources, f"{page} includes the freshness slot but loads no JS"
        assert any("PageFreshness" in src for src in sources), (
            f"{page} renders the freshness skeleton but none of its scripts "
            "call PageFreshness - the bar will shimmer forever"
        )


class TestNoHandRolledTimestamps:

    SHARED_DRIVER_CALLS = (
        "window.PageFreshness.mark()",
        "window.PageFreshness.markFrom(",
    )

    def _uses_shared_driver(self, src: str) -> bool:
        return any(call in src for call in self.SHARED_DRIVER_CALLS)

    def test_active_sessions_uses_shared_driver(self):
        src = _read(JS / "active-sessions.js")
        assert self._uses_shared_driver(src)
        assert "getElementById('last-refresh-time')" not in src

    def test_smart_home_no_hardcoded_updated_label(self):
        src = _read(JS / "smart-home.js")
        assert self._uses_shared_driver(src)
        assert "`Updated ${" not in src
