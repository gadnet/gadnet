#!/usr/bin/env python3

from __future__ import annotations

import gettext
import json
import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
JS = REPO / "router/api" / "static" / "js"
CSS = REPO / "router/api" / "static" / "css"


def _read(rel: Path) -> str:
    if not rel.exists():
        pytest.skip(f"{rel} missing")
    return rel.read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def driver_src() -> str:
    return _read(JS / "core" / "page-freshness.js")


class TestDriverApi:
    def test_exports_stale_helpers(self, driver_src):
        for member in ("mark: mark", "markStale: markStale", "markFrom: markFrom"):
            assert member in driver_src, f"PageFreshness must export {member}"

    def test_mark_from_branches_on_stale(self, driver_src):
        assert re.search(
            r"markFrom\s*\(meta[^)]*\)\s*\{[^}]*meta\.stale", driver_src, re.DOTALL
        ), "markFrom must branch on meta.stale"

    def test_mark_stale_uses_the_payload_timestamp(self, driver_src):
        assert re.search(r"function markStale\(slotId, when\)", driver_src)
        assert "markStale(slotId, meta.ts)" in driver_src

    def test_mark_clears_the_stale_flag(self, driver_src):
        assert "removeAttribute('data-stale')" in driver_src

    def test_render_switches_wording_on_stale(self, driver_src):
        assert "data-stale" in driver_src
        assert "common.staleData" in driver_src


class TestNoCrossPageBleed:

    def test_reset_is_exported(self, driver_src):
        assert "reset: reset" in driver_src

    def test_reset_runs_on_spa_navigation(self, driver_src):
        assert "'admin:page-ready'" in driver_src, (
            "PageFreshness must clear its stamps on admin:page-ready, or the "
            "previous page's timestamp bleeds into the next page"
        )

    def test_fresh_branch_forwards_the_payload_timestamp(self, driver_src):
        assert "mark(slotId, meta && meta.ts ? meta.ts : undefined)" in driver_src


class TestStaleBadgeStyling:
    def test_stale_selector_styled(self):
        css = _read(CSS / "admin-pages.css")
        assert '.page-freshness[data-stale="true"]' in css

    def test_spinner_respects_reduced_motion(self):
        css = _read(CSS / "admin-pages.css")
        idx = css.find('.page-freshness[data-stale="true"]')
        assert idx != -1
        tail = css[idx : idx + 1400]
        assert "prefers-reduced-motion" in tail
        assert "animation: none" in tail


class TestStaleLabelI18n:
    KEY = "common.staleData"

    def test_key_in_pot(self):
        assert f'msgid "{self.KEY}"' in _read(REPO / "router/locale" / "messages.pot")

    def test_polish_translation_active_in_compiled_mo(self):
        tr = gettext.translation(
            "messages", str(REPO / "router/locale"), languages=["pl"]
        )
        translated = tr.gettext(self.KEY)
        assert translated != self.KEY, f"{self.KEY} untranslated in the compiled .mo"
        assert "%s" in translated, "the age placeholder must survive translation"

    def test_key_present_in_the_js_catalogue(self):
        catalogue = json.loads(
            _read(JS.parent / "data" / "i18n" / "pl" / "messages.json")
        )
        for key in (self.KEY, "common.lastUpdated"):
            assert key in catalogue, f"{key} missing from the pl JS catalogue"
        assert "%s" in catalogue[self.KEY]


class TestPagesForwardFreshnessMeta:

    def test_no_hydrate_callback_calls_bare_mark(self):
        offenders = []
        pattern = re.compile(r"InstantCache\.hydrate\(", re.DOTALL)
        for path in sorted(JS.rglob("*.js")):
            src = path.read_text(encoding="utf-8")
            for match in pattern.finditer(src):
                window = src[match.start() : match.start() + 700]
                if (
                    "=>" not in window[: window.find("\n)")]
                    and "function" not in window
                ):
                    continue
                if "PageFreshness.mark()" in window and "markFrom" not in window:
                    line = src[: match.start()].count("\n") + 1
                    offenders.append(f"{path.relative_to(REPO)}:{line}")
        assert (
            not offenders
        ), "hydrate callback stamps a fresh timestamp over cached data:\n" + "\n".join(
            offenders
        )

    def test_markfrom_is_actually_adopted(self):
        users = {
            path.relative_to(REPO).as_posix()
            for path in JS.rglob("*.js")
            if "PageFreshness.markFrom(" in path.read_text(encoding="utf-8")
        }
        assert (
            len(users) >= 18
        ), f"only {len(users)} files forward freshness meta: {sorted(users)}"
