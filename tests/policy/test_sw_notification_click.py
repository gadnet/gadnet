from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]
_SW = _ROOT / "router/api" / "static" / "sw.js"
_HARNESS = Path(__file__).resolve().parent / "sw_push_harness.js"

_WEBPUSH_PATH = "/onboarding"

pytestmark = pytest.mark.skipif(
    shutil.which("node") is None, reason="node required to execute the service worker"
)


def _run(case: str) -> dict:
    if not _SW.exists():
        pytest.skip("api/static/sw.js missing")

    source = _SW.read_text(encoding="utf-8")
    assert "{{ WEBPUSH_PAGE_PATH }}" in source, (
        "sw.js no longer carries the WEBPUSH_PAGE_PATH placeholder that "
        "app_factory._add_sw_route substitutes - the opt-in fallback link is dead"
    )
    served = source.replace("{{ WEBPUSH_PAGE_PATH }}", _WEBPUSH_PATH)

    with tempfile.TemporaryDirectory() as tmp:
        served_path = Path(tmp) / "sw.js"
        served_path.write_text(served, encoding="utf-8")
        result = subprocess.run(
            ["node", str(_HARNESS), str(served_path), case],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
    assert result.returncode == 0, f"harness failed: {result.stderr[:500]}"
    payload = json.loads(result.stdout.strip().splitlines()[-1])
    assert "loadError" not in payload, f"sw.js failed to load: {payload['loadError']}"
    assert "error" not in payload, payload.get("error")
    return payload


def test_click_opens_the_link_from_the_payload():
    payload = _run("click-deeplink")
    assert payload["openWindow"] == ["/faq/fraud-alert?rule=abc"]


@pytest.mark.parametrize(
    "case",
    [
        "click-absolute-url",
        "click-protocol-relative-url",
        "click-backslash-url",
    ],
)
def test_off_origin_targets_fall_back_instead_of_navigating_away(case):
    payload = _run(case)
    assert payload["openWindow"] == ["/"], (
        "a notification must never navigate to an origin it does not control - "
        f"case {case} opened {payload['openWindow']}"
    )


def test_payload_without_a_link_keeps_the_previous_behaviour():
    assert _run("click-no-url")["openWindow"] == ["/"]


def test_view_action_without_a_link_falls_back_to_the_opt_in_page():
    assert _run("click-view-action-no-url")["openWindow"] == [_WEBPUSH_PATH]


def test_dismiss_opens_nothing_but_still_closes_the_notification():
    payload = _run("click-dismiss")
    assert payload["openWindow"] == []
    assert payload["notificationClosed"] is True


def test_an_already_open_tab_is_focused_rather_than_duplicated():
    payload = _run("click-existing-tab")
    assert payload["openWindow"] == []
    assert payload["focused"] == ["https://admin.gadnet.local/faq/fraud-alert"]
