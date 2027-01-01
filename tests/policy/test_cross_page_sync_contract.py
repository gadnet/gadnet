from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]
_HARNESS = _ROOT / "tests" / "js" / "cross_page_sync_harness.js"

pytestmark = pytest.mark.skipif(
    shutil.which("node") is None, reason="node required to execute the sync bus"
)

_CACHE: dict = {}

_MOCK_ONLY = {"mock-data-service.js"}


def _harness() -> dict:
    if not _CACHE:
        proc = subprocess.run(
            ["node", str(_HARNESS), str(_ROOT)],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        assert proc.returncode == 0, f"harness failed: {proc.stderr[-2000:]}"
        _CACHE.update(json.loads(proc.stdout.strip().splitlines()[-1]))
    assert "loadError" not in _CACHE, _CACHE.get("loadError")
    return _CACHE


@pytest.fixture(scope="module")
def bus() -> dict:
    return _harness()


def test_every_subscription_is_a_namespace_the_manager_can_emit(bus) -> None:
    unreachable = {
        event: pages
        for event, pages in bus["subscriptions"].items()
        if bus["delivered"].get(event, 0) == 0
    }
    assert unreachable == {}, (
        "these pages subscribe to event names no notify* method can ever "
        f"deliver: {unreachable}. `on()` accepts any string, so the page looks "
        "wired and simply never refreshes"
    )


def test_notify_methods_do_not_throw(bus) -> None:
    assert bus["notifyErrors"] == {}, (
        f"notify* raised for: {bus['notifyErrors']}; callers treat these as "
        "fire-and-forget"
    )


@pytest.mark.parametrize(
    ("namespace", "why"),
    [
        (
            "rules:",
            "a connection rule created on the Network Map has to reach the "
            "Connection Rules page, which lists, reorders and deletes it",
        ),
        (
            "devices:zone-changed",
            "a zone move has to reach every page that paints a zone - the map, "
            "the Devices list and the Zone Manager all subscribe",
        ),
    ],
)
def test_critical_namespaces_have_a_real_emitter(bus, namespace, why) -> None:
    subscribed = [e for e in bus["subscriptions"] if e.startswith(namespace)]
    assert subscribed, f"nothing subscribes to {namespace}* any more — {why}"

    word = namespace.split(":")[0].rstrip("s").capitalize()
    real_emitters = {
        module
        for name, modules in bus["emitters"].items()
        if word in name or name.lower().startswith(f"notify{word.lower()}")
        for module in modules
        if module not in _MOCK_ONLY
    }
    assert real_emitters, (
        f"no shipping module calls a notify* for {namespace}* — the "
        f"subscription is dead on a real router (dev-mock does not count). {why}"
    )


def test_the_network_map_listens_on_the_channels_that_move_devices() -> None:
    src = (_ROOT / "router/api" / "static" / "js" / "network-map-app.js").read_text(
        encoding="utf-8"
    )
    assert "ensureChannels" in src, (
        "the map must use ensureChannels, not connect(): connect() REPLACES the "
        "subscription and would steal the channels another page opened"
    )
    for channel in ("'connections'", "'devices'", "'zones'"):
        assert channel in src, f"network map does not subscribe to {channel}"


def test_the_rules_page_listens_for_rule_events_over_sse() -> None:
    src = (
        _ROOT / "router/api" / "static" / "js" / "connection-rules-manager.js"
    ).read_text(encoding="utf-8")
    assert "ensureChannels" in src, "the rules page never joins the SSE bus"
    for event in ("rule_added", "rule_removed", "rule_reordered"):
        assert event in src, f"the rules page ignores {event}"
