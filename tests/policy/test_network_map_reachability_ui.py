from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]
_HARNESS = _ROOT / "tests" / "js" / "network_map_reachability_harness.js"

pytestmark = pytest.mark.skipif(
    shutil.which("node") is None, reason="node required to execute the panel"
)


@pytest.fixture(scope="module")
def cases() -> dict:
    result = subprocess.run(
        ["node", str(_HARNESS), str(_ROOT)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert result.returncode == 0, f"harness failed: {result.stderr[:500]}"
    payload = json.loads(result.stdout.strip().splitlines()[-1])
    assert "loadError" not in payload, payload.get("loadError")
    return payload["cases"]


def test_selection_queries_the_reachability_route(cases: dict) -> None:
    show = cases["show"]
    assert show["endpoint"].startswith("/network-map/reachability/")
    assert show["hidden"] is False


def test_overlay_uses_the_maps_own_mac_spelling(cases: dict) -> None:
    show = cases["show"]
    assert show["subject"] == "aa:00:00:00:00:01"
    assert show["peers"] == ["aa:00:00:00:00:03", "aa:00:00:00:00:09"]
    assert show["peerAccess"] == ["full", "limited"]


def test_list_is_rendered_with_translated_access(cases: dict) -> None:
    items = cases["show"]["items"]
    assert items[0].startswith("Bulb")
    assert "networkMap.reach.access.onlyPorts" in items[1]
    assert "tcp/631" in items[1]
    assert cases["show"]["notes"] == 2


def test_expanding_an_item_focuses_its_path_and_shows_reasons(cases: dict) -> None:
    expand = cases["expand"]
    assert expand["focus"] == "aa:00:00:00:00:09"
    assert expand["expanded"] == "true"
    assert expand["reasonsHidden"] is False
    assert "networkMap.reach.reason.printerPinhole" in expand["reasonText"]


def test_arrow_key_switches_direction(cases: dict) -> None:
    inbound = cases["inbound"]
    assert inbound["direction"] == "inbound"
    assert inbound["peers"] == ["aa:00:00:00:00:02"]
    assert inbound["focusReset"] is None
    assert inbound["selectedTab"] == ["false", "true"]


def test_background_refresh_is_silent(cases: dict) -> None:
    assert cases["refresh"] == {"calls": 2, "announced": 1}


def test_close_clears_overlay_and_selection(cases: dict) -> None:
    close = cases["close"]
    assert close["hidden"] is True
    assert close["overlay"] is None
    assert close["selectionCleared"] == 1


def test_renderer_fades_non_peers_and_points_inbound_arrows_at_subject(
    cases: dict,
) -> None:
    renderer = cases["renderer"]
    assert renderer["alphaByDevice"] == [["s", 1], ["p", 1], ["x", 0.28]]
    assert renderer["lines"] == [{"from": [100, 0], "to": [0, 0]}]
