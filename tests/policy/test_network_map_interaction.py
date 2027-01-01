from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]
_HARNESS = _ROOT / "tests" / "js" / "network_map_interaction_harness.js"

pytestmark = pytest.mark.skipif(
    shutil.which("node") is None, reason="node required to execute the map"
)


@pytest.fixture(scope="module")
def cases() -> dict:
    if not _HARNESS.exists():
        pytest.skip("harness missing")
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


@pytest.mark.parametrize(
    "case", ["card_edges_at_zoom_1", "card_edges_at_zoom_3", "card_edges_at_zoom_0_8"]
)
def test_the_whole_card_is_clickable_at_every_zoom(cases: dict, case: str) -> None:
    probe = cases[case]
    assert "harnessError" not in probe, probe.get("harnessError")
    assert probe["centre"] is True
    assert (
        probe["insideRight"] is True
    ), "the card's right edge is drawn but not clickable"
    assert probe["insideBottom"] is True
    assert probe["insideCorner"] is True


@pytest.mark.parametrize(
    "case", ["card_edges_at_zoom_1", "card_edges_at_zoom_3", "card_edges_at_zoom_0_8"]
)
def test_empty_space_next_to_the_card_selects_nothing(cases: dict, case: str) -> None:
    probe = cases[case]
    assert probe["outsideRight"] is False
    assert probe["outsideBelow"] is False


def test_a_device_drawn_as_a_dot_stays_clickable(cases: dict) -> None:
    probe = cases["far_lod_keeps_a_usable_target"]
    assert probe["centre"] is True
    assert probe["tenScreenPxAway"] is True
    assert probe["farAway"] is False, "the floor must not swallow the whole canvas"


def test_the_device_on_top_wins_the_click(cases: dict) -> None:
    assert cases["topmost_device_wins"]["mac"] == "aa:bb:cc:00:00:04"


def test_clicking_an_empty_canvas_selects_nothing(cases: dict) -> None:
    assert cases["empty_canvas_returns_null"]["picked"] is None


def test_refresh_does_not_move_the_device_being_dragged(cases: dict) -> None:
    assert cases["drag_pin_holds_live_position"] == {"x": 500, "y": 500}


def test_an_idle_device_still_follows_the_server(cases: dict) -> None:
    assert cases["idle_device_takes_server_position"] == {"x": 100, "y": 100}


def test_position_survives_a_refresh_in_the_debounce_window(cases: dict) -> None:
    assert cases["pin_survives_the_debounce_window"] == {"x": 500, "y": 500}


def test_a_device_with_no_pin_still_follows_the_server(cases: dict) -> None:
    assert cases["unpinned_device_follows_the_server"] == {"x": 100, "y": 100}


def test_releasing_the_pin_hands_control_back(cases: dict) -> None:
    out = cases["released_pin_stops_overriding"]
    assert out["held"] is True
    assert out["afterRelease"] is False


def test_fallback_slot_depends_only_on_the_mac(cases: dict) -> None:
    out = cases["fallback_slot_is_stable_per_mac"]
    assert out["stable"] is True
    assert out["inRange"] is True
    assert out["differsForOtherMac"] is True


def test_fallback_position_ignores_canvas_size_and_order(cases: dict) -> None:
    out = cases["fallback_position_ignores_canvas_size_and_order"]
    assert out["sameX"] is True
    assert out["sameY"] is True


def test_layer_toggles_reach_the_renderer(cases: dict) -> None:
    out = cases["display_options_reach_the_renderer"]
    assert "harnessError" not in out, out.get("harnessError")
    assert out["showConnections"] is False
    assert out["showLabels"] is False
    assert out["showIps"] is False
    assert out["showZones"] is False
    assert out["lineThickness"] == 5
    assert out["rendered"] >= 1, "a layer change must trigger a repaint"


def test_a_partial_update_leaves_other_layers_alone(cases: dict) -> None:
    out = cases["partial_update_keeps_the_other_layers"]
    assert out["showLabels"] is False
    assert out["showIps"] is True
    assert out["showConnections"] is True


def test_show_offline_drives_the_filter_not_the_renderer(cases: dict) -> None:
    out = cases["show_offline_drives_the_device_filter"]
    assert out["includeOffline"] is False
    assert out["reFiltered"] is True


def test_line_thickness_is_clamped_to_something_drawable(cases: dict) -> None:
    out = cases["line_thickness_is_clamped"]
    assert out["high"] == 8
    assert out["low"] == 1


def test_icon_size_moves_the_card_and_the_hit_area_together(cases: dict) -> None:
    out = cases["icon_size_moves_card_and_hit_area_together"]
    assert out["widthBefore"] == 80
    assert out["widthAfter"] == pytest.approx(108)
    assert out["hitAt50"] is True, (
        "a point 50 px out is outside the default card and inside the large "
        "one; if hit testing kept its own size this would be False"
    )


def test_refresh_interval_can_be_retimed_and_switched_off(cases: dict) -> None:
    out = cases["auto_refresh_can_be_retimed_and_stopped"]
    assert out["periods"] == [300000, 60000], "the chosen period must be used"
    assert out["afterSet"] is True
    assert out["afterOff"] is True, "'Off' must actually stop the timer"
    assert out["stopped"] is True
    assert out["clears"] >= 2, "re-timing must clear the previous interval"
