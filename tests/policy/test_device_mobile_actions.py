from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]
_HARNESS = _ROOT / "tests" / "js" / "device_action_menu_harness.js"
_CSS = _ROOT / "router/api" / "static" / "css"
_JS = _ROOT / "router/api" / "static" / "js"

pytestmark = pytest.mark.skipif(
    shutil.which("node") is None, reason="node required to execute the renderers"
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


def test_card_offers_every_action_the_row_does(cases: dict) -> None:
    case = cases["card_offers_every_row_action"]
    assert case["missingFromCard"] == [], (
        "actions reachable on desktop but not on a phone: " f"{case['missingFromCard']}"
    )
    assert case["parity"], f"card={case['cardActions']} row={case['rowActions']}"


def test_registered_card_carries_block_and_isolate(cases: dict) -> None:
    case = cases["registered_card_has_all_actions"]
    assert case["missing"] == [], f"missing from the mobile card: {case['missing']}"
    assert "block" in case["found"]
    assert "isolate" in case["found"]


def test_block_and_isolate_are_one_tap(cases: dict) -> None:
    case = cases["block_and_isolate_are_one_tap_on_card"]
    assert case["hasActionsRow"]
    assert case["blockButton"], "Block must be a card button, not kebab-only"
    assert case["isolateButton"], "Isolate must be a card button, not kebab-only"


def test_unregistered_card_gates_actions(cases: dict) -> None:
    case = cases["unregistered_card_gates_correctly"]
    assert case["hasRegister"]
    assert case["hasBlock"], "Block applies to discovered devices too"
    assert not case["hasRevoke"], "nothing to revoke before registration"
    assert not case["hasIsolate"], "already isolated; offering Isolate is a no-op"


def test_isolated_device_does_not_offer_isolate(cases: dict) -> None:
    assert not cases["isolated_device_hides_isolate"]["hasIsolate"]


def test_admin_zone_device_does_not_offer_move_to_admin(cases: dict) -> None:
    assert not cases["admin_zone_hides_assign_admin"]["hasAssignAdmin"]


def test_menu_is_the_kebab_immediate_next_sibling(cases: dict) -> None:
    assert cases["menu_is_the_kebab_next_sibling"]["adjacent"]


def test_card_path_escapes_the_device_name(cases: dict) -> None:
    case = cases["device_name_is_escaped_on_the_card_path"]
    assert case["noRawQuoteBreakout"]
    assert case["carriesEscaped"]


def test_aria_label_interpolates_even_without_i18n(cases: dict) -> None:
    case = cases["aria_label_interpolates_without_i18n"]
    assert case["namesTheDevice"], case["label"]
    assert case["noRawPlaceholder"], case["label"]


def test_sidebar_height_falls_back_from_dvh_to_vh() -> None:
    css = (_CSS / "admin-header.css").read_text(encoding="utf-8")
    block = css[css.index(".admin-sidebar {") :]
    block = block[: block.index("}")]
    assert "height: 100vh;" in block, "Blink-96 fallback missing"
    assert "height: 100dvh;" in block, "dvh declaration missing"
    assert block.index("height: 100vh;") < block.index(
        "height: 100dvh;"
    ), "the vh fallback must precede dvh or it overrides it"


def test_card_action_row_wraps_on_phones() -> None:
    css = (_CSS / "admin-pages.css").read_text(encoding="utf-8")
    blocks = re.findall(r"@media \(max-width: 768px\) \{(.+?)\n\}", css, re.DOTALL)
    assert blocks, "the 768px blocks moved; update this test"
    wrapping = [
        b for b in blocks if ".session-card-actions" in b and "flex-wrap: wrap" in b
    ]
    assert wrapping, (
        "no max-width:768px block makes .session-card-actions wrap; four "
        "buttons would be squeezed onto one row"
    )


def test_card_actions_go_through_the_shared_dispatcher() -> None:
    src = (_JS / "devices.js").read_text(encoding="utf-8")
    start = src.index("function attachCardEventListeners(")
    body = src[start : src.index("\n    }", start)]
    assert "querySelectorAll('[data-action]')" not in body, (
        "direct [data-action] binding is back; it double-fires against the "
        "delegated handler"
    )
    assert "setupEventDelegation()" in body


def test_delegation_covers_the_cards_container() -> None:
    src = (_JS / "devices.js").read_text(encoding="utf-8")
    start = src.index("function setupEventDelegation()")
    body = src[start : start + 4000]
    assert "getElementById('devices-cards')" in body
    assert "containers" in body


def test_load_more_appends_cards_too() -> None:
    src = (_JS / "devices.js").read_text(encoding="utf-8")
    start = src.index("function loadMoreDevices()")
    body = src[start : src.index("\n    }", start)]
    assert "devices-cards" in body, "loadMoreDevices still only feeds the table"
    assert "_deviceCardHTML" in body
