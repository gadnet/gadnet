from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]
_HARNESS = _ROOT / "tests" / "js" / "dns_list_assignment_harness.js"
_SRC = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

pytestmark = pytest.mark.skipif(
    shutil.which("node") is None, reason="node required to execute the renderers"
)


@pytest.fixture(scope="module")
def cases() -> dict:
    result = subprocess.run(
        ["node", str(_HARNESS), str(_ROOT)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
        check=False,
    )
    assert result.returncode == 0, f"harness failed: {result.stderr[:500]}"
    payload = json.loads(result.stdout.strip().splitlines()[-1])
    assert "loadError" not in payload, payload.get("loadError")
    for name, case in payload["cases"].items():
        assert "error" not in case, f"{name}: {case['error'][:500]}"
    return payload["cases"]


def test_source_row_names_list_target_and_reversed_action(cases: dict) -> None:
    cells = cases["source_row_for_a_user"]["cells"]
    assert cells[0].startswith("StevenBlack")
    assert "Podpisana przez GADNET" in cells[0]
    assert "Lista blokowanych" in cells[0]
    assert cells[1] == "Użytkownik"
    assert cells[2] == "Anna"
    assert cells[3].startswith("Zezwalaj") and "odwrotnie" in cells[3]
    assert cells[4] == "-"
    assert cells[5] == "Włączone"


def test_device_row_shows_the_device_name_not_its_uuid(cases: dict) -> None:
    cells = cases["named_list_row_for_a_device"]["cells"]
    assert cells[1] == "Urządzenie"
    assert cells[2] == "Tablet Zosi"
    assert "22222222" not in "".join(cells)
    assert cells[5] == "Wyłączone"


def test_picker_offers_subscribed_lists_and_defaults_the_action(cases: dict) -> None:
    picker = cases["picker_offers_subscribed_and_named_lists"]
    assert picker["groups"] == ["Listy podpisane przez GADNET", "Nazwane listy"]
    values = [o["value"] for o in picker["options"]]
    assert values == [f"source:{_SRC}", "list:L1"]
    assert picker["selectedBefore"] == f"source:{_SRC}"
    assert picker["actionBefore"] == "block"
    assert "dozwolona" in picker["reversedHint"]


def test_target_label_follows_the_visible_select(cases: dict) -> None:
    scope = cases["scope_switch_points_label_at_visible_select"]
    assert scope["htmlFor"] == "assignment-username"
    assert scope["label"].strip() == "Użytkownik"
    assert scope["userHidden"] is False and scope["zoneHidden"] is True


def test_submit_sends_a_source_reference(cases: dict) -> None:
    posted = cases["submit_sends_source_id"]["posted"]
    assert posted["source_id"] == _SRC
    assert "list_id" not in posted
    assert posted["scope"] == "user" and posted["username"] == "anna"
