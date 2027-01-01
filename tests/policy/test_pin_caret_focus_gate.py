from __future__ import annotations

import re
from pathlib import Path

import pytest

CSS = Path("router/api/static/css/setup-portal.css")

PIN_WIDGETS = [
    "router/api/static/js/http-captive-portal.js",
    "router/api/static/js/mobile-certificate.js",
    "router/api/static/js/setup-certificate.js",
    "router/api/templates/verify_pin.html",
]

NOT_GATED = {
    "router/api/static/js/lock-screen.js": (
        "styled by lock-screen.css, whose caret rule "
        "(.pin-box.active:not(.filled)::after) carries no .focused gate"
    ),
}


def test_the_css_gate_still_exists():
    css = CSS.read_text(encoding="utf-8")
    assert ".pin-boxes.focused .pin-box.active::after" in css, (
        "the caret is no longer gated on .focused - revisit this test and the "
        "listeners it guards"
    )


def test_the_pin_focus_state_is_a_caret_not_a_box():
    css = CSS.read_text(encoding="utf-8")
    start = css.index("CPS-M-11 - PIN focus-visible")
    block = css[start : css.index("============", css.index("*/", start))]

    drawn_boxes = [
        line.strip()
        for line in block.splitlines()
        if re.match(r"\s*(outline|box-shadow)\s*:", line)
    ]
    assert (
        not drawn_boxes
    ), f"the PIN focus state draws a box again, not just a caret: {drawn_boxes}"

    assert ".pin-boxes.focused .pin-box.filled:last-of-type::after" in css, (
        "the full-PIN caret is gone. No box carries .active once every digit "
        "has been typed, so without it that state shows no focus indicator at "
        "all - which is exactly what the deleted whole-row outline covered"
    )


@pytest.mark.parametrize("path", PIN_WIDGETS)
def test_widget_opens_and_closes_the_focus_gate(path: str):
    src = Path(path).read_text(encoding="utf-8")

    assert "classList.add('focused')" in src, (
        f"{path} styles .pin-box but never adds .focused to the container, so "
        "the caret marking the active digit can never become visible"
    )
    assert "classList.remove('focused')" in src, (
        f"{path} adds .focused but never removes it; the boxes would keep "
        "showing focus after the input loses it"
    )


@pytest.mark.parametrize("path", sorted(NOT_GATED))
def test_excluded_widgets_are_still_excluded_for_the_stated_reason(path: str):
    src = Path(path).read_text(encoding="utf-8")
    assert "pin-box" in src, f"{path} no longer implements a PIN widget"

    if path.endswith("lock-screen.js"):
        lock_css = Path("router/api/static/css/lock-screen.css").read_text(
            encoding="utf-8"
        )
        assert ".pin-box.active:not(.filled)::after" in lock_css, (
            "lock-screen.css no longer carries its own ungated caret; it now "
            "depends on the shared gate and belongs in PIN_WIDGETS"
        )
