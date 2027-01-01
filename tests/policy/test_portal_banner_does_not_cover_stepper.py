from __future__ import annotations

import re
from pathlib import Path

CSS = Path("router/api/static/css/setup-portal.css")
TEMPLATE = Path("router/api/templates/setup_certificate.html")


def _rule_bodies(css: str, selector: str) -> list[str]:
    bodies = []
    for match in re.finditer(re.escape(selector) + r"\s*\{", css):
        start = match.end()
        end = css.index("}", start)
        bodies.append(css[start:end])
    return bodies


def _css() -> str:
    return CSS.read_text(encoding="utf-8")


def test_banner_is_sticky_and_never_fixed():
    positioning = [
        body
        for body in _rule_bodies(_css(), ".portal-message.portal-message--float-top")
        if "position:" in body
    ]
    assert len(positioning) == 1, "expected exactly one rule to position the banner"

    body = positioning[0]
    assert "position: sticky" in body
    assert "position: fixed" not in body, (
        "a fixed banner inside .portal-container is anchored to the CARD in dark "
        "mode (backdrop-filter creates a containing block) and lands on the step "
        "numbers"
    )


def test_no_ancestor_of_the_banner_scrolls():
    css = _css()
    for selector in (".portal-body", ".portal-container"):
        for body in _rule_bodies(css, selector):
            assert "overflow" not in body, (
                f"{selector} declares overflow; that makes it the banner's "
                "scrollport and breaks position: sticky"
            )


def test_hidden_banner_still_generates_no_box():
    bodies = _rule_bodies(_css(), ".portal-message")
    assert bodies, "base .portal-message rule not found"
    assert "display: none" in bodies[0]


def test_banner_sits_below_the_stepper_and_above_the_steps():
    src = TEMPLATE.read_text(encoding="utf-8")

    stepper = src.index("{% include 'partials/setup_stepper.html' with context %}")
    first_step = src.index('id="step-qr"')

    for banner_id in ('id="error-message"', 'id="success-message"'):
        banner = src.index(banner_id)
        assert stepper < banner, (
            f"{banner_id} must come after the stepper, or a banner pushes the "
            "step numbers off the top of the card"
        )
        assert banner < first_step, (
            f"{banner_id} must come before the first step, so it stays pinned "
            "over the content being scrolled"
        )


def test_float_top_stays_confined_to_the_wizard():
    offenders = [
        path.name
        for path in Path("router/api/templates").rglob("*.html")
        if "portal-message--float-top" in path.read_text(encoding="utf-8")
    ]
    assert offenders == [
        "setup_certificate.html"
    ], f"unexpected users of the sticky banner: {offenders}"
