from __future__ import annotations

import re
from pathlib import Path

import pytest

TEMPLATES = Path("router/api/templates")

_SCRIPT_TAG = re.compile(r'<script\b[^>]*\bsrc="/static/js/[^"]+"[^>]*>')

_NON_BLOCKING = ("defer", "async", 'type="module"')

_INLINE_ORDERED_EXCEPTIONS = {TEMPLATES / "verify_pin.html"}


def _templates() -> list[Path]:
    if not TEMPLATES.exists():
        pytest.skip("api/templates not found")
    return sorted(TEMPLATES.rglob("*.html"))


def test_every_page_script_is_deferred() -> None:
    offenders: list[str] = []
    for path in _templates():
        if path in _INLINE_ORDERED_EXCEPTIONS:
            continue
        for number, line in enumerate(
            path.read_text(encoding="utf-8").splitlines(), start=1
        ):
            for tag in _SCRIPT_TAG.findall(line):
                if not any(token in tag for token in _NON_BLOCKING):
                    offenders.append(f"{path.as_posix()}:{number}: {tag.strip()}")

    assert not offenders, (
        "Parser-blocking page script - it runs before base.html's deferred core "
        "bundle, so window.APIClient and window.registerPageBootstrap are still "
        "undefined when it evaluates. Add `defer`:\n" + "\n".join(offenders)
    )


def test_verify_pin_exception_still_has_its_inline_block() -> None:
    path = TEMPLATES / "verify_pin.html"
    if not path.exists():
        pytest.skip("verify_pin.html missing")
    assert "pickAuthMethod();" in path.read_text(encoding="utf-8"), (
        "verify_pin.html no longer calls pickAuthMethod() synchronously - the "
        "defer waiver in _INLINE_ORDERED_EXCEPTIONS is stale. Drop it and defer "
        "the external scripts."
    )
