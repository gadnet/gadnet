from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
INITD_DIR = REPO / "router" / "system" / "init.d"

FIFO_REDIRECT = re.compile(r">>?\s*\"?[\w/.${}-]*\.fifo\b")

BOUNDED = re.compile(r"\b(timeout|_[a-z]+_bounded)\b")


def _init_scripts() -> list[Path]:
    return sorted(
        p
        for p in INITD_DIR.iterdir()
        if p.is_file() and p.suffix != ".md" and not p.name.startswith(".")
    )


@pytest.mark.parametrize("script", _init_scripts(), ids=lambda p: p.name)
def test_fifo_writes_are_bounded(script: Path) -> None:
    offenders = []
    for lineno, line in enumerate(script.read_text(encoding="utf-8").splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        if not FIFO_REDIRECT.search(stripped):
            continue
        if BOUNDED.search(stripped):
            continue
        offenders.append(f"{script.name}:{lineno}: {stripped}")
    assert not offenders, (
        "unbounded FIFO write(s) - open() blocks until a reader exists and the "
        "reader is a service that depends on this one:\n" + "\n".join(offenders)
    )


def test_bridge_interfaces_still_emits_events() -> None:
    text = (INITD_DIR / "bridge-interfaces").read_text(encoding="utf-8")
    assert "_bi_emit_event() {" in text
    for event in (
        "bridge.br-lan.created",
        "bridge.br-lan.ready",
        "bridge.br-lan.error",
    ):
        assert f'_bi_emit_event "{event}"' in text, event
    helper = text.split("_bi_emit_event() {", 1)[1].split("}", 1)[0]
    assert "_bi_bounded" in helper and "/run/gadnet/events.fifo" in helper
