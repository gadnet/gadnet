from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
SCRIPTS = REPO_ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from cve_autoheal import (  # noqa: E402
    OPT_OUT_TOKEN,
    bump_requirement_pin,
    normalize_dist_name,
    pip_resolves,
    requirements_invariant_holds,
    resolve_check_is_meaningful,
    version_at_least,
)

REQUIREMENTS = REPO_ROOT / "requirements.txt"
_PIN_LINE = re.compile(
    r"^(?P<name>[A-Za-z0-9._-]+)(?P<extras>\[[^\]]*\])?==(?P<ver>\S+)"
)


def _text() -> str:
    return REQUIREMENTS.read_text(encoding="utf-8")


def _pinned_names() -> list[str]:
    names = []
    for line in _text().splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = _PIN_LINE.match(stripped)
        if match:
            names.append(match.group("name") + (match.group("extras") or ""))
    return names


def test_the_file_under_test_is_the_real_one() -> None:
    names = _pinned_names()
    assert len(names) > 20, f"expected the production pin set, found {len(names)}"


@pytest.mark.parametrize("pin", _pinned_names())
def test_every_pin_in_the_real_file_is_reachable_by_its_purl_name(pin: str) -> None:
    normalized = normalize_dist_name(pin)
    _, outcome = bump_requirement_pin(_text(), normalized, "99.99.99")
    assert outcome.get("ok") or outcome.get("reason") in {
        "already-at-latest",
        "already-at-target",
        "pin-opted-out",
    }, f"{pin!r} unreachable as {normalized!r}: {outcome}"


def test_bumping_one_pin_touches_exactly_one_line() -> None:
    original = _text()
    new_text, outcome = bump_requirement_pin(original, "pillow", "99.99.99")
    assert outcome["ok"], outcome

    before, after = original.splitlines(), new_text.splitlines()
    assert len(before) == len(after)
    differing = [
        i for i, (a, b) in enumerate(zip(before, after, strict=True)) if a != b
    ]
    assert differing == [outcome["line"] - 1], differing
    assert "99.99.99" in after[differing[0]]


def test_the_comment_keeps_its_column() -> None:
    original = _text()
    new_text, outcome = bump_requirement_pin(original, "pillow", "99.99.99")
    assert outcome["ok"], outcome
    index = outcome["line"] - 1
    old_line = original.splitlines()[index]
    new_line = new_text.splitlines()[index]
    assert "#" in old_line and "#" in new_line
    assert new_line.index("#") == old_line.index("#")
    assert not outcome["realigned"]


def test_indented_continuation_comments_are_untouched() -> None:
    original = _text()
    continuation = [
        line
        for line in original.splitlines()
        if line.startswith(" ") and line.strip().startswith("#")
    ]
    assert continuation, "expected indented continuation comments in the real file"
    new_text, outcome = bump_requirement_pin(original, "redis", "99.99.99")
    assert outcome["ok"], outcome
    assert all(line in new_text.splitlines() for line in continuation)


def test_a_version_too_long_for_the_padding_realigns_instead_of_mangling() -> None:
    long_version = ".".join(str(n) for n in range(1, 16))
    new_text, outcome = bump_requirement_pin(_text(), "uvloop", long_version)
    assert outcome["ok"], outcome
    assert outcome["realigned"] is True
    line = new_text.splitlines()[outcome["line"] - 1]
    assert f"uvloop=={long_version} #" in line


def test_opt_out_token_freezes_a_pin() -> None:
    text = _text().replace(
        "tzdata==2026.2", f"tzdata==2026.2  # {OPT_OUT_TOKEN}: deliberate", 1
    )
    new_text, outcome = bump_requirement_pin(text, "tzdata", "99.99.99")
    assert outcome["reason"] == "pin-opted-out"
    assert new_text == text


def test_a_loose_pin_is_refused_not_rewritten() -> None:
    text = _text().replace("tzdata==2026.2", "tzdata>=2026.2", 1)
    new_text, outcome = bump_requirement_pin(text, "tzdata", "99.99.99")
    assert outcome["reason"] == "non-exact-pin"
    assert new_text == text


def test_a_duplicated_project_is_refused_not_guessed() -> None:
    text = _text() + "\ntzdata==2026.1\n"
    new_text, outcome = bump_requirement_pin(text, "tzdata", "99.99.99")
    assert outcome["reason"] == "ambiguous-pin-site"
    assert new_text == text


def test_an_unknown_project_is_a_refusal_not_silence() -> None:
    _, outcome = bump_requirement_pin(_text(), "not-a-real-project", "1.0.0")
    assert outcome["reason"] == "pin-site-not-found"


def test_a_pin_already_at_or_above_the_fix_is_refused() -> None:
    _, outcome = bump_requirement_pin(_text(), "pillow", "1.0.0")
    assert outcome["reason"] in {"already-at-latest", "already-at-target"}


def test_version_comparison_refuses_to_guess_on_unparseable_input() -> None:
    assert version_at_least("12.3.0", "12.2.0")
    assert version_at_least("12.3", "12.3.0")
    assert not version_at_least("12.2.0", "12.3.0")
    assert not version_at_least("12.3.0rc1", "12.3.0")
    assert not version_at_least("12.4.0", "12.3.0b1")


def test_the_invariant_check_catches_a_corrupted_rewrite() -> None:
    assert requirements_invariant_holds(_text())
    corrupted = _text().replace("tzdata==2026.2", "tzdata 2026.2", 1)
    assert not requirements_invariant_holds(corrupted)


def test_a_host_that_is_not_the_target_reports_unverified_rather_than_conflict() -> (
    None
):
    ok, detail = pip_resolves(_text(), enabled=False)
    assert ok
    assert detail.startswith("unverified")
    assert "target platform" in detail


def test_the_check_can_be_forced_and_disabled_by_the_operator(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CVE_AUTOHEAL_VERIFY_RESOLVE", "1")
    assert resolve_check_is_meaningful() is True
    monkeypatch.setenv("CVE_AUTOHEAL_VERIFY_RESOLVE", "0")
    assert resolve_check_is_meaningful() is False


def test_an_unusable_interpreter_is_unverified_not_a_conflict() -> None:
    ok, detail = pip_resolves(
        _text(), python="no-such-interpreter-anywhere", enabled=True
    )
    assert ok
    assert detail.startswith("unverified")
