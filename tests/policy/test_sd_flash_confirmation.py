from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "image" / "build-lib" / "sd-flash.sh"

PROCEED = 0
CANCEL = 1

_HARNESS = """
log() { :; }
source image/build-lib/sd-flash.sh
_read_flash_confirmation
"""


def _bash() -> str:
    found = shutil.which("bash")
    if not found:
        pytest.skip("bash unavailable")
    return found


@pytest.fixture(scope="module", autouse=True)
def _require_script() -> None:
    if not SCRIPT.exists():
        pytest.skip("sd-flash.sh missing")


def _confirm(stdin: str) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [_bash(), "-c", _HARNESS],
        input=stdin.encode("utf-8"),
        cwd=REPO,
        capture_output=True,
        timeout=20,
    )


@pytest.mark.parametrize(
    ("stdin", "expected", "why"),
    [
        ("YES\n", PROCEED, "the documented answer"),
        ("yes\n", PROCEED, "case was never significant"),
        ("Yes\n", PROCEED, "case was never significant"),
        ("exit\n", CANCEL, "explicit refusal"),
        ("q\n", CANCEL, "explicit refusal, short form"),
        ("EXIT\n", CANCEL, "refusal is case-insensitive too"),
        ("yese\nYES\n", PROCEED, "a typo must be recoverable — the whole point"),
        ("yese\nq\n", CANCEL, "still cancellable after a typo"),
        ("\nYES\n", PROCEED, "a bare Enter re-prompts rather than cancelling"),
        ("no\nq\n", CANCEL, "'no' is not a magic word, but it must not proceed"),
    ],
)
def test_answers_are_classified_correctly(stdin: str, expected: int, why: str) -> None:
    assert _confirm(stdin).returncode == expected, why


def test_a_typo_alone_never_proceeds() -> None:
    assert _confirm("yese\nyse\nYE\nY\n").returncode == CANCEL


def test_closed_stdin_cancels_instead_of_looping() -> None:
    assert _confirm("").returncode == CANCEL


def test_piped_yes_still_works_for_scripted_callers() -> None:
    assert _confirm("YES\n").returncode == PROCEED
    assert _confirm("no\n").returncode == CANCEL


def test_a_wrong_answer_explains_itself() -> None:
    output = _confirm("yese\nq\n")
    combined = (output.stdout + output.stderr).decode("utf-8", errors="replace")
    assert "yese" in combined, "the rejected answer should be echoed back"
    assert "exit" in combined.lower(), "the way out must be named"
    assert "q" in combined.lower()


def test_a_crlf_answer_is_accepted() -> None:
    assert _confirm("YES\r\n").returncode == PROCEED
    assert _confirm("q\r\n").returncode == CANCEL


def test_both_call_sites_use_the_shared_reader() -> None:
    src = SCRIPT.read_text(encoding="utf-8")
    assert (
        src.count("_read_flash_confirmation") >= 3
    ), "expected one definition and both call sites to use the shared reader"
    assert '!= "YES"' not in src, "an inline YES comparison has come back"
