from __future__ import annotations

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
LOGGING_SH = (
    REPO_ROOT / "router" / "system" / "first-boot" / "lib" / "core" / "logging.sh"
)


def _read() -> str:
    return LOGGING_SH.read_text(encoding="utf-8", errors="replace")


def test_worker_invoked_via_setsid_with_distinct_argv0() -> None:
    text = _read()
    assert (
        'setsid bash -c "$_worker_body" gadnet-bg-sync' in text
    ), "Worker must be launched via setsid bash -c <body> gadnet-bg-sync"


def test_worker_has_setsid_fallback_for_busybox() -> None:
    text = _read()
    assert (
        'bash -c "$_worker_body" gadnet-bg-sync </dev/null' in text
    ), "Fallback bash -c invocation must also carry argv0=gadnet-bg-sync"


def test_worker_resources_logging_lib_for_sync_function() -> None:
    text = _read()
    assert '. "${_logging_self}"' in text
    assert "BASH_SOURCE[0]" in text


def test_worker_isolated_from_parent_fd_redirection() -> None:
    text = _read()
    assert "</dev/null >/dev/null 2>&1 &" in text


def test_worker_escalates_to_console_after_consecutive_failures() -> None:
    text = _read()
    assert "/run/gadnet/sync-fail-count" in text
    assert "/run/gadnet/sync-fail-last-loud" in text
    assert "SD/boot media not writable" in text


def test_worker_log_announces_distinct_argv0() -> None:
    text = _read()
    assert "argv0=gadnet-bg-sync" in text


def test_subshell_pattern_with_inherited_argv0_is_gone() -> None:
    text = _read()
    import re

    m = re.search(
        r"^start_background_log_sync\(\)\s*\{(.*?)^\}",
        text,
        re.MULTILINE | re.DOTALL,
    )
    assert m is not None, "start_background_log_sync function not found"
    body = m.group(1)
    assert (
        "( while true; do" not in body
    ), "Legacy bare ( while true; ... ) & subshell must NOT return"
