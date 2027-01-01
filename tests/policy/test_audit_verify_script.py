from __future__ import annotations

from pathlib import Path

import pytest

from api.infrastructure.logging.audit_logger import AUDIT_INDEX_SECURITY

SCRIPT = Path("scripts/audit-log-verify.sh")


@pytest.fixture(scope="module")
def script_src() -> str:
    if not SCRIPT.exists():
        pytest.skip("audit-log-verify.sh missing")
    return SCRIPT.read_text(encoding="utf-8")


def test_index_key_matches_the_writer(script_src: str) -> None:
    assert f'INDEX_KEY="{AUDIT_INDEX_SECURITY}"' in script_src


def test_the_stale_key_is_not_assigned(script_src: str) -> None:
    assert 'INDEX_KEY="audit_index:security:t"' not in script_src


def test_empty_index_is_not_reported_as_a_pass(script_src: str) -> None:
    marker = 'if [ -z "$EVENT_KEYS" ]; then'
    assert marker in script_src
    branch = script_src[script_src.index(marker) :].split("\nfi", 1)[0]
    code = "\n".join(
        line for line in branch.splitlines() if not line.strip().startswith("#")
    )
    assert "exit 0" not in code, "an unverifiable chain must not exit 0"
    assert "exit 3" in code
