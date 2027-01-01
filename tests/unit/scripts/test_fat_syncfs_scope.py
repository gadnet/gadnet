import os
import shlex
import subprocess
from pathlib import Path

import pytest

LIBRARY = Path(__file__).resolve().parents[3] / "scripts/lib/fat-atomic.sh"
pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX shell")


@pytest.fixture
def rig(tmp_path):
    binary = tmp_path / "bin"
    binary.mkdir()
    sync = binary / "sync"
    sync.write_text(
        '#!/bin/sh\nif [ "${1:-}" = --help ]; then\n printf x >> "$HELP_COUNT"\n if [ "$MODE" = supported ]; then echo --file-system; else echo \'usage: sync\'; fi\n exit 0\nfi\nprintf \'call\' >> "$CALLS"\nfor argument in "$@"; do printf \'\\t%s\' "$argument" >> "$CALLS"; done\nprintf \'\\n\' >> "$CALLS"\nexit "$SYNC_RC"\n'
    )
    sync.chmod(0o755)
    target = tmp_path / "-target with spaces"
    target.write_text("durable data")
    env = {
        **os.environ,
        "PATH": f"{binary}:{os.environ['PATH']}",
        "HELP_COUNT": str(tmp_path / "help"),
        "CALLS": str(tmp_path / "calls"),
        "MODE": "supported",
        "SYNC_RC": "0",
        "TARGET": str(target),
    }
    return env, target


def execute(rig, body, **overrides):
    env, _ = rig
    return subprocess.run(
        ["sh", "-c", "set -eu\n. " + shlex.quote(str(LIBRARY)) + "\n" + body],
        env={**env, **overrides},
        capture_output=True,
        text=True,
        timeout=10,
    )


@pytest.mark.parametrize("mode", ["supported", "unsupported"])
def test_two_scoped_barriers_or_compatible_global_fallback(rig, mode):
    result = execute(rig, 'fat_sync "$TARGET"; fat_sync "$TARGET"', MODE=mode)
    assert result.returncode == 0, result.stderr
    env, target = rig
    calls = Path(env["CALLS"]).read_text().splitlines()
    expected = f"call\t-f\t--\t{target}" if mode == "supported" else "call"
    assert calls == [expected, expected]
    if Path(env["HELP_COUNT"]).exists():
        assert (
            Path(env["HELP_COUNT"]).read_text() == "x"
        )


def test_global_no_argument_flush_never_changes_scope_or_probes_help(rig):
    result = execute(rig, "fat_sync")
    assert result.returncode == 0
    env, _ = rig
    assert Path(env["CALLS"]).read_text() == "call\n"
    assert not Path(env["HELP_COUNT"]).exists()


@pytest.mark.parametrize("mode", ["supported", "unsupported"])
def test_flush_error_is_not_hidden_by_another_flush(rig, mode):
    result = execute(rig, 'fat_sync "$TARGET"', MODE=mode, SYNC_RC="7")
    assert result.returncode == 7
    assert len(Path(rig[0]["CALLS"]).read_text().splitlines()) == 1


@pytest.mark.parametrize(
    "body", ['fat_sync ""', 'fat_sync "$TARGET/missing"', 'fat_sync "$TARGET" extra']
)
def test_invalid_target_or_arity_cannot_report_a_successful_barrier(rig, body):
    result = execute(rig, body)
    assert result.returncode != 0
    assert not Path(rig[0]["CALLS"]).exists()
