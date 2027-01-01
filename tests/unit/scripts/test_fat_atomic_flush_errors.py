import os
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

LIBRARY = Path(__file__).resolve().parents[3] / "scripts/lib/fat-atomic.sh"
pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="POSIX shell execution")


@pytest.mark.parametrize("operation", ["install", "write"])
@pytest.mark.parametrize("failure", [0, 1, 2])
@pytest.mark.parametrize("context", ["if", "or"])
def test_real_flush_status_and_atomic_destination(
    tmp_path, operation, failure, context
):
    binary = tmp_path / "bin"
    binary.mkdir()
    count = tmp_path / "flush-count"
    (binary / "sync").write_text(
        '#!/bin/sh\nif [ "${1:-}" = --help ]; then echo --file-system; exit 0; fi\nn=0\n[ ! -f "$COUNT" ] || n=$(cat "$COUNT")\nn=$((n+1))\necho "$n" > "$COUNT"\n[ "$n" -ne "$FAILURE" ]\n'
    )
    (binary / "logger").write_text("#!/bin/sh\nexit 0\n")
    for p in binary.iterdir():
        p.chmod(0o755)
    source = tmp_path / "source"
    source.write_bytes(b"new valid bytes")
    dest = tmp_path / "destination"
    dest.write_bytes(b"old valid bytes")
    command = (
        'fat_atomic_install "$SOURCE" "$DEST"'
        if operation == "install"
        else 'fat_atomic_write "$DEST"'
    )
    invocation = (
        f"if {command}; then exit 0; else exit 1; fi"
        if context == "if"
        else f"{command} || exit 1"
    )
    script = f"set -eu\n. {shlex.quote(str(LIBRARY))}\n{invocation}\n"
    result = subprocess.run(
        ["sh", "-c", script],
        input=b"new valid bytes",
        capture_output=True,
        env={
            **os.environ,
            "PATH": str(binary) + ":" + os.environ["PATH"],
            "COUNT": str(count),
            "FAILURE": str(failure),
            "SOURCE": str(source),
            "DEST": str(dest),
        },
        timeout=10,
    )
    assert result.returncode == (0 if failure == 0 else 1), result.stderr.decode()
    assert dest.read_bytes() == (
        b"old valid bytes" if failure == 1 else b"new valid bytes"
    )
    assert int(count.read_text()) == (1 if failure == 1 else 2)
    assert not list(tmp_path.glob("destination.tmp.*"))
