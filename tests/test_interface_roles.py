from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
FIXTURES = REPO / "tests" / "shell" / "interface_roles_fixtures.sh"
RESOLVER = REPO / "scripts" / "lib" / "interface-roles.sh"


def _shell() -> str | None:
    for candidate in ("sh", "bash", "dash"):
        found = shutil.which(candidate)
        if found:
            return found
    return None


@pytest.mark.skipif(_shell() is None, reason="no POSIX shell available")
def test_resolver_fixture_matrix(tmp_path: Path) -> None:
    assert FIXTURES.is_file(), "the fixture matrix must ship with the resolver"
    assert RESOLVER.is_file(), "the resolver must ship"

    shell = _shell()
    assert shell is not None
    result = subprocess.run(  # noqa: S603
        [shell, str(FIXTURES), str(RESOLVER), str(tmp_path / "fakesys")],
        cwd=REPO,
        capture_output=True,
        text=True,
        timeout=600,
    )
    output = result.stdout + result.stderr
    assert result.returncode == 0, f"resolver fixtures failed:\n{output}"
    assert "ALL RESOLVER FIXTURES PASS" in output, output

    for required in ("wifi-only", "lan-only", "dual-nic", "eth10-survives"):
        assert required in output, f"fixture {required!r} disappeared from the matrix"
