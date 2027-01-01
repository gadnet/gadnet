from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = (
    Path(__file__).resolve().parents[3] / "router/scripts/maintenance/gadnet-backup.sh"
)
BASH = shutil.which("bash")
if sys.platform == "win32":
    BASH = next(
        (
            str(Path(base) / "Git/bin/bash.exe")
            for base in (os.environ.get("PROGRAMFILES"), os.environ.get("PROGRAMW6432"))
            if base and (Path(base) / "Git/bin/bash.exe").is_file()
        ),
        None,
    )
pytestmark = pytest.mark.skipif(BASH is None, reason="no usable bash")


def _run(tmp_path: Path, kind: str, scenario: str) -> subprocess.CompletedProcess[str]:
    source = tmp_path / "source"
    source.mkdir()
    (source / "state.json").write_text('{"state":"saved"}', encoding="utf-8")
    destination = tmp_path / "destination"
    if scenario == "mkdir_failure":
        destination.write_text("blocked parent", encoding="utf-8")
        destination = destination / "child"
    if kind == "file":
        source = source / "state.json"
    text = SCRIPT.read_text(encoding="utf-8")
    names = (
        "_sync_exclude_list",
        "_rel_is_excluded",
        "_copy_tree_filtered",
        "force_sync_and_verify",
        "sync_dir",
        "sync_file",
    )
    functions = []
    for name in names:
        match = re.search(
            rf"^{name}\(\) \{{\n.*?^\}}\n", text, re.MULTILINE | re.DOTALL
        )
        assert match, name
        functions.append(match.group())
    stubs = """
set -uo pipefail
log() { :; }
warn() { :; }
record_error() { printf 'ERROR %s\n' "$*"; }
record_success() { printf 'SUCCESS %s\n' "$*"; }
record_skipped() { :; }
list_cleartext_secrets() { :; }
file_is_cleartext_secret() { return 1; }
safe_cp() { cp -- "$1" "$2"; }
rsync() { return 127; }
sync() { return 0; }
"""
    overrides = {
        "sync_failure": "sync() { return 1; }",
        "verification_failure": "force_sync_and_verify() { return 1; }",
        "mkdir_failure": "",
        "success": "",
    }
    call = 'sync_dir "$1" "$2" "test data"' if kind == "dir" else 'sync_file "$1" "$2"'
    body = "\n".join([stubs, *functions, overrides[scenario], call])
    result = subprocess.run(
        [str(BASH), "-c", body, "bash", source.as_posix(), destination.as_posix()],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
        check=False,
    )
    assert result.returncode in (0, 1), result.stdout + result.stderr
    return result


@pytest.mark.parametrize("kind", ["dir", "file"])
@pytest.mark.parametrize(
    "scenario", ["sync_failure", "verification_failure", "mkdir_failure"]
)
def test_failed_copy_is_never_reported_as_success(tmp_path, kind, scenario):
    result = _run(tmp_path, kind, scenario)
    assert result.returncode != 0, result.stdout + result.stderr
    assert "SUCCESS" not in result.stdout
    if scenario != "verification_failure":
        assert "ERROR" in result.stdout


@pytest.mark.parametrize("kind", ["dir", "file"])
def test_verified_copy_succeeds(tmp_path, kind):
    result = _run(tmp_path, kind, "success")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "SUCCESS" in result.stdout
    assert "ERROR" not in result.stdout
    destination = tmp_path / "destination"
    output = destination / "state.json" if kind == "dir" else destination
    assert output.read_text(encoding="utf-8") == '{"state":"saved"}'
