from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKUP_SH = REPO_ROOT / "router" / "scripts" / "maintenance" / "gadnet-backup.sh"
FUNCTIONS = (
    "_sync_exclude_list",
    "_rel_is_excluded",
    "_copy_tree_filtered",
    "sync_dir",
)

BASH = shutil.which("bash")
pytestmark = pytest.mark.skipif(BASH is None, reason="bash not available")


def _function_source(name: str) -> str:
    text = BACKUP_SH.read_text(encoding="utf-8")
    match = re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", text, re.DOTALL | re.MULTILINE)
    assert match, f"{name} not found in gadnet-backup.sh"
    return match.group(0)


STUBS = """
log() { printf 'LOG %s\\n' "$*"; }
warn() { printf 'WARN %s\\n' "$*"; }
record_error() { printf 'ERROR %s\\n' "$*"; }
record_success() { :; }
record_skipped() { :; }
force_sync_and_verify() { :; }
list_cleartext_secrets() { :; }
safe_cp() { cp -- "$1" "$2"; }
rsync() { return 127; }
"""


def _run(src: Path, dest: Path, *extras: str) -> str:
    script = "\n".join(
        [STUBS, *(_function_source(n) for n in FUNCTIONS)]
        + ['sync_dir "$1" "$2" "JSON data files" "${@:3}"']
    )
    result = subprocess.run(
        [BASH, "-c", script, "bash", src.as_posix(), dest.as_posix(), *extras],
        capture_output=True,
        text=True,
        check=True,
    )
    return result.stdout


@pytest.fixture
def tree(tmp_path: Path) -> tuple[Path, Path]:
    src = tmp_path / "var-lib-gadnet"
    (src / "updates" / "client-apps" / "windows").mkdir(parents=True)
    (src / "updates" / "client-apps" / "windows" / "setup.exe").write_text("x")
    (src / "updates" / "state.json").write_text("{}")
    (src / "logs").mkdir()
    (src / "logs" / "service.log").write_text("log")
    (src / "encrypted").mkdir()
    (src / "encrypted" / "users.enc").write_text("u")
    (src / "updates-notes.txt").write_text("kept: prefix is not the directory")
    return src, tmp_path / "backup" / "data"


def test_excluded_directories_are_not_copied(tree):
    src, dest = tree
    _run(src, dest, "updates/", "logs/")
    assert (dest / "encrypted" / "users.enc").is_file()
    assert (dest / "updates-notes.txt").is_file()
    assert not (dest / "updates").exists()
    assert not (dest / "logs").exists()


def test_an_earlier_copy_of_an_excluded_directory_is_removed(tree):
    src, dest = tree
    _run(src, dest)
    assert (dest / "updates" / "client-apps" / "windows" / "setup.exe").is_file()

    out = _run(src, dest, "updates/")
    assert not (dest / "updates").exists()
    assert "removed the earlier copy" in out
    assert "cleartext secret" not in out, "a directory is not a secret"


def test_the_data_sync_names_its_exclusions_from_system_conf():
    text = BACKUP_SH.read_text(encoding="utf-8")
    assert "${BACKUP_DATA_EXCLUDE_DIRS-updates logs}" in text
    assert '"JSON data files" $data_excludes' in text
    conf = (REPO_ROOT / "config" / "system.conf").read_text(encoding="utf-8")
    assert 'export BACKUP_DATA_EXCLUDE_DIRS="updates logs"' in conf
