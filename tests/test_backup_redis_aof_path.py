from __future__ import annotations

import re
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[1]
_BACKUP = _ROOT / "router" / "scripts" / "maintenance" / "gadnet-backup.sh"
_REMOTE = _ROOT / "router" / "scripts" / "maintenance" / "gadnet-redis-backup-remote.sh"
_S3 = _ROOT / "router" / "scripts" / "maintenance" / "gadnet-redis-backup-s3.sh"


@pytest.fixture(scope="module")
def backup_source() -> str:
    assert _BACKUP.is_file(), f"missing {_BACKUP}"
    return _BACKUP.read_text(encoding="utf-8")


def test_flat_pre_redis7_aof_path_is_gone(backup_source: str) -> None:
    assert not re.search(
        r'-f\s+"\$REDIS_SOURCE/gadnet\.aof"', backup_source
    ), "gadnet-backup.sh still tests the pre-7.0 flat AOF path"


def test_appendonlydir_is_what_gets_checked(backup_source: str) -> None:
    assert "appendonlydir" in backup_source
    assert re.search(
        r'-d\s+"\$aof_src"|-d\s+"\$REDIS_SOURCE/appendonlydir"', backup_source
    ), "the AOF branch must test for the appendonlydir directory"


def test_whole_directory_is_copied_not_a_single_file(backup_source: str) -> None:
    aof_block = backup_source.split("# Redis AOF")[1].split(
        "# SQLite database", maxsplit=1
    )[0]
    assert "cp -r" in aof_block, "AOF must be copied as a directory"


def test_configured_but_missing_aof_is_an_error_not_a_skip(
    backup_source: str,
) -> None:
    aof_block = backup_source.split("# Redis AOF")[1].split(
        "# SQLite database", maxsplit=1
    )[0]
    assert "appendonly" in aof_block and "record_error" in aof_block, (
        "the AOF branch must distinguish 'not enabled' from "
        "'enabled but missing' and record_error on the latter"
    )


def test_integrity_sidecar_covers_the_multi_part_artefact(
    backup_source: str,
) -> None:
    assert "emit_dir_sha256_manifest" in backup_source
    aof_block = backup_source.split("# Redis AOF")[1].split(
        "# SQLite database", maxsplit=1
    )[0]
    assert "emit_dir_sha256_manifest" in aof_block


@pytest.mark.parametrize("script", [_REMOTE, _S3])
def test_remote_tiers_agree_on_the_aof_path(script: Path) -> None:
    if not script.is_file():
        pytest.skip(f"{script.name} not present")
    source = script.read_text(encoding="utf-8")
    assert "appendonlydir" in source
    assert not re.search(r'-f\s+"?\$\{?REDIS_DATA_DIR\}?/gadnet\.aof"?', source)
