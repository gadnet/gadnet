from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

REPO = Path(__file__).resolve().parents[3]
SYNC_SCRIPT = REPO / "scripts" / "deployment" / "sync-initd-from-gadnet-tree.sh"
DOAS_SOURCE = REPO / "scripts" / "deployment" / "doas.conf"
ENCRYPTED_HELPER = REPO / "scripts" / "lib" / "encrypted-store-access.sh"


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


@pytest.mark.asyncio
async def test_key_manager_uses_group_read_only_modes(tmp_path: Path) -> None:
    from api.security.key_manager import SecureKeyManager

    km = SecureKeyManager(key_store_path=str(tmp_path / "zt-keys"))
    key_dir = tmp_path / "zt-keys"
    val = km.get_or_create_key("audit_pii", key_length=32)
    assert val
    km._rotate_key_files("audit_pii", 32)

    if os.name == "posix":
        assert _mode(key_dir) == 0o750
        for name in (
            ".salt",
            ".master.key",
            ".integrity",
            "audit_pii.key",
            "audit_pii.old.key",
        ):
            p = key_dir / name
            assert p.exists(), name
            assert _mode(p) == 0o640, (name, oct(_mode(p)))
            assert (
                _mode(p) & 0o027
            ) == 0, f"{name} must not grant group write or world access"


@pytest.mark.asyncio
async def test_key_manager_handles_read_only_split_uid(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from api.security.key_manager import KeyNotProvisionedError, SecureKeyManager

    key_dir = tmp_path / "zt-keys"
    owner_km = SecureKeyManager(key_store_path=str(key_dir))
    expected_key = owner_km.get_or_create_key("svc_token", key_length=32)

    real_access = os.access

    def fake_access(path: os.PathLike[str] | str, mode: int, *args, **kwargs) -> bool:
        if Path(path) == key_dir and mode == os.W_OK:
            return False
        if Path(path) == key_dir and mode == (os.R_OK | os.X_OK):
            return True
        return real_access(path, mode, *args, **kwargs)

    def fail_chmod(path: os.PathLike[str] | str, mode: int, *args, **kwargs) -> None:
        raise PermissionError(1, "Operation not permitted", str(path))

    monkeypatch.setattr(os, "access", fake_access)
    monkeypatch.setattr(os, "chmod", fail_chmod)

    reader_km = SecureKeyManager(key_store_path=str(key_dir))
    monkeypatch.setattr(reader_km, "_is_key_expired", lambda _info: True)
    assert reader_km.get_or_create_key("svc_token", key_length=32) == expected_key
    with pytest.raises(KeyNotProvisionedError):
        reader_km.get_or_create_key("not_created_yet", key_length=32)
    assert not (key_dir / "not_created_yet.key").exists()

    rot = await reader_km.auto_rotate_expired_keys()
    assert rot["read_only_uid"] is True
    assert rot["rotated_keys"] == []
    assert rot["failed_rotations"] == []

    clean = await reader_km.cleanup_old_keys()
    assert clean["read_only_uid"] is True
    assert clean["cleaned_keys"] == []
    assert clean["failed_cleanups"] == []


def test_encrypted_backend_skips_chmod_when_already_2770(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from api.infrastructure.persistence.encrypted_file_backend import (
        REQUIRED_SUBDIRS,
        EncryptedFileBackend,
    )

    if os.name != "posix":
        pytest.skip("POSIX modes required")

    store = tmp_path / "encrypted"
    store.mkdir()
    os.chmod(store, 0o2770)
    for sub in REQUIRED_SUBDIRS:
        d = store / sub
        d.mkdir()
        os.chmod(d, 0o2770)

    chmod_calls: list[Path] = []
    real_chmod = os.chmod

    def spy_chmod(path, mode, *args, **kwargs):
        chmod_calls.append(Path(path))
        return real_chmod(path, mode, *args, **kwargs)

    monkeypatch.setattr(os, "chmod", spy_chmod)
    with patch.object(
        EncryptedFileBackend, "_fix_directory_permissions_with_doas"
    ) as fix_mock:
        EncryptedFileBackend(data_dir=tmp_path)

    dir_chmod_calls = [p for p in chmod_calls if p.is_dir()]
    assert (
        dir_chmod_calls == []
    ), f"unexpected chmod calls on 2770 dirs: {dir_chmod_calls}"
    fix_mock.assert_not_called()


def test_encrypted_backend_doas_repair_uses_2770(tmp_path: Path) -> None:
    from api.infrastructure.persistence.encrypted_file_backend import (
        EncryptedFileBackend,
    )

    target = tmp_path / "encrypted" / "general"
    target.mkdir(parents=True)
    modes: list[str] = []

    with (
        patch("subprocess.run"),
        patch("api.infrastructure.system.privileged.priv_chown"),
        patch(
            "api.infrastructure.system.privileged.priv_chmod",
            side_effect=lambda m, _p: modes.append(m),
        ),
    ):
        assert EncryptedFileBackend._fix_directory_permissions_with_doas(target) is True

    assert modes, "expected priv_chmod call"
    assert all(m == "2770" for m in modes), modes


@pytest.mark.skipif(
    os.name == "nt" or shutil.which("sh") is None, reason="POSIX sh required"
)
def test_encrypted_store_helper_provisions_history_and_zt_keys(tmp_path: Path) -> None:
    lib_dir = tmp_path / "lib"
    lib_dir.mkdir()
    keys_dir = tmp_path / "zt-keys"
    keys_dir.mkdir()
    (keys_dir / ".salt").write_bytes(b"s" * 32)
    (keys_dir / ".salt").chmod(0o600)
    (keys_dir / ".master.key").write_bytes(b"k" * 32)
    (keys_dir / ".master.key").chmod(0o600)

    script = f"""
ewarn() {{ printf 'WARN: %s\\n' "$*" >&2; }}
su() {{ shift 3; sh -c "$1"; }}
. "{ENCRYPTED_HELPER.as_posix()}"
ensure_encrypted_store "{lib_dir.as_posix()}" "$(id -un)" "$(id -gn)" "$(id -un)" "{keys_dir.as_posix()}"
"""
    res = subprocess.run(
        ["sh", "-c", script], capture_output=True, text=True, check=True, timeout=20
    )
    assert res.returncode == 0
    assert _mode(lib_dir / "encrypted") == 0o2770
    assert _mode(lib_dir / "history") == 0o2770
    assert _mode(lib_dir / "history" / "ai-usage") == 0o2770
    assert _mode(keys_dir) == 0o750
    assert _mode(keys_dir / ".salt") == 0o640
    assert _mode(keys_dir / ".master.key") == 0o640


def test_sync_initd_creates_split_users_before_doas_validation() -> None:
    text = SYNC_SCRIPT.read_text(encoding="utf-8")
    adduser_idx = text.index(
        "for _split_user in gadnet-worker gadnet-enforcer gadnet-browser-gateway"
    )
    doas_check_idx = text.index('"$DOAS_BIN" -C "$_doas_tmp"')
    assert adduser_idx < doas_check_idx


def _extract_doas_sync_block() -> str:
    text = SYNC_SCRIPT.read_text(encoding="utf-8")
    start = text.index('DOAS_CONF="${GADNET_DOAS_CONF:-/etc/doas.conf}"')
    end = text.index("# Always log the summary", start)
    return 'log() { printf "%s\\n" "$*"; }\n' + text[start:end]


@pytest.mark.skipif(
    os.name == "nt" or shutil.which("sh") is None, reason="POSIX sh required"
)
def test_sync_initd_installs_split_permits_in_order_and_is_idempotent(
    tmp_path: Path,
) -> None:
    doas_conf = tmp_path / "doas.conf"
    doas_conf.write_text(
        "permit nopass gadnet as root cmd /sbin/bridge\n"
        "permit nopass gadnet as root cmd /usr/sbin/tcpdump args -i br-lan\n",
        encoding="utf-8",
    )
    doas_bin = tmp_path / "fake-doas"
    doas_bin.write_text('#!/bin/sh\n[ "$1" = "-C" ] && [ -f "$2" ]\n', encoding="utf-8")
    doas_bin.chmod(0o755)

    source_lines = DOAS_SOURCE.read_text(encoding="utf-8").splitlines()
    expected_split = [
        line
        for line in source_lines
        if re.match(r"^permit\s+.*\sgadnet-(worker|enforcer)\s+as\s+root\s+", line)
    ]
    assert len(expected_split) == 26

    env = {
        **os.environ,
        "GADNET_DOAS_CONF": str(doas_conf),
        "GADNET_DOAS_SOURCE": str(DOAS_SOURCE),
        "GADNET_DOAS_BIN": str(doas_bin),
    }
    block = _extract_doas_sync_block()
    subprocess.run(
        ["sh", "-c", block],
        env=env,
        check=True,
        capture_output=True,
        text=True,
        timeout=20,
    )
    after_first = doas_conf.read_text(encoding="utf-8").splitlines()
    assert "tcpdump" not in "\n".join(after_first)
    assert "gadnet-browser-gateway" not in "\n".join(after_first)
    installed_split = [
        line
        for line in after_first
        if re.match(r"^permit\s+.*\sgadnet-(worker|enforcer)\s+as\s+root\s+", line)
    ]
    assert installed_split == expected_split
    broad_idx = installed_split.index(
        "permit nopass gadnet-worker as root cmd /usr/sbin/conntrack"
    )
    nolog_idx = installed_split.index(
        "permit nopass nolog gadnet-worker as root cmd /usr/sbin/conntrack args -L -o extended"
    )
    assert broad_idx < nolog_idx

    subprocess.run(
        ["sh", "-c", block],
        env=env,
        check=True,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert doas_conf.read_text(encoding="utf-8").splitlines() == after_first


@pytest.mark.skipif(
    os.name == "nt" or shutil.which("sh") is None, reason="POSIX sh required"
)
def test_sync_initd_respects_operator_deny_on_split_account(tmp_path: Path) -> None:
    original = (
        "permit nopass gadnet as root cmd /sbin/bridge\n"
        "deny gadnet-worker as root cmd /opt/gadnet/scripts/security/gadnet-priv.sh\n"
    )
    doas_conf = tmp_path / "doas.conf"
    doas_conf.write_text(original, encoding="utf-8")
    doas_bin = tmp_path / "fake-doas"
    doas_bin.write_text('#!/bin/sh\n[ "$1" = "-C" ] && [ -f "$2" ]\n', encoding="utf-8")
    doas_bin.chmod(0o755)
    env = {
        **os.environ,
        "GADNET_DOAS_CONF": str(doas_conf),
        "GADNET_DOAS_SOURCE": str(DOAS_SOURCE),
        "GADNET_DOAS_BIN": str(doas_bin),
    }
    res = subprocess.run(
        ["sh", "-c", _extract_doas_sync_block()],
        env=env,
        check=True,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert "deny rule" in res.stdout
    assert doas_conf.read_text(encoding="utf-8") == original
