from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from api.infrastructure.persistence import encrypted_file_backend as efb
from api.infrastructure.persistence.encrypted_file_backend import (
    LBU_EXCLUDED_BUCKETS,
    EncryptedFileBackend,
)


def test_excluded_buckets_match_stage2_finalize_excludes() -> None:
    repo = Path(__file__).resolve().parents[3]
    finalize = repo / "router/system/first-boot/lib/stages/stage2-finalize.sh"
    text = finalize.read_text(encoding="utf-8")
    for bucket in LBU_EXCLUDED_BUCKETS:
        assert f"-var/lib/gadnet/encrypted/{bucket}" in text


def test_session_and_device_cache_keys_land_in_excluded_buckets(tmp_path) -> None:
    backend = EncryptedFileBackend(data_dir=Path(tmp_path))
    assert backend._get_file_path("session:abc").parent.name in LBU_EXCLUDED_BUCKETS
    assert (
        backend._get_file_path("refresh_token:abc").parent.name in LBU_EXCLUDED_BUCKETS
    )
    assert (
        backend._get_file_path("device_info:aa:bb").parent.name in LBU_EXCLUDED_BUCKETS
    )
    assert backend._get_file_path("setup:flag").parent.name not in LBU_EXCLUDED_BUCKETS


def _fresh_commit_lock(monkeypatch) -> asyncio.Lock:
    from api.infrastructure.system import lbu_debounce

    lock = asyncio.Lock()
    monkeypatch.setattr(lbu_debounce, "_lbu_commit_lock", lock)
    assert lbu_debounce.lbu_commit_guard() is lock
    return lock


@pytest.mark.asyncio
async def test_unlink_in_excluded_bucket_ignores_held_commit_lock(
    tmp_path, monkeypatch
) -> None:
    session_file = Path(tmp_path) / "session" / "session_abc.enc"
    session_file.parent.mkdir(parents=True)
    session_file.write_bytes(b"x")

    lock = _fresh_commit_lock(monkeypatch)
    await lock.acquire()
    try:
        await asyncio.wait_for(
            EncryptedFileBackend._unlink_guarded(session_file), timeout=1.0
        )
    finally:
        lock.release()
    assert not session_file.exists()


@pytest.mark.asyncio
async def test_unlink_on_tar_path_still_waits_for_commit_lock(
    tmp_path, monkeypatch
) -> None:
    general_file = Path(tmp_path) / "general" / "setup_flag.enc"
    general_file.parent.mkdir(parents=True)
    general_file.write_bytes(b"x")

    lock = _fresh_commit_lock(monkeypatch)
    await lock.acquire()
    try:
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(
                EncryptedFileBackend._unlink_guarded(general_file), timeout=0.3
            )
        assert general_file.exists()
    finally:
        lock.release()
    await asyncio.wait_for(
        EncryptedFileBackend._unlink_guarded(general_file), timeout=1.0
    )
    assert not general_file.exists()
    assert frozenset({"session", "device-cache"}) == efb.LBU_EXCLUDED_BUCKETS
