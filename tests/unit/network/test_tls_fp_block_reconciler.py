from __future__ import annotations

import fnmatch
import json
import re
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import patch

import pytest

from api.network.netfilter import nft
from api.network.tls_fingerprint import enforcer as enf_mod
from api.network.tls_fingerprint.enforcer import BLOCK_ROW_PREFIX, CHAIN_NAME

_IP = "192.0.2.5"
_OTHER_IP = "198.51.100.7"


class _FakeDB:
    def __init__(self, store: dict[str, Any] | None = None):
        self.store: dict[str, Any] = dict(store or {})
        self.writes: list[tuple[str, Any, int | None]] = []
        self.deleted: list[str] = []

    async def get(self, key):
        return self.store.get(key)

    async def set(self, key, value, expire=None, **_kw):
        self.store[key] = value
        self.writes.append((key, value, expire))
        return True

    async def delete(self, key):
        self.deleted.append(key)
        self.store.pop(key, None)
        return True

    async def mget(self, keys):
        return [self.store.get(k) for k in keys]

    async def scan(self, cursor=0, match="*", count=100):
        return 0, [k for k in list(self.store) if fnmatch.fnmatch(k, match)]

    async def set_nx(self, key, value, expire=None):
        if key in self.store:
            return False
        self.store[key] = value
        return True

    async def incr(self, key, amount=1):
        self.store[key] = int(self.store.get(key, 0)) + amount
        return self.store[key]

    async def expire(self, key, seconds):
        return True

    async def rpush(self, key, *values):
        return 0


class _FakeKernel:

    def __init__(self, blocked: list[str] | None = None, table_exists: bool = True):
        self.blocked = list(blocked or [])
        self.table_exists = table_exists
        self.deleted: list[str] = []

    async def __call__(self, op, args, stdin):
        if not self.table_exists:
            raise nft.NftError("No such file or directory")
        if op == "nft_list":
            v4 = args[-1] == enf_mod.NFT_SET_V4
            elems = [
                {"elem": {"val": ip, "timeout": 300}}
                for ip in self.blocked
                if (":" not in ip) is v4
            ]
            info = {"family": "inet", "table": "gadnet", "name": args[-1]}
            return json.dumps({"nftables": [{"set": {**info, "elem": elems}}]}).encode()
        for line in stdin.decode().splitlines():
            if line.startswith("flush set"):
                self.blocked.clear()
            match = re.match(r"(add|destroy) element \S+ \S+ \S+ \{ (\S+)", line)
            if match and match[1] == "add":
                self.blocked.append(match[2])
            elif match and match[2] in self.blocked:
                self.blocked.remove(match[2])
                self.deleted.append(match[2])
        return b""

    def deletions(self) -> list[str]:
        return self.deleted


@pytest.fixture(autouse=True)
def _restore_runner():
    previous = nft._runner
    yield
    nft.set_runner(previous)


def _enforcer(initialized: bool = True):
    enf = enf_mod.TLSEnforcer()
    enf._chain_initialized = initialized
    return enf


def _row(*, minutes: float, ip: str = _IP) -> dict[str, Any]:
    now = datetime.now(UTC)
    return {
        "ip": ip,
        "reason": "ja3 feed hit",
        "chain": CHAIN_NAME,
        "expires_at": (now + timedelta(minutes=minutes)).isoformat(),
        "applied_at": now.isoformat(),
    }


def _ctx(db: _FakeDB, kernel: _FakeKernel):
    nft.set_runner(kernel)
    return (
        patch.object(enf_mod, "IS_WINDOWS", False),
        patch("api.core.database.db", db),
    )


@pytest.mark.asyncio
async def test_a_block_persists_a_wall_clock_deadline():
    db, kernel = _FakeDB(), _FakeKernel()
    enf = _enforcer()

    from api.detection.enforcement_gate import EnforcementMode

    a, b = _ctx(db, kernel)
    with (
        a,
        b,
        patch(
            "api.detection.enforcement_gate.policy_for_type",
            return_value=EnforcementMode.AUTO,
        ),
    ):
        ok = await enf.block_ip(_IP, reason="ja3 feed hit", duration=300)

    assert ok is True
    key = f"{BLOCK_ROW_PREFIX}{_IP}"
    written = [w for w in db.writes if w[0] == key]
    assert written, "no durable block row was written"

    _, row, expire = written[0]
    assert expire == 600
    due = datetime.fromisoformat(row["expires_at"])
    assert timedelta(minutes=4) < (due - datetime.now(UTC)) < timedelta(minutes=6)


@pytest.mark.asyncio
async def test_extending_a_block_updates_its_durable_deadline():
    from api.detection.enforcement_gate import EnforcementMode

    db, kernel = _FakeDB(), _FakeKernel()
    enf = _enforcer()
    a, b = _ctx(db, kernel)
    with (
        a,
        b,
        patch(
            "api.detection.enforcement_gate.policy_for_type",
            return_value=EnforcementMode.AUTO,
        ),
    ):
        assert await enf.block_ip(_IP, reason="original reason", duration=30)
        assert await enf.block_ip(_IP, reason="new match", duration=300)

    key = f"{BLOCK_ROW_PREFIX}{_IP}"
    first, renewed = [(row, expiry) for name, row, expiry in db.writes if name == key]
    assert renewed[1] == 600
    assert renewed[0]["reason"] == "original reason"
    initial_due = datetime.fromisoformat(first[0]["expires_at"])
    updated_due = datetime.fromisoformat(renewed[0]["expires_at"])
    assert updated_due - initial_due > timedelta(minutes=4)
    assert kernel.blocked == [_IP]


@pytest.mark.asyncio
async def test_an_overdue_row_is_unblocked():
    db = _FakeDB({f"{BLOCK_ROW_PREFIX}{_IP}": _row(minutes=-5)})
    kernel = _FakeKernel(blocked=[_IP])
    enf = _enforcer()

    a, b = _ctx(db, kernel)
    with a, b:
        stats = await enf.reconcile_blocks()

    assert stats["expired"] == 1
    assert _IP in kernel.deletions(), "the DROP rule was not removed"
    assert f"{BLOCK_ROW_PREFIX}{_IP}" in db.deleted


@pytest.mark.asyncio
async def test_unblock_works_with_no_in_memory_record():
    db = _FakeDB({f"{BLOCK_ROW_PREFIX}{_IP}": _row(minutes=-5)})
    kernel = _FakeKernel(blocked=[_IP])
    enf = _enforcer()
    assert enf._active_rules == {}, "this test is about the empty-dict case"

    a, b = _ctx(db, kernel)
    with a, b:
        removed = await enf.unblock_ip(_IP)

    assert removed is True
    assert _IP in kernel.deletions()


@pytest.mark.asyncio
async def test_a_live_block_is_not_cut_short():
    db = _FakeDB({f"{BLOCK_ROW_PREFIX}{_IP}": _row(minutes=30)})
    kernel = _FakeKernel(blocked=[_IP])
    enf = _enforcer()

    a, b = _ctx(db, kernel)
    with a, b:
        stats = await enf.reconcile_blocks()

    assert stats == {"expired": 0, "orphans_removed": 0, "failures": 0}
    assert kernel.deletions() == []


@pytest.mark.asyncio
async def test_a_corrupt_deadline_is_unblocked_rather_than_kept_forever():
    bad = _row(minutes=-5)
    bad["expires_at"] = "not-a-timestamp"
    db = _FakeDB({f"{BLOCK_ROW_PREFIX}{_IP}": bad})
    kernel = _FakeKernel(blocked=[_IP])
    enf = _enforcer()

    a, b = _ctx(db, kernel)
    with a, b:
        stats = await enf.reconcile_blocks()

    assert stats["expired"] == 1


@pytest.mark.asyncio
async def test_a_drop_rule_with_no_row_is_reaped():
    db = _FakeDB()
    kernel = _FakeKernel(blocked=[_IP, _OTHER_IP])
    enf = _enforcer()

    a, b = _ctx(db, kernel)
    with a, b:
        stats = await enf.reconcile_blocks()

    assert stats["orphans_removed"] == 2
    assert sorted(kernel.deletions()) == sorted([_IP, _OTHER_IP])


@pytest.mark.asyncio
async def test_an_owned_rule_is_not_reaped_as_an_orphan():
    db = _FakeDB({f"{BLOCK_ROW_PREFIX}{_IP}": _row(minutes=30)})
    kernel = _FakeKernel(blocked=[_IP, _OTHER_IP])
    enf = _enforcer()

    a, b = _ctx(db, kernel)
    with a, b:
        stats = await enf.reconcile_blocks()

    assert stats["orphans_removed"] == 1
    assert kernel.deletions() == [_OTHER_IP], "the row-backed block must survive"


@pytest.mark.asyncio
async def test_a_missing_chain_is_not_an_error():
    db = _FakeDB()
    kernel = _FakeKernel(table_exists=False)
    enf = _enforcer()

    a, b = _ctx(db, kernel)
    with a, b:
        stats = await enf.reconcile_blocks()

    assert stats == {"expired": 0, "orphans_removed": 0, "failures": 0}


@pytest.mark.asyncio
async def test_initialize_clears_rows_it_just_invalidated():
    db = _FakeDB({f"{BLOCK_ROW_PREFIX}{_IP}": _row(minutes=30)})
    kernel = _FakeKernel(blocked=[_IP])
    enf = _enforcer(initialized=False)

    a, b = _ctx(db, kernel)
    with a, b:
        ok = await enf.initialize()

    assert ok is True
    assert f"{BLOCK_ROW_PREFIX}{_IP}" in db.deleted


def test_the_cleanup_task_runs_both_passes():
    import inspect

    from api.network.tls_fingerprint import scheduler_tasks as tst

    src = inspect.getsource(tst.cleanup_expired_rules)
    assert "cleanup_expired()" in src
    assert "reconcile_blocks()" in src


def test_the_block_duration_is_operator_tunable(monkeypatch):
    from api.core import config as config_mod

    monkeypatch.setattr(
        config_mod, "_get_system_value", lambda key, default=None: "900"
    )
    assert enf_mod._configured_block_duration() == 900


@pytest.mark.parametrize("raw", ["not-a-number", "", None, "5"])
def test_unusable_durations_fall_back_to_a_sane_floor(monkeypatch, raw):
    from api.core import config as config_mod

    monkeypatch.setattr(config_mod, "_get_system_value", lambda key, default=None: raw)
    assert enf_mod._configured_block_duration() >= 30
