from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from api.core.db_utils.constants import TTL_SECURITY_EVENT
from api.infrastructure.logging import audit_logger as module

DAY = 86400


class _Db:
    def __init__(self) -> None:
        self.store: dict = {}
        self.ttl: dict = {}
        self.zsets: dict[str, dict[str, float]] = {}

    async def get(self, key):
        return self.store.get(key)

    async def set(self, key, value, expire=None):
        self.store[key] = value
        self.ttl[key] = expire
        return True

    async def zadd(self, key, member, score):
        self.zsets.setdefault(key, {})[member] = score

    async def zrem(self, key, member):
        self.zsets.get(key, {}).pop(member, None)

    async def zremrangebyscore(self, key, low, high):
        kept = self.zsets.get(key, {})
        for member in [m for m, s in kept.items() if low <= s <= high]:
            del kept[member]

    async def zremrangebyrank(self, *_args):
        return 0

    async def expire(self, *_args):
        return True

    async def zrevrangebyscore(self, key, low, high, offset=0, count=None):
        rows = [m for m, s in self.zsets.get(key, {}).items() if low <= s <= high]
        return rows[offset : offset + (count or len(rows))]


@pytest.fixture
def db(monkeypatch):
    from api.core import database

    fake = _Db()
    monkeypatch.setattr(module, "_get_db", lambda: fake)
    monkeypatch.setattr(database, "db", fake)
    monkeypatch.setattr(database, "is_db_initialized", lambda: True)
    return fake


async def _write(event_type: str, event_id: str) -> dict:
    event = {"event_id": event_id, "event_type": event_type}
    await module._write_security_event_chain(event, event_id)
    return event


async def test_telemetry_is_short_lived_and_does_not_move_the_head(db):
    first = await _write("firewall_changed", "a")
    head = db.store["audit_chain:head"]
    telemetry = await _write("tls_handshake", "b")
    assert db.store["audit_chain:head"] == head
    last = await _write("firewall_changed", "c")

    assert telemetry["prev_hash"] is None
    assert module.is_chain_excluded(telemetry)
    assert last["prev_hash"] == module._canonical_event_hash(first)
    assert db.ttl["security_event:b"] == 30 * DAY
    assert db.ttl["security_event:a"] == TTL_SECURITY_EVENT == 365 * DAY
    assert "security_event:b" in db.zsets[module.AUDIT_INDEX_SECURITY]


async def test_expired_telemetry_leaves_the_security_index(db, monkeypatch):
    now = 2_000_000_000 * 10**9
    clock = [now - 31 * DAY * 10**9]
    monkeypatch.setattr(module.time, "time_ns", lambda: clock[0])
    await _write("tls_handshake", "old")
    await _write("firewall_changed", "kept")
    clock[0] = now
    await _write("tls_handshake", "new")

    assert set(db.zsets[module.AUDIT_INDEX_SECURITY]) == {
        "security_event:kept",
        "security_event:new",
    }


async def test_an_unavailable_lock_never_drops_the_row(db, monkeypatch):
    from api.core import security_lock

    def refuse():
        raise PermissionError("denied")

    monkeypatch.setattr(security_lock, "_lock_directory", refuse)
    await _write("firewall_changed", "a")
    assert "security_event:a" in db.store


SCRIPT = Path("scripts/audit-log-verify.sh").resolve()
GENESIS = module._AUDIT_CHAIN_GENESIS


def _chain(types: list[str]) -> tuple[list[dict], str]:
    head, rows = GENESIS, []
    for number, kind in enumerate(types):
        row = {"event_id": f"e{number}", "event_type": kind, "prev_hash": head}
        if kind == "tls_handshake":
            row |= {"prev_hash": None, "chain_excluded": "telemetry"}
        else:
            head = module._canonical_event_hash(row)
        rows.append(row)
    return rows, head


def _verify(tmp_path: Path, rows: list[dict], head: str) -> subprocess.CompletedProcess:
    source = SCRIPT.read_text(encoding="utf-8")
    program = source.rsplit("python3 -c '\n", 1)[1].rsplit("'\n", 1)[0]
    (tmp_path / "rows.json").write_text(
        json.dumps({f"security_event:{r['event_id']}": r for r in rows})
    )
    fake = (
        "import json, subprocess, types, sys\n"
        f"store = json.load(open({str(tmp_path / 'rows.json')!r}))\n"
        "def run(argv, **_):\n"
        "    out = [json.dumps(store[k]) if k in store else '' for k in argv[3:]]\n"
        "    return types.SimpleNamespace(stdout='\\n'.join(out) + '\\n', returncode=0)\n"
        "subprocess.run = run\n"
    )
    keys = [f"security_event:e{n}" for n in range(len(KINDS))]
    return subprocess.run(
        [sys.executable, "-c", fake + program],
        input="\n".join(keys),
        env={
            **os.environ,
            "GENESIS": GENESIS,
            "LIVE_HEAD": head,
            "ANCHOR_DIR": str(tmp_path),
        },
        capture_output=True,
        text=True,
    )


KINDS = ["a", "tls_handshake", "b", "c", "tls_handshake", "audit_events_archived"]


def test_verifier_skips_telemetry(tmp_path):
    rows, head = _chain(KINDS)
    result = _verify(tmp_path, rows, head)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "4 entries" in result.stdout


def test_verifier_still_reports_a_removed_row(tmp_path):
    rows, head = _chain(KINDS)
    result = _verify(tmp_path, [r for r in rows if r["event_id"] != "e2"], head)
    assert result.returncode == 1
    assert "row vanished" in result.stdout and "drift" in result.stdout


@pytest.mark.parametrize("recorded", [True, False])
def test_verifier_accepts_an_archive_only_when_the_chain_records_it(tmp_path, recorded):
    rows, _ = _chain(KINDS)
    gone = rows[2]
    manifest = f"e2 {module._canonical_event_hash(gone)} {gone['prev_hash']}\n".encode()
    (tmp_path / "audit-archive-x.manifest").write_bytes(manifest)
    archived = rows[5]
    archived["details"] = {
        "manifest_sha3": hashlib.sha3_256(manifest).hexdigest() if recorded else "0"
    }
    head = module._canonical_event_hash(archived)
    result = _verify(tmp_path, [r for r in rows if r is not gone], head)
    assert result.returncode == (0 if recorded else 1), result.stdout + result.stderr


@pytest.mark.skipif(shutil.which("sh") is None, reason="needs sh")
def test_verifier_script_parses():
    assert subprocess.run(["sh", "-n", str(SCRIPT)]).returncode == 0


@pytest.mark.skipif(sys.platform == "win32", reason="needs a POSIX shell and python3")
def test_verifier_reads_the_index_as_redis_cli_prints_it(tmp_path):
    rows, head = _chain(["ssh_login", "ssh_login"])
    store = {f"security_event:{row['event_id']}": row for row in rows}
    (tmp_path / "store.json").write_text(json.dumps([store, head]))
    stub = tmp_path / "redis-cli"
    stub.write_text(f"""#!{sys.executable}
import json, sys
store, head = json.load(open({str(tmp_path / "store.json")!r}))
args = sys.argv[1:]
numbered = "--no-raw" in args
args = [a for a in args if a not in ("--raw", "--no-raw")]
if args[0] == "GET":
    print(head)
elif args[0] == "ZRANGE":
    for n, key in enumerate(store, 1):
        print(f'{{n}}) "{{key}}"' if numbered else key)
else:
    for key in args[1:]:
        print(json.dumps(store[key]) if key in store else "")
""")
    stub.chmod(0o755)
    result = subprocess.run(
        ["sh", str(SCRIPT)],
        env={**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}"},
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "chain intact, 2 entries" in result.stdout
