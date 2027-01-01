from __future__ import annotations

import fnmatch
import time
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from api.admin.ssh import apply, ca, service


class FakeDB:
    def __init__(self) -> None:
        self.data: dict[str, Any] = {}

    async def get(self, key: str) -> Any:
        return self.data.get(key)

    async def set(self, key: str, value: Any, expire: int | None = None) -> bool:
        self.data[key] = value
        return True

    async def set_nx(self, key: str, value: Any, expire: int | None = None) -> bool:
        if key in self.data:
            return False
        self.data[key] = value
        return True

    async def delete(self, key: str) -> bool:
        return self.data.pop(key, None) is not None

    async def keys(self, pattern: str = "*") -> list[str]:
        return [k for k in self.data if fnmatch.fnmatchcase(k, pattern)]

    async def mget(self, names: list[str]) -> list[Any]:
        return [self.data.get(n) for n in names]

    async def incr(self, key: str, amount: int = 1) -> int:
        self.data[key] = int(self.data.get(key, 0)) + amount
        return self.data[key]


CONF = {
    "ROUTER_IP": "192.168.1.1",
    "ADMIN_GATEWAY": "192.168.5.1",
    "ADMIN_SUBNET": "192.168.5.0/24",
    "FLAT_ADMIN_IP_START": "192.168.1.2",
    "FLAT_ADMIN_IP_END": "192.168.1.10",
    "GADNET_HOSTNAME": "gadnet.lan",
}


class Env:
    def __init__(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Any) -> None:
        self.db = FakeDB()
        self.conf = dict(CONF)
        self.flat = True
        self.requests: list[list[str]] = []
        self.fail_next: str | None = None
        monkeypatch.setattr(service, "db", self.db)
        monkeypatch.setattr(ca, "db", self.db)
        monkeypatch.setattr(
            service, "_get_system_value", lambda k, d=None: self.conf.get(k, d)
        )
        monkeypatch.setattr(service, "router_hostname", lambda: "gadnet.lan")
        monkeypatch.setattr(service, "_flat_mode", lambda: self.flat)
        host = tmp_path / "host.pub"
        pub = ed25519.Ed25519PrivateKey.generate().public_key()
        host.write_bytes(
            pub.public_bytes(
                serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
            )
            + b" gadnet-host\n"
        )
        monkeypatch.setattr(service, "HOST_KEY_PUB", str(host))
        self.proc = tmp_path / "proc"
        self.proc.mkdir()
        monkeypatch.setattr(service, "PROC_ROOT", str(self.proc))
        monkeypatch.setattr(service, "SSHD_PIDFILE", str(tmp_path / "sshd.pid"))
        self.ak_dir = tmp_path / "authorized_keys"
        monkeypatch.setattr(service, "AUTHORIZED_KEYS_DIR", str(self.ak_dir))

        async def fake_apply(lines: list[str]) -> apply.ApplyResult:
            self.requests.append(lines)
            if self.fail_next:
                detail, self.fail_next = self.fail_next, None
                raise apply.SshApplyError(detail)
            return apply.ApplyResult(detail="applied", executed=True)

        monkeypatch.setattr(service, "run_apply", fake_apply)
        from api.infrastructure.system import lbu_debounce

        self.pending_commits: list[str] = []
        monkeypatch.setattr(
            lbu_debounce, "schedule_lbu_commit_debounced", self.pending_commits.append
        )

    @property
    def last(self) -> list[str]:
        return self.requests[-1]

    def process(self, pid: int, start: int, comm: str = "sshd-session") -> None:
        d = self.proc / str(pid)
        d.mkdir(exist_ok=True)
        rest = " ".join(["0"] * 18 + [str(start), "0", "0"])
        (d / "stat").write_text(f"{pid} ({comm} x) S {rest}\n", encoding="ascii")


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch, tmp_path: Any) -> Env:
    return Env(monkeypatch, tmp_path)


def _key_line(comment: str = "laptop") -> str:
    pub = ed25519.Ed25519PrivateKey.generate().public_key()
    return (
        pub.public_bytes(
            serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
        ).decode()
        + " "
        + comment
    )


def _lines(prefix: str, lines: list[str]) -> list[str]:
    return [line[len(prefix) :] for line in lines if line.startswith(prefix)]


@pytest.mark.asyncio
async def test_flat_mode_listens_on_the_router_and_accepts_the_admin_range(
    env: Env,
) -> None:
    lines = await service.build_request()
    assert _lines("LISTEN=", lines) == ["192.168.1.1"]
    assert _lines("FROM=", lines) == [
        "192.168.1.2/31",
        "192.168.1.4/30",
        "192.168.1.8/31",
        "192.168.1.10/32",
    ]
    assert "ENABLED=0" in lines and "ALLOW_ROOT=0" in lines and "ADMIN_DOAS=0" in lines
    assert _lines("CA=", lines)[0].startswith("ssh-ed25519 ")


@pytest.mark.asyncio
async def test_vlan_mode_adds_the_admin_gateway_and_subnet(env: Env) -> None:
    env.flat = False
    lines = await service.build_request()
    assert _lines("LISTEN=", lines) == ["192.168.1.1", "192.168.5.1"]
    assert _lines("FROM=", lines) == ["192.168.5.0/24"]


def test_admin_zone_unknown_fails_closed(env: Env) -> None:
    env.conf["FLAT_ADMIN_IP_START"] = ""
    with pytest.raises(service.SshAccessError) as err:
        service.admin_networks()
    assert err.value.code == "admin_zone_unknown"
    assert service.in_admin_zone("192.168.1.3") is False
    env.conf["FLAT_ADMIN_IP_START"] = "192.168.1.2"
    assert service.in_admin_zone("192.168.1.3")
    assert not service.in_admin_zone("192.168.1.50")
    assert not service.in_admin_zone("not-an-ip")


def test_digest_ignores_nonce_kills_and_password() -> None:
    a = ["NONCE=1", "ENABLED=1", "KILL_ALL=1", "ADMIN_PASSWORD=x", "PERSIST=0"]
    b = ["NONCE=2", "ENABLED=1"]
    assert service.state_digest(a) == service.state_digest(b)
    assert service.state_digest(b) != service.state_digest(["NONCE=2", "ENABLED=0"])


@pytest.mark.asyncio
@pytest.mark.parametrize("account", ["admin", "root"])
@pytest.mark.parametrize("source", ["generated", "uploaded"])
async def test_permanent_key_has_no_expiry_until_revoked(
    env: Env, monkeypatch: pytest.MonkeyPatch, account: str, source: str
) -> None:
    store = AsyncMock(wraps=env.db.set)
    monkeypatch.setattr(env.db, "set", store)
    row = await service.add_key(
        account=account,
        public_key=_key_line(),
        comment="permanent",
        source=source,
        verify_required=False,
        actor="michal",
    )
    key = f"{service.KEY_PREFIX}{row['id']}"
    writes = [call for call in store.await_args_list if call.args[0] == key]
    assert len(writes) == 1
    assert writes[0].kwargs.get("expire") is None
    assert len(writes[0].args) == 2

    monkeypatch.setattr(service.time, "time", lambda: row["created_at"] + 366 * 86400)
    assert [k["id"] for k in await service.list_keys()] == [row["id"]]
    await service.delete_key(row["id"])
    assert await service.list_keys() == []
    assert _lines("KILL_FP=", env.last) == [row["fingerprint"]]
    assert _lines("REVOKE_KEY=", env.last)


@pytest.mark.asyncio
async def test_add_key_renders_it_and_records_who(env: Env) -> None:
    row = await service.add_key(
        account="admin",
        public_key=_key_line(),
        comment="desk",
        source="generated",
        verify_required=False,
        actor="michal",
    )
    assert row["comment"] == "desk" and row["source"] == "generated"
    assert row["created_by"] == "michal"
    keys = _lines("KEY=", env.last)
    assert len(keys) == 1 and keys[0].startswith("admin ssh-ed25519 ")
    assert keys[0].endswith(" " + row["id"])
    assert env.db.data[service.APPLIED_KEY] == service.state_digest(env.last)
    assert "PERSIST=0" in env.last
    assert row["persistence_pending"] is True
    assert env.pending_commits == ["ssh access"]


@pytest.mark.asyncio
async def test_a_key_that_did_not_land_is_not_kept(env: Env) -> None:
    env.fail_next = "sshd rejected the configuration"
    with pytest.raises(service.SshAccessError) as err:
        await service.add_key(
            account="admin",
            public_key=_key_line(),
            comment="",
            source="uploaded",
            verify_required=False,
            actor="michal",
        )
    assert err.value.status == 502 and err.value.code == "apply_failed"
    assert await service.list_keys() == []


@pytest.mark.asyncio
async def test_key_stays_usable_but_reports_a_failed_overlay_commit(
    env: Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def failed_commit(lines: list[str]) -> apply.ApplyResult:
        return apply.ApplyResult(detail="applied; overlay commit failed", executed=True)

    monkeypatch.setattr(service, "run_apply", failed_commit)
    row = await service.add_key(
        account="root",
        public_key=_key_line(),
        comment="desk",
        source="generated",
        verify_required=False,
        actor="michal",
    )
    assert row["persistence_saved"] is False
    assert len(await service.list_keys()) == 1


@pytest.mark.asyncio
async def test_duplicate_limit_and_pin_rules(env: Env) -> None:
    line = _key_line()
    await service.add_key(
        account="admin",
        public_key=line,
        comment="",
        source="uploaded",
        verify_required=False,
        actor="a",
    )
    with pytest.raises(service.SshAccessError) as err:
        await service.add_key(
            account="root",
            public_key=line,
            comment="",
            source="uploaded",
            verify_required=False,
            actor="a",
        )
    assert err.value.code == "duplicate_key"
    with pytest.raises(service.SshAccessError) as err:
        await service.add_key(
            account="admin",
            public_key=_key_line(),
            comment="",
            source="uploaded",
            verify_required=True,
            actor="a",
        )
    assert err.value.code == "verify_needs_security_key"
    with pytest.raises(service.SshAccessError) as err:
        await service.add_key(
            account="operator",
            public_key=_key_line(),
            comment="",
            source="uploaded",
            verify_required=False,
            actor="a",
        )
    assert err.value.code == "bad_account"
    env.conf["SSH_KEYS_MAX"] = "1"
    with pytest.raises(service.SshAccessError) as err:
        await service.add_key(
            account="admin",
            public_key=_key_line(),
            comment="",
            source="uploaded",
            verify_required=False,
            actor="a",
        )
    assert err.value.code == "too_many_keys"


@pytest.mark.asyncio
async def test_root_keys_reach_sshd_only_with_root_login_on(env: Env) -> None:
    await service.add_key(
        account="root",
        public_key=_key_line(),
        comment="",
        source="uploaded",
        verify_required=False,
        actor="a",
    )
    assert _lines("KEY=", env.last) == []
    await service.set_enabled(enabled=True, allow_root=True)
    assert "ALLOW_ROOT=1" in env.last
    assert _lines("KEY=", env.last)[0].startswith("root ")


@pytest.mark.asyncio
async def test_root_login_needs_a_root_key(env: Env) -> None:
    with pytest.raises(service.SshAccessError) as err:
        await service.set_enabled(enabled=True, allow_root=True)
    assert err.value.code == "no_root_key"


@pytest.mark.asyncio
async def test_deleted_key_is_revoked_and_its_sessions_end(env: Env) -> None:
    line = _key_line()
    row = await service.add_key(
        account="admin",
        public_key=line,
        comment="",
        source="uploaded",
        verify_required=False,
        actor="a",
    )
    await service.delete_key(row["id"])
    assert _lines("KEY=", env.last) == []
    assert _lines("REVOKE_KEY=", env.last) == [" ".join(line.split()[:2])]
    assert _lines("KILL_FP=", env.last) == [row["fingerprint"]]
    with pytest.raises(service.SshAccessError) as err:
        await service.add_key(
            account="admin",
            public_key=line,
            comment="",
            source="uploaded",
            verify_required=False,
            actor="a",
        )
    assert err.value.code == "key_revoked"


@pytest.mark.asyncio
async def test_turning_on_that_fails_is_undone_and_off_ends_sessions(env: Env) -> None:
    env.fail_next = "sshd did not start"
    with pytest.raises(service.SshAccessError):
        await service.set_enabled(enabled=True, allow_root=False)
    assert (await service.status("192.168.1.3"))["enabled"] is False
    await service.set_enabled(enabled=True, allow_root=False)
    assert "ENABLED=1" in env.last and "KILL_ALL=1" not in env.last
    await service.set_enabled(enabled=False, allow_root=False)
    assert "ENABLED=0" in env.last and "KILL_ALL=1" in env.last


@pytest.mark.asyncio
async def test_session_only_when_on_and_from_the_admin_zone(env: Env) -> None:
    kwargs = {
        "account": "admin",
        "minutes": 60,
        "public_key": _key_line(),
        "actor": "michal",
    }
    with pytest.raises(service.SshAccessError) as err:
        await service.issue_session(client_ip="192.168.1.3", **kwargs)
    assert err.value.code == "ssh_disabled"
    await service.set_enabled(enabled=True, allow_root=False)
    with pytest.raises(service.SshAccessError) as err:
        await service.issue_session(client_ip="192.168.1.77", **kwargs)
    assert err.value.status == 403 and err.value.code == "not_admin_zone"
    with pytest.raises(service.SshAccessError) as err:
        await service.issue_session(
            client_ip="192.168.1.3", **{**kwargs, "account": "root"}
        )
    assert err.value.code == "root_disabled"
    with pytest.raises(service.SshAccessError) as err:
        await service.issue_session(
            client_ip="192.168.1.3", **{**kwargs, "minutes": 100000}
        )
    assert err.value.code == "bad_duration"

    issued = await service.issue_session(client_ip="192.168.1.3", **kwargs)
    assert issued["source_address"] == "192.168.1.3"
    assert issued["known_hosts"].startswith(service.HOST_KEY_ALIAS + " ssh-ed25519 ")
    assert issued["host"] == "gadnet.lan" and issued["port"] == 22
    assert [s["serial"] for s in await service.list_sessions()] == [issued["serial"]]


@pytest.mark.asyncio
async def test_revoked_session_is_in_the_krl_and_killed(env: Env) -> None:
    await service.set_enabled(enabled=True, allow_root=False)
    issued = await service.issue_session(
        account="admin",
        minutes=15,
        public_key=_key_line(),
        client_ip="192.168.1.3",
        actor="michal",
    )
    await service.revoke_session(issued["serial"])
    assert _lines("REVOKE_SERIAL=", env.last) == [str(issued["serial"])]
    assert _lines("KILL_SERIAL=", env.last) == [str(issued["serial"])]
    assert await service.list_sessions() == []


@pytest.mark.asyncio
async def test_expired_serials_leave_the_krl(env: Env) -> None:
    env.db.data[service.REVOKED_KEY] = {
        "serials": {"5": int(time.time()) - 10, "6": int(time.time()) + 600},
        "keys": [],
    }
    lines = await service.build_request()
    assert _lines("REVOKE_SERIAL=", lines) == ["6"]


@pytest.mark.asyncio
async def test_doas_password_is_sent_once_and_never_stored(env: Env) -> None:
    password = await service.set_admin_password()
    assert len(password) == service.ADMIN_PASSWORD_LENGTH and password.isalnum()
    assert f"ADMIN_PASSWORD={password}" in env.last and "ADMIN_DOAS=1" in env.last
    assert password not in repr(env.db.data)
    assert env.db.data[service.APPLIED_KEY] == service.state_digest(
        await service.build_request()
    )
    await service.clear_admin_password()
    assert "ADMIN_DOAS=0" in env.last and "ADMIN_PASSWORD_RANDOM=1" in env.last


@pytest.mark.asyncio
async def test_withdraw_all_ends_every_grant(env: Env) -> None:
    await service.set_enabled(enabled=True, allow_root=False)
    await service.add_key(
        account="admin",
        public_key=_key_line(),
        comment="",
        source="uploaded",
        verify_required=False,
        actor="a",
    )
    issued = await service.issue_session(
        account="admin",
        minutes=15,
        public_key=_key_line(),
        client_ip="192.168.1.3",
        actor="a",
    )
    await service.set_admin_password()
    assert await service.withdraw_all("emergency recovery") is True
    last = env.last
    assert "ENABLED=0" in last and "ADMIN_DOAS=0" in last and "KILL_ALL=1" in last
    assert "ADMIN_PASSWORD_RANDOM=1" in last
    assert _lines("KEY=", last) == []
    assert str(issued["serial"]) in _lines("REVOKE_SERIAL=", last)
    assert await service.list_keys() == [] and await service.list_sessions() == []


@pytest.mark.asyncio
async def test_withdraw_for_user_keeps_other_admins_keys(env: Env) -> None:
    await service.set_enabled(enabled=True, allow_root=False)
    mine = await service.add_key(
        account="admin",
        public_key=_key_line(),
        comment="",
        source="uploaded",
        verify_required=False,
        actor="alice",
    )
    theirs = await service.add_key(
        account="admin",
        public_key=_key_line(),
        comment="",
        source="uploaded",
        verify_required=False,
        actor="bob",
    )
    assert await service.withdraw_for_user("alice", "admin role removed") is True
    assert [r["id"] for r in await service.list_keys()] == [theirs["id"]]
    assert _lines("KILL_FP=", env.last) == [mine["fingerprint"]]
    count = len(env.requests)
    assert await service.withdraw_for_user("nobody", "account deleted") is True
    assert len(env.requests) == count


@pytest.mark.asyncio
async def test_withdrawal_never_raises(env: Env) -> None:
    await service.set_enabled(enabled=True, allow_root=False)
    env.fail_next = "helper exit 1"
    assert await service.withdraw_all("emergency recovery") is False


@pytest.mark.asyncio
async def test_converge_skips_a_settled_off_state_and_reloads_without_commit(
    env: Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    from api.infrastructure.system import lbu_debounce

    asked: list[str] = []
    monkeypatch.setattr(lbu_debounce, "request_startup_lbu_commit", asked.append)
    await service.converge()
    assert len(env.requests) == 1 and "PERSIST=0" in env.last
    assert asked == ["ssh access"]
    await service.converge()
    assert len(env.requests) == 1
    await service.set_enabled(enabled=True, allow_root=False)
    await service.converge()
    assert "PERSIST=0" in env.last
    assert asked == ["ssh access"]


@pytest.mark.asyncio
async def test_converge_persists_a_regenerated_host_key_even_with_same_grants(
    env: Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    from api.infrastructure.system import lbu_debounce

    asked: list[str] = []
    monkeypatch.setattr(lbu_debounce, "request_startup_lbu_commit", asked.append)
    await service.set_enabled(enabled=True, allow_root=False)
    host = Path(service.HOST_KEY_PUB)
    host.unlink()

    async def recreate_host(lines: list[str]) -> apply.ApplyResult:
        env.requests.append(lines)
        host.write_text(_key_line(), encoding="ascii")
        return apply.ApplyResult(detail="applied", executed=True)

    monkeypatch.setattr(service, "run_apply", recreate_host)
    await service.converge()
    assert "PERSIST=0" in env.last
    assert asked == ["ssh access"]


@pytest.mark.asyncio
async def test_note_login_stamps_the_key(env: Env) -> None:
    row = await service.add_key(
        account="admin",
        public_key=_key_line(),
        comment="desk",
        source="uploaded",
        verify_required=False,
        actor="a",
    )
    used = await service.note_login(fingerprint=row["fingerprint"], serial=None)
    assert used and used["last_used_at"]
    assert await service.note_login(fingerprint="SHA256:none", serial=None) is None


async def _admin_key(actor: str = "a", account: str = "admin") -> dict[str, Any]:
    return await service.add_key(
        account=account,
        public_key=_key_line(),
        comment="",
        source="uploaded",
        verify_required=False,
        actor=actor,
    )


@pytest.mark.asyncio
async def test_a_deleted_key_ends_its_recorded_shell_by_pid(env: Env) -> None:
    row = await _admin_key()
    other = await _admin_key()
    env.process(4100, 777)
    env.process(4200, 888)
    await service.note_login(
        fingerprint=row["fingerprint"], serial=None, account="admin", pid=4100
    )
    await service.note_login(
        fingerprint=other["fingerprint"], serial=None, account="admin", pid=4200
    )
    await service.note_login(
        fingerprint=row["fingerprint"], serial=None, account="admin", pid=4300
    )
    await service.delete_key(row["id"])
    assert _lines("KILL_PID=", env.last) == ["4100:777"]


@pytest.mark.asyncio
async def test_a_reused_pid_is_never_named(env: Env) -> None:
    row = await _admin_key()
    env.process(4100, 777)
    await service.note_login(
        fingerprint=row["fingerprint"], serial=None, account="admin", pid=4100
    )
    env.process(4100, 999)
    await service.delete_key(row["id"])
    assert _lines("KILL_PID=", env.last) == []
    assert await env.db.keys(f"{service.LIVE_PREFIX}*") == []


@pytest.mark.asyncio
async def test_a_revoked_session_ends_its_shell_by_pid(env: Env) -> None:
    await service.set_enabled(enabled=True, allow_root=False)
    issued = await service.issue_session(
        account="admin",
        minutes=15,
        public_key=_key_line(),
        client_ip="192.168.1.3",
        actor="a",
    )
    env.process(5100, 42)
    await service.note_login(
        fingerprint="SHA256:" + "A" * 43,
        serial=issued["serial"],
        account="admin",
        pid=5100,
    )
    await service.revoke_session(issued["serial"])
    assert _lines("KILL_PID=", env.last) == ["5100:42"]
    assert _lines("KILL_SERIAL=", env.last) == [str(issued["serial"])]


@pytest.mark.asyncio
async def test_root_off_ends_root_shells_and_revokes_root_sessions(env: Env) -> None:
    root_key = await _admin_key(account="root")
    await service.set_enabled(enabled=True, allow_root=True)
    root_session = await service.issue_session(
        account="root",
        minutes=15,
        public_key=_key_line(),
        client_ip="192.168.1.3",
        actor="a",
    )
    admin_session = await service.issue_session(
        account="admin",
        minutes=15,
        public_key=_key_line(),
        client_ip="192.168.1.3",
        actor="a",
    )
    env.process(6100, 1)
    env.process(6200, 2)
    await service.note_login(
        fingerprint=root_key["fingerprint"], serial=None, account="root", pid=6100
    )
    await service.note_login(
        fingerprint="SHA256:" + "B" * 43,
        serial=admin_session["serial"],
        account="admin",
        pid=6200,
    )
    await service.set_enabled(enabled=True, allow_root=False)
    last = env.last
    assert "ALLOW_ROOT=0" in last and "KILL_ALL=1" not in last
    assert _lines("KILL_PID=", last) == ["6100:1"]
    assert _lines("REVOKE_SERIAL=", last) == [str(root_session["serial"])]
    assert [s["serial"] for s in await service.list_sessions()] == [
        admin_session["serial"]
    ]


@pytest.mark.asyncio
async def test_ssh_off_revokes_every_session_certificate(env: Env) -> None:
    await service.set_enabled(enabled=True, allow_root=False)
    issued = await service.issue_session(
        account="admin",
        minutes=15,
        public_key=_key_line(),
        client_ip="192.168.1.3",
        actor="a",
    )
    await service.set_enabled(enabled=False, allow_root=False)
    assert "KILL_ALL=1" in env.last
    assert _lines("REVOKE_SERIAL=", env.last) == [str(issued["serial"])]
    await service.set_enabled(enabled=True, allow_root=False)
    assert _lines("REVOKE_SERIAL=", env.last) == [str(issued["serial"])]


@pytest.mark.asyncio
async def test_withdraw_all_reaches_the_helper_after_a_redis_wipe(env: Env) -> None:
    assert await service.withdraw_all("emergency recovery") is True
    assert env.requests == []
    env.ak_dir.mkdir()
    (env.ak_dir / "admin").write_text("restrict ssh-ed25519 AAAA k\n", encoding="ascii")
    assert await service.withdraw_all("emergency recovery") is True
    assert "KILL_ALL=1" in env.last and "ENABLED=0" in env.last
