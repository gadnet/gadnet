from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import secrets
import time
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import psutil

from ...core.config import _get_system_value, router_hostname
from ...core.database import db
from ...infrastructure.logging.logger_factory import get_module_logger
from . import ca
from .apply import ApplyResult, SshApplyError, run_apply
from .keys import PublicKey, SshKeyError, clean_comment, parse_public_key

logger = get_module_logger(__name__)

CONFIG_KEY = "ssh:config"
KEY_PREFIX = "ssh:key:"
SESSION_PREFIX = "ssh:session:"
REVOKED_KEY = "ssh:revoked"
LIVE_PREFIX = "ssh:live:"
LIVE_TTL_SECONDS = 30 * 86400
_SSH_OBSERVATION_BATCH_SIZE = 100
_SSH_OBSERVATION_SCAN_COUNT = 1024
PROC_ROOT = "/proc"
AUTHORIZED_KEYS_DIR = "/etc/ssh/gadnet/authorized_keys"
APPLIED_KEY = "ssh:applied"
ACCOUNTS = ("admin", "root")
HOST_KEY_PUB = "/etc/ssh/ssh_host_ed25519_key.pub"
SSHD_PIDFILE = "/run/sshd.pid"
HOST_KEY_ALIAS = "gadnet-router"
REVOKED_KEYS_KEPT = 256
ADMIN_PASSWORD_LENGTH = 24
_PASSWORD_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"


class SshAccessError(Exception):

    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


def _int_setting(key: str, default: int, low: int, high: int) -> int:
    try:
        value = int(str(_get_system_value(key, str(default))).strip())
    except (TypeError, ValueError):
        return default
    return max(low, min(high, value))


def session_max_minutes() -> int:
    return _int_setting("SSH_SESSION_MAX_MINUTES", 480, 15, 1440)


def session_default_minutes() -> int:
    return min(
        _int_setting("SSH_SESSION_DEFAULT_MINUTES", 60, 5, 1440), session_max_minutes()
    )


def keys_max() -> int:
    return _int_setting("SSH_KEYS_MAX", 10, 1, 32)


def _ipv4(value: str) -> str | None:
    try:
        return str(ipaddress.IPv4Address(str(value).strip()))
    except (ipaddress.AddressValueError, ValueError):
        return None


def _flat_mode() -> bool:
    from ...network.dns_filter.encrypted_dns_zones import is_flat_mode

    return is_flat_mode()


def listen_addresses() -> list[str]:
    out: list[str] = []
    router_ip = _ipv4(_get_system_value("ROUTER_IP", ""))
    if router_ip:
        out.append(router_ip)
    if not _flat_mode():
        gateway = _ipv4(_get_system_value("ADMIN_GATEWAY", ""))
        if gateway and gateway not in out:
            out.append(gateway)
    if not out:
        raise SshAccessError(503, "no_listen_address", "ROUTER_IP is not configured.")
    return out


def admin_networks() -> list[ipaddress.IPv4Network]:
    try:
        if _flat_mode():
            first = ipaddress.IPv4Address(_get_system_value("FLAT_ADMIN_IP_START", ""))
            last = ipaddress.IPv4Address(_get_system_value("FLAT_ADMIN_IP_END", ""))
            if last < first:
                raise ValueError("range end precedes start")
            return list(ipaddress.summarize_address_range(first, last))
        return [
            ipaddress.IPv4Network(_get_system_value("ADMIN_SUBNET", ""), strict=False)
        ]
    except (
        ipaddress.AddressValueError,
        ipaddress.NetmaskValueError,
        ValueError,
    ) as exc:
        raise SshAccessError(
            503, "admin_zone_unknown", "The admin zone's addresses are not configured."
        ) from exc


def admin_zone_membership(client_ip: str | None) -> bool | None:
    try:
        addr = ipaddress.IPv4Address(str(client_ip or ""))
    except (ipaddress.AddressValueError, ValueError):
        return None
    try:
        networks = admin_networks()
    except SshAccessError:
        return None
    return any(addr in net for net in networks)


def in_admin_zone(client_ip: str | None) -> bool:
    return admin_zone_membership(client_ip) is True


def _decode_config(stored: object) -> dict[str, bool]:
    base = {"enabled": False, "allow_root": False, "admin_doas": False}
    if isinstance(stored, dict):
        base.update({k: bool(stored.get(k)) for k in base})
    return base


async def _config() -> dict[str, Any]:
    return _decode_config(await db.get(CONFIG_KEY))


async def read_access_switches() -> dict[str, bool]:
    (stored,) = await db.mget_confirmed_records([CONFIG_KEY])
    if stored is not None and not isinstance(stored, dict):
        raise SshAccessError(503, "storage", "Cannot read the SSH settings.")
    return _decode_config(stored)


async def _save_config(cfg: dict[str, Any]) -> None:
    if await db.set(CONFIG_KEY, {**cfg, "updated_at": int(time.time())}) is False:
        raise SshAccessError(503, "storage", "Cannot save the SSH settings.")


async def list_keys() -> list[dict[str, Any]]:
    names = sorted(await db.keys(f"{KEY_PREFIX}*"))
    rows = await db.mget(names) if names else []
    keys = [r for r in rows if isinstance(r, dict) and r.get("id")]
    return sorted(keys, key=lambda r: (r.get("created_at", 0), r["id"]))


async def list_sessions() -> list[dict[str, Any]]:
    names = sorted(await db.keys(f"{SESSION_PREFIX}*"))
    rows = await db.mget(names) if names else []
    now = int(time.time())
    live = [
        r
        for r in rows
        if isinstance(r, dict)
        and r.get("serial")
        and int(r.get("valid_before", 0)) > now
    ]
    return sorted(live, key=lambda r: int(r["serial"]))


async def _confirmed_ssh_records(prefix: str) -> AsyncIterator[tuple[str, Any]]:
    seen: set[str] = set()
    async for page in db.iter_confirmed_key_batches(
        f"{prefix}*", _SSH_OBSERVATION_SCAN_COUNT
    ):
        names = sorted(set(page) - seen)
        seen.update(names)
        for offset in range(0, len(names), _SSH_OBSERVATION_BATCH_SIZE):
            batch = names[offset : offset + _SSH_OBSERVATION_BATCH_SIZE]
            rows = await db.mget_confirmed_records(batch)
            for name, row in zip(batch, rows, strict=True):
                if row is not None:
                    yield name, row


async def read_temporary_ssh_summary() -> tuple[int, int | None, bool]:
    (revocations,) = await db.mget_confirmed_records([REVOKED_KEY])
    if revocations is None:
        revoked = {}
    elif isinstance(revocations, dict) and isinstance(
        serials := revocations.get("serials", {}), dict
    ):
        revoked = serials
    else:
        raise SshAccessError(503, "storage", "Cannot read SSH revocations.")
    now = int(time.time())
    valid = 0
    next_expiry = None
    complete = True
    async for name, row in _confirmed_ssh_records(SESSION_PREFIX):
        if not isinstance(row, dict):
            complete = False
            continue
        serial = row.get("serial")
        start, end = row.get("valid_after"), row.get("valid_before")
        if (
            type(serial) is not int
            or serial < 1
            or name != f"{SESSION_PREFIX}{serial}"
            or type(start) is not int
            or type(end) is not int
            or start >= end
        ):
            complete = False
            continue
        if str(serial) not in revoked and start <= now < end:
            valid += 1
            next_expiry = end if next_expiry is None else min(next_expiry, end)
    return valid, next_expiry, complete


async def _revoked() -> dict[str, Any]:
    stored = await db.get(REVOKED_KEY)
    serials: dict[str, int] = {}
    keys: list[str] = []
    if isinstance(stored, dict):
        serials = {str(k): int(v) for k, v in (stored.get("serials") or {}).items()}
        keys = [str(k) for k in (stored.get("keys") or [])]
    now = int(time.time())
    serials = {k: v for k, v in serials.items() if v > now}
    return {"serials": serials, "keys": keys[-REVOKED_KEYS_KEPT:]}


async def _save_revoked(revoked: dict[str, Any]) -> None:
    await db.set(REVOKED_KEY, revoked)


def _process_stat_fields(pid: int) -> list[str]:
    stat = Path(PROC_ROOT, str(pid), "stat").read_text(encoding="ascii")
    return stat.rsplit(")", 1)[1].split()


def _proc_start_time(pid: int) -> int | None:
    try:
        return int(_process_stat_fields(int(pid))[19])
    except (OSError, ValueError, IndexError, UnicodeDecodeError):
        return None


def _observe_login_processes(rows: list[tuple[int, int, int]]) -> tuple[int, bool]:
    if not rows:
        return 0, True
    boot_time = int(psutil.boot_time())
    active = 0
    complete = True
    for pid, start, seen_at in rows:
        if seen_at < boot_time:
            continue
        try:
            fields = _process_stat_fields(pid)
            if fields[0] != "Z" and int(fields[19]) == start:
                active += 1
        except FileNotFoundError:
            continue
        except (OSError, ValueError, IndexError):
            complete = False
    return active, complete


async def read_active_ssh_summary() -> tuple[int, bool]:
    rows = []
    complete = True
    async for name, row in _confirmed_ssh_records(LIVE_PREFIX):
        if not isinstance(row, dict):
            complete = False
            continue
        pid, start, seen_at = row.get("pid"), row.get("start"), row.get("seen_at")
        if (
            type(pid) is not int
            or pid <= 0
            or name != f"{LIVE_PREFIX}{pid}"
            or type(start) is not int
            or start <= 0
            or type(seen_at) is not int
        ):
            complete = False
            continue
        rows.append((pid, start, seen_at))
    count, proc_complete = await asyncio.to_thread(_observe_login_processes, rows)
    return count, complete and proc_complete


async def _live_logins() -> list[dict[str, Any]]:
    names = sorted(await db.keys(f"{LIVE_PREFIX}*"))
    rows = await db.mget(names) if names else []
    live: list[dict[str, Any]] = []
    for name, row in zip(names, rows, strict=False):
        if not isinstance(row, dict) or not row.get("pid"):
            continue
        if _proc_start_time(int(row["pid"])) != row.get("start"):
            await db.delete(name)
            continue
        live.append(row)
    return live


async def _kill_pids(
    *,
    serials: tuple[int, ...] = (),
    fingerprints: tuple[str, ...] = (),
    accounts: tuple[str, ...] = (),
) -> tuple[str, ...]:
    wanted_serials = {int(s) for s in serials}
    out = []
    for row in await _live_logins():
        serial = row.get("serial")
        if (
            (serial is not None and int(serial) in wanted_serials)
            or (serial is None and row.get("fingerprint") in fingerprints)
            or row.get("account") in accounts
        ):
            out.append(f"{int(row['pid'])}:{int(row['start'])}")
    return tuple(out)


def _revoke_sessions(
    revoked: dict[str, Any], sessions: list[dict[str, Any]]
) -> tuple[int, ...]:
    for rec in sessions:
        revoked["serials"][str(rec["serial"])] = (
            int(rec.get("valid_before", 0)) or int(time.time()) + 86400
        )
    return tuple(int(rec["serial"]) for rec in sessions)


def _keys_on_disk() -> bool:
    try:
        return any(p.stat().st_size > 0 for p in Path(AUTHORIZED_KEYS_DIR).iterdir())
    except OSError:
        return False


async def build_request(
    *,
    cfg: dict[str, Any] | None = None,
    keys: list[dict[str, Any]] | None = None,
    revoked: dict[str, Any] | None = None,
    kill_serials: tuple[int, ...] = (),
    kill_fingerprints: tuple[str, ...] = (),
    kill_pids: tuple[str, ...] = (),
    kill_all: bool = False,
    admin_password: str | None = None,
    admin_password_random: bool = False,
    persist: bool = True,
) -> list[str]:
    cfg = cfg if cfg is not None else await _config()
    keys = keys if keys is not None else await list_keys()
    revoked = revoked if revoked is not None else await _revoked()
    allow_root = bool(cfg["allow_root"])
    lines = [
        f"NONCE={secrets.token_hex(16)}",
        f"ENABLED={1 if cfg['enabled'] else 0}",
        f"ALLOW_ROOT={1 if allow_root else 0}",
    ]
    lines += [f"LISTEN={ip}" for ip in listen_addresses()]
    lines += [f"FROM={net.with_prefixlen}" for net in admin_networks()]
    lines.append(f"CA={await ca.public_key()}")
    for row in keys:
        if row.get("account") == "root" and not allow_root:
            continue
        line = f"KEY={row['account']} {row['algorithm']} {row['blob']} {row['id']}"
        if row.get("verify_required"):
            line += " verify"
        lines.append(line)
    lines += [f"REVOKE_SERIAL={s}" for s in sorted(revoked["serials"], key=int)]
    lines += [f"REVOKE_KEY={k}" for k in revoked["keys"]]
    lines += [f"KILL_SERIAL={int(s)}" for s in kill_serials]
    lines += [f"KILL_FP={fp}" for fp in kill_fingerprints]
    lines += [f"KILL_PID={entry}" for entry in kill_pids]
    if kill_all:
        lines.append("KILL_ALL=1")
    lines.append(f"ADMIN_DOAS={1 if cfg['admin_doas'] else 0}")
    if admin_password:
        lines.append(f"ADMIN_PASSWORD={admin_password}")
    elif admin_password_random:
        lines.append("ADMIN_PASSWORD_RANDOM=1")
    if not persist:
        lines.append("PERSIST=0")
    return lines


_VOLATILE = ("NONCE=", "KILL_", "ADMIN_PASSWORD", "PERSIST=")


def state_digest(lines: list[str]) -> str:
    stable = [line for line in lines if not line.startswith(_VOLATILE)]
    return hashlib.sha256("\n".join(stable).encode("utf-8")).hexdigest()


async def _apply(**kwargs: Any) -> ApplyResult:
    try:
        persist = kwargs.pop("persist", True)
        lines = await build_request(**kwargs, persist=False)
        result = await run_apply(lines)
        if result.executed:
            await db.set(APPLIED_KEY, state_digest(lines))
            if persist:
                from ...infrastructure.system.lbu_debounce import (
                    schedule_lbu_commit_debounced,
                )

                schedule_lbu_commit_debounced("ssh access")
        return result
    except ca.SshCaError as exc:
        raise SshAccessError(503, "ca_unavailable", str(exc)) from exc
    except SshApplyError as exc:
        raise SshAccessError(502, "apply_failed", exc.detail) from exc


def host_key() -> dict[str, str] | None:
    try:
        text = Path(HOST_KEY_PUB).read_text(encoding="ascii").strip()
        parsed = parse_public_key(text)
    except (OSError, SshKeyError, UnicodeDecodeError):
        return None
    return {
        "line": parsed.line(),
        "fingerprint": parsed.fingerprint,
        "known_hosts": f"{HOST_KEY_ALIAS} {parsed.line()}",
    }


def sshd_running() -> bool:
    try:
        pid = int(Path(SSHD_PIDFILE).read_text(encoding="ascii").strip())
        return Path(f"/proc/{pid}").exists()
    except (OSError, ValueError):
        return False


def sshd_process_observation() -> bool | None:
    try:
        pid = int(Path(SSHD_PIDFILE).read_text(encoding="ascii").strip())
        if pid <= 0:
            return None
        name = Path(PROC_ROOT, str(pid), "comm").read_text(encoding="ascii").strip()
    except FileNotFoundError:
        return False
    except (OSError, ValueError):
        return None
    return name == "sshd"


def _public_key_row(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": row["id"],
        "account": row.get("account"),
        "algorithm": row.get("algorithm"),
        "fingerprint": row.get("fingerprint"),
        "comment": row.get("comment", ""),
        "source": row.get("source", "uploaded"),
        "verify_required": bool(row.get("verify_required")),
        "created_by": row.get("created_by"),
        "created_at": row.get("created_at"),
        "last_used_at": row.get("last_used_at"),
    }


async def status(client_ip: str | None) -> dict[str, Any]:
    from ...infrastructure.system.lbu_debounce import lbu_commit_pending

    cfg = await _config()
    try:
        listen = listen_addresses()
        zone_known = True
        caller_in_zone = in_admin_zone(client_ip)
    except SshAccessError:
        listen, zone_known, caller_in_zone = [], False, False
    return {
        **cfg,
        "running": sshd_running(),
        "host": router_hostname(),
        "host_key_alias": HOST_KEY_ALIAS,
        "host_key": host_key(),
        "persistence_pending": lbu_commit_pending(),
        "listen": listen,
        "admin_zone_known": zone_known,
        "caller_in_admin_zone": caller_in_zone,
        "keys": [_public_key_row(r) for r in await list_keys()],
        "sessions": await list_sessions(),
        "keys_max": keys_max(),
        "session_max_minutes": session_max_minutes(),
        "session_default_minutes": session_default_minutes(),
    }


async def set_enabled(*, enabled: bool, allow_root: bool) -> dict[str, Any]:
    old = await _config()
    cfg = {**old, "enabled": enabled, "allow_root": allow_root and enabled}
    if allow_root and not any(r.get("account") == "root" for r in await list_keys()):
        raise SshAccessError(
            409,
            "no_root_key",
            "Add a key for the root account before allowing root login.",
        )
    await _save_config(cfg)
    turning_off = old["enabled"] and not enabled
    root_off = old["allow_root"] and not cfg["allow_root"]
    revoked = await _revoked()
    sessions = await list_sessions()
    if not turning_off:
        sessions = (
            [s for s in sessions if s.get("account") == "root"] if root_off else []
        )
    serials = _revoke_sessions(revoked, sessions)
    kill_pids: tuple[str, ...] = ()
    if root_off and not turning_off:
        root_fps = tuple(
            r["fingerprint"] for r in await list_keys() if r.get("account") == "root"
        )
        kill_pids = await _kill_pids(
            serials=serials, fingerprints=root_fps, accounts=("root",)
        )
    if sessions:
        await _save_revoked(revoked)
        for rec in sessions:
            await db.delete(f"{SESSION_PREFIX}{rec['serial']}")
    try:
        result = await _apply(
            cfg=cfg,
            revoked=revoked,
            kill_all=turning_off,
            kill_serials=serials if root_off and not turning_off else (),
            kill_pids=kill_pids,
        )
    except SshAccessError:
        if (enabled and not old["enabled"]) or (
            cfg["allow_root"] and not old["allow_root"]
        ):
            await _save_config(old)
        raise
    if root_off:
        logger.info("SSH root login switched off")
    return {**cfg, "detail": result.detail}


async def add_key(
    *,
    account: str,
    public_key: str,
    comment: str,
    source: str,
    verify_required: bool,
    actor: str,
) -> dict[str, Any]:
    if account not in ACCOUNTS:
        raise SshAccessError(422, "bad_account", "The account must be admin or root.")
    try:
        parsed: PublicKey = parse_public_key(public_key)
    except SshKeyError as exc:
        raise SshAccessError(422, exc.code, exc.message) from exc
    if verify_required and not parsed.security_key:
        raise SshAccessError(
            422,
            "verify_needs_security_key",
            "PIN verification needs a security key (sk-).",
        )
    existing = await list_keys()
    if len(existing) >= keys_max():
        raise SshAccessError(
            409, "too_many_keys", "Delete a key before adding another."
        )
    if any(r.get("fingerprint") == parsed.fingerprint for r in existing):
        raise SshAccessError(409, "duplicate_key", "This key is already on the router.")
    revoked = await _revoked()
    if parsed.line() in revoked["keys"]:
        raise SshAccessError(
            409, "key_revoked", "This key was deleted earlier. Generate a new one."
        )
    key_id = secrets.token_hex(8)
    row = {
        "id": key_id,
        "account": account,
        "algorithm": parsed.algorithm,
        "blob": parsed.blob,
        "fingerprint": parsed.fingerprint,
        "comment": clean_comment(comment) or parsed.comment,
        "source": "generated" if source == "generated" else "uploaded",
        "verify_required": bool(verify_required),
        "created_by": actor,
        "created_at": int(time.time()),
        "last_used_at": None,
    }
    if await db.set(f"{KEY_PREFIX}{key_id}", row) is False:
        raise SshAccessError(503, "storage", "Cannot save the key.")
    try:
        result = await _apply()
    except SshAccessError:
        await db.delete(f"{KEY_PREFIX}{key_id}")
        raise
    return {
        **_public_key_row(row),
        "persistence_saved": False,
        "persistence_pending": result.executed and result.detail == "applied",
    }


async def delete_key(key_id: str) -> dict[str, Any]:
    row = await db.get(f"{KEY_PREFIX}{key_id}")
    if not isinstance(row, dict):
        raise SshAccessError(404, "not_found", "No such key.")
    revoked = await _revoked()
    line = f"{row['algorithm']} {row['blob']}"
    if line not in revoked["keys"]:
        revoked["keys"].append(line)
    await _save_revoked(revoked)
    await db.delete(f"{KEY_PREFIX}{key_id}")
    fps = (row["fingerprint"],)
    await _apply(
        revoked=revoked,
        kill_fingerprints=fps,
        kill_pids=await _kill_pids(fingerprints=fps),
    )
    return _public_key_row(row)


async def issue_session(
    *,
    account: str,
    minutes: int,
    public_key: str,
    client_ip: str | None,
    actor: str,
) -> dict[str, Any]:
    cfg = await _config()
    if not cfg["enabled"]:
        raise SshAccessError(409, "ssh_disabled", "Turn SSH access on first.")
    if account not in ACCOUNTS:
        raise SshAccessError(422, "bad_account", "The account must be admin or root.")
    if account == "root" and not cfg["allow_root"]:
        raise SshAccessError(409, "root_disabled", "Root login is switched off.")
    if not in_admin_zone(client_ip):
        raise SshAccessError(
            403,
            "not_admin_zone",
            "A session can only be prepared on a device in the admin zone.",
        )
    if minutes < 5 or minutes > session_max_minutes():
        raise SshAccessError(
            422, "bad_duration", f"Choose 5 to {session_max_minutes()} minutes."
        )
    try:
        issued = await ca.sign_session(
            public_key,
            principal=account,
            source_address=str(client_ip),
            minutes=minutes,
            issued_to=actor,
        )
    except SshKeyError as exc:
        raise SshAccessError(422, exc.code, exc.message) from exc
    except ca.SshCaError as exc:
        raise SshAccessError(503, "ca_unavailable", str(exc)) from exc
    record = {
        "serial": issued.serial,
        "account": account,
        "issued_to": actor,
        "source_address": str(client_ip),
        "key_id": issued.key_id,
        "valid_after": issued.valid_after,
        "valid_before": issued.valid_before,
        "created_at": int(time.time()),
    }
    ttl = max(60, issued.valid_before - int(time.time()))
    await db.set(f"{SESSION_PREFIX}{issued.serial}", record, expire=ttl)
    hk = host_key()
    if hk is None:
        raise SshAccessError(503, "no_host_key", "The router has no SSH host key yet.")
    return {
        **record,
        "certificate": issued.certificate,
        "username": account,
        "host": router_hostname(),
        "host_key_alias": HOST_KEY_ALIAS,
        "known_hosts": hk["known_hosts"],
        "host_key_fingerprint": hk["fingerprint"],
        "port": 22,
    }


async def revoke_session(serial: int) -> dict[str, Any]:
    record = await db.get(f"{SESSION_PREFIX}{serial}")
    if not isinstance(record, dict):
        raise SshAccessError(404, "not_found", "No such session.")
    revoked = await _revoked()
    serials = _revoke_sessions(revoked, [{**record, "serial": int(serial)}])
    await _save_revoked(revoked)
    await db.delete(f"{SESSION_PREFIX}{serial}")
    await _apply(
        revoked=revoked,
        kill_serials=serials,
        kill_pids=await _kill_pids(serials=serials),
    )
    return record


def _new_password() -> str:
    return "".join(
        secrets.choice(_PASSWORD_ALPHABET) for _ in range(ADMIN_PASSWORD_LENGTH)
    )


async def set_admin_password() -> str:
    old = await _config()
    cfg = {**old, "admin_doas": True}
    password = _new_password()
    await _save_config(cfg)
    try:
        await _apply(cfg=cfg, admin_password=password)
    except SshAccessError:
        await _save_config(old)
        raise
    return password


async def clear_admin_password() -> None:
    cfg = {**(await _config()), "admin_doas": False}
    await _save_config(cfg)
    await _apply(cfg=cfg, admin_password_random=True)


async def withdraw_all(reason: str) -> bool:
    try:
        keys = await list_keys()
        sessions = await list_sessions()
        revoked = await _revoked()
        for row in keys:
            line = f"{row['algorithm']} {row['blob']}"
            if line not in revoked["keys"]:
                revoked["keys"].append(line)
            await db.delete(f"{KEY_PREFIX}{row['id']}")
        _revoke_sessions(revoked, sessions)
        for rec in sessions:
            await db.delete(f"{SESSION_PREFIX}{rec['serial']}")
        await _save_revoked(revoked)
        had_any = (
            bool(keys or sessions)
            or any((await _config()).values())
            or sshd_running()
            or _keys_on_disk()
        )
        cfg = {"enabled": False, "allow_root": False, "admin_doas": False}
        await _save_config(cfg)
        if not had_any:
            return True
        await _apply(
            cfg=cfg, keys=[], revoked=revoked, kill_all=True, admin_password_random=True
        )
        logger.warning("SSH access withdrawn (%s)", reason)
        return True
    except (
        Exception
    ) as exc:  # noqa: BLE001
        logger.error("SSH access withdrawal (%s) incomplete: %s", reason, exc)
        return False


async def withdraw_for_user(username: str, reason: str) -> bool:
    try:
        keys = [r for r in await list_keys() if r.get("created_by") == username]
        sessions = [s for s in await list_sessions() if s.get("issued_to") == username]
        if not keys and not sessions:
            return True
        revoked = await _revoked()
        for row in keys:
            line = f"{row['algorithm']} {row['blob']}"
            if line not in revoked["keys"]:
                revoked["keys"].append(line)
            await db.delete(f"{KEY_PREFIX}{row['id']}")
        serials = _revoke_sessions(revoked, sessions)
        for rec in sessions:
            await db.delete(f"{SESSION_PREFIX}{rec['serial']}")
        await _save_revoked(revoked)
        fps = tuple(r["fingerprint"] for r in keys)
        await _apply(
            revoked=revoked,
            kill_serials=serials,
            kill_fingerprints=fps,
            kill_pids=await _kill_pids(serials=serials, fingerprints=fps),
        )
        logger.warning("SSH grants of %s withdrawn (%s)", username, reason)
        return True
    except (
        Exception
    ) as exc:  # noqa: BLE001
        logger.error("SSH withdrawal for %s (%s) incomplete: %s", username, reason, exc)
        return False


async def converge() -> None:
    try:
        cfg = await _config()
        lines = await build_request(cfg=cfg)
        try:
            same = await db.get(APPLIED_KEY) == state_digest(lines)
        except Exception:  # noqa: BLE001
            same = False
        if same and not cfg["enabled"]:
            return
        previous_host_key = host_key()
        result = await _apply(cfg=cfg, persist=False)
        if result.executed and (not same or host_key() != previous_host_key):
            from api.infrastructure.system.lbu_debounce import (
                request_startup_lbu_commit,
            )

            request_startup_lbu_commit("ssh access")
    except Exception as exc:  # noqa: BLE001
        logger.warning("SSH access not re-applied at start: %s", exc)


_converge_task: asyncio.Task[None] | None = None


def start_converge() -> None:
    global _converge_task
    if _converge_task is None or _converge_task.done():
        _converge_task = asyncio.create_task(converge(), name="ssh-access-converge")


async def _record_live_login(
    *, pid: int, account: str | None, fingerprint: str | None, serial: int | None
) -> None:
    start = _proc_start_time(pid)
    if start is None:
        return
    await db.set(
        f"{LIVE_PREFIX}{int(pid)}",
        {
            "pid": int(pid),
            "start": start,
            "account": account,
            "fingerprint": fingerprint,
            "serial": serial,
            "seen_at": int(time.time()),
        },
        expire=LIVE_TTL_SECONDS,
    )


async def note_login(
    *,
    fingerprint: str | None,
    serial: int | None,
    account: str | None = None,
    pid: int | None = None,
) -> dict[str, Any] | None:
    if pid:
        try:
            await _record_live_login(
                pid=pid, account=account, fingerprint=fingerprint, serial=serial
            )
        except Exception as exc:  # noqa: BLE001
            logger.debug("SSH login pid not recorded: %s", exc)
    if serial is not None:
        rec = await db.get(f"{SESSION_PREFIX}{serial}")
        return rec if isinstance(rec, dict) else None
    if not fingerprint:
        return None
    for row in await list_keys():
        if row.get("fingerprint") == fingerprint:
            row["last_used_at"] = int(time.time())
            await db.set(f"{KEY_PREFIX}{row['id']}", row)
            return row
    return None


__all__ = [
    "ACCOUNTS",
    "HOST_KEY_ALIAS",
    "SshAccessError",
    "add_key",
    "admin_networks",
    "build_request",
    "clear_admin_password",
    "converge",
    "delete_key",
    "in_admin_zone",
    "issue_session",
    "list_keys",
    "list_sessions",
    "listen_addresses",
    "note_login",
    "revoke_session",
    "set_admin_password",
    "set_enabled",
    "start_converge",
    "status",
    "withdraw_all",
    "withdraw_for_user",
]
