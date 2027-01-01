#!/usr/bin/env python3

import asyncio
import hashlib
import json
import logging
import os
import re
import shutil
import stat
import tempfile
import time
import traceback
from collections.abc import Callable
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import ParamSpec, TypeVar

from ...core.config import _get_system_value
from ...core.process_identity import WEB_ROLE, get_process_role, log_file_for_role
from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.system.lbu_debounce import schedule_lbu_commit_debounced
from ...infrastructure.system.privileged import (
    priv_chmod,
    priv_chown,
    priv_move,
    priv_remove,
)
from ...infrastructure.system.subprocess_manager import run_command_with_timeout

_audit_silent_logger = get_module_logger(__name__)
_ATOMIC_WRITE_SPOOL_DIR: str | None = "/var/tmp" if os.path.isdir("/var/tmp") else None
_FileArgs = ParamSpec("_FileArgs")
_TaskResult = TypeVar("_TaskResult")
STARTUP_PLAIN_DNS_FALLBACK_HEADER = (
    "# AUTO-GENERATED: Plain DNS fallback (DoT upstream unreachable at boot)"
)
CHECKCONF_TIMEOUT_SECONDS = max(
    1.0, _get_system_value("UNBOUND_CHECKCONF_TIMEOUT_SECONDS", 90.0, float)
)


async def finish_task(worker: asyncio.Task[_TaskResult]) -> _TaskResult:
    cancellation = None
    while not worker.done():
        try:
            await asyncio.shield(worker)
        except asyncio.CancelledError as exc:
            cancellation = exc
    result = worker.result()
    if cancellation is not None:
        raise cancellation
    return result


async def finish_file_io(
    operation: Callable[_FileArgs, None],
    /,
    *args: _FileArgs.args,
    **kwargs: _FileArgs.kwargs,
) -> None:
    await finish_task(
        asyncio.create_task(asyncio.to_thread(operation, *args, **kwargs))
    )


def snapshot_rpz(path: Path, snapshots: dict[Path, Path | None]) -> None:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        snapshots[path] = None
        return
    with os.fdopen(fd, "rb") as source:
        source_info = os.fstat(source.fileno())
        if not stat.S_ISREG(source_info.st_mode):
            raise OSError(f"Invalid RPZ snapshot source: {path}")
        backup_fd, name = tempfile.mkstemp(
            prefix=".gadnet-rpz-rollback-", dir=_ATOMIC_WRITE_SPOOL_DIR
        )
        backup = Path(name)
        try:
            with os.fdopen(backup_fd, "wb") as target:
                shutil.copyfileobj(source, target, length=256 * 1024)
            os.utime(backup, ns=(source_info.st_atime_ns, source_info.st_mtime_ns))
            snapshots[path] = backup
        except BaseException:
            backup.unlink(missing_ok=True)
            raise


def restore_rpz(path: Path, backup: Path | None) -> None:
    if backup is None:
        priv_remove(path, force=True)
        return
    priv_move(backup, path)
    priv_chmod("644", path)
    priv_chown("unbound:unbound", path)


def _atomic_write_sync(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_path = tempfile.mkstemp(
        prefix=f".{path.stem}_",
        suffix=path.suffix,
        dir=_ATOMIC_WRITE_SPOOL_DIR,
    )

    try:
        with os.fdopen(fd, "w") as f:
            f.write(content)
        priv_move(temp_path, str(path))
        priv_chmod("644", str(path))
    except Exception:
        try:
            os.unlink(temp_path)
        except OSError as _silent_err:
            _audit_silent_logger.debug(
                f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
            )
        raise


_VOLATILE_LINE_RE = re.compile(
    r"^(?P<lead>[ \t]*[;#] Updated: ).*$"
    r"|^(?P<serial_lead>[ \t]*)\d+(?P<serial_tail> ; serial \(timestamp\))[ \t]*$",
    re.MULTILINE,
)


def _strip_volatile(match: re.Match[str]) -> str:
    if match.group("lead") is not None:
        return match.group("lead")
    return f"{match.group('serial_lead')}{match.group('serial_tail')}"


def config_digest(content: str | bytes) -> str:
    if isinstance(content, bytes):
        content = content.decode("utf-8", errors="replace")
    content = content.replace("\r\n", "\n")
    normalised = _VOLATILE_LINE_RE.sub(_strip_volatile, content)
    return hashlib.sha256(normalised.encode("utf-8")).hexdigest()


def holds_same_config(path: Path, content: str) -> bool:
    try:
        data = Path(path).read_bytes()
    except OSError:
        return False
    return config_digest(data) == config_digest(content)


async def atomic_write(
    path: Path,
    content: str,
    commit: bool = True,
    skip_if_unchanged: bool = True,
) -> bool:
    path = Path(path)
    if skip_if_unchanged and await asyncio.to_thread(holds_same_config, path, content):
        return False
    await finish_file_io(_atomic_write_sync, path, content)
    if commit:
        schedule_lbu_commit_debounced("DNS config write")
    return True


_unbound_diag_logger: logging.Logger | None = None


def _get_unbound_diag_logger() -> logging.Logger:
    global _unbound_diag_logger
    if _unbound_diag_logger is not None:
        return _unbound_diag_logger

    diag = logging.getLogger("gadnet.dns_filter.unbound_diag")
    diag.setLevel(logging.INFO)
    diag.propagate = False

    if not diag.handlers:
        formatter = logging.Formatter(
            "%(asctime)s - %(levelname)s - %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
        try:
            max_mb = int(os.environ.get("UNBOUND_RELOAD_LOG_MAX_MB", "5"))
        except ValueError:
            max_mb = 5
        try:
            backup_count = int(os.environ.get("UNBOUND_RELOAD_LOG_BACKUPS", "3"))
        except ValueError:
            backup_count = 3

        try:
            role = get_process_role()
            ram_log_dir = Path(
                "/var/log/gadnet"
                if role == WEB_ROLE
                else os.environ.get("GADNET_LOG_DIR", "/var/log/gadnet")
            )
            ram_log_dir.mkdir(parents=True, exist_ok=True)
            log_name = log_file_for_role("unbound-reload.log", role)
            ram_log_path = ram_log_dir / log_name

            sd_log_dir = Path(
                os.environ.get(
                    "GADNET_PERSISTENT_LOGS", "/media/mmcblk0p1/.gadnet-logs"
                )
            )
            try:
                from ...infrastructure.logging.logger_factory import (
                    SDCardFlushHandler,
                )

                handler: logging.Handler = SDCardFlushHandler(
                    ram_path=str(ram_log_path),
                    sd_path=SDCardFlushHandler.sd_path_for(sd_log_dir, log_name),
                    maxBytes=max_mb * 1024 * 1024,
                    backupCount=backup_count,
                )
            except ImportError:
                handler = RotatingFileHandler(
                    str(ram_log_path),
                    maxBytes=max_mb * 1024 * 1024,
                    backupCount=backup_count,
                )

            handler.setFormatter(formatter)
            diag.addHandler(handler)
        except Exception as e:
            get_module_logger(__name__).warning(
                "Failed to configure unbound-reload diagnostic file handler: %s",
                e,
            )
            stream_handler = logging.StreamHandler()
            stream_handler.setFormatter(formatter)
            diag.addHandler(stream_handler)

    _unbound_diag_logger = diag
    return diag


def checkconf_command(conf_path: str | None = None) -> list[str]:
    from ...core.config import _get_system_value
    from ...infrastructure.system.privileged import priv_command_argv

    priority = max(0, min(19, _get_system_value("UNBOUND_CHECKCONF_NICE", 10, int)))
    args = (conf_path,) if conf_path is not None else ()
    return ["nice", "-n", str(priority), *priv_command_argv("unbound-checkconf", *args)]


async def validate_unbound_config(
    conf_path: str = "/etc/unbound/unbound.conf",
) -> tuple[bool, str]:
    logger = get_module_logger(__name__)
    try:
        returncode, stdout, stderr = await run_command_with_timeout(
            checkconf_command(conf_path), timeout=CHECKCONF_TIMEOUT_SECONDS
        )
    except TimeoutError:
        return (
            False,
            f"Unbound validation timed out after {CHECKCONF_TIMEOUT_SECONDS:g} seconds",
        )
    except Exception as e:
        logger.warning(
            "unbound-checkconf invocation failed (treating as inconclusive): %s",
            e,
        )
        return (False, f"unbound-checkconf invocation error: {e}")

    if returncode == 0:
        return (True, "")

    detail = (stderr or stdout or b"").decode(errors="replace").strip()
    if not detail:
        detail = f"unbound-checkconf exited with code {returncode}"
    logger.error("unbound-checkconf rejected %s: %s", conf_path, detail)
    return (False, detail)


async def flush_dnsmasq_cache() -> bool:
    logger = get_module_logger(__name__)
    try:
        returncode, _stdout, stderr = await run_command_with_timeout(
            ["doas", "/usr/bin/killall", "-HUP", "dnsmasq"], timeout=5.0
        )
        if returncode == 0:
            logger.info("dnsmasq DNS cache flushed (SIGHUP)")
            return True
        err_msg = stderr.decode(errors="replace") if stderr else "unknown"
        logger.warning(
            "dnsmasq SIGHUP returned %d: %s — RPZ change may take up to "
            "the cached TTL to take effect for clients",
            returncode,
            err_msg,
        )
        return False
    except Exception as e:
        logger.warning(
            "dnsmasq SIGHUP failed: %s — RPZ change may take up to the "
            "cached TTL to take effect for clients",
            e,
        )
        return False


async def flush_unbound_domain(domain: str) -> bool:
    from ...infrastructure.system.privileged import priv_command_argv

    logger = get_module_logger(__name__)
    overall_ok = True
    for sub in ("flush", "flush_negative"):
        try:
            returncode, _stdout, stderr = await run_command_with_timeout(
                priv_command_argv("unbound-control", sub, domain), timeout=5.0
            )
            if returncode != 0:
                err_msg = stderr.decode(errors="replace") if stderr else "unknown"
                logger.warning(
                    "unbound-control %s %s returned %d: %s",
                    sub,
                    domain,
                    returncode,
                    err_msg,
                )
                overall_ok = False
        except Exception as e:
            logger.warning("unbound-control %s %s failed: %s", sub, domain, e)
            overall_ok = False
    return overall_ok


async def flush_unbound_domains(domains: list[str]) -> dict[str, bool]:
    results: dict[str, bool] = {}
    for d in domains:
        results[d] = await flush_unbound_domain(d)
    return results


_reload_fingerprint: str | None = None
_reload_lock: asyncio.Lock | None = None
_reload_lock_loop: asyncio.AbstractEventLoop | None = None
_pending_reload: asyncio.Future[bool] | None = None
_pending_force = False

_validation_proof: tuple[str, float] | None = None
_VALIDATION_PROOF_MAX_AGE_SECONDS = 30.0


async def validation_snapshot() -> str | None:
    global _validation_proof
    _validation_proof = None
    try:
        files, _ = _reload_watch_paths()
        if files != [Path("/etc/unbound/unbound.conf")]:
            return None
        return await asyncio.to_thread(_config_fingerprint_sync)
    except Exception:
        return None


async def remember_validation(before: str | None) -> None:
    global _validation_proof
    _validation_proof = None
    if before is None:
        return
    try:
        after = await asyncio.to_thread(_config_fingerprint_sync)
    except Exception:
        return
    if before == after:
        _validation_proof = (before, time.monotonic())


async def _consume_validation() -> bool:
    global _validation_proof
    proof, _validation_proof = _validation_proof, None
    if proof is None or time.monotonic() - proof[1] > _VALIDATION_PROOF_MAX_AGE_SECONDS:
        return False
    try:
        return proof[0] == await asyncio.to_thread(_config_fingerprint_sync)
    except Exception:
        return False


def _reload_settle_seconds() -> float:
    from ...core.config import _get_system_value

    try:
        ms = int(_get_system_value("UNBOUND_RELOAD_SETTLE_MS", "300"))
    except (TypeError, ValueError):
        ms = 300
    return max(0, ms) / 1000.0


def _reload_watch_paths() -> tuple[list[Path], list[Path]]:
    from ...core.config import _get_system_value

    conf = Path(str(_get_system_value("UNBOUND_CONF", "/etc/unbound/unbound.conf")))
    conf_dir = Path(str(_get_system_value("UNBOUND_CONF_DIR", "/etc/unbound/conf.d")))
    rpz_dir = Path(str(_get_system_value("UNBOUND_RPZ_DIR", "/var/lib/unbound/rpz")))
    return [conf], [conf_dir, rpz_dir]


def _config_fingerprint_sync() -> str | None:
    files, dirs = _reload_watch_paths()
    entries: list[tuple[str, int, int]] = []
    found = False
    for f in files:
        try:
            st = os.stat(f)
        except OSError:
            continue
        found = True
        entries.append((str(f), st.st_size, st.st_mtime_ns))
    for d in dirs:
        try:
            with os.scandir(d) as it:
                for entry in it:
                    try:
                        st = entry.stat()
                    except OSError:
                        continue
                    entries.append((entry.path, st.st_size, st.st_mtime_ns))
            found = True
        except OSError:
            continue
    if not found:
        return None
    return hashlib.sha256(repr(sorted(entries)).encode("utf-8")).hexdigest()


def _reload_state_path() -> Path:
    from ...core.config import _get_system_value

    run_dir = str(_get_system_value("GADNET_RUN_DIR", "/var/run/gadnet"))
    return Path(run_dir) / "unbound-reload.state"


def _unbound_pid() -> str | None:
    pidfile = os.environ.get("UNBOUND_PIDFILE", "/run/unbound/unbound.pid")
    try:
        pid = Path(pidfile).read_text(encoding="ascii").strip()
    except (OSError, UnicodeDecodeError):
        return None
    return pid or None


def _loaded_fingerprint_sync() -> str | None:
    if _reload_fingerprint is not None:
        return _reload_fingerprint
    try:
        state = json.loads(_reload_state_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    pid = _unbound_pid()
    if not isinstance(state, dict) or not pid or state.get("pid") != pid:
        return None
    value = state.get("fingerprint")
    return value if isinstance(value, str) else None


def _remember_fingerprint_sync(value: str | None) -> None:
    path = _reload_state_path()
    try:
        if value is None:
            path.unlink(missing_ok=True)
            return
        path.write_text(
            json.dumps({"pid": _unbound_pid(), "fingerprint": value}),
            encoding="utf-8",
        )
    except OSError as e:
        get_module_logger(__name__).debug(f"unbound reload state not kept: {e}")


async def reload_needed() -> bool:
    current = await asyncio.to_thread(_config_fingerprint_sync)
    if current is None:
        return True
    return current != await asyncio.to_thread(_loaded_fingerprint_sync)


def _get_reload_lock() -> asyncio.Lock:
    global _reload_lock, _reload_lock_loop
    loop = asyncio.get_running_loop()
    if _reload_lock is None or _reload_lock_loop is not loop:
        _reload_lock = asyncio.Lock()
        _reload_lock_loop = loop
    return _reload_lock


async def reload_unbound(force: bool = False) -> bool:
    global _pending_reload, _pending_force
    caller_stack = "".join(traceback.format_stack(limit=8)[:-1])
    _get_unbound_diag_logger().info(
        "reload_unbound() invoked. Caller stack:\n%s", caller_stack
    )

    loop = asyncio.get_running_loop()
    pending = _pending_reload
    if pending is not None and not pending.done() and pending.get_loop() is loop:
        _pending_force = _pending_force or force
        return await asyncio.shield(pending)

    future: asyncio.Future[bool] = loop.create_future()
    _pending_reload = future
    _pending_force = force
    try:
        settle = _reload_settle_seconds()
        if settle:
            await asyncio.sleep(settle)
        async with _get_reload_lock():
            if _pending_reload is future:
                _pending_reload = None
            result = await _reload_if_changed(_pending_force)
    except BaseException as e:
        if _pending_reload is future:
            _pending_reload = None
        if not future.done():
            future.set_exception(e)
            future.exception()
        raise
    if not future.done():
        future.set_result(result)
    return result


async def _reload_if_changed(force: bool) -> bool:
    global _reload_fingerprint
    before = await asyncio.to_thread(_config_fingerprint_sync)
    loaded = await asyncio.to_thread(_loaded_fingerprint_sync)
    if not force and before is not None and before == loaded:
        get_module_logger(__name__).info(
            "Unbound configuration unchanged since the last reload - not reloaded"
        )
        return True
    ok = await _reload_unbound_now()
    _reload_fingerprint = before if ok else None
    await asyncio.to_thread(_remember_fingerprint_sync, _reload_fingerprint)
    return ok


async def _reload_unbound_now() -> bool:
    logger = get_module_logger(__name__)

    if await _consume_validation():
        ok, detail = True, ""
    else:
        ok, detail = await validate_unbound_config()
    if not ok:
        logger.error("Skipping Unbound reload — unbound-checkconf failed: %s", detail)
        return False

    control_pem = Path("/etc/unbound/unbound_control.pem")
    control_key = Path("/etc/unbound/unbound_control.key")
    control_ok = (
        control_pem.is_file()
        and control_pem.stat().st_size > 0
        and control_key.is_file()
        and control_key.stat().st_size > 0
    )

    if not control_ok:
        logger.critical(
            "Unbound control PKI bundle missing or empty — skipping tier-1 "
            "unbound-control reload. Falling through to rc-service restart "
            "for self-repair via init.d start_pre()."
        )
    else:
        from ...infrastructure.system.privileged import priv_command_argv

        try:
            returncode, stdout, stderr = await run_command_with_timeout(
                priv_command_argv("unbound-control", "reload"), timeout=30.0
            )

            if returncode == 0:
                logger.info("Unbound reloaded successfully (unbound-control)")
                return True
            err_msg = stderr.decode() if stderr else "unknown"
            logger.warning(f"unbound-control reload returned {returncode}: {err_msg}")

        except Exception as e:
            logger.warning(f"unbound-control failed: {e}")

    logger.warning(
        "Falling back to rc-service restart (DOWNTIME ~1-3s). "
        "Hostname-based admin access will see ERR_NAME_NOT_RESOLVED briefly."
    )
    try:
        returncode, stdout, stderr = await run_command_with_timeout(
            ["doas", "/sbin/rc-service", "unbound", "restart"], timeout=30.0
        )

        if returncode == 0:
            logger.info("Unbound restarted successfully (rc-service)")
            return True
        err_msg = stderr.decode() if stderr else "unknown"
        logger.error(f"Unbound restart failed (rc-service): {err_msg}")

    except Exception as e:
        logger.error(f"All Unbound reload methods failed: {e}")

    return False


def resolver_conf_path() -> str:
    from ...core.config import _get_system_value

    return str(
        _get_system_value("UNBOUND_RESOLVER_CONF", "/etc/unbound/unbound-resolver.conf")
    )


def resolver_forward_conf_path() -> Path:
    from ...core.config import get_config

    return Path(get_config().dns.UNBOUND_RESOLVER_CONF_DIR) / "forward-upstream.conf"


async def reload_unbound_resolver() -> bool:
    logger = get_module_logger(__name__)
    conf = resolver_conf_path()
    ok, detail = await validate_unbound_config(conf)
    if not ok:
        logger.error("Skipping resolver reload - unbound-checkconf failed: %s", detail)
        return False
    from ...infrastructure.system.privileged import priv_command_argv

    try:
        returncode, _stdout, stderr = await run_command_with_timeout(
            priv_command_argv("unbound-control", "-c", conf, "reload"),
            timeout=30.0,
        )
        if returncode == 0:
            logger.info("Unbound resolver reloaded (unbound-control)")
            return True
        logger.warning(
            "resolver unbound-control reload returned %s: %s",
            returncode,
            (stderr or b"").decode(errors="replace").strip(),
        )
    except Exception as e:
        logger.warning(f"resolver unbound-control failed: {e}")
    try:
        returncode, _stdout, stderr = await run_command_with_timeout(
            ["doas", "/sbin/rc-service", "unbound-resolver", "restart"], timeout=30.0
        )
        if returncode == 0:
            logger.info("Unbound resolver restarted (rc-service)")
            return True
        logger.error(
            "Unbound resolver restart failed: %s",
            (stderr or b"").decode(errors="replace").strip(),
        )
    except Exception as e:
        logger.error(f"All resolver reload methods failed: {e}")
    return False


__all__ = [
    "reload_unbound_resolver",
    "resolver_conf_path",
    "_atomic_write_sync",
    "atomic_write",
    "flush_dnsmasq_cache",
    "flush_unbound_domain",
    "flush_unbound_domains",
    "reload_unbound",
    "validate_unbound_config",
]


def negative_soa_local_data(zone: str) -> str:
    from ...core.config import _get_system_value

    ttl = int(_get_system_value("DNS_LOCAL_NEGATIVE_TTL", 300, int))
    apex = zone.rstrip(".")
    return (
        f'local-data: "{apex}. {ttl} IN SOA localhost. nobody.invalid. '
        f'1 3600 600 86400 {ttl}"'
    )
