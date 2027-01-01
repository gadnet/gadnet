from __future__ import annotations

import asyncio
import math
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Literal, NamedTuple

from api.core.config import IS_DEVELOPMENT, IS_WINDOWS
from api.infrastructure.logging.logger_factory import get_module_logger
from api.infrastructure.tasks import spawn_bg

logger = get_module_logger(__name__)
_BACKGROUND_TASKS: set[asyncio.Task] = set()

_PRIV_WRAPPER = "/opt/gadnet/scripts/security/gadnet-priv.sh"

_DEFAULT_TIMEOUT = 10.0


class PrivilegedOperationError(OSError):

    def __init__(self, op: str, returncode: int, stderr: str) -> None:
        super().__init__(f"gadnet-priv {op} failed (rc={returncode}): {stderr.strip()}")
        self.op = op
        self.returncode = returncode
        self.stderr = stderr


def _doas_argv(*args: str) -> list[str]:
    return ["doas", _PRIV_WRAPPER, *args]


WRAPPED_COMMANDS = frozenset(
    {
        "ip",
        "hostapd_cli",
        "ethtool",
        "nmap",
        "sysctl",
        "unbound-control",
        "unbound-checkconf",
        "tc",
        "setup_dns_start",
        "dnsmasq_check",
        "release_keyset_install",
    }
)


def priv_command_argv(command: str, *args: str) -> list[str]:
    name = os.path.basename(command)
    if name not in WRAPPED_COMMANDS:
        raise ValueError(f"{name!r} has no gadnet-priv subcommand")
    return _doas_argv(name, *args)


_GUARD_BIN_DIRS = frozenset({"/sbin", "/usr/sbin", "/bin", "/usr/bin"})

RC_SERVICE_GUARD = "/opt/gadnet/scripts/security/rc-service-guard.sh"


def guard_rc_service_argv(cmd: list[str]) -> list[str]:
    if len(cmd) < 3 or os.path.basename(cmd[0]) != "doas":
        return cmd
    binary = cmd[1]
    directory = os.path.dirname(binary)
    if os.path.basename(binary) != "rc-service" or (
        directory and directory not in _GUARD_BIN_DIRS
    ):
        return cmd
    return ["doas", RC_SERVICE_GUARD, *cmd[2:]]


def guard_privileged_argv(
    cmd: list[str], input_data: bytes | None = None
) -> tuple[list[str], bytes | None, str | None]:
    rc_guarded = guard_rc_service_argv(cmd)
    if rc_guarded is not cmd:
        return rc_guarded, input_data, RC_SERVICE_GUARD
    return cmd, input_data, None


def _is_dev_host() -> bool:
    return IS_WINDOWS or IS_DEVELOPMENT


def priv_write(
    path: str | os.PathLike[str],
    data: bytes | str,
    *,
    mode: str | None = None,
    owner: str | None = None,
    timeout: float = _DEFAULT_TIMEOUT,
) -> None:
    str_path = os.fspath(path)
    payload = data if isinstance(data, bytes) else data.encode()

    if _is_dev_host():
        Path(str_path).write_bytes(payload)
        if mode:
            Path(str_path).chmod(int(mode, 8))
        return

    result = subprocess.run(
        _doas_argv("write", str_path),
        input=payload,
        capture_output=True,
        timeout=timeout,
        check=False,
    )
    if result.returncode != 0:
        raise PrivilegedOperationError(
            "write", result.returncode, result.stderr.decode()
        )

    if mode is not None:
        priv_chmod(mode, str_path, timeout=timeout)
    if owner is not None:
        priv_chown(owner, str_path, timeout=timeout)


def priv_copy(
    src: str | os.PathLike[str],
    dst: str | os.PathLike[str],
    *,
    timeout: float = _DEFAULT_TIMEOUT,
) -> None:
    if _is_dev_host():
        shutil.copy(src, dst)
        return
    result = subprocess.run(
        _doas_argv("copy", os.fspath(src), os.fspath(dst)),
        capture_output=True,
        timeout=timeout,
        check=False,
    )
    if result.returncode != 0:
        raise PrivilegedOperationError(
            "copy", result.returncode, result.stderr.decode()
        )


def priv_move(
    src: str | os.PathLike[str],
    dst: str | os.PathLike[str],
    *,
    timeout: float = _DEFAULT_TIMEOUT,
) -> None:
    if _is_dev_host():
        shutil.move(src, dst)
        return
    result = subprocess.run(
        _doas_argv("move", os.fspath(src), os.fspath(dst)),
        capture_output=True,
        timeout=timeout,
        check=False,
    )
    if result.returncode != 0:
        raise PrivilegedOperationError(
            "move", result.returncode, result.stderr.decode()
        )


def priv_chmod(
    mode: str,
    path: str | os.PathLike[str],
    *,
    timeout: float = _DEFAULT_TIMEOUT,
) -> None:
    if _is_dev_host():
        Path(os.fspath(path)).chmod(int(mode, 8))
        return
    result = subprocess.run(
        _doas_argv("chmod", mode, os.fspath(path)),
        capture_output=True,
        timeout=timeout,
        check=False,
    )
    if result.returncode != 0:
        raise PrivilegedOperationError(
            "chmod", result.returncode, result.stderr.decode()
        )


def priv_chown(
    owner: str,
    path: str | os.PathLike[str],
    *,
    recursive: bool = False,
    timeout: float = _DEFAULT_TIMEOUT,
) -> None:
    if _is_dev_host():
        return
    args = ["chown", owner, *(["-R"] if recursive else []), os.fspath(path)]
    cmd_args: list[str]
    if recursive:
        cmd_args = ["chown", owner, "-R", os.fspath(path)]
    else:
        cmd_args = ["chown", owner, os.fspath(path)]
    result = subprocess.run(
        _doas_argv(*cmd_args),
        capture_output=True,
        timeout=timeout,
        check=False,
    )
    _ = args
    if result.returncode != 0:
        raise PrivilegedOperationError(
            "chown", result.returncode, result.stderr.decode()
        )


def priv_read(
    path: str | os.PathLike[str],
    *,
    timeout: float = _DEFAULT_TIMEOUT,
) -> bytes:
    if _is_dev_host():
        return Path(os.fspath(path)).read_bytes()
    result = subprocess.run(
        _doas_argv("read", os.fspath(path)),
        capture_output=True,
        timeout=timeout,
        check=False,
    )
    if result.returncode != 0:
        raise PrivilegedOperationError(
            "read", result.returncode, result.stderr.decode()
        )
    return result.stdout


def priv_remove(
    path: str | os.PathLike[str],
    *,
    force: bool = False,
    timeout: float = _DEFAULT_TIMEOUT,
) -> None:
    if _is_dev_host():
        try:
            Path(os.fspath(path)).unlink()
        except FileNotFoundError:
            if not force:
                raise
        return
    cmd_args = (
        ["remove", "-f", os.fspath(path)] if force else ["remove", os.fspath(path)]
    )
    result = subprocess.run(
        _doas_argv(*cmd_args),
        capture_output=True,
        timeout=timeout,
        check=False,
    )
    if result.returncode != 0:
        raise PrivilegedOperationError(
            "remove", result.returncode, result.stderr.decode()
        )


def priv_kill(
    pid: int,
    *,
    force: bool = False,
    timeout: float = _DEFAULT_TIMEOUT,
) -> None:
    if _is_dev_host():
        import signal

        sig = signal.SIGKILL if force else signal.SIGTERM
        os.kill(int(pid), sig)
        return
    cmd_args = ["kill", "-9", str(pid)] if force else ["kill", str(pid)]
    result = subprocess.run(
        _doas_argv(*cmd_args),
        capture_output=True,
        timeout=timeout,
        check=False,
    )
    if result.returncode != 0:
        raise PrivilegedOperationError(
            "kill", result.returncode, result.stderr.decode()
        )


async def _run_async(
    op: str,
    args: list[str],
    stdin: bytes | None,
    timeout: float,
    *,
    wait_for_exit_on_timeout: bool = False,
) -> bytes:
    proc = await asyncio.create_subprocess_exec(
        *_doas_argv(op, *args),
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    communication = (
        asyncio.create_task(proc.communicate(input=stdin))
        if wait_for_exit_on_timeout
        else None
    )
    try:
        stdout, stderr = await asyncio.wait_for(
            (
                asyncio.shield(communication)
                if communication is not None
                else proc.communicate(input=stdin)
            ),
            timeout=timeout,
        )
    except TimeoutError:
        if communication is None:
            await _abort_timed_out_helper(proc, op)
            raise PrivilegedOperationError(
                op, -1, f"timeout after {timeout}s"
            ) from None
        get_module_logger(__name__).warning(
            "Waiting for privileged %s to finish after its timeout", op
        )
        stdout, stderr = await communication

    if proc.returncode != 0:
        raise PrivilegedOperationError(
            op, proc.returncode or -1, stderr.decode(errors="replace")
        )
    return stdout


async def _abort_timed_out_helper(proc: asyncio.subprocess.Process, op: str) -> None:
    try:
        proc.kill()
    except PermissionError:
        spawn_bg(
            proc.communicate(),
            f"privileged-{op}-timeout-drain",
            registry=_BACKGROUND_TASKS,
            module_name=__name__,
        )
    except ProcessLookupError:
        await proc.communicate()
    else:
        await proc.communicate()


async def priv_write_async(
    path: str | os.PathLike[str],
    data: bytes | str,
    *,
    mode: str | None = None,
    owner: str | None = None,
    timeout: float = _DEFAULT_TIMEOUT,
    wait_for_exit_on_timeout: bool = False,
) -> None:
    str_path = os.fspath(path)
    payload = data if isinstance(data, bytes) else data.encode()

    if _is_dev_host():
        Path(str_path).write_bytes(payload)
        if mode:
            Path(str_path).chmod(int(mode, 8))
        return

    if wait_for_exit_on_timeout:
        await _run_async(
            "write", [str_path], payload, timeout, wait_for_exit_on_timeout=True
        )
    else:
        await _run_async("write", [str_path], payload, timeout)
    if mode is not None:
        await priv_chmod_async(mode, str_path, timeout=timeout)
    if owner is not None:
        await priv_chown_async(owner, str_path, timeout=timeout)


async def priv_copy_async(
    src: str | os.PathLike[str],
    dst: str | os.PathLike[str],
    *,
    timeout: float = _DEFAULT_TIMEOUT,
) -> None:
    if _is_dev_host():
        shutil.copy(src, dst)
        return
    await _run_async("copy", [os.fspath(src), os.fspath(dst)], None, timeout)


async def priv_move_async(
    src: str | os.PathLike[str],
    dst: str | os.PathLike[str],
    *,
    timeout: float = _DEFAULT_TIMEOUT,
) -> None:
    if _is_dev_host():
        shutil.move(src, dst)
        return
    await _run_async("move", [os.fspath(src), os.fspath(dst)], None, timeout)


async def priv_replace_async(src: Path, dst: Path) -> None:
    if src.parent != dst.parent:
        raise ValueError("Atomic replacement requires files in the same directory")
    await asyncio.to_thread(_sync_replacement_path, src)
    if _is_dev_host():
        src.replace(dst)
    else:
        await _run_async(
            "move",
            [str(src), str(dst)],
            None,
            _DEFAULT_TIMEOUT,
            wait_for_exit_on_timeout=True,
        )
    if os.name != "nt":
        try:
            await asyncio.to_thread(_sync_replacement_path, dst.parent)
        except OSError as exc:
            raise OSError(
                exc.errno, "Could not confirm durability after replacement", dst
            ) from exc


def _sync_replacement_path(path: Path) -> None:
    fd = os.open(path, os.O_RDWR if os.name == "nt" else os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


async def priv_chmod_async(
    mode: str,
    path: str | os.PathLike[str],
    *,
    timeout: float = _DEFAULT_TIMEOUT,
) -> None:
    if _is_dev_host():
        Path(os.fspath(path)).chmod(int(mode, 8))
        return
    await _run_async("chmod", [mode, os.fspath(path)], None, timeout)


async def priv_chown_async(
    owner: str,
    path: str | os.PathLike[str],
    *,
    recursive: bool = False,
    timeout: float = _DEFAULT_TIMEOUT,
) -> None:
    if _is_dev_host():
        return
    args = (
        ["chown", owner, "-R", os.fspath(path)]
        if recursive
        else ["chown", owner, os.fspath(path)]
    )
    await _run_async(args[0], args[1:], None, timeout)


async def priv_read_async(
    path: str | os.PathLike[str],
    *,
    timeout: float = _DEFAULT_TIMEOUT,
) -> bytes:
    if _is_dev_host():
        return Path(os.fspath(path)).read_bytes()
    return await _run_async("read", [os.fspath(path)], None, timeout)


async def priv_frr_status_async(protocol: Literal["bgp", "ospf", "bfd"]) -> bytes:
    return await _run_async("frr_status", [protocol], None, 1.5)


async def priv_remove_async(
    path: str | os.PathLike[str],
    *,
    force: bool = False,
    timeout: float = _DEFAULT_TIMEOUT,
) -> None:
    if _is_dev_host():
        try:
            Path(os.fspath(path)).unlink()
        except FileNotFoundError:
            if not force:
                raise
        return
    args = ["-f", os.fspath(path)] if force else [os.fspath(path)]
    await _run_async("remove", args, None, timeout)


async def priv_kill_async(
    pid: int,
    *,
    force: bool = False,
    timeout: float = _DEFAULT_TIMEOUT,
) -> None:
    if _is_dev_host():
        import signal

        sig = signal.SIGKILL if force else signal.SIGTERM
        os.kill(int(pid), sig)
        return
    args = ["-9", str(pid)] if force else [str(pid)]
    await _run_async("kill", args, None, timeout)


def _power_cmd_timeout(explicit: float | None) -> float:
    if explicit is not None:
        return explicit
    from api.core.config import _get_system_value

    return float(
        _get_system_value("SYSTEM_POWER_CMD_TIMEOUT_SECONDS", _DEFAULT_TIMEOUT, float)
    )


async def priv_reboot_async(*, timeout: float | None = None) -> None:
    if _is_dev_host():
        logger.info("priv_reboot_async: skipped on dev host")
        return
    await _run_async("reboot", [], None, _power_cmd_timeout(timeout))


async def priv_shutdown_async(*, timeout: float | None = None) -> None:
    if _is_dev_host():
        logger.info("priv_shutdown_async: skipped on dev host")
        return
    await _run_async("poweroff", [], None, _power_cmd_timeout(timeout))


async def priv_verify_persist_async(
    *, timeout: float = _DEFAULT_TIMEOUT
) -> tuple[bool, str]:
    if _is_dev_host():
        return True, "dev-host: persistence check skipped"
    try:
        out = await _run_async("verify_persist", [], None, timeout)
        return True, out.decode(errors="replace").strip() or "OK"
    except PrivilegedOperationError as exc:
        return (
            False,
            exc.stderr.strip() or f"verify_persist failed (rc={exc.returncode})",
        )


BootConfigurationStatus = Literal[
    "match", "different", "missing", "busy", "unavailable"
]


async def priv_boot_configuration_status_async() -> BootConfigurationStatus:
    if _is_dev_host():
        return "unavailable"
    try:
        output = await _run_async("verify_boot_config", [], None, 38.0)
    except (OSError, PrivilegedOperationError):
        return "unavailable"
    match output.strip():
        case b"match":
            return "match"
        case b"different":
            return "different"
        case b"missing":
            return "missing"
        case b"busy":
            return "busy"
        case _:
            return "unavailable"


async def priv_boot_archive_mtime_async() -> int | None:
    if _is_dev_host():
        return None
    try:
        output = await _run_async("verify_boot_config", ["--mtime"], None, 1.0)
    except (OSError, PrivilegedOperationError):
        return None
    timestamp = re.fullmatch(rb"mtime=([1-9][0-9]{0,11})", output.strip())
    return int(timestamp[1]) if timestamp else None


async def priv_boot_archive_staging_async() -> (
    tuple[int, int, int] | Literal["busy"] | None
):
    if _is_dev_host():
        return None
    try:
        output = await _run_async("verify_boot_config", ["--space"], None, 1.0)
    except (OSError, PrivilegedOperationError):
        return None
    output = output.strip()
    if output == b"busy":
        return "busy"
    match = re.fullmatch(
        rb"archive_bytes=([1-9][0-9]{0,15}) free_kib=([0-9]{1,16})"
        rb"(?: required_kib=([1-9][0-9]{0,15}))?",
        output,
    )
    if match is None:
        return None
    size, available = int(match[1]), int(match[2])
    required = int(match[3]) if match[3] else 2 * ((size + 1023) // 1024) + 65536
    return size, available, required


class BootArchiveStagingDetail(NamedTuple):
    archive_bytes: int
    staging_free_kib: int
    minimum_staging_kib: int
    boot_free_kib: int
    mem_available_kib: int
    ram_max_archive_kib: int
    ram_min_available_kib: int
    ram_staging_route: bool = False


async def priv_boot_archive_staging_detail_async() -> (
    BootArchiveStagingDetail | Literal["busy"] | None
):
    if _is_dev_host():
        return None
    try:
        output = await _run_async("verify_boot_config", ["--space-detail"], None, 1.0)
    except (OSError, PrivilegedOperationError):
        return None
    output = output.strip()
    if output == b"busy":
        return "busy"
    match = re.fullmatch(
        rb"archive_bytes=([1-9][0-9]{0,15}) free_kib=([0-9]{1,16})"
        rb" required_kib=([1-9][0-9]{0,15}) boot_free_kib=([0-9]{1,16})"
        rb" mem_available_kib=([0-9]{1,16}) ram_max_archive_kib=([1-9][0-9]{0,15})"
        rb" ram_min_available_kib=([1-9][0-9]{0,15})( ram_staging_route=1)?",
        output,
    )
    if match is None:
        return None
    return BootArchiveStagingDetail(
        archive_bytes=int(match[1]),
        staging_free_kib=int(match[2]),
        minimum_staging_kib=int(match[3]),
        boot_free_kib=int(match[4]),
        mem_available_kib=int(match[5]),
        ram_max_archive_kib=int(match[6]),
        ram_min_available_kib=int(match[7]),
        ram_staging_route=match[8] is not None,
    )


async def priv_arp_pin_sync_async(
    pins: dict[str, str], *, timeout: float = _DEFAULT_TIMEOUT
) -> str:
    payload = "".join(f"{ip} {mac.lower()}\n" for ip, mac in sorted(pins.items()))
    if _is_dev_host():
        logger.info(f"priv_arp_pin_sync_async: skipped on dev host ({len(pins)} pins)")
        return f"OK {len(pins)}"
    out = await _run_async("arp_pin_sync", [], payload.encode(), timeout)
    return out.decode(errors="replace").strip()


async def priv_priority_tags_async(*, timeout: float = 30.0) -> None:
    if _is_dev_host():
        return
    await _run_async("priority_tags", [], None, timeout)


async def priv_ipp_listener_async(port: int, *, timeout: float = 2.5) -> bytes:
    if _is_dev_host():
        raise OSError("IPP listener inspection is unavailable on the development host")
    return await _run_async("ipp_listener", [str(port)], None, timeout)


_LBU_COMMIT_TIMEOUT = 300.0


def lbu_commit_timeout_seconds() -> float:
    from api.core.config import _get_system_value

    try:
        value = float(_get_system_value("LBU_COMMIT_TIMEOUT", _LBU_COMMIT_TIMEOUT))
        if math.isfinite(value) and value > 0:
            return value
    except (TypeError, ValueError):
        pass
    return _LBU_COMMIT_TIMEOUT


_LBU_MIN_FREE_BYTES = 64 * 1024 * 1024
_LBU_TMP_PATHS: tuple[str, ...] = ("/tmp", "/var/lib/lbu")


def _lbu_low_disk_paths() -> list[tuple[str, int]]:
    low: list[tuple[str, int]] = []
    for p in _LBU_TMP_PATHS:
        try:
            usage = shutil.disk_usage(p)
        except OSError:
            continue
        if usage.free < _LBU_MIN_FREE_BYTES:
            low.append((p, usage.free))
    return low


async def priv_lbu_commit_async(*, timeout: float | None = None) -> bool:
    if _is_dev_host():
        logger.debug("priv_lbu_commit_async: skipped on dev host")
        return True
    low = _lbu_low_disk_paths()
    if low:
        details = ", ".join(f"{path} free={free}B" for path, free in low)
        logger.warning(
            "lbu_commit skipped: low_disk (%s, threshold=%dB)",
            details,
            _LBU_MIN_FREE_BYTES,
        )
        return False
    await _run_async(
        "lbu_commit",
        [],
        None,
        lbu_commit_timeout_seconds() if timeout is None else timeout,
    )
    return True


__all__ = [
    "PrivilegedOperationError",
    "priv_chmod",
    "priv_chmod_async",
    "priv_chown",
    "priv_chown_async",
    "priv_copy",
    "priv_copy_async",
    "priv_kill",
    "priv_kill_async",
    "priv_lbu_commit_async",
    "priv_move",
    "priv_move_async",
    "priv_read",
    "priv_read_async",
    "priv_reboot_async",
    "priv_remove",
    "priv_remove_async",
    "priv_shutdown_async",
    "priv_verify_persist_async",
    "priv_boot_archive_mtime_async",
    "priv_boot_archive_staging_async",
    "priv_boot_archive_staging_detail_async",
    "priv_boot_configuration_status_async",
    "priv_write",
    "priv_write_async",
]
