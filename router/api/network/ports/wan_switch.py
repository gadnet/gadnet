from __future__ import annotations

import asyncio
import os
import secrets
import stat
import tempfile
from pathlib import Path
from typing import Any

from ...core.config import IS_DEVELOPMENT, IS_WINDOWS, _get_system_value
from ...core.database import db
from ...infrastructure.logging.logger_factory import get_module_logger
from .store import WAN_SWITCH_KEY, PinRole, format_pins, now

logger = get_module_logger(__name__)

HELPER = "/opt/gadnet/scripts/network/gadnet-wan-switch.sh"


RUN_DIR = "/run/gadnet"
RESULT_PATH = "/var/lib/gadnet/ports/wan-switch.result"
DEADLINE_PATH = "/var/lib/gadnet/ports/wan-switch.deadline"
SWITCH_LOCK_PATH = "/run/gadnet-wan-switch.lock"


def _run_dir() -> str:
    return RUN_DIR


def request_path() -> Path:
    return Path(_run_dir()) / "wan-switch.request"


def confirm_path() -> Path:
    return Path(_run_dir()) / "wan-switch.confirm"


def result_path() -> Path:
    return Path(RESULT_PATH)


def deadline_path() -> Path:
    return Path(DEADLINE_PATH)


def _helper_deadline(nonce: Any, *, require_readable: bool = False) -> int | None:
    try:
        text = deadline_path().read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    except OSError:
        if require_readable:
            raise
        return None
    values: dict[str, str] = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep:
            values[key.strip()] = value.strip()
    if not nonce or values.get("NONCE") != str(nonce):
        return None
    deadline = values.get("DEADLINE", "")
    return int(deadline) if deadline.isdigit() else None


def _switch_lock_held() -> bool:
    if IS_WINDOWS:
        return False
    import fcntl

    try:
        fd = os.open(SWITCH_LOCK_PATH, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return False
    try:
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except OSError:
        return True
    else:
        fcntl.flock(fd, fcntl.LOCK_UN)
        return False
    finally:
        os.close(fd)


def confirm_seconds() -> int:
    try:
        value = int(_get_system_value("PORT_WAN_CONFIRM_SECONDS", "120"))
    except (TypeError, ValueError):
        value = 120
    return max(60, min(value, 900))


class WanSwitchError(Exception):
    pass


class WanSwitchNotReady(Exception):
    pass


_start_lock = asyncio.Lock()


STALE_AFTER_DEADLINE_SECONDS = 300
PENDING_REQUEST_SECONDS = 300
RECENT_FAILOVER_SECONDS = 120


def is_stale(record: dict[str, Any] | None) -> bool:
    if not record or record.get("finished"):
        return False
    try:
        deadline = int(record.get("deadline", 0))
    except (TypeError, ValueError):
        deadline = 0
    return now() > deadline + STALE_AFTER_DEADLINE_SECONDS


def in_flight(record: dict[str, Any] | None) -> bool:
    return bool(record and not record.get("finished") and not is_stale(record))


def _pending_request_age() -> float | None:
    try:
        mtime = request_path().stat().st_mtime
    except OSError:
        return None
    return max(0.0, now() - mtime)


def _failover_busy() -> str | None:
    if _switch_lock_held():
        return "the switch helper is running"
    age = _pending_request_age()
    if age is not None and age <= PENDING_REQUEST_SECONDS:
        return "a WAN change request is waiting for the switch helper"
    from .failover import recent_switch

    if recent_switch(RECENT_FAILOVER_SECONDS):
        return "the failover monitor has just moved the internet link"
    return None


async def current(*, require_complete: bool = False) -> dict[str, Any] | None:
    if require_complete:
        (raw,) = await db.mget_confirmed_records([WAN_SWITCH_KEY])
        if raw is not None and not isinstance(raw, dict):
            raise ValueError("Invalid WAN change record")
    else:
        try:
            raw = await db.get(WAN_SWITCH_KEY)
        except Exception:  # noqa: BLE001
            return None
    if not isinstance(raw, dict):
        return None
    raw = dict(raw)
    if not raw.get("finished"):
        if require_complete:
            helper = await asyncio.to_thread(
                _helper_deadline, raw.get("nonce"), require_readable=True
            )
        else:
            helper = await asyncio.to_thread(_helper_deadline, raw.get("nonce"))
        if helper is not None:
            raw["deadline"] = helper
        raw["waiting"] = helper is not None or IS_WINDOWS or IS_DEVELOPMENT
    else:
        raw["waiting"] = False
    return raw


def read_result(*, require_readable: bool = False) -> dict[str, str]:
    out: dict[str, str] = {}
    try:
        text = result_path().read_text(encoding="utf-8")
    except FileNotFoundError:
        return out
    except OSError:
        if require_readable:
            raise
        return out
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep and key.isidentifier():
            out[key] = value.strip()
    return out


def _finished_status(result: Any) -> str:
    return str(result) if result in ("ok", "rolled_back", "failed") else "unknown"


async def read_change_status() -> tuple[str, int | None]:
    record = await current(require_complete=True)
    if record is None:
        return "idle", None
    nonce = record.get("nonce")
    if (
        not isinstance(nonce, str)
        or not nonce
        or any(type(record.get(key)) is not bool for key in ("finished", "confirmed"))
    ):
        raise ValueError("Invalid WAN change status")
    if record["finished"]:
        return _finished_status(record.get("result")), None
    result = await asyncio.to_thread(read_result, require_readable=True)
    if result.get("NONCE") == nonce:
        return _finished_status(result.get("RESULT")), None
    if is_stale(record):
        return "unknown", None
    if record.get("confirmed") is True:
        return "finalizing", None
    if record["waiting"]:
        remaining = int(record["deadline"]) - now()
        return ("waiting", remaining) if remaining > 0 else ("expired", None)
    return "applying", None


async def start(
    pins: dict[str, PinRole],
    *,
    target_name: str,
    target_mac: str,
    previous_name: str | None,
    auto_confirm: bool,
    extra_lines: list[str] | None = None,
) -> dict[str, Any]:
    from ..zones.utils import _finish_zone_write

    async with _start_lock:
        return await _finish_zone_write(
            _start_locked(
                pins,
                target_name=target_name,
                target_mac=target_mac,
                previous_name=previous_name,
                auto_confirm=auto_confirm,
                extra_lines=extra_lines,
            )
        )


async def _start_locked(
    pins: dict[str, PinRole],
    *,
    target_name: str,
    target_mac: str,
    previous_name: str | None,
    auto_confirm: bool,
    extra_lines: list[str] | None = None,
) -> dict[str, Any]:
    running = await current()
    if in_flight(running):
        raise WanSwitchError("a WAN change is already in progress")
    if not (IS_WINDOWS or IS_DEVELOPMENT):
        busy = await asyncio.to_thread(_failover_busy)
        if busy:
            raise WanSwitchError(busy)
    nonce = secrets.token_hex(16)
    seconds = confirm_seconds()
    body = (
        f"NONCE={nonce}\n"
        f"PINS={format_pins(pins)}\n"
        f"AUTO_CONFIRM={'1' if auto_confirm else '0'}\n"
        f"CONFIRM_SECONDS={seconds}\n"
    )
    for line in extra_lines or []:
        if "\n" in line or "\r" in line:
            raise WanSwitchError("a request line contains a line break")
        body += line + "\n"
    record: dict[str, Any] = {
        "nonce": nonce,
        "target_name": target_name,
        "target_mac": target_mac,
        "previous_name": previous_name,
        "started_at": now(),
        "deadline": now() + seconds + 90,
        "auto_confirm": auto_confirm,
        "confirmed": auto_confirm,
        "finished": False,
    }
    if await db.set(WAN_SWITCH_KEY, record) is False:
        raise WanSwitchError("cannot persist the WAN change record")
    if IS_WINDOWS or IS_DEVELOPMENT:
        logger.info("WAN switch (dev, not executed) to %s", target_name)
        return record

    await _publish_and_launch(record, body)
    logger.info(
        "WAN switch requested: %s -> %s (confirm within %ss)",
        previous_name,
        target_name,
        seconds,
    )
    return record


def _publish_request(path: Path, confirmation: Path, body: str) -> tuple[int, int]:
    confirmation.unlink(missing_ok=True)
    return _write_private_file(path, body)


def _write_private_file(path: Path, body: str) -> tuple[int, int]:
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=".wan-switch-",
            delete=False,
        ) as file:
            temporary = Path(file.name)
            file.write(body)
            info = os.fstat(file.fileno())
        os.replace(temporary, path)
        temporary = None
        return info.st_dev, info.st_ino
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _retract_unclaimed_request(path: Path, identity: tuple[int, int]) -> bool:
    try:
        fd = os.open(SWITCH_LOCK_PATH, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        fd = None

    try:
        if fd is not None:
            import fcntl

            try:
                fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except BlockingIOError:
                return False
        info = path.lstat()
        if (info.st_dev, info.st_ino) != identity:
            return False
        path.unlink()
        return True
    except FileNotFoundError:
        return False
    finally:
        if fd is not None:
            os.close(fd)


async def _record_start_failure(record: dict[str, Any]) -> None:
    try:
        saved = await db.set(
            WAN_SWITCH_KEY, {**record, "finished": True, "result": "failed"}
        )
        if saved is not False:
            return
    except Exception as error:
        logger.warning("Could not close failed WAN change record: %s", error)
        return
    logger.warning("Could not close failed WAN change record")


async def _publish_and_launch(record: dict[str, Any], body: str) -> None:
    from ...infrastructure.system.subprocess_manager import run_command_with_timeout

    path = request_path()
    try:
        identity = await asyncio.to_thread(_publish_request, path, confirm_path(), body)
    except OSError as error:
        await _record_start_failure(record)
        raise WanSwitchError(f"cannot write the request: {error}") from error

    try:
        rc, _, _ = await run_command_with_timeout(
            ["doas", "/usr/bin/setsid", "-f", "/bin/sh", HELPER],
            timeout=10.0,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
    except TimeoutError as error:
        raise WanSwitchError(
            "the switch helper start could not be confirmed"
        ) from error
    except (OSError, RuntimeError) as error:
        await _finish_failed_launch(record, path, identity)
        raise WanSwitchError(f"the switch helper did not start: {error}") from error
    if rc != 0:
        await _finish_failed_launch(record, path, identity)
        raise WanSwitchError(f"the switch helper did not start (rc={rc})")


async def _finish_failed_launch(
    record: dict[str, Any], path: Path, identity: tuple[int, int]
) -> None:
    try:
        retracted = await asyncio.to_thread(_retract_unclaimed_request, path, identity)
    except OSError as error:
        logger.warning("Could not retract failed WAN change request: %s", error)
        return
    if retracted:
        await _record_start_failure(record)


async def confirm() -> dict[str, Any] | None:
    from ..zones.utils import _finish_zone_write

    async with _start_lock:
        return await _finish_zone_write(_confirm_locked())


async def _confirm_locked() -> dict[str, Any] | None:
    record = await current()
    if not record or record.get("finished") or record.get("confirmed"):
        return record
    if is_stale(record):
        return record
    if not record.get("waiting"):
        raise WanSwitchNotReady("the switch helper is not waiting yet")
    if now() > int(record.get("deadline", 0)):
        return record
    if not (IS_WINDOWS or IS_DEVELOPMENT):
        await asyncio.to_thread(
            _write_private_file, confirm_path(), str(record["nonce"]) + "\n"
        )
    record["confirmed"] = True
    await db.set(WAN_SWITCH_KEY, record)
    return record


async def settle() -> dict[str, Any] | None:
    from ..zones.utils import _finish_zone_write

    async with _start_lock:
        return await _finish_zone_write(_settle_locked())


async def _settle_locked() -> dict[str, Any] | None:
    record = await current()
    if not record or record.get("finished"):
        return None
    result = await asyncio.to_thread(read_result)
    if result.get("NONCE") != record.get("nonce"):
        if not is_stale(record):
            return None
        if not (IS_WINDOWS or IS_DEVELOPMENT) and not await asyncio.to_thread(
            _clear_stale_request, record.get("nonce")
        ):
            return None
        result = {
            "RESULT": "failed",
            "DETAIL": "no result from the switch helper (interrupted?)",
        }
    record["finished"] = True
    record["result"] = result.get("RESULT", "failed")
    record["detail"] = result.get("DETAIL", "")
    if await db.set(WAN_SWITCH_KEY, record) is False:
        logger.warning(
            "Could not persist result for WAN switch %s", record.get("nonce")
        )
        return None
    return record


def _clear_stale_request(nonce: str | None) -> bool:
    if _switch_lock_held():
        return False
    if not nonce:
        return True
    path = request_path()
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as file:
            info = os.fstat(file.fileno())
            if not stat.S_ISREG(info.st_mode):
                return False
            if file.readline(128) != f"NONCE={nonce}\n".encode():
                return True
            return _retract_unclaimed_request(path, (info.st_dev, info.st_ino))
    except FileNotFoundError:
        return True
    except OSError as error:
        logger.warning("Could not clear stale WAN switch request: %s", error)
        return False
