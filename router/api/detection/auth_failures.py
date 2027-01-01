from __future__ import annotations

import asyncio
import re
import time
from datetime import UTC, datetime
from typing import Any

from ..infrastructure.logging.logger_factory import get_module_logger
from .portscan_tail import KernelLogTailer

_logger = get_module_logger(__name__)

FAILURE_SECURITY_EVENTS = frozenset(
    {
        "certificate_pin_failed",
        "setup_pin_validation_failed",
        "admin_emergency_recovery_failed",
        "webauthn_recovery_code_invalid",
    }
)
SSH_LOGIN_EVENT = "ssh_login"
SSH_FAILURE_BATCH_EVENT = "ssh_login_failures"
_INDEX_LAG_NS = 2 * 1_000_000_000
_MAX_ROWS_PER_POLL = 2000

_SSHD_TAG = r"sshd(?:-session)?\[\d+\]: "
_SSHD_FAILED = re.compile(
    _SSHD_TAG + r"Failed \S+ for (?P<invalid>invalid user )?\S+ from "
    r"(?P<ip>[0-9a-fA-F.:]+) port \d+"
)
_SSHD_INVALID = re.compile(
    _SSHD_TAG + r"Invalid user \S* ?from (?P<ip>[0-9a-fA-F.:]+) port \d+"
)
_SSHD_ACCEPTED = re.compile(
    r"sshd(?:-session)?\[(?P<pid>\d{1,10})\]: Accepted publickey for (?P<user>[a-z_][a-z0-9_-]{0,31}) from "
    r"(?P<ip>[0-9a-fA-F.:]+) port \d+ ssh2: (?P<kind>[A-Z0-9-]+) "
    r"(?P<fp>SHA256:[A-Za-z0-9+/]{43})"
    r"(?: ID (?P<key_id>\S+) \(serial (?P<serial>\d{1,20})\))?"
)


def _event(source_ip: str, channel: str, username: str | None) -> dict[str, Any]:
    return {
        "event_type": "failed_login",
        "source_ip": source_ip,
        "channel": channel,
        "username": username or "",
        "timestamp": datetime.now(UTC),
        "source": "auth_failures",
    }


def ssh_failure_event(line: str) -> dict[str, Any] | None:
    if "sshd" not in line:
        return None
    match = _SSHD_FAILED.search(line)
    if match and not match.group("invalid"):
        return _event(match.group("ip"), "ssh", None)
    match = _SSHD_INVALID.search(line)
    if match:
        return _event(match.group("ip"), "ssh", None)
    return None


def ssh_login(line: str) -> dict[str, Any] | None:
    if "Accepted publickey" not in line:
        return None
    match = _SSHD_ACCEPTED.search(line)
    if not match:
        return None
    serial = match.group("serial")
    return {
        "account": match.group("user"),
        "source_ip": match.group("ip"),
        "certificate": match.group("kind").endswith("-CERT"),
        "fingerprint": match.group("fp"),
        "key_id": match.group("key_id") or "",
        "serial": int(serial) if serial else None,
        "pid": int(match.group("pid")),
    }


async def report_ssh_login(login: dict[str, Any]) -> None:
    from ..i18n import _

    try:
        from ..admin.ssh.service import note_login

        used = await note_login(
            fingerprint=login["fingerprint"],
            serial=login["serial"],
            account=login["account"],
            pid=login.get("pid"),
        )
    except Exception:  # noqa: BLE001
        used = None
    who = ""
    if used:
        who = str(used.get("comment") or used.get("issued_to") or "")
    try:
        from ..infrastructure.logging.audit_logger import audit_logger

        await audit_logger.log_security_event(
            event_type=SSH_LOGIN_EVENT,
            username=login["account"],
            ip_address=login["source_ip"],
            details={
                "account": login["account"],
                "fingerprint": login["fingerprint"],
                "certificate": login["certificate"],
                "key_id": login["key_id"],
                "serial": login["serial"],
                "key": who,
            },
            severity="medium",
        )
    except Exception as exc:  # noqa: BLE001
        _logger.debug(f"ssh_login audit failed: {exc}")
    try:
        from ..infrastructure.notifications.dispatch import notify_admin_alert

        body = (
            _("SSH sign-in as {account} from {address} with a temporary session.")
            if login["certificate"]
            else _("SSH sign-in as {account} from {address} with key {key}.")
        ).format(
            account=login["account"],
            address=login["source_ip"],
            key=who or login["fingerprint"],
        )
        await notify_admin_alert(
            "ssh_login",
            event_key=f"ssh_login:{login['source_ip']}:{login['fingerprint']}",
            title=_("SSH sign-in on the router"),
            body=body,
            severity="medium",
            url="/admin/settings#security",
        )
    except Exception as exc:  # noqa: BLE001
        _logger.debug(f"ssh_login alert failed: {exc}")


def audit_row_event(index: str, row: Any) -> dict[str, Any] | None:
    from ..infrastructure.logging.audit_logger import AUDIT_INDEX_AUTH

    if not isinstance(row, dict):
        return None
    ip = str(row.get("ip_address") or "")
    if not ip:
        return None
    if index == AUDIT_INDEX_AUTH:
        if row.get("success", True):
            return None
        channel = str(row.get("auth_method") or "auth")
    else:
        event_type = str(row.get("event_type") or "")
        if event_type not in FAILURE_SECURITY_EVENTS:
            return None
        channel = event_type
    return _event(ip, channel, row.get("username"))


class AuditFailureReader:

    def __init__(self, clock_ns=time.time_ns) -> None:
        self._clock_ns = clock_ns
        self._cursor: int | None = None

    async def poll(self, db: Any) -> list[dict[str, Any]]:
        from ..infrastructure.logging.audit_logger import (
            AUDIT_INDEX_AUTH,
            AUDIT_INDEX_SECURITY,
        )

        upper = self._clock_ns() - _INDEX_LAG_NS
        if self._cursor is None:
            self._cursor = upper
            return []
        if upper <= self._cursor:
            return []
        events: list[dict[str, Any]] = []
        for index in (AUDIT_INDEX_AUTH, AUDIT_INDEX_SECURITY):
            keys = await db.zrevrangebyscore(
                index, max_score=upper, min_score=self._cursor + 1
            )
            keys = [k.decode() if isinstance(k, bytes) else k for k in keys or []]
            if not keys:
                continue
            rows = await db.mget(keys[:_MAX_ROWS_PER_POLL])
            for row in reversed(rows or []):
                event = audit_row_event(index, row)
                if event:
                    events.append(event)
        self._cursor = upper
        return events


class BruteForceProducer:

    def __init__(self) -> None:
        self._task: asyncio.Task | None = None

    @staticmethod
    def _ignored(net: Any) -> set[str]:
        ignored = {"127.0.0.1", "::1", str(getattr(net, "ROUTER_IP", "") or "")}
        for zone in ("ADMIN", "TRUSTED", "GUEST", "IOT", "ISOLATION"):
            ignored.add(str(getattr(net, f"{zone}_GATEWAY", "") or ""))
        ignored.discard("")
        return ignored

    async def start(self) -> bool:
        from ..core.config import get_config

        cfg = get_config()
        mon = cfg.monitoring
        if not mon.BRUTE_FORCE_DETECTION_ENABLED:
            _logger.info(
                "Brute-force detection disabled (BRUTE_FORCE_DETECTION_ENABLED)"
            )
            return False
        if self._task is not None:
            return True
        self._task = asyncio.create_task(
            self._loop(
                AuditFailureReader(),
                KernelLogTailer(str(mon.KERNEL_LOG_PATH)),
                self._ignored(cfg.network),
                max(1.0, float(mon.BRUTE_FORCE_POLL_SECONDS)),
            ),
            name="gadnet_worker_bruteforce",
        )
        _logger.info("Brute-force detection following audit indices and sshd")
        return True

    async def reconfigure(self) -> None:
        from ..core.config import get_config

        if get_config().monitoring.BRUTE_FORCE_DETECTION_ENABLED:
            await self.start()
        else:
            await self.stop()

    async def stop(self) -> None:
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None

    @staticmethod
    async def _loop(
        reader: AuditFailureReader,
        tailer: KernelLogTailer,
        ignored: set[str],
        interval: float,
    ) -> None:
        from ..core.database import db
        from .volumetric import publish_detection_events

        while True:
            try:
                events = await reader.poll(db)
                lines = await asyncio.to_thread(tailer.read_new_lines)
                ssh_failures = [
                    event for event in map(ssh_failure_event, lines) if event
                ]
                events.extend(ssh_failures)
                for login in filter(None, map(ssh_login, lines)):
                    await report_ssh_login(login)
                events = [e for e in events if e["source_ip"] not in ignored]
                if events:
                    publish_detection_events(events)
                if ssh_failures:
                    await _audit_ssh_failures(len(ssh_failures))
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001
                _logger.debug(f"brute-force poll failed: {exc}")
            await asyncio.sleep(interval)


async def _audit_ssh_failures(count: int) -> None:
    from ..infrastructure.logging.audit_logger import audit_logger

    await audit_logger.log_security_event(
        event_type=SSH_FAILURE_BATCH_EVENT,
        details={"count": count},
        severity="medium",
    )


brute_force_producer = BruteForceProducer()
