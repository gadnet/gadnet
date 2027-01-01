#!/usr/bin/env python3

import asyncio
import ipaddress
import os
import re
import stat
import time as _time
from pathlib import Path
from typing import NamedTuple
from uuid import uuid4

from ...infrastructure.logging.logger_factory import get_module_logger

_audit_silent_logger = get_module_logger(__name__)

DNS_QUERY_LOG_PATH = "/var/log/unbound/unbound.log"
_QUERY_LOG_BATCH_BYTES = 64 * 1024
RECENT_RPZ_WINDOW_SECONDS = 5 * 60
_RECENT_RPZ_READ_BYTES = 256 * 1024
_UNBOUND_EPOCH_PREFIX = re.compile(r"^\[(\d{10})\]\s+unbound\[")

_IDN_OBSERVE_THROTTLE_SECONDS = 3600
_IDN_OBSERVE_MAX_KEYS = 4096

_QUERY_PATTERN = re.compile(
    r"\bquery\[(?P<rtype>A|AAAA|CNAME|MX|TXT|NS|SOA|PTR|SRV|ANY|HTTPS|SVCB)\]"
    r"\s+(?P<domain>[a-zA-Z0-9._-]+?)\.?"
    r"\s+from\s+"
    r"(?P<src>[0-9a-fA-F.:]+(?:%[A-Za-z0-9_-]+)?)"
)

_UNBOUND_QUERY_PATTERN = re.compile(
    r"\bunbound\[\d+:\d+\] info: "
    r"(?P<src>[0-9a-fA-F.:]+(?:%[A-Za-z0-9_-]+)?)"
    r"\s+(?P<domain>[a-zA-Z0-9._-]+?)\.?"
    r"\s+(?P<rtype>A|AAAA|CNAME|MX|TXT|NS|SOA|PTR|SRV|ANY|HTTPS|SVCB)\s+IN\b"
)

_RPZ_APPLIED_PATTERN = re.compile(
    r"\binfo: rpz: applied (?:\[(?P<list>[^\]]*)\] )?.*?"
    r"(?P<action>nxdomain|nodata|passthru|drop|tcp-only|invalid|local-data"
    r"|disabled|cname-override|no-override)"
    r"\s+(?:(?P<src>[0-9a-fA-F.:]+(?:%[A-Za-z0-9_-]+)?)@\d+\s+)?"
    r"(?P<domain>[a-zA-Z0-9._-]+?)\.?\s+(?P<rtype>[A-Z0-9]+)\s+IN\b"
)

_RPZ_BLOCK_ACTIONS = frozenset({"nxdomain", "nodata", "drop"})


_UNBOUND_QUERY_LIKE_RE = re.compile(
    r"\bunbound\[\d+:\d+\] info:\s+\S+\s+\S+\s+\S+\s+IN(?:\s|$)"
)


def _looks_like_dns_query(line: str) -> bool:
    return "query[" in line or _UNBOUND_QUERY_LIKE_RE.search(line) is not None


def _query_client_ip(raw_src: str) -> str | None:
    source = raw_src.split("%", 1)[0]
    try:
        address = ipaddress.ip_address(source)
    except ValueError:
        return None
    if address.is_loopback:
        return None
    if isinstance(address, ipaddress.IPv6Address):
        mapped = address.ipv4_mapped
        if mapped is not None and mapped.is_loopback:
            return None
    return source


def _default_log_path() -> str:
    try:
        from ...core.config import _get_system_value

        return _get_system_value("DNS_QUERY_LOG_PATH", DNS_QUERY_LOG_PATH)
    except Exception:
        return DNS_QUERY_LOG_PATH


def _client_address_identity(raw: str) -> str | None:
    source = _query_client_ip(raw)
    if source is None:
        return None
    address = ipaddress.ip_address(source)
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    if address.is_link_local or address.is_unspecified:
        return None
    return str(address)


class RpzObservation(NamedTuple):
    timestamp: int
    action: str
    query_type: str
    policy_label: str | None


def latest_rpz_observation(
    domain: str, source_ip: str, *, after: float | None = None
) -> RpzObservation | None:
    client = _client_address_identity(source_ip)
    if client is None:
        raise ValueError("A client DNS address is required")
    descriptor = os.open(
        _default_log_path(), os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    )
    with os.fdopen(descriptor, "rb") as log:
        info = os.fstat(log.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise OSError("DNS front log is not a regular file")
        start = max(0, info.st_size - _RECENT_RPZ_READ_BYTES)
        log.seek(max(0, start - 1))
        starts_at_line = not start or log.read(1) == b"\n"
        data = log.read(_RECENT_RPZ_READ_BYTES)
    if not starts_at_line:
        data = data.partition(b"\n")[2]

    now = int(_time.time())
    latest = None
    for raw in reversed(data.split(b"\n")[:-1]):
        if b" rpz: applied " not in raw:
            continue
        line = raw.decode("utf-8", errors="replace")
        if not (stamp := _UNBOUND_EPOCH_PREFIX.match(line)):
            continue
        at = int(stamp[1])
        if after is not None and at <= after:
            continue
        if not now - RECENT_RPZ_WINDOW_SECONDS <= at <= now or (
            latest and at <= latest.timestamp
        ):
            continue
        if (
            (match := _RPZ_APPLIED_PATTERN.search(line))
            and match["domain"].lower() == domain
            and match["src"]
            and _client_address_identity(match["src"]) == client
        ):
            latest = RpzObservation(at, match["action"], match["rtype"], match["list"])
    return latest


class DNSQueryMonitor:

    def __init__(self, log_path: str | None = None):
        self._log_path = Path(log_path or _default_log_path())
        self._running = False
        self._task: asyncio.Task | None = None
        self._lifecycle_lock = asyncio.Lock()
        self._heartbeat = self._new_heartbeat()
        self._inode: int | None = None
        self._position: int = 0
        self._log_was_missing: bool = False
        self._lines_processed: int = 0
        self._lines_matched: int = 0
        self._consecutive_unparsed_queries: int = 0
        self._lines_with_query_token: int = 0
        self._format_warning_issued: bool = False
        self._eacces_warned: bool = False
        self._trigger_error_warned: bool = False
        self._idn_observe_seen: dict[tuple[str, str], float] = {}
        self._idn_observe_total: int = 0
        self._idn_observe_throttled: int = 0

    async def start(self) -> None:
        async with self._lifecycle_lock:
            if self.is_running:
                return
            if self._task is not None:
                await self._stop_task()
                await self._clear_heartbeat()
            self._heartbeat = self._new_heartbeat()
            self._running = True
            self._task = asyncio.create_task(
                self._monitor_loop(), name="dns-query-monitor"
            )
            get_module_logger(__name__).info(
                "DNS query monitor started (watching %s)", self._log_path
            )

    async def stop(self) -> None:
        async with self._lifecycle_lock:
            await self._stop_task()
            await self._clear_heartbeat()
            try:
                from ..ai_access.usage import ai_usage_recorder

                await ai_usage_recorder.flush()
            except Exception as exc:
                get_module_logger(__name__).debug(
                    "AI usage final flush failed: %s", exc
                )
            get_module_logger(__name__).info("DNS query monitor stopped")

    async def _stop_task(self) -> None:
        self._running = False
        if self._task is not None:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
            self._task = None

    @property
    def is_running(self) -> bool:
        return self._running and self._task is not None and not self._task.done()

    _HEARTBEAT_KEY = "dns_query_monitor:heartbeat"
    _HEARTBEAT_INTERVAL_SECONDS = 30
    _HEARTBEAT_TTL_SECONDS = 90

    def _new_heartbeat(self) -> dict[str, str | int]:
        return {
            "log_path": str(self._log_path),
            "pid": os.getpid(),
            "run_id": uuid4().hex,
        }

    async def _clear_heartbeat(self) -> None:
        try:
            from ...core.database import db

            await db.delete_matching_primary(self._HEARTBEAT_KEY, self._heartbeat)
        except Exception as exc:
            get_module_logger(__name__).debug("Heartbeat cleanup failed: %s", exc)

    async def _refresh_heartbeat(self) -> None:
        try:
            from ...core.database import db
            from ...core.enforcer_mode import is_separate_enforcer_mode

            await db.set(
                self._HEARTBEAT_KEY,
                self._heartbeat,
                expire=self._HEARTBEAT_TTL_SECONDS,
                durable=False,
            )
            if is_separate_enforcer_mode():
                from .runtime_status import publish_dns_runtime_summary

                await asyncio.wait_for(
                    publish_dns_runtime_summary(
                        self._heartbeat, self._HEARTBEAT_TTL_SECONDS
                    ),
                    timeout=1.0,
                )
        except Exception as exc:  # noqa: BLE001
            get_module_logger(__name__).debug(f"heartbeat write failed: {exc}")

    @classmethod
    async def is_running_anywhere(cls) -> bool:
        if dns_query_monitor.is_running:
            return True
        try:
            from ...core.database import db

            records = await db.mget_primary([cls._HEARTBEAT_KEY])
            if len(records) != 1 or not isinstance(records[0], dict):
                return False
            heartbeat = records[0]
            pid = heartbeat.get("pid")
            return type(pid) is int and pid > 0 and pid != os.getpid()
        except Exception:
            return False

    async def _monitor_loop(self) -> None:
        logger = get_module_logger(__name__)
        last_heartbeat = 0.0

        while self._running:
            try:
                now = _time.monotonic()
                if now - last_heartbeat >= self._HEARTBEAT_INTERVAL_SECONDS:
                    await self._refresh_heartbeat()
                    last_heartbeat = now

                delay = await self._poll_query_log()
                await self._flush_ai_usage()
                await asyncio.sleep(delay)

            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(f"Error in DNS query monitor loop: {e}")
                await asyncio.sleep(5)

    async def _poll_query_log(self) -> int:
        try:
            file_stat = await asyncio.to_thread(self._log_path.stat)
        except FileNotFoundError:
            self._log_was_missing = True
            return 5

        logger = get_module_logger(__name__)
        if not stat.S_ISREG(file_stat.st_mode):
            logger.warning("DNS query log at %s is not a regular file", self._log_path)
            return 5
        if self._inode is None:
            if not self._log_was_missing:
                self._position = file_stat.st_size
            logger.info(
                "DNS query log found at %s, starting at offset %d",
                self._log_path,
                self._position,
            )
        elif file_stat.st_ino != self._inode or file_stat.st_size < self._position:
            logger.info("DNS query log rotated or truncated; resetting position")
            self._position = 0
        self._inode = file_stat.st_ino

        start = self._position
        batch = await asyncio.to_thread(
            self._read_new_lines, str(self._log_path), start, expected_inode=self._inode
        )
        if batch is None:
            return 1

        self._position, lines = batch
        for line in lines:
            try:
                await self._process_line(line)
            except Exception as exc:
                logger.error(
                    "DNS query log record processing failed (%s)", type(exc).__name__
                )
        return 0 if start < self._position < file_stat.st_size else 1

    @staticmethod
    async def _flush_ai_usage() -> None:
        try:
            from ..ai_access.usage import ai_usage_recorder

            await ai_usage_recorder.maybe_flush()
        except Exception as e:
            get_module_logger(__name__).debug(f"AI usage flush failed: {e}")

    def _read_new_lines(
        self, path: str, position: int, *, expected_inode: int | None = None
    ) -> tuple[int, list[str]] | None:
        try:
            with open(path, "rb") as log:
                if (
                    expected_inode is not None
                    and os.fstat(log.fileno()).st_ino != expected_inode
                ):
                    return None
                log.seek(max(0, position - 1))
                starts_on_record = not position or log.read(1) == b"\n"
                data = log.read(_QUERY_LOG_BATCH_BYTES)
        except PermissionError as exc:
            if not self._eacces_warned:
                self._eacces_warned = True
                get_module_logger(__name__).error(
                    f"DNS query log at {path} is not readable by the gadnet "
                    f"user ({exc}). Conditional rule triggers cannot fire. "
                    "Restart whichever service owns this tail so its start_pre "
                    "re-applies permissions — gadnet-enforcer in "
                    "separate_process mode, otherwise gadnet."
                )
            return None
        except FileNotFoundError:
            return None
        except OSError as exc:
            get_module_logger(__name__).warning(
                f"DNS query log read failed at {path}: {exc}"
            )
            return None
        self._eacces_warned = False
        if not starts_on_record:
            fragment, newline, rest = data.partition(b"\n")
            position += len(fragment) + len(newline)
            data = rest

        complete, newline, _ = data.rpartition(b"\n")
        if newline:
            lines = [
                text
                for line in complete.split(b"\n")
                if (text := line.decode("utf-8", errors="replace").strip())
            ]
            return position + len(complete) + 1, lines
        if len(data) == _QUERY_LOG_BATCH_BYTES:
            return position + len(data), []
        return position, []

    @staticmethod
    def _record_rpz_decision(line: str) -> None:
        match = _RPZ_APPLIED_PATTERN.search(line)
        if not match or match.group("action") not in _RPZ_BLOCK_ACTIONS:
            return
        raw_src = match.group("src")
        src = _query_client_ip(raw_src) if raw_src else ""
        if src is None:
            return
        try:
            from .dns_stats import dns_stats_aggregator

            dns_stats_aggregator.record_block(
                match.group("domain").lower(), source=match.group("list")
            )
        except Exception as e:
            get_module_logger(__name__).debug(f"dns_stats record_block failed: {e}")
        try:
            from ..ai_access.usage import ai_usage_recorder

            ai_usage_recorder.record(src, match.group("domain"), blocked=True)
        except Exception as e:
            get_module_logger(__name__).debug(f"AI usage record failed: {e}")

    async def _process_line(self, line: str) -> None:
        self._lines_processed += 1
        if " rpz: applied " in line:
            self._record_rpz_decision(line)
            return
        match = _QUERY_PATTERN.search(line) or _UNBOUND_QUERY_PATTERN.search(line)
        if not match:
            self._record_unparsed_query(line)
            return

        self._lines_matched += 1
        self._consecutive_unparsed_queries = 0
        self._format_warning_issued = False
        source_ip = _query_client_ip(match.group("src"))
        if source_ip is None:
            return
        domain = match.group("domain").lower().rstrip(".")
        if len(domain) > 253 or any(
            not 1 <= len(label) <= 63 for label in domain.split(".")
        ):
            get_module_logger(__name__).debug(
                "Ignoring DNS query with invalid domain length"
            )
            return

        self._record_query_observations(domain, source_ip, match.group("rtype"))
        await self._dispatch_client_query(domain, source_ip)

    def _record_unparsed_query(self, line: str) -> None:
        if not _looks_like_dns_query(line):
            return
        self._lines_with_query_token += 1
        self._consecutive_unparsed_queries += 1
        if not self._format_warning_issued and self._consecutive_unparsed_queries >= 20:
            self._format_warning_issued = True
            get_module_logger(__name__).warning(
                "DNS query log format may have changed: %d consecutive query "
                "records could not be parsed. Check DNS_QUERY_LOG_PATH.",
                self._consecutive_unparsed_queries,
            )

    @staticmethod
    def _record_query_observations(
        domain: str, source_ip: str, query_type: str
    ) -> None:
        try:
            from .dns_stats import dns_stats_aggregator

            dns_stats_aggregator.record_query(domain, query_type)
        except Exception as e:
            get_module_logger(__name__).debug(f"dns_stats record_query failed: {e}")

        try:
            from ..ai_access.usage import ai_usage_recorder

            ai_usage_recorder.record(source_ip, domain, blocked=False)
        except Exception as e:
            get_module_logger(__name__).debug(f"AI usage record failed: {e}")

        try:
            from ..internet_access.learning import internet_learning

            internet_learning.observe_query(source_ip, domain)
        except Exception as e:
            get_module_logger(__name__).debug(f"Internet access learning failed: {e}")

    async def _dispatch_client_query(self, domain: str, source_ip: str) -> None:
        try:
            await self._check_idn_homograph_at_query_time(domain, source_ip)
        except Exception as exc:
            get_module_logger(__name__).debug(
                "DNS IDN observer failed (%s)", type(exc).__name__
            )

        try:
            from .c2_beacon_detector import c2_beacon_detector

            await c2_beacon_detector.observe(source_ip, domain)
        except Exception as e:
            get_module_logger(__name__).debug(f"Error in c2_beacon_detector: {e}")

        try:
            from .conditional_manager import conditional_block_manager

            await conditional_block_manager.check_trigger(domain, source_ip)
        except Exception as exc:
            if not self._trigger_error_warned:
                self._trigger_error_warned = True
                get_module_logger(__name__).warning(
                    "Conditional trigger check failed (%s); repeated errors are suppressed",
                    type(exc).__name__,
                )
        else:
            self._trigger_error_warned = False

        try:
            from api.detection.fraud_analyzer import fraud_analyzer

            await fraud_analyzer.check_fraud_trigger(domain, source_ip)
        except Exception as e:
            get_module_logger(__name__).debug(
                f"Error checking fraud analyzer for {domain}: {e}"
            )

    async def _check_idn_homograph_at_query_time(
        self, domain: str, source_ip: str
    ) -> None:
        try:
            from .parsers import _find_mixed_script_label
        except Exception:
            return

        try:
            decoded = ".".join(
                (
                    label.encode("ascii").decode("idna")
                    if label.startswith("xn--")
                    else label
                )
                for label in domain.split(".")
            )
            bad_label = _find_mixed_script_label(decoded)
        except Exception:
            return
        if bad_label is None:
            return

        import time

        key = (source_ip, domain)
        now = time.monotonic()
        last = self._idn_observe_seen.get(key)
        self._idn_observe_total += 1
        if last is not None and (now - last) < _IDN_OBSERVE_THROTTLE_SECONDS:
            self._idn_observe_throttled += 1
            return

        if len(self._idn_observe_seen) >= _IDN_OBSERVE_MAX_KEYS:
            try:
                self._idn_observe_seen.pop(next(iter(self._idn_observe_seen)))
            except StopIteration as _silent_err:
                _audit_silent_logger.debug(
                    f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                )
        self._idn_observe_seen[key] = now

        try:
            from ...infrastructure.logging.audit_logger import audit_logger

            await audit_logger.log_security_event(
                event_type="dns_idn_homograph_observed",
                username=None,
                details={
                    "source_ip": source_ip,
                    "domain": domain,
                    "mixed_label": bad_label,
                    "throttle_seconds": _IDN_OBSERVE_THROTTLE_SECONDS,
                },
                severity="medium",
            )
        except Exception as audit_err:
            get_module_logger(__name__).debug(
                f"Failed to emit dns_idn_homograph_observed: {audit_err}"
            )

        from ...infrastructure.notifications.dispatch import notify_admin_alert

        await notify_admin_alert(
            "dns_idn_homograph",
            event_key=f"{source_ip}:{domain}",
            title="Look-alike domain",
            body=(
                f"{source_ip} looked up {domain}, which mixes alphabets to "
                "imitate another name. It may be phishing."
            ),
            severity="medium",
            cooldown_seconds=86400,
            url="/admin/devices",
        )


dns_query_monitor = DNSQueryMonitor()

__all__ = [
    "DNS_QUERY_LOG_PATH",
    "DNSQueryMonitor",
    "dns_query_monitor",
]
