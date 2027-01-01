#!/usr/bin/env python3

import asyncio
import ipaddress
import time
from collections import deque

from ...core.config import IS_WINDOWS, get_config
from ...infrastructure.logging.logger_factory import get_module_logger

_audit_silent_logger = get_module_logger(__name__)
from .ja3 import compute_ja3
from .ja4 import compute_ja4
from .models import (
    BlockedConnection,
    CaptureConfig,
    EnforcementMode,
    FingerprintAction,
    FingerprintType,
    ObservedFingerprint,
    ZoneTLSFingerprintPolicy,
    default_capture_interfaces,
)
from .sni_parser import parse_ech_from_client_hello

_BPF_FILTER_V4 = (
    "tcp port 443 and "
    "(tcp[((tcp[12:1] & 0xf0) >> 2)] = 0x16) and "
    "(tcp[((tcp[12:1] & 0xf0) >> 2) + 5] = 0x01)"
)
_BPF_FILTER_V6 = (
    "ip6 and ip6[6] = 6 and tcp port 443 and "
    "(ip6[40 + ((ip6[52] & 0xf0) >> 2)] = 0x16) and "
    "(ip6[40 + ((ip6[52] & 0xf0) >> 2) + 5] = 0x01)"
)
_BPF_FILTER = f"(ip and {_BPF_FILTER_V4}) or ({_BPF_FILTER_V6})"

_ETH_IPV4 = 0x0800
_ETH_IPV6 = 0x86DD
_ETH_VLAN = (0x8100, 0x88A8)
_IPV6_EXT_HEADERS = (0, 43, 60)
_ZONE_POLICY_CACHE_SECONDS = 60.0
_DEFAULT_REFRESH_SECONDS = 300


def _refresh_seconds() -> int:
    try:
        from ...core.config import _get_system_value

        return max(
            0,
            int(
                _get_system_value(
                    "TLS_FP_CAPTURE_REFRESH_SECONDS", _DEFAULT_REFRESH_SECONDS, int
                )
            ),
        )
    except (TypeError, ValueError):
        return _DEFAULT_REFRESH_SECONDS


class TLSCaptureBackend:

    def __init__(self):
        self._logger = get_module_logger(__name__)
        self._capture_task: asyncio.Task | None = None
        self._iface_tasks: dict[str, asyncio.Task] = {}
        self._is_running = False
        self._config = CaptureConfig()
        self._bpf_filter = _BPF_FILTER
        self._zone_policy_cache: dict[
            str, tuple[float, ZoneTLSFingerprintPolicy | None]
        ] = {}

        self._rate_window: deque[float] = deque(maxlen=100)

    @property
    def is_running(self) -> bool:
        return self._is_running

    @property
    def supervisor_running(self) -> bool:
        task = self._capture_task
        return self._is_running and task is not None and not task.done()

    async def start(
        self,
        interfaces: list[str] | None = None,
        config: CaptureConfig | None = None,
    ) -> bool:
        if self._is_running:
            self._logger.warning("TLS capture already running")
            return False

        if IS_WINDOWS:
            self._logger.info("TLS capture not available on Windows")
            return False

        if config:
            self._config = config

        if interfaces:
            self._config.interfaces = interfaces

        try:
            self._capture_task = asyncio.create_task(self._capture_loop())
            self._is_running = True
            self._logger.info(
                "TLS capture started on interfaces: "
                f"{self._config.interfaces or 'automatic (every LAN bridge)'}"
            )
            return True
        except Exception as e:
            self._logger.error(f"Failed to start TLS capture: {e}")
            return False

    async def stop(self) -> None:
        self._is_running = False

        if self._capture_task:
            self._capture_task.cancel()
            try:
                await self._capture_task
            except asyncio.CancelledError as _silent_err:
                _audit_silent_logger.debug(
                    f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                )
            self._capture_task = None
        await self._cancel_interface_tasks()

        self._logger.info("TLS capture stopped")

    @property
    def interfaces(self) -> list[str]:
        return sorted(n for n, t in self._iface_tasks.items() if not t.done())

    def _desired_interfaces(self) -> list[str]:
        return list(self._config.interfaces) or default_capture_interfaces()

    def _reconcile_interfaces(self, desired: list[str]) -> None:
        for name in list(self._iface_tasks):
            if name not in desired:
                self._iface_tasks.pop(name).cancel()
                self._logger.info(f"TLS capture: stopped on {name}")
        for name in desired:
            task = self._iface_tasks.get(name)
            if task is None or task.done():
                self._iface_tasks[name] = asyncio.create_task(
                    self._capture_interface(name)
                )

    async def _cancel_interface_tasks(self) -> None:
        tasks = list(self._iface_tasks.values())
        self._iface_tasks.clear()
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    async def _capture_loop(self) -> None:
        try:
            while self._is_running:
                self._reconcile_interfaces(self._desired_interfaces())
                refresh = _refresh_seconds()
                if refresh <= 0:
                    tasks = list(self._iface_tasks.values())
                    if tasks:
                        await asyncio.gather(*tasks, return_exceptions=True)
                    return
                await asyncio.sleep(refresh)
        finally:
            await self._cancel_interface_tasks()

    async def _capture_interface(self, interface: str) -> None:
        from .enforcer import tls_enforcer
        from .manager import tls_fingerprint_manager

        process: asyncio.subprocess.Process | None = None
        try:
            for _attempt in range(2):
                process = await self._run_tcpdump(interface)
                got_header = await self._process_packets(
                    process, tls_fingerprint_manager, tls_enforcer
                )
                if got_header or self._bpf_filter == _BPF_FILTER_V4:
                    break
                if not await self._filter_refused(process, interface):
                    break
        except asyncio.CancelledError as _silent_err:
            _audit_silent_logger.debug(
                f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
            )
        except Exception as e:
            self._logger.error(f"Capture error on {interface}: {e}")
        finally:
            await self._end_process(process)

    async def _filter_refused(
        self, process: asyncio.subprocess.Process, interface: str
    ) -> bool:
        try:
            await asyncio.wait_for(process.wait(), timeout=5.0)
        except TimeoutError:
            return False
        if process.returncode in (0, None):
            return False
        err = b""
        try:
            if process.stderr is not None:
                err = await asyncio.wait_for(process.stderr.read(), timeout=2.0)
        except Exception:  # noqa: BLE001
            err = b""
        self._logger.warning(
            f"tcpdump on {interface} refused the IPv4+IPv6 filter "
            f"(rc={process.returncode}: {err[:200]!r}); capturing IPv4 only"
        )
        self._bpf_filter = _BPF_FILTER_V4
        return True

    async def _end_process(self, process: asyncio.subprocess.Process | None) -> None:
        if process and process.returncode is None:
            try:
                process.terminate()
                await asyncio.wait_for(process.wait(), timeout=5.0)
            except (TimeoutError, ProcessLookupError):
                try:
                    process.kill()
                except ProcessLookupError as _silent_err:
                    _audit_silent_logger.debug(
                        f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                    )

    async def _run_tcpdump(self, interface: str) -> asyncio.subprocess.Process:
        from ...infrastructure.system.privileged import _doas_argv

        cmd = _doas_argv(
            "tls_capture",
            interface,
            "ipv4" if self._bpf_filter == _BPF_FILTER_V4 else "dual",
        )

        process = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )

        self._logger.info(f"tcpdump started on {interface} (pid={process.pid})")
        return process

    async def _process_packets(self, process, manager, enforcer) -> bool:
        header = await process.stdout.read(24)
        if len(header) < 24:
            return False

        while self._is_running and process.returncode is None:
            try:
                pkt_header = await asyncio.wait_for(
                    process.stdout.read(16), timeout=30.0
                )
                if len(pkt_header) < 16:
                    break

                import struct

                ts_sec, ts_usec, incl_len, orig_len = struct.unpack("<IIII", pkt_header)

                pkt_data = await asyncio.wait_for(
                    process.stdout.read(incl_len), timeout=5.0
                )
                if len(pkt_data) < incl_len:
                    break

                if not self._check_rate_limit():
                    continue

                tls_data = self._extract_tls_from_packet(pkt_data)
                if tls_data is None:
                    continue

                src_ip, dst_ip, dst_port = self._extract_ip_info(pkt_data)

                ja3_hash = compute_ja3(tls_data)
                ja4_hash = compute_ja4(tls_data)

                _sec_cfg = get_config().security
                _sni_mode = _sec_cfg.SNI_MODE
                _fraud_sni = _sec_cfg.FRAUD_SNI_DETECTION_ENABLED

                sni_value: str | None = None
                if _sni_mode == "monitor" or _fraud_sni:
                    try:
                        _has_ech, sni_value = parse_ech_from_client_hello(tls_data)
                    except Exception as _silent_err:
                        _audit_silent_logger.debug(
                            f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                        )

                await self._handle_fingerprints(
                    manager,
                    enforcer,
                    ja3_hash,
                    ja4_hash,
                    src_ip,
                    dst_ip,
                    dst_port,
                    sni_value,
                )

                await self._dispatch_sni(
                    src_ip, dst_ip, sni_value, _sni_mode, _fraud_sni
                )

                try:
                    from ..dns_filter.ech_observer import ech_observer

                    await ech_observer.observe(src_ip, dst_ip, tls_data)
                except Exception as _silent_err:
                    _audit_silent_logger.debug(
                        f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                    )

            except TimeoutError:
                continue
            except asyncio.CancelledError:
                break
            except Exception as e:
                self._logger.debug(f"Packet processing error: {e}")
                continue
        return True

    async def _dispatch_sni(
        self,
        src_ip: str,
        dst_ip: str,
        sni_value: str | None,
        sni_mode: str,
        fraud_sni: bool,
    ) -> None:
        if not sni_value:
            return

        if sni_mode == "monitor":
            try:
                from .sni_observer import sni_observer

                await sni_observer.observe(src_ip=src_ip, dst_ip=dst_ip, sni=sni_value)
            except Exception as _silent_err:
                _audit_silent_logger.debug(
                    f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                )

        if fraud_sni:
            try:
                from api.detection.fraud_analyzer import fraud_analyzer

                await fraud_analyzer.check_fraud_trigger(
                    sni_value, src_ip, source="sni"
                )
                await fraud_analyzer.enforce_blocked_tool_sni(sni_value, src_ip, dst_ip)
            except Exception as _silent_err:
                _audit_silent_logger.debug(
                    f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                )

    async def _handle_fingerprints(
        self,
        manager,
        enforcer,
        ja3_hash: str | None,
        ja4_hash: str | None,
        src_ip: str,
        dst_ip: str,
        dst_port: int,
        sni_value: str | None = None,
    ) -> None:
        should_block = False
        block_hash = None
        block_type = None
        policy, zone_id = await self._zone_policy_for(manager, src_ip)
        active = policy if policy is not None and policy.enabled else None
        skip_unmatched = bool(active and active.log_blocked_only)
        listed = (FingerprintAction.BLOCK, FingerprintAction.LOG)

        for kind, fingerprint in (
            (FingerprintType.JA3, ja3_hash),
            (FingerprintType.JA4, ja4_hash),
        ):
            if not fingerprint:
                continue
            action = manager.check_fingerprint(fingerprint)
            if not skip_unmatched or action in listed:
                await manager.record_observed(
                    ObservedFingerprint(
                        hash_value=fingerprint,
                        fingerprint_type=kind,
                        source_ip=src_ip,
                        destination_ip=dst_ip,
                        destination_port=dst_port,
                        server_name=sni_value,
                        action_taken=action,
                    )
                )
            if action == FingerprintAction.BLOCK and not should_block:
                should_block = True
                block_hash = fingerprint
                block_type = kind

        if should_block:
            mode = active.enforcement_mode if active is not None else None
            reason = f"{block_type.value}:{block_hash[:32]}"
            if mode is EnforcementMode.DISABLED:
                self._logger.info(
                    f"TLS-FP match in zone {zone_id} (policy disabled), not acted on: src={src_ip}"
                )
                return
            if mode is EnforcementMode.LOG_ONLY:
                self._logger.warning(
                    f"TLS-FP MATCH (zone {zone_id} log only): {reason[:24]}... "
                    f"src={src_ip} dst={dst_ip}:{dst_port}"
                )
                await enforcer.report_match(src_ip, reason, zone_id=zone_id)
                return
            self._logger.warning(
                f"TLS-FP BLOCK: {block_type.value}={block_hash[:16]}... "
                f"src={src_ip} dst={dst_ip}:{dst_port}"
            )

            blocked = BlockedConnection(
                hash_value=block_hash,
                fingerprint_type=block_type,
                source_ip=src_ip,
                destination_ip=dst_ip,
                destination_port=dst_port,
                server_name=sni_value,
            )
            await manager.log_blocked_connection(blocked)

            if mode is EnforcementMode.BLOCK:
                await enforcer.block_ip(src_ip, reason=reason, zone_opt_in=zone_id)
            else:
                await enforcer.block_ip(src_ip, reason=reason)

    def invalidate_zone_policy(self, zone_id: str | None = None) -> None:
        if zone_id is None:
            self._zone_policy_cache.clear()
        else:
            self._zone_policy_cache.pop(zone_id, None)

    async def _zone_policy_for(
        self, manager, src_ip: str
    ) -> tuple[ZoneTLSFingerprintPolicy | None, str | None]:
        try:
            from ..zones import zone_manager

            zone_id = await zone_manager.get_zone_for_ip(src_ip)
        except Exception:  # noqa: BLE001
            return None, None
        if not zone_id:
            return None, None
        now = time.monotonic()
        cached = self._zone_policy_cache.get(zone_id)
        if cached is not None and now - cached[0] < _ZONE_POLICY_CACHE_SECONDS:
            return cached[1], zone_id
        policy: ZoneTLSFingerprintPolicy | None = None
        try:
            got = await manager.get_zone_policy(zone_id)
            if isinstance(got, ZoneTLSFingerprintPolicy):
                policy = got
        except Exception as exc:  # noqa: BLE001
            self._logger.debug(f"TLS-FP zone policy read failed ({zone_id}): {exc}")
        self._zone_policy_cache[zone_id] = (now, policy)
        return policy, zone_id

    def _check_rate_limit(self) -> bool:
        now = time.monotonic()

        while self._rate_window and (now - self._rate_window[0]) > 1.0:
            self._rate_window.popleft()

        if len(self._rate_window) >= self._config.max_rate:
            return False

        self._rate_window.append(now)
        return True

    @staticmethod
    def _locate_tcp(pkt_data: bytes) -> tuple[str, str, int] | None:
        try:
            if len(pkt_data) < 14:
                return None
            eth_type = (pkt_data[12] << 8) | pkt_data[13]
            offset = 14
            while eth_type in _ETH_VLAN:
                offset += 4
                if len(pkt_data) < offset:
                    return None
                eth_type = (pkt_data[offset - 2] << 8) | pkt_data[offset - 1]

            if eth_type == _ETH_IPV4:
                if len(pkt_data) < offset + 20 or pkt_data[offset] >> 4 != 4:
                    return None
                if pkt_data[offset + 9] != 6:
                    return None
                src = str(ipaddress.IPv4Address(pkt_data[offset + 12 : offset + 16]))
                dst = str(ipaddress.IPv4Address(pkt_data[offset + 16 : offset + 20]))
                return src, dst, offset + (pkt_data[offset] & 0x0F) * 4

            if eth_type == _ETH_IPV6:
                if len(pkt_data) < offset + 40 or pkt_data[offset] >> 4 != 6:
                    return None
                src = str(ipaddress.IPv6Address(pkt_data[offset + 8 : offset + 24]))
                dst = str(ipaddress.IPv6Address(pkt_data[offset + 24 : offset + 40]))
                next_header = pkt_data[offset + 6]
                offset += 40
                for _ in range(8):
                    if next_header not in _IPV6_EXT_HEADERS:
                        break
                    if len(pkt_data) < offset + 8:
                        return None
                    next_header = pkt_data[offset]
                    offset += (pkt_data[offset + 1] + 1) * 8
                if next_header != 6:
                    return None
                return src, dst, offset
            return None
        except (IndexError, ValueError):
            return None

    def _extract_tls_from_packet(self, pkt_data: bytes) -> bytes | None:
        located = self._locate_tcp(pkt_data)
        if located is None:
            return None
        offset = located[2]
        try:
            if len(pkt_data) < offset + 20:
                return None
            offset += ((pkt_data[offset + 12] >> 4) & 0x0F) * 4
            if len(pkt_data) <= offset:
                return None
            tls_data = pkt_data[offset:]
            if len(tls_data) >= 6 and tls_data[0] == 0x16:
                return tls_data
            return None
        except (IndexError, ValueError):
            return None

    def _extract_ip_info(self, pkt_data: bytes) -> tuple[str, str, int]:
        located = self._locate_tcp(pkt_data)
        if located is None:
            return "0.0.0.0", "0.0.0.0", 0
        src_ip, dst_ip, tcp_offset = located
        try:
            dst_port = (pkt_data[tcp_offset + 2] << 8) | pkt_data[tcp_offset + 3]
        except IndexError:
            return src_ip, dst_ip, 0
        return src_ip, dst_ip, dst_port


tls_capture_backend = TLSCaptureBackend()
