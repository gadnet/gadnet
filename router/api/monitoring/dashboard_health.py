import asyncio
import os
import time
from datetime import UTC, datetime
from typing import Any

try:
    import aiofiles

    AIOFILES_AVAILABLE = True
except ImportError:
    AIOFILES_AVAILABLE = False

from ..core.config import _get_system_value
from ..core.database import db
from ..infrastructure.logging.logger_factory import get_module_logger
from ..infrastructure.tasks import spawn_bg

_TIMED_OUT_CHECKS: set[asyncio.Task] = set()


async def _cleanup_timed_out_check(proc) -> None:
    try:
        proc.kill()
    except PermissionError:
        spawn_bg(
            proc.communicate(),
            "health-control-timeout-drain",
            registry=_TIMED_OUT_CHECKS,
            module_name=__name__,
        )
        return
    except ProcessLookupError:
        pass
    await proc.wait()


HEALTH_CHECK_SETTINGS_KEY = "settings:health_checks"

_FIX_RESTART_APP = "Settings → System Power → Restart Application"
_FIX_CHECK_EXCEPTION = (
    f"Check /var/log/gadnet/api.log for the traceback, then {_FIX_RESTART_APP}."
)


def _result(
    status: str,
    *,
    reason: str | None = None,
    message: str | None = None,
    remediation: str | None = None,
    details: dict[str, Any] | None = None,
    **extra: Any,
) -> dict[str, Any]:
    out: dict[str, Any] = {"status": status}
    if reason is not None:
        out["reason"] = reason
    if message is not None:
        out["message"] = message
    if remediation is not None:
        out["remediation"] = remediation
    if details is not None:
        out["details"] = details
    out.update(extra)
    return out


def _exception_result(status: str, what: str, exc: BaseException) -> dict[str, Any]:
    err = str(exc)[:100]
    return _result(
        status,
        reason="check_exception",
        message=f"{what} check failed: {err}",
        remediation=_FIX_CHECK_EXCEPTION,
        details={"error": err},
        error=err,
    )


def _zone_bridges(zone_ids: tuple[str, ...]) -> list[str]:
    out = [_get_system_value("BRIDGE_LAN", "br-lan")]
    for zone_id in zone_ids:
        bridge = _get_system_value(f"{zone_id.upper()}_BRIDGE", None)
        if bridge and bridge not in out:
            out.append(bridge)
    return out


DEFAULT_BRIDGES = _zone_bridges(("trusted", "iot", "guest"))
ALL_BRIDGES = _zone_bridges(("trusted", "iot", "guest", "isolation", "admin"))


class DashboardHealthChecker:

    _health_cache: dict | None = None
    _health_cache_time: float = 0.0
    _CACHE_TTL: float = 10.0

    async def get_all_health_checks(self) -> dict[str, Any]:
        now = time.monotonic()
        if (
            self._health_cache is not None
            and (now - self._health_cache_time) < self._CACHE_TTL
        ):
            return self._health_cache

        result = await self._run_all_health_checks()
        DashboardHealthChecker._health_cache = result
        DashboardHealthChecker._health_cache_time = now
        return result

    async def _run_all_health_checks(self) -> dict[str, Any]:
        bridges_to_check = await self._get_configured_bridges()

        results = await asyncio.gather(
            self._check_firewall(),
            self._check_bridges(bridges_to_check),
            self._check_redis(),
            self._check_security_monitor(),
            self._check_wifi(),
            self._check_unbound(),
            self._check_unbound_resolver(),
            self._check_dnsmasq(),
            return_exceptions=True,
        )

        check_names = [
            "firewall",
            "bridges",
            "redis",
            "security_monitor",
            "wifi",
            "unbound",
            "unbound_resolver",
            "dnsmasq",
        ]
        health_checks: dict[str, Any] = {}

        for name, result in zip(check_names, results):
            if isinstance(result, Exception):
                get_module_logger(__name__).warning(
                    f"Health check {name} failed with exception: {result}"
                )
                health_checks[name] = _exception_result("error", name, result)
            else:
                health_checks[name] = result

        overall = self._calculate_overall_status(health_checks)

        return {
            "overall_status": overall,
            "checks": health_checks,
            "timestamp": datetime.now(UTC).isoformat(),
        }

    async def _get_configured_bridges(self) -> list[str]:
        bridges, _ = await self.read_bridge_selection()
        return bridges

    async def read_bridge_selection(
        self, *, strict: bool = False
    ) -> tuple[list[str], str]:
        try:
            if strict:
                (settings,) = await db.mget_confirmed_records(
                    [HEALTH_CHECK_SETTINGS_KEY]
                )
                if settings is not None and not isinstance(settings, dict):
                    raise ValueError("Invalid bridge settings record")
            else:
                settings = await db.get(HEALTH_CHECK_SETTINGS_KEY)
            if isinstance(settings, dict) and "bridges" in settings:
                bridges = settings["bridges"]
                if not isinstance(bridges, list) or any(
                    not isinstance(bridge, str) or bridge not in ALL_BRIDGES
                    for bridge in bridges
                ):
                    raise ValueError("Invalid bridge selection")
                return bridges.copy(), "saved"
        except Exception as e:
            if strict:
                raise
            get_module_logger(__name__).debug(f"Could not load bridge settings: {e}")
        return DEFAULT_BRIDGES.copy(), "default"

    async def save_health_check_settings(self, bridges: list[str]) -> bool:
        try:
            valid_bridges = [b for b in bridges if b in ALL_BRIDGES]
            settings = {"bridges": valid_bridges}
            return await db.set(HEALTH_CHECK_SETTINGS_KEY, settings) is True
        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to save health check settings: {e}"
            )
            return False

    async def get_health_check_settings(self) -> dict[str, Any]:
        bridges, _ = await self.read_bridge_selection()
        return {"bridges": bridges, "all_available_bridges": ALL_BRIDGES}

    _ZONES_READY_GRACE_SECONDS: float = 60.0

    async def _is_firewall_initializing(self) -> bool:
        try:
            flag = await db.get("setup:zones_ready")
            if not flag:
                return True
            if not isinstance(flag, dict):
                return False
            ts = flag.get("timestamp")
            if not ts:
                return False
            ready_at = datetime.fromisoformat(ts)
            if ready_at.tzinfo is None:
                ready_at = ready_at.replace(tzinfo=UTC)
            return (
                datetime.now(UTC) - ready_at
            ).total_seconds() < self._ZONES_READY_GRACE_SECONDS
        except Exception:
            return False

    async def _check_firewall(self, *, max_age: float | None = None) -> dict[str, Any]:
        try:
            from ..network import firewall_manager

            if not firewall_manager.enabled:
                return _result(
                    "warning",
                    reason="firewall_disabled",
                    message="Firewall disabled",
                    remediation=(
                        "Dynamic firewall is switched off by configuration "
                        "(ZT_NET_ENABLE_DYNAMIC_FIREWALL=false). Re-enable it in "
                        f"the environment, then {_FIX_RESTART_APP}."
                    ),
                    enabled=False,
                )

            return await self._check_firewall_nft(max_age=max_age)
        except Exception as e:
            get_module_logger(__name__).warning(f"Firewall check failed: {e}")
            return _exception_result("unknown", "Firewall", e)

    async def _check_firewall_nft(
        self, *, max_age: float | None = None
    ) -> dict[str, Any]:
        from ..network.netfilter import backend, names
        from ..network.zones import zone_manager
        from . import nft_state

        fallback = await asyncio.to_thread(backend.degraded_reasons)
        if fallback & {"emergency", "previous"}:
            return _result(
                "degraded",
                reason="firewall_fallback",
                message=(
                    "The firewall runs on its fallback rules; zone rules may "
                    "not apply"
                ),
                remediation=(
                    "Check that br-lan is up and run 'rc-service iptables-base "
                    "restart', then 'rc-service iptables-zones restart'. "
                    "/var/log/messages names the cause."
                ),
                enabled=True,
            )

        try:
            view = await nft_state.read_table(max_age=max_age)
        except Exception as exc:
            stderr_short = str(exc).strip()[:80]
            return _result(
                "degraded",
                reason="iptables_probe_failed",
                message=f"nft list table inet gadnet failed: {stderr_short}",
                remediation=(
                    "Run 'doas /opt/gadnet/scripts/security/gadnet-priv.sh "
                    "nft_list table inet gadnet' on the device; if it is "
                    "refused, check the gadnet-priv.sh permit in "
                    "/etc/doas.conf and /var/log/gadnet/api.log."
                ),
                details={"stderr": stderr_short},
                enabled=True,
            )

        dispatch = nft_state.forward_dispatch(view)
        expected = len(names.FORWARD_DISPATCH)
        if not dispatch.intact:
            if dispatch.rule_count == 0 and await self._is_firewall_initializing():
                return _result(
                    "initializing",
                    reason="ruleset_loading",
                    message="Zone-aware ruleset loading (Stage 2 just entered)",
                    remediation=(
                        "Wait up to a minute and refresh; if it persists run "
                        "'rc-service iptables-zones restart'."
                    ),
                    enabled=True,
                    forward_rule_count=dispatch.in_order,
                )
            problems = []
            if dispatch.missing:
                problems.append("missing jumps: " + ", ".join(dispatch.missing))
            if dispatch.unexpected:
                problems.append("unexpected: " + ", ".join(dispatch.unexpected))
            if not problems:
                problems.append("dispatch out of order")
            return _result(
                "degraded",
                reason="forward_flushed",
                message=(
                    f"forward dispatch has {dispatch.in_order} of {expected} "
                    f"jumps in order ({'; '.join(problems)}) - the ruleset may "
                    "have been flushed or edited outside GADNET"
                ),
                remediation=(
                    "Rebuild the ruleset: 'rc-service iptables-base restart' "
                    "then 'rc-service iptables-zones restart', or "
                    f"{_FIX_RESTART_APP}."
                ),
                details={"count": dispatch.in_order, "min": expected},
                enabled=True,
                forward_rule_count=dispatch.in_order,
                forward_missing=dispatch.missing,
                forward_unexpected=dispatch.unexpected,
            )

        zone_chain_status: dict[str, str] = {}
        missing: list[str] = []
        if getattr(zone_manager, "_initialized", False):
            declared = set(view.chains)
            for zone_id in zone_manager.zones.keys():
                chain = nft_state.zone_chain_name(zone_id)
                if chain in declared:
                    zone_chain_status[chain] = "present"
                else:
                    zone_chain_status[chain] = "missing"
                    missing.append(chain)

        if missing:
            chains = ", ".join(missing)
            return _result(
                "degraded",
                reason="zone_chains_missing",
                message=f"Missing zone chains: {chains}",
                remediation=(
                    "Run 'rc-service iptables-zones restart' or re-save the "
                    "affected zone under Admin → Zones; check "
                    "/var/log/gadnet/api.log for ZONE_ chain errors."
                ),
                details={"chains": chains},
                enabled=True,
                forward_rule_count=dispatch.in_order,
                zone_chains=zone_chain_status,
            )

        if "dnsmasq_no_nftset" in fallback:
            return _result(
                "degraded",
                reason="domain_rules_off",
                message=(
                    "Rules that match a domain name do not work: the "
                    "installed dnsmasq cannot fill firewall sets"
                ),
                remediation=(
                    "Install dnsmasq-dnssec-nftset ('apk add "
                    "dnsmasq-dnssec-nftset') and restart the router."
                ),
                enabled=True,
                forward_rule_count=dispatch.in_order,
                zone_chains=zone_chain_status,
            )

        return {
            "status": "healthy",
            "enabled": True,
            "forward_rule_count": dispatch.in_order,
            "zone_chains": zone_chain_status,
        }

    async def _check_bridges(self, bridges: list[str]) -> dict[str, Any]:
        try:
            bridge_statuses: dict[str, str] = {}

            check_tasks = [self._check_interface_exists(bridge) for bridge in bridges]
            results = await asyncio.gather(*check_tasks, return_exceptions=True)

            for bridge, result in zip(bridges, results):
                if isinstance(result, Exception):
                    bridge_statuses[bridge] = "error"
                elif result is None:
                    bridge_statuses[bridge] = "not_configured"
                else:
                    bridge_statuses[bridge] = "up" if result else "down"

            active_statuses = {
                k: v for k, v in bridge_statuses.items() if v != "not_configured"
            }
            up_count = sum(1 for s in active_statuses.values() if s == "up")
            total = len(active_statuses)

            extra = {"bridges": bridge_statuses, "up_count": up_count, "total": total}
            if total == 0 or up_count == total:
                return _result("healthy", **extra)

            down_names = ", ".join(
                sorted(k for k, v in active_statuses.items() if v != "up")
            )
            fix = (
                "Run 'rc-service bridge-interfaces restart'; verify the bridge "
                "names in config/system.conf (BRIDGE_LAN, *_BRIDGE) match "
                "'ip link' and check /var/log/messages for bridge-interfaces."
            )
            if up_count > 0:
                return _result(
                    "degraded",
                    reason="bridges_partial_down",
                    message=f"{total - up_count} of {total} bridges down: {down_names}",
                    remediation=fix,
                    details={
                        "down": total - up_count,
                        "total": total,
                        "names": down_names,
                    },
                    **extra,
                )
            return _result(
                "error",
                reason="bridges_all_down",
                message=f"All {total} monitored bridges are down: {down_names}",
                remediation=fix,
                details={"total": total, "names": down_names},
                **extra,
            )
        except Exception as e:
            get_module_logger(__name__).error(f"Bridge check failed: {e}")
            return _exception_result("error", "Bridge", e)

    async def _check_interface_exists(self, interface_name: str) -> bool | None:
        try:
            interface_path = f"/sys/class/net/{interface_name}"
            if os.path.exists(interface_path):
                operstate_path = f"{interface_path}/operstate"
                if os.path.exists(operstate_path):
                    if AIOFILES_AVAILABLE:
                        async with aiofiles.open(operstate_path) as f:
                            state = await f.read()
                            state = state.strip()
                    else:
                        loop = asyncio.get_event_loop()
                        state = await loop.run_in_executor(
                            None, self._read_file_sync, operstate_path
                        )
                    return state in (
                        "up",
                        "unknown",
                    )
                return True
            return None
        except Exception:
            return False

    def _read_file_sync(self, path: str) -> str:
        with open(path) as f:
            return f.read().strip()

    async def _check_redis(self) -> dict[str, Any]:
        try:
            import time

            start_time = time.time()

            from ..core.health.database import check_database_health

            db_health = await check_database_health()

            latency_ms = round((time.time() - start_time) * 1000, 2)
            status = db_health.get("status", "unknown")
            breaker = db_health.get("circuit_breaker", "unknown")
            extra = {"latency_ms": latency_ms, "circuit_breaker": breaker}
            if status == "healthy":
                return _result("healthy", **extra)

            err = str(db_health.get("error", ""))[:100]
            if status == "degraded" and breaker == "open":
                return _result(
                    "degraded",
                    reason="circuit_open",
                    message="Redis circuit breaker is open after repeated failures",
                    remediation=(
                        "Run 'rc-service redis status'; once Redis answers the "
                        "breaker closes on its own within a minute, otherwise "
                        f"{_FIX_RESTART_APP}."
                    ),
                    **extra,
                )
            if status == "degraded":
                return _result(
                    "degraded",
                    reason="latency_high",
                    message=f"Redis round-trip took {latency_ms} ms (limit 1000 ms)",
                    remediation=(
                        "Check CPU and memory on this dashboard and "
                        "/var/log/redis/redis.log; if it persists run "
                        "'rc-service redis restart'."
                    ),
                    details={"latency": latency_ms},
                    **extra,
                )
            if err == "Database read/write test failed":
                return _result(
                    status,
                    reason="rw_test_failed",
                    message="Redis read/write self-test returned wrong data",
                    remediation=(
                        "Run 'rc-service redis restart' and check "
                        "/var/log/redis/redis.log and /etc/redis.conf for "
                        "maxmemory eviction."
                    ),
                    error=err,
                    **extra,
                )
            return _result(
                status,
                reason="connection_failed",
                message=f"Cannot reach Redis: {err or 'unknown error'}",
                remediation=(
                    "Run 'rc-service redis start' and check /var/log/redis/redis.log."
                ),
                details={"error": err},
                error=err,
                error_type=db_health.get("error_type"),
                **extra,
            )
        except Exception as e:
            get_module_logger(__name__).error(f"Redis check failed: {e}")
            return _exception_result("error", "Redis", e)

    async def _check_security_monitor(self) -> dict[str, Any]:
        try:
            from ..security.monitor import (
                SECURITY_MONITOR_HEARTBEAT_TTL_SEC,
                security_monitor,
            )

            beat = await security_monitor.get_heartbeat()
            security_stats = await security_monitor.get_security_status()
            counts = {
                "active_threats": (beat or security_stats).get("active_threats", 0),
                "blocked_ips": (beat or security_stats).get("blocked_ips", 0),
            }

            if (
                beat is not None
                and beat["age_sec"] < SECURITY_MONITOR_HEARTBEAT_TTL_SEC
            ):
                if "error" in security_stats:
                    err = str(security_stats["error"])[:100]
                    return _result(
                        "degraded",
                        reason="status_query_failed",
                        message=f"Security monitor status query failed: {err}",
                        remediation=(
                            "The monitor itself is alive; check the Redis row "
                            "above and /var/log/gadnet/api.log for "
                            "'Error getting security status'."
                        ),
                        details={"error": err},
                        error=err,
                        **counts,
                    )
                return _result("healthy", heartbeat_age_sec=beat["age_sec"], **counts)

            return _result(
                "degraded",
                reason="monitor_not_running",
                message=(
                    "Real-time security monitor has sent no heartbeat in the "
                    f"last {SECURITY_MONITOR_HEARTBEAT_TTL_SEC} s — it never "
                    "started or its loop stopped"
                ),
                remediation=(
                    f"{_FIX_RESTART_APP}; then check /var/log/gadnet/api.log for "
                    "'Starting real-time security monitoring' and "
                    "'Error in security monitoring loop'."
                ),
                details={"ttl": SECURITY_MONITOR_HEARTBEAT_TTL_SEC},
                **counts,
            )
        except Exception as e:
            get_module_logger(__name__).warning(f"Security monitor check failed: {e}")
            return _exception_result("degraded", "Security monitor", e)

    async def _check_wifi(self) -> dict[str, Any]:
        try:
            wlan_interface = _get_system_value("WLAN_INTERFACE", "wlan0")

            interface_path = f"/sys/class/net/{wlan_interface}"
            if not os.path.exists(interface_path):
                return _result(
                    "not_available",
                    reason="interface_missing",
                    message=f"Wireless interface {wlan_interface} is not present",
                    remediation=(
                        "Optional: if this router should serve WiFi, check the "
                        "adapter and WLAN_INTERFACE in config/system.conf."
                    ),
                    details={"interface": wlan_interface},
                    interface=wlan_interface,
                )

            operstate_path = f"{interface_path}/operstate"
            if os.path.exists(operstate_path):
                if AIOFILES_AVAILABLE:
                    async with aiofiles.open(operstate_path) as f:
                        state = await f.read()
                        state = state.strip()
                else:
                    loop = asyncio.get_event_loop()
                    state = await loop.run_in_executor(
                        None, self._read_file_sync, operstate_path
                    )

                extra = {"interface": wlan_interface, "operational": state}
                if state in ("up", "unknown"):
                    if state == "unknown" and not await self._is_process_running(
                        "hostapd"
                    ):
                        return _result(
                            "degraded",
                            reason="hostapd_not_running",
                            message=(
                                f"Interface {wlan_interface} is up but hostapd "
                                "is not running"
                            ),
                            remediation=(
                                "Run 'rc-service hostapd restart' or re-save the "
                                "configuration under Admin → WiFi; check "
                                "/var/log/messages for hostapd errors."
                            ),
                            details={"interface": wlan_interface},
                            **extra,
                        )
                    return _result("healthy", **extra)
                return _result(
                    "down",
                    reason="interface_down",
                    message=f"Wireless interface {wlan_interface} is {state}",
                    remediation=(
                        f"Run 'ip link set {wlan_interface} up' and "
                        "'rc-service hostapd restart'; check "
                        "/etc/hostapd/hostapd.conf and /var/log/messages."
                    ),
                    details={"interface": wlan_interface, "operstate": state},
                    **extra,
                )

            return _result(
                "unknown",
                reason="operstate_unreadable",
                message=f"Cannot read operational state of {wlan_interface}",
                remediation=(
                    f"Check 'cat /sys/class/net/{wlan_interface}/operstate' "
                    "on the device."
                ),
                details={"interface": wlan_interface},
                interface=wlan_interface,
                operational="unknown",
            )
        except Exception as e:
            get_module_logger(__name__).warning(f"WiFi check failed: {e}")
            return _exception_result("unknown", "WiFi", e)

    async def _check_unbound(self) -> dict[str, Any]:
        try:
            from ..infrastructure.system.privileged import priv_command_argv

            proc = await asyncio.create_subprocess_exec(
                *priv_command_argv("unbound-control", "status"),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            try:
                stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=2.0)
                if proc.returncode == 0:
                    return _result("healthy", message="Unbound DNS running")
                if await self._is_process_running("unbound"):
                    return _result(
                        "degraded",
                        reason="control_unavailable",
                        message="Unbound running but control unavailable",
                        remediation=(
                            "Check remote-control and the control certificates "
                            "in /etc/unbound/unbound.conf "
                            "('unbound-control-setup'), then "
                            "'rc-service unbound restart'."
                        ),
                    )
                return _result(
                    "error",
                    reason="unbound_not_running",
                    message="Unbound not responding",
                    remediation=(
                        "Run 'rc-service unbound start'; check "
                        "/var/log/unbound/unbound.log and 'unbound-checkconf'."
                    ),
                )
            except TimeoutError:
                await _cleanup_timed_out_check(proc)
                return _result(
                    "error",
                    reason="control_timeout",
                    message="Unbound check timed out",
                    remediation=(
                        "unbound-control did not answer within 2 s; check load on "
                        "the device and run 'rc-service unbound restart'."
                    ),
                )
        except FileNotFoundError:
            if await self._is_process_running("unbound"):
                return _result(
                    "degraded",
                    reason="control_binary_missing",
                    message="Unbound running but unbound-control not found",
                    remediation=(
                        "Install the unbound package that ships unbound-control "
                        "(see build-lib/alpine-packages.sh); DNS itself may "
                        "still be working."
                    ),
                )
            return _result(
                "not_available",
                reason="not_installed",
                message="Unbound not installed",
                remediation=(
                    "Install the unbound package and start it with "
                    "'rc-service unbound start'."
                ),
            )
        except Exception as e:
            return _exception_result("error", "Unbound", e)

    async def _check_unbound_resolver(self) -> dict[str, Any]:
        from ..core.config import _get_system_value

        conf = str(
            _get_system_value(
                "UNBOUND_RESOLVER_CONF", "/etc/unbound/unbound-resolver.conf"
            )
        )
        if not await asyncio.to_thread(os.path.isfile, conf):
            return _result(
                "not_available",
                reason="not_installed",
                message="Resolver instance not configured",
                remediation=f"{conf} is missing; the image predates unbound-resolver.",
            )
        try:
            from ..infrastructure.system.privileged import priv_command_argv

            proc = await asyncio.create_subprocess_exec(
                *priv_command_argv("unbound-control", "-c", conf, "status"),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            try:
                await asyncio.wait_for(proc.communicate(), timeout=2.0)
            except TimeoutError:
                await _cleanup_timed_out_check(proc)
                return _result(
                    "error",
                    reason="control_timeout",
                    message="DNS resolver check timed out",
                    remediation=(
                        "unbound-control did not answer within 2 s; run "
                        "'rc-service unbound-resolver restart'."
                    ),
                )
            if proc.returncode == 0:
                return _result("healthy", message="DNS resolver running")
            return _result(
                "error",
                reason="resolver_not_running",
                message="DNS resolver not responding",
                remediation=(
                    "Run 'rc-service unbound-resolver start'; check "
                    "/var/log/unbound/resolver.log and "
                    f"'unbound-checkconf {conf}'."
                ),
            )
        except FileNotFoundError:
            return _result(
                "not_available",
                reason="not_installed",
                message="unbound-control not found",
                remediation="Install the unbound package.",
            )
        except Exception as e:
            return _exception_result("error", "DNS resolver", e)

    async def _check_dnsmasq(self) -> dict[str, Any]:
        try:
            if await self._is_process_running("dnsmasq"):
                return _result("healthy", message="dnsmasq DHCP running")
            return _result(
                "error",
                reason="dnsmasq_not_running",
                message="dnsmasq not running",
                remediation=(
                    "Run 'rc-service dnsmasq start'; check /var/log/dnsmasq.log "
                    "and 'rc-service dnsmasq checkconfig'."
                ),
            )
        except Exception as e:
            return _exception_result("error", "dnsmasq", e)

    async def _is_process_running(self, process_name: str) -> bool:
        try:
            return await asyncio.to_thread(self._scan_proc_for_process, process_name)
        except Exception:
            return False

    @staticmethod
    def _scan_proc_for_process(process_name: str) -> bool:
        proc_path = "/proc"
        if not os.path.isdir(proc_path):
            return False
        for pid_dir in os.listdir(proc_path):
            if not pid_dir.isdigit():
                continue
            comm_path = f"/proc/{pid_dir}/comm"
            try:
                with open(comm_path) as f:
                    if f.read().strip() == process_name:
                        return True
            except (PermissionError, FileNotFoundError, ProcessLookupError, OSError):
                continue
        return False

    _OPTIONAL_COMPONENTS: frozenset[str] = frozenset({"wifi", "unbound_resolver"})

    def _calculate_overall_status(self, checks: dict[str, Any]) -> str:
        if not checks:
            return "unknown"
        statuses: list[str] = []
        for name, payload in checks.items():
            status = payload.get("status", "unknown")
            if status == "not_available" and name not in self._OPTIONAL_COMPONENTS:
                status = "unhealthy"
            if status == "disabled" and name not in self._OPTIONAL_COMPONENTS:
                status = "degraded"
            statuses.append(status)

        if "error" in statuses or "unhealthy" in statuses:
            return "unhealthy"
        if "degraded" in statuses or "warning" in statuses or "down" in statuses:
            return "degraded"
        if all(s in ["healthy", "not_available", "disabled"] for s in statuses):
            return "healthy"
        return "unknown"


dashboard_health_checker = DashboardHealthChecker()
