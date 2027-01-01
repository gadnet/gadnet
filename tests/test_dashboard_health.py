from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.monitoring.dashboard_health import DashboardHealthChecker


@pytest.fixture
def checker():
    inst = DashboardHealthChecker()
    DashboardHealthChecker._health_cache = None
    DashboardHealthChecker._health_cache_time = 0.0
    return inst


class TestProcessProbeOffload:

    @pytest.mark.asyncio
    async def test_scan_runs_in_worker_thread_not_event_loop(self, checker):
        import threading

        loop_thread = threading.get_ident()
        seen_thread = {}

        def _fake_scan(name: str) -> bool:
            seen_thread["id"] = threading.get_ident()
            return name == "dnsmasq"

        with patch.object(
            DashboardHealthChecker, "_scan_proc_for_process", staticmethod(_fake_scan)
        ):
            result = await checker._is_process_running("dnsmasq")

        assert result is True
        assert seen_thread["id"] != loop_thread

    @pytest.mark.asyncio
    async def test_scan_exception_is_swallowed(self, checker):
        def _boom(name: str) -> bool:
            raise OSError("proc unreadable")

        with patch.object(
            DashboardHealthChecker, "_scan_proc_for_process", staticmethod(_boom)
        ):
            assert await checker._is_process_running("hostapd") is False


class TestOverallStatus:
    def test_initializing_check_does_not_confirm_healthy(self, checker):
        assert (
            checker._calculate_overall_status({"firewall": {"status": "initializing"}})
            == "unknown"
        )

    def test_disabled_required_monitoring_is_degraded(self, checker):
        assert (
            checker._calculate_overall_status(
                {"security_monitor": {"status": "disabled"}}
            )
            == "degraded"
        )

    def test_all_healthy_returns_healthy(self, checker):
        checks = {
            "firewall": {"status": "healthy"},
            "unbound": {"status": "healthy"},
            "redis": {"status": "healthy"},
        }
        assert checker._calculate_overall_status(checks) == "healthy"

    def test_wifi_not_available_is_healthy(self, checker):
        checks = {
            "firewall": {"status": "healthy"},
            "wifi": {"status": "not_available"},
        }
        assert checker._calculate_overall_status(checks) == "healthy"

    def test_unbound_not_available_is_unhealthy(self, checker):
        checks = {
            "firewall": {"status": "healthy"},
            "unbound": {"status": "not_available"},
        }
        assert checker._calculate_overall_status(checks) == "unhealthy"

    def test_dnsmasq_not_available_is_unhealthy(self, checker):
        checks = {
            "firewall": {"status": "healthy"},
            "dnsmasq": {"status": "not_available"},
        }
        assert checker._calculate_overall_status(checks) == "unhealthy"

    def test_degraded_signal_propagates(self, checker):
        checks = {
            "firewall": {"status": "degraded"},
            "unbound": {"status": "healthy"},
        }
        assert checker._calculate_overall_status(checks) == "degraded"

    def test_error_signal_propagates_as_unhealthy(self, checker):
        checks = {
            "firewall": {"status": "error"},
            "unbound": {"status": "healthy"},
        }
        assert checker._calculate_overall_status(checks) == "unhealthy"


class TestCacheTTL:
    def test_cache_ttl_is_ten_seconds(self):
        assert DashboardHealthChecker._CACHE_TTL == 10.0


class TestCheckSet:
    @pytest.mark.asyncio
    async def test_gadnet_service_and_database_rows_removed(self, checker):
        with (
            patch.object(
                checker,
                "_check_firewall",
                AsyncMock(return_value={"status": "healthy"}),
            ),
            patch.object(
                checker, "_check_bridges", AsyncMock(return_value={"status": "healthy"})
            ),
            patch.object(
                checker, "_check_redis", AsyncMock(return_value={"status": "healthy"})
            ),
            patch.object(
                checker,
                "_check_security_monitor",
                AsyncMock(return_value={"status": "healthy"}),
            ),
            patch.object(
                checker, "_check_wifi", AsyncMock(return_value={"status": "healthy"})
            ),
            patch.object(
                checker, "_check_unbound", AsyncMock(return_value={"status": "healthy"})
            ),
            patch.object(
                checker,
                "_check_unbound_resolver",
                AsyncMock(return_value={"status": "healthy"}),
            ),
            patch.object(
                checker, "_check_dnsmasq", AsyncMock(return_value={"status": "healthy"})
            ),
            patch.object(
                checker, "_get_configured_bridges", AsyncMock(return_value=["br-lan"])
            ),
        ):
            result = await checker._run_all_health_checks()
        assert "gadnet_service" not in result["checks"]
        assert "database" not in result["checks"]
        assert set(result["checks"].keys()) == {
            "firewall",
            "bridges",
            "redis",
            "security_monitor",
            "wifi",
            "unbound",
            "unbound_resolver",
            "dnsmasq",
        }


class TestFirewallProbe:
    @pytest.mark.asyncio
    async def test_disabled_flag_returns_warning(self, checker):
        firewall_manager = MagicMock(enabled=False)
        with patch.dict(
            "sys.modules",
            {"api.network": MagicMock(firewall_manager=firewall_manager)},
        ):
            result = await checker._check_firewall()
        assert result["status"] == "warning"
        assert result["enabled"] is False


def _assert_explained(result: dict, status: str, reason: str) -> None:
    assert result["status"] == status
    assert result["reason"] == reason
    assert result["reason"] == result["reason"].lower()
    assert result["message"]
    assert result["remediation"]


def _monitor_module(beat, status):
    monitor = MagicMock(
        get_heartbeat=AsyncMock(return_value=beat),
        get_security_status=AsyncMock(return_value=status),
    )
    return MagicMock(security_monitor=monitor, SECURITY_MONITOR_HEARTBEAT_TTL_SEC=180)


class TestSecurityMonitorCheck:

    @pytest.mark.asyncio
    async def test_fresh_heartbeat_is_healthy_even_when_flag_is_false(self, checker):
        beat = {"age_sec": 12.0, "active_threats": 3, "blocked_ips": 2}
        module = _monitor_module(beat, {"monitoring_active": False})
        with patch.dict("sys.modules", {"api.security.monitor": module}):
            result = await checker._check_security_monitor()
        assert result["status"] == "healthy"
        assert "reason" not in result
        assert result["active_threats"] == 3
        assert result["blocked_ips"] == 2

    @pytest.mark.asyncio
    async def test_no_heartbeat_reports_monitor_not_running(self, checker):
        module = _monitor_module(None, {"monitoring_active": False})
        with patch.dict("sys.modules", {"api.security.monitor": module}):
            result = await checker._check_security_monitor()
        _assert_explained(result, "degraded", "monitor_not_running")
        assert "Restart Application" in result["remediation"]

    @pytest.mark.asyncio
    async def test_stale_heartbeat_reports_monitor_not_running(self, checker):
        beat = {"age_sec": 900.0, "active_threats": 0, "blocked_ips": 0}
        module = _monitor_module(beat, {"monitoring_active": True})
        with patch.dict("sys.modules", {"api.security.monitor": module}):
            result = await checker._check_security_monitor()
        _assert_explained(result, "degraded", "monitor_not_running")

    @pytest.mark.asyncio
    async def test_status_query_error_is_surfaced(self, checker):
        beat = {"age_sec": 5.0, "active_threats": 0, "blocked_ips": 0}
        module = _monitor_module(
            beat, {"monitoring_active": True, "error": "redis timeout"}
        )
        with patch.dict("sys.modules", {"api.security.monitor": module}):
            result = await checker._check_security_monitor()
        _assert_explained(result, "degraded", "status_query_failed")
        assert result["details"]["error"] == "redis timeout"

    @pytest.mark.asyncio
    async def test_import_failure_is_check_exception(self, checker):
        with patch.dict("sys.modules", {"api.security.monitor": None}):
            result = await checker._check_security_monitor()
        _assert_explained(result, "degraded", "check_exception")


class TestRedisCheck:
    @staticmethod
    async def _run(checker, db_health):
        module = MagicMock(check_database_health=AsyncMock(return_value=db_health))
        with patch.dict("sys.modules", {"api.core.health.database": module}):
            return await checker._check_redis()

    @pytest.mark.asyncio
    async def test_healthy_has_no_reason(self, checker):
        result = await self._run(
            checker, {"status": "healthy", "circuit_breaker": "closed"}
        )
        assert result["status"] == "healthy"
        assert "reason" not in result
        assert result["circuit_breaker"] == "closed"

    @pytest.mark.asyncio
    async def test_open_breaker(self, checker):
        result = await self._run(
            checker, {"status": "degraded", "circuit_breaker": "open"}
        )
        _assert_explained(result, "degraded", "circuit_open")

    @pytest.mark.asyncio
    async def test_slow_redis(self, checker):
        result = await self._run(
            checker, {"status": "degraded", "circuit_breaker": "closed"}
        )
        _assert_explained(result, "degraded", "latency_high")
        assert "latency" in result["details"]

    @pytest.mark.asyncio
    async def test_rw_self_test(self, checker):
        result = await self._run(
            checker,
            {
                "status": "unhealthy",
                "circuit_breaker": "closed",
                "error": "Database read/write test failed",
            },
        )
        _assert_explained(result, "unhealthy", "rw_test_failed")

    @pytest.mark.asyncio
    async def test_connection_error_passes_error_through(self, checker):
        result = await self._run(
            checker,
            {
                "status": "unhealthy",
                "error": "Connection refused",
                "error_type": "ConnectionError",
                "recommendations": ["Check database connectivity"],
            },
        )
        _assert_explained(result, "unhealthy", "connection_failed")
        assert result["error"] == "Connection refused"
        assert result["error_type"] == "ConnectionError"
        assert "Connection refused" in result["message"]


class TestBridgesCheck:
    @staticmethod
    async def _run(checker, states: dict[str, bool | None]):
        async def fake_exists(name):
            return states[name]

        with patch.object(checker, "_check_interface_exists", side_effect=fake_exists):
            return await checker._check_bridges(list(states))

    @pytest.mark.asyncio
    async def test_all_up_is_healthy(self, checker):
        result = await self._run(checker, {"br-lan": True, "br-iot": True})
        assert result["status"] == "healthy"
        assert "reason" not in result
        assert result["up_count"] == 2

    @pytest.mark.asyncio
    async def test_not_configured_bridges_are_ignored(self, checker):
        result = await self._run(checker, {"br-lan": True, "br-guest": None})
        assert result["status"] == "healthy"
        assert result["total"] == 1

    @pytest.mark.asyncio
    async def test_partial_down_names_the_bridges(self, checker):
        result = await self._run(
            checker, {"br-lan": True, "br-iot": False, "br-guest": False}
        )
        _assert_explained(result, "degraded", "bridges_partial_down")
        assert result["details"] == {
            "down": 2,
            "total": 3,
            "names": "br-guest, br-iot",
        }
        assert "br-iot" in result["message"]

    @pytest.mark.asyncio
    async def test_all_down_is_error(self, checker):
        result = await self._run(checker, {"br-lan": False})
        _assert_explained(result, "error", "bridges_all_down")
        assert result["details"]["names"] == "br-lan"


class TestProcessChecks:
    @pytest.mark.asyncio
    async def test_dnsmasq_missing_explains(self, checker):
        with patch.object(
            checker, "_is_process_running", AsyncMock(return_value=False)
        ):
            result = await checker._check_dnsmasq()
        _assert_explained(result, "error", "dnsmasq_not_running")

    @pytest.mark.asyncio
    async def test_unbound_control_binary_missing(self, checker):
        with (
            patch(
                "api.monitoring.dashboard_health.asyncio.create_subprocess_exec",
                AsyncMock(side_effect=FileNotFoundError("doas")),
            ),
            patch.object(checker, "_is_process_running", AsyncMock(return_value=True)),
        ):
            result = await checker._check_unbound()
        _assert_explained(result, "degraded", "control_binary_missing")

    @pytest.mark.asyncio
    async def test_unbound_not_installed(self, checker):
        with (
            patch(
                "api.monitoring.dashboard_health.asyncio.create_subprocess_exec",
                AsyncMock(side_effect=FileNotFoundError("doas")),
            ),
            patch.object(checker, "_is_process_running", AsyncMock(return_value=False)),
        ):
            result = await checker._check_unbound()
        _assert_explained(result, "not_available", "not_installed")

    @pytest.mark.asyncio
    async def test_gather_exception_is_explained(self, checker):
        healthy = AsyncMock(return_value={"status": "healthy"})
        with (
            patch.object(checker, "_check_firewall", healthy),
            patch.object(checker, "_check_bridges", healthy),
            patch.object(checker, "_check_redis", healthy),
            patch.object(
                checker,
                "_check_security_monitor",
                AsyncMock(side_effect=RuntimeError("boom")),
            ),
            patch.object(checker, "_check_wifi", healthy),
            patch.object(checker, "_check_unbound", healthy),
            patch.object(checker, "_check_dnsmasq", healthy),
            patch.object(
                checker, "_get_configured_bridges", AsyncMock(return_value=["br-lan"])
            ),
        ):
            result = await checker._run_all_health_checks()
        sec = result["checks"]["security_monitor"]
        _assert_explained(sec, "error", "check_exception")
        assert sec["details"]["error"] == "boom"
        assert result["overall_status"] == "unhealthy"


class TestUnboundResolverCheck:

    @pytest.mark.asyncio
    async def test_missing_config_is_not_available(self, checker, tmp_path):
        with patch(
            "api.core.config._get_system_value",
            return_value=str(tmp_path / "absent.conf"),
        ):
            result = await checker._check_unbound_resolver()
        assert result["status"] == "not_available"

    @pytest.mark.asyncio
    async def test_failed_control_is_an_error(self, checker, tmp_path):
        conf = tmp_path / "unbound-resolver.conf"
        conf.write_text("server:\n", encoding="utf-8")
        proc = MagicMock(returncode=1)
        proc.communicate = AsyncMock(return_value=(b"", b"error"))
        with patch("api.core.config._get_system_value", return_value=str(conf)), patch(
            "asyncio.create_subprocess_exec", AsyncMock(return_value=proc)
        ) as ex:
            result = await checker._check_unbound_resolver()
        assert result["status"] == "error"
        assert result["reason"] == "resolver_not_running"
        argv = ex.await_args.args
        assert argv[0] == "doas"
        assert argv[-4:] == ("unbound-control", "-c", str(conf), "status")

    def test_absent_resolver_does_not_flip_the_verdict(self, checker):
        checks = {
            "unbound": {"status": "healthy"},
            "unbound_resolver": {"status": "not_available"},
        }
        assert checker._calculate_overall_status(checks) == "healthy"
        checks["unbound_resolver"] = {"status": "error"}
        assert checker._calculate_overall_status(checks) == "unhealthy"
