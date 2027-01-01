from __future__ import annotations

import asyncio

import pytest
from _cov_startup_lifespan_helpers import Harness, afn, install_module, patch_pkg, sfn

from api.startup import lifespan as lf


@pytest.fixture
def h(monkeypatch):
    return Harness(monkeypatch, stage2=True)


@pytest.mark.parametrize("vpn_failures", [0, 1])
async def test_stage2_phase_order_and_shutdown(h, monkeypatch, vpn_failures):
    from api.infrastructure.system import subprocess_manager

    loop = asyncio.get_running_loop()

    async def cleanup():
        assert asyncio.get_running_loop() is loop
        h.ev.append("subprocesses.cleanup")

    from api.network.routing import ipv4_boot_gate, vpn_restore

    pending = [object()]

    async def restore_egress(routes):
        assert routes is pending
        h.ev.append("vpn.egress")
        return vpn_failures

    async def release_gate(*, vpn_verified, zones_verified):
        assert vpn_verified == (vpn_failures == 0)
        assert zones_verified is True
        h.ev.append("vpn.gate_release")
        if not vpn_verified:
            raise RuntimeError("Gate retained")
        return True

    monkeypatch.setattr(ipv4_boot_gate, "release_ipv4_boot_gate", release_gate)
    monkeypatch.setattr(subprocess_manager, "cleanup_subprocesses", cleanup)
    monkeypatch.setattr(
        vpn_restore,
        "restore_vpn_blocking_policy",
        afn(
            h.ev,
            "vpn.blocking_policy",
            vpn_restore.BlockingReplay(
                verified=1, failed=vpn_failures, egress_routes=pending
            ),
        ),
    )
    monkeypatch.setattr(vpn_restore, "restore_vpn_egress_routes", restore_egress)
    app = await h.run()
    ev = h.ev

    order = [
        "bus.start",
        "redis_check",
        "db.delete",
        "db.startup_recovery",
        "vpn.blocking_policy",
        "geoip.init",
        "core_services",
        "audit_genesis",
        "audit_drainer.start",
        "session.start",
        "network_services",
        "vpn.egress",
        "3.1",
        "3.2",
        "3.2b",
        "3.2c",
        "3.4",
        "3.5",
        "3.6.sync",
        "3.6.regen",
        "captive_listener",
        "security_services",
        "3.5.b0",
        "3.5.b",
        "sni_pipeline",
        "db.schedule_periodic_sync",
        "setup_ap",
        "discover",
        "crl",
        "rule_cleanup",
        "restart_replay",
        "metrics",
        "sighup",
        "scheduler.setup",
        "lag.start",
        "vapid",
        "retention.start",
        "chk_backup",
        "chk_obs",
        "chk_pqc",
        "chk_pq_listener",
        "chk_p384",
        "pqc_payload",
        "vpn.gate_release",
        "YIELD",
        "spoof.stop",
        "browser_listener.stop",
        "remote_connector.stop",
        "db.stop_periodic_sync",
        "audit_drainer.stop",
        "audit_flush",
        "lbu_flush",
        "cond_monitor.stop",
        "tlsfp.stop",
        "geoip.close",
        "anomaly.stop",
        "retention.stop",
        "camera_preview.stop",
        "scheduler.shutdown",
        "lag.stop",
        "argon2.stop",
        "subprocesses.cleanup",
    ]
    expected = "failed" if vpn_failures else "ok"
    assert lf.STARTUP_PHASES["1.vpn"]["status"] == expected
    assert lf.STARTUP_PHASES["3.vpn"]["status"] == expected
    assert lf.STARTUP_PHASES["4.vpn"]["status"] == expected
    positions = [ev.index(name) for name in order]
    assert positions == sorted(positions), list(order)
    assert "db.backup_to_file" in ev[: ev.index("YIELD")]
    assert "3.7" in ev

    assert "http_early" not in ev
    assert "tls_probe" not in ev
    assert "dev_seed" not in ev and "zm.dev_soft_init" not in ev
    value, expire = h.db.sets["setup:zones_ready"]
    assert value["ready"] is True and expire == 86400
    for phase in (
        "3.1",
        "3.2",
        "3.2b",
        "3.2c",
        "3.3",
        "3.4",
        "3.5",
        "3.5.b0",
        "3.5.b",
        "3.6",
        "3.6b",
        "3.7",
    ):
        assert lf.STARTUP_PHASES[phase]["status"] == "ok", phase
    assert lf.STARTUP_META["completed_at"] is not None
    assert isinstance(lf.STARTUP_META["yield_at_ms"], int)
    assert app.state.start_time > 0
    for task_name in (
        "fifo",
        "dns_health",
        "sni_pubsub",
        "traffic_pubsub",
        "config_pubsub",
        "ip_reconcile(force=True)",
        "decline_reconciler",
        "decline_watcher",
        "push_worker",
        "sse_sub",
        "update_watch",
        "isolation_reconcile",
        "pinning_reconcile",
    ):
        assert task_name in ev, task_name
    assert "web_side_jobs" not in ev and "keys_rotated_sub" not in ev


async def test_stage1_starts_early_http_and_probe_and_skips_zone_flag(monkeypatch):
    h = Harness(monkeypatch, stage2=False)
    await h.run()
    assert h.ev.before("http_early", "core_services")
    assert h.ev.before("http_early", "tls_probe")
    assert "setup:zones_ready" not in h.db.sets
    assert lf.STARTUP_PHASES["3.3"]["status"] == "skipped"
    assert h.ev.before("YIELD", "subprocesses.cleanup")


@pytest.mark.parametrize("failure", ["zones", "firewall", "previous_failure", "write"])
async def test_startup_clears_stale_zones_ready_if_restore_unconfirmed(
    monkeypatch, failure
):
    h = Harness(monkeypatch)
    h.db.store["setup:zones_ready"] = {"ready": True}
    if failure == "zones":
        h.zone_manager.startup_network_ready = False
    elif failure == "firewall":
        h.firewall_manager.last_init_error = "kernel refused"
    elif failure == "previous_failure":
        h.db.store["setup:zones_failed"] = {"error": "previous transition failed"}
    else:

        async def set_unconfirmed(*args, **kwargs):
            return False

        monkeypatch.setattr(h.db, "set", set_unconfirmed)
    await lf._reassert_setup_zone_readiness()
    assert "setup:zones_ready" not in h.db.store
    assert "setup:zones_ready" not in h.db.sets
    assert lf.STARTUP_PHASES["3.3"]["status"] == "failed"


async def test_stage1_early_http_failure_and_probe_failure_do_not_abort(monkeypatch):
    h = Harness(monkeypatch, stage2=False)
    install_module(
        monkeypatch,
        "api.network.captive_portal.server_manager",
        start_http_server_for_setup=afn(h.ev, "http_early", False),
        ensure_captive_http_listener=afn(h.ev, "captive_listener", False),
    )
    install_module(
        monkeypatch,
        "api.registration.certificate.tls_probe",
        start_tls_probe_for_setup=afn(h.ev, "tls_probe", exc=OSError("bind")),
    )
    await h.run()
    assert "YIELD" in h.ev
    assert lf.STARTUP_PHASES["3.6b"]["status"] == "skipped"


async def test_stage1_probe_not_running_and_http_import_failure(monkeypatch):
    h = Harness(monkeypatch, stage2=False)
    install_module(
        monkeypatch,
        "api.registration.certificate.tls_probe",
        start_tls_probe_for_setup=afn(h.ev, "tls_probe", False),
    )
    await h.run()
    assert "tls_probe" in h.ev

    h2 = Harness(monkeypatch, stage2=False)
    install_module(
        monkeypatch,
        "api.network.captive_portal.server_manager",
        start_http_server_for_setup=afn(h2.ev, "http_early", exc=RuntimeError("x")),
        ensure_captive_http_listener=afn(h2.ev, "captive_listener", True),
    )
    await h2.run()
    assert "tls_probe" not in h2.ev and "YIELD" in h2.ev


@pytest.mark.parametrize(
    "phase,target",
    [
        ("3.1", ("api.startup.startup_helpers", "restore_cert_firewall_rules")),
        ("3.2", ("api.startup.startup_helpers", "restore_admin_bindings")),
        ("3.2b", ("api.startup.startup_helpers", "reconcile_zone_assignment_counters")),
        ("3.2c", ("api.startup.startup_helpers", "restore_cross_bridge_admin_rules")),
    ],
)
async def test_best_effort_restore_phase_failure_is_recorded_and_boot_continues(
    monkeypatch, phase, target
):
    import importlib

    h = Harness(monkeypatch)
    module = importlib.import_module(target[0])
    monkeypatch.setattr(module, target[1], afn(h.ev, phase, exc=RuntimeError("boom")))
    await h.run()
    rec = lf.STARTUP_PHASES[phase]
    assert rec["status"] == "failed"
    assert isinstance(rec["duration_ms"], int) and rec["duration_ms"] >= 0
    assert "boom" in rec["error"]
    assert "YIELD" in h.ev and "security_services" in h.ev


@pytest.mark.parametrize(
    "phase,module_name,initializer",
    [
        ("3.1", "api.startup.startup_helpers", "restore_cert_firewall_rules"),
        ("3.5", "api.admin.api", "initialize_admin_api"),
    ],
)
async def test_cancelled_phase_is_not_reported_as_success_and_runs_cleanup(
    monkeypatch, phase, module_name, initializer
):
    import importlib

    h = Harness(monkeypatch)
    module = importlib.import_module(module_name)
    monkeypatch.setattr(
        module, initializer, afn(h.ev, phase, exc=asyncio.CancelledError())
    )
    with pytest.raises(asyncio.CancelledError):
        await h.run()
    assert phase not in lf.STARTUP_PHASES
    assert "YIELD" not in h.ev and "security_services" not in h.ev
    assert "argon2.stop" in h.ev


async def test_phase_3_3_3_4_3_6_3_7_failures_are_best_effort(monkeypatch):
    h = Harness(monkeypatch)
    h.db.fail["get"] = ConnectionError("redis gone")
    h.setup_ap_manager.reconcile_captive_dns_state = afn(
        h.ev, "3.4", exc=OSError("dns")
    )
    h.dns_filter_manager.sync_zones = afn(h.ev, "3.6.sync", exc=ValueError("zones"))
    h.switch.initialize = afn(h.ev, "3.7", exc=RuntimeError("switch"))
    install_module(
        monkeypatch,
        "api.network.captive_portal.server_manager",
        start_http_server_for_setup=afn(h.ev, "http_early", True),
        ensure_captive_http_listener=afn(h.ev, "captive_listener", exc=OSError("80")),
    )
    install_module(
        monkeypatch,
        "api.admin.dashboard_panel_refresher",
        refresh_heavy_panels=afn(h.ev, "3.5.b0", exc=RuntimeError("cold")),
    )
    install_module(
        monkeypatch,
        "api.admin.dashboard_prewarm",
        prewarm_dashboard=afn(h.ev, "3.5.b", exc=RuntimeError("prewarm")),
    )
    await h.run()
    for phase in ("3.3", "3.4", "3.5.b0", "3.5.b", "3.6", "3.6b", "3.7"):
        assert lf.STARTUP_PHASES[phase]["status"] == "failed", phase
    assert "YIELD" in h.ev


async def test_phase_3_6_skipped_when_filter_not_ready_and_switch_present(monkeypatch):
    h = Harness(monkeypatch)
    h.dns_filter_manager._initialized = False
    h.switch.has_managed_switch = True
    await h.run()
    assert lf.STARTUP_PHASES["3.6"]["status"] == "skipped"
    assert h.ev.before("3.7", "3.7.sync")


async def test_phase_3_6_records_a_rejected_apply_without_retrying_it(monkeypatch):
    h = Harness(monkeypatch)
    h.dns_filter_manager.regenerate_all_zones_if_changed = afn(h.ev, "3.6.regen", False)
    await h.run()
    assert h.ev.count("3.6.regen") == 1
    assert lf.STARTUP_PHASES["3.6"]["status"] == "failed"
    assert "YIELD" in h.ev


async def test_phase_3_6_does_not_report_apply_when_rpz_is_disabled(monkeypatch):
    h = Harness(monkeypatch)
    h.dns_filter_manager.RPZ_ENABLED = False
    await h.run()
    assert "3.6.sync" in h.ev
    assert "3.6.regen" not in h.ev
    assert lf.STARTUP_PHASES["3.6"]["status"] == "skipped"


async def test_switch_is_not_written_at_boot_unless_auto_sync_is_allowed(monkeypatch):
    h = Harness(monkeypatch)
    h.switch.has_managed_switch = True
    h.switch_auto_sync = False
    offered = []

    async def _offer():
        offered.append(True)

    monkeypatch.setattr(lf, "_offer_vlan_mode_for_switch", _offer)
    await h.run()
    assert "3.7.sync" not in h.ev
    assert offered == [True]
    assert lf.STARTUP_PHASES["3.7"]["status"] == "ok"


async def test_admin_api_failure_aborts_boot_but_runs_shutdown(monkeypatch):
    h = Harness(monkeypatch)
    install_module(
        monkeypatch,
        "api.admin.api",
        initialize_admin_api=afn(h.ev, "3.5", exc=KeyError("mgr")),
    )
    with pytest.raises(RuntimeError, match=r"GROUP 3.5"):
        await h.run()
    assert lf.STARTUP_PHASES["3.5"]["status"] == "failed"
    assert "YIELD" not in h.ev and "security_services" not in h.ev
    assert "argon2.stop" in h.ev and "db.stop_periodic_sync" in h.ev


async def test_redis_unavailable_is_fatal(monkeypatch):
    h = Harness(monkeypatch)
    monkeypatch.setattr(
        lf, "_check_redis_connectivity", afn(h.ev, "redis_check", False)
    )
    with pytest.raises(RuntimeError, match="Redis not available"):
        await h.run()
    assert "core_services" not in h.ev
    assert "spoof.stop" in h.ev


async def test_multi_worker_refused_before_any_work(monkeypatch):
    h = Harness(monkeypatch)
    h.os.environ["WEB_CONCURRENCY"] = "3"
    with pytest.raises(RuntimeError, match="AP-P1-012"):
        await h.run()
    assert h.ev == []


async def test_non_numeric_worker_env_refused_before_any_work(monkeypatch):
    h = Harness(monkeypatch)
    h.os.environ["GUNICORN_WORKERS"] = "many"
    with pytest.raises(RuntimeError, match="AP-P1-012"):
        await h.run()
    assert h.ev == []


async def test_web_concurrency_one_does_not_mask_multiple_gunicorn_workers(monkeypatch):
    h = Harness(monkeypatch)
    h.os.environ["WEB_CONCURRENCY"] = "1"
    h.os.environ["GUNICORN_WORKERS"] = "3"
    with pytest.raises(RuntimeError, match="GUNICORN_WORKERS"):
        await h.run()
    assert h.ev == []


async def test_uninitialised_db_is_created(monkeypatch):
    h = Harness(monkeypatch)
    from api.core import database

    monkeypatch.setattr(database, "is_db_initialized", lambda: False)
    monkeypatch.setattr(database, "get_db", lambda: h.db)
    seen = []
    monkeypatch.setattr(database, "set_db", lambda d: seen.append(d))
    await h.run()
    assert seen == [h.db]


async def test_recovery_variants_and_noncritical_errors(monkeypatch):
    h = Harness(monkeypatch)
    h.db.recovery = {"recovery_performed": True, "keys_recovered": 7}
    h.db.delete_result = 0
    await h.run()
    assert "YIELD" in h.ev

    h = Harness(monkeypatch)
    h.db.recovery = {"recovery_needed": True, "errors": ["x"]}
    h.db.fail["delete"] = ConnectionError("lock")
    h.db.fail["schedule_periodic_sync"] = RuntimeError("sync")
    h.db.fail["stop_periodic_sync"] = RuntimeError("sync stop")
    install_module(
        monkeypatch,
        "api.network.geoip_service",
        geoip_service=type(
            "G",
            (),
            {
                "initialize": afn(h.ev, "geoip.init", exc=OSError("mmdb")),
                "close": sfn(h.ev, "geoip.close", exc=OSError("close")),
            },
        )(),
    )
    await h.run()
    assert "YIELD" in h.ev and "argon2.stop" in h.ev

    h = Harness(monkeypatch)
    h.db.fail["startup_recovery"] = RuntimeError("disk")
    install_module(
        monkeypatch,
        "api.infrastructure.logging.audit_logger",
        init_audit_chain_genesis=afn(h.ev, "audit_genesis", exc=RuntimeError("chain")),
        start_audit_queue_drainer=sfn(h.ev, "audit_drainer.start"),
        stop_audit_queue_drainer=afn(h.ev, "audit_drainer.stop", exc=RuntimeError("q")),
        flush_audit_queue=afn(h.ev, "audit_flush"),
    )
    await h.run()
    assert "session.start" in h.ev and "audit_drainer.start" not in h.ev


async def test_separate_worker_mode_moves_jobs_off_web(monkeypatch):
    h = Harness(monkeypatch)
    h.separate_worker = True
    h.enforcement_in_web = False
    import api.core.config as cfg

    monkeypatch.setitem(cfg.SYSTEM_CONFIG, "SSE_REDIS_RELAY_ENABLED", "false")
    await h.run()
    ev = h.ev
    assert "scheduler.setup" not in ev
    assert "web_side_jobs" in ev
    assert "keys_rotated_sub" in ev
    assert "push_worker" not in ev and "retention.start" not in ev
    assert "anomaly.stop" not in ev and "retention.stop" not in ev
    assert "cond_monitor.stop" not in ev


async def test_dev_mode_skips_redis_and_seeds(monkeypatch):
    h = Harness(monkeypatch)
    monkeypatch.setattr(lf, "IS_DEVELOPMENT", True)
    h.os.environ["GADNET_TEST_MOCK_ADMIN"] = "1"
    await h.run()
    ev = h.ev
    assert "redis_check" not in ev and "db.startup_recovery" not in ev
    assert "setup_ap" not in ev and "http_early" not in ev
    assert ev.before("dev_seed", "zm.dev_soft_init")
    assert "ip_reconcile(force=True)" not in ev and "decline_reconciler" not in ev
    assert "chk_backup" not in ev
    assert "pqc_payload" in ev


async def test_dev_mode_seed_empty_and_failures(monkeypatch):
    h = Harness(monkeypatch)
    monkeypatch.setattr(lf, "IS_DEVELOPMENT", True)
    h.os.environ["GADNET_TEST_MOCK_ADMIN"] = "1"
    install_module(monkeypatch, "api.dev.seed", seed_dev_data=afn(h.ev, "dev_seed", {}))
    h.zone_manager.dev_soft_initialize = afn(
        h.ev, "zm.dev_soft_init", exc=RuntimeError("z")
    )
    await h.run()
    assert "YIELD" in h.ev

    h = Harness(monkeypatch)
    monkeypatch.setattr(lf, "IS_DEVELOPMENT", True)
    h.os.environ["GADNET_TEST_MOCK_ADMIN"] = "1"
    install_module(
        monkeypatch,
        "api.dev.seed",
        seed_dev_data=afn(h.ev, "dev_seed", exc=RuntimeError("s")),
    )
    await h.run()
    assert "YIELD" in h.ev


async def test_windows_mode_skips_linux_only_groups(monkeypatch):
    h = Harness(monkeypatch)
    monkeypatch.setattr(lf, "IS_WINDOWS", True)
    await h.run()
    ev = h.ev
    for absent in (
        "sni_pipeline",
        "discover",
        "crl",
        "restart_replay",
        "dns_health",
        "db.schedule_periodic_sync",
        "captive_listener",
    ):
        assert absent not in ev, absent
    assert "rule_cleanup" in ev and "zm.dev_soft_init" in ev


async def test_late_phase_failures_are_all_warn_only(monkeypatch):
    h = Harness(monkeypatch)
    ev = h.ev
    monkeypatch.setattr(
        lf, "_start_sni_pipeline", afn(ev, "sni_pipeline", exc=RuntimeError("sni"))
    )
    monkeypatch.setattr(
        lf,
        "_init_connection_rule_cleanup",
        afn(ev, "rule_cleanup", exc=RuntimeError("c")),
    )
    for name in (
        "_check_backup_offsite_configured",
        "_check_observability_flags",
        "_check_openssl_pqc_posture",
        "_check_pq_listener_misconfig",
        "_check_p384_hybrid_availability",
    ):
        monkeypatch.setattr(lf, name, afn(ev, name, exc=RuntimeError(name)))
    patch_pkg(
        monkeypatch,
        "api.startup",
        check_and_start_setup_ap=afn(ev, "setup_ap", exc=RuntimeError("ap")),
    )
    install_module(
        monkeypatch,
        "api.devices.manager",
        device_manager=type(
            "D", (), {"discover_devices": afn(ev, "discover", exc=OSError("arp"))}
        )(),
    )
    install_module(
        monkeypatch,
        "api.startup.restart_audit",
        replay_restart_log_to_audit=afn(ev, "restart_replay", exc=OSError("log")),
    )
    patch_pkg(
        monkeypatch,
        "api.scheduling",
        setup_scheduler=sfn(ev, "scheduler.setup", exc=RuntimeError("aps")),
        shutdown_scheduler=sfn(ev, "scheduler.shutdown", exc=RuntimeError("aps")),
    )
    install_module(
        monkeypatch,
        "api.monitoring.metrics",
        start_event_loop_lag_sampler=sfn(ev, "lag.start", exc=RuntimeError("lag")),
        stop_event_loop_lag_sampler=afn(ev, "lag.stop", exc=RuntimeError("lag")),
    )
    h.firewall_svc.reconcile_isolation_rules = afn(
        ev, "isolation_reconcile", exc=RuntimeError("iso")
    )
    h.firewall_svc.reconcile_mac_ip_pinning = afn(
        ev, "pinning_reconcile", exc=RuntimeError("pin")
    )
    install_module(
        monkeypatch,
        "api.infrastructure.crypto.vapid",
        get_or_create_keypair=afn(ev, "vapid", exc=OSError("vapid")),
    )
    install_module(
        monkeypatch,
        "api.infrastructure.persistence.retention_manager",
        retention_manager=type(
            "R",
            (),
            {
                "start": afn(ev, "retention.start", exc=RuntimeError("r")),
                "stop": afn(ev, "retention.stop", exc=RuntimeError("r")),
            },
        )(),
    )
    install_module(
        monkeypatch,
        "api.admin.routes.pqc_status",
        compute_pqc_status_payload=afn(ev, "pqc_payload", exc=RuntimeError("p")),
    )
    install_module(
        monkeypatch,
        "api.detection.spoof_tail",
        spoof_alert_producer=type(
            "S", (), {"stop": afn(ev, "spoof.stop", exc=RuntimeError("s"))}
        )(),
    )
    install_module(
        monkeypatch,
        "api.browser.listener",
        stop_browser_api_listener=afn(
            ev, "browser_listener.stop", exc=RuntimeError("b")
        ),
    )
    install_module(
        monkeypatch,
        "api.network.dns_filter.scheduler_tasks",
        stop_conditional_monitor=afn(ev, "cond_monitor.stop", exc=RuntimeError("c")),
    )
    patch_pkg(
        monkeypatch,
        "api.network.tls_fingerprint",
        stop_tls_fingerprint_web_jobs=afn(ev, "tlsfp.stop", exc=RuntimeError("t")),
    )
    patch_pkg(
        monkeypatch,
        "api.detection",
        anomaly_detector=type(
            "A", (), {"stop": afn(ev, "anomaly.stop", exc=RuntimeError("a"))}
        )(),
    )
    install_module(
        monkeypatch,
        "api.network.cameras.preview",
        camera_preview_service=type(
            "C", (), {"shutdown": afn(ev, "camera_preview.stop", exc=RuntimeError("c"))}
        )(),
    )
    install_module(
        monkeypatch,
        "api.infrastructure.security.crypto_utils",
        shutdown_argon2_pool=sfn(ev, "argon2.stop", exc=RuntimeError("a")),
    )
    await h.run()
    for name in (
        "YIELD",
        "camera_preview.stop",
        "argon2.stop",
        "_check_p384_hybrid_availability",
    ):
        assert name in ev, name


async def test_task_creation_failures_are_warn_only(monkeypatch):
    h = Harness(monkeypatch)
    ev = h.ev
    h.separate_worker = True

    def _boom(*a, **k):
        raise RuntimeError("ctor")

    install_module(monkeypatch, "api.auth.services.ip_reconciler", IPReconciler=_boom)
    install_module(
        monkeypatch,
        "api.network.infrastructure.dhcp_decline_reconciler",
        DHCPDeclineReconciler=_boom,
    )
    install_module(
        monkeypatch,
        "api.network.infrastructure.dhcp_decline_watcher",
        DHCPDeclineWatcher=_boom,
    )
    install_module(
        monkeypatch, "api.admin.routes.websocket"
    )
    install_module(monkeypatch, "api.infrastructure.persistence.key_rotation_relay")
    install_module(
        monkeypatch,
        "api.startup.web_side_jobs",
        start_web_side_jobs=sfn(ev, "web_side_jobs", exc=RuntimeError("w")),
    )
    h.zone_manager._firewall_svc = None
    install_module(monkeypatch, "api.certificates.openssl_cli")
    await h.run()
    assert "YIELD" in ev
    assert "isolation_reconcile" not in ev


async def test_mac_pinning_not_ok_and_sse_relay_disabled(monkeypatch):
    h = Harness(monkeypatch)
    h.firewall_svc.reconcile_mac_ip_pinning = afn(
        h.ev, "pinning_reconcile", (False, "lease read failed")
    )
    h.websocket_mod.SSE_REDIS_RELAY_ENABLED = False
    patch_pkg(
        monkeypatch,
        "api.startup",
        check_and_start_setup_ap=afn(h.ev, "setup_ap", (True, False)),
    )
    await h.run()
    assert "sse_sub" not in h.ev
    assert "pinning_reconcile" in h.ev


async def test_body_exception_propagates_through_shutdown(h):
    async def body():
        raise ValueError("request crashed")

    with pytest.raises(ValueError):
        await h.run(body)
    assert h.ev.index("YIELD") < h.ev.index("argon2.stop")
