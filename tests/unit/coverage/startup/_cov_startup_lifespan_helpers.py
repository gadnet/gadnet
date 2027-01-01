from __future__ import annotations

import importlib
import os
import sys
import types
from typing import Any

from api.core.lifespan_context import LifespanContext
from api.core.worker_mode import validate_web_worker_environment
from api.startup import lifespan as lf


class Events(list):

    def index_of(self, name: str) -> int:
        return self.index(name)

    def before(self, a: str, b: str) -> bool:
        return self.index(a) < self.index(b)


def afn(events: Events, name: str, ret: Any = None, exc: BaseException | None = None):

    async def _f(*args, **kwargs):
        events.append(name)
        if exc is not None:
            raise exc
        return ret

    _f.__name__ = name
    return _f


def sfn(events: Events, name: str, ret: Any = None, exc: BaseException | None = None):

    def _f(*args, **kwargs):
        events.append(name)
        if exc is not None:
            raise exc
        return ret

    _f.__name__ = name
    return _f


def obj(**attrs) -> types.SimpleNamespace:
    return types.SimpleNamespace(**attrs)


def install_module(monkeypatch, dotted: str, **attrs) -> types.ModuleType:
    mod = types.ModuleType(dotted)
    for k, v in attrs.items():
        setattr(mod, k, v)
    monkeypatch.setitem(sys.modules, dotted, mod)
    parent_name, _, leaf = dotted.rpartition(".")
    parent = sys.modules.get(parent_name)
    if parent is not None and isinstance(vars(parent).get(leaf), types.ModuleType):
        monkeypatch.setitem(vars(parent), leaf, mod)
    return mod


def patch_pkg(monkeypatch, pkg: str, **attrs) -> None:
    module = importlib.import_module(pkg)
    for k, v in attrs.items():
        monkeypatch.setitem(vars(module), k, v)


class OsProxy:

    def __init__(self, existing: set[str] | None = None, environ=None):
        self.existing = set(existing or ())
        self.environ = os.environ if environ is None else environ
        self.killed: list[tuple[int, int]] = []
        real_path = os.path
        proxy = self

        class _Path:
            def __getattr__(self, item):
                return getattr(real_path, item)

            def exists(self, p):
                return str(p) in proxy.existing

        self.path = _Path()

    def kill(self, pid, sig):
        self.killed.append((pid, sig))

    def __getattr__(self, item):
        return getattr(os, item)


class FakeDB:

    def __init__(self, events: Events, store: dict | None = None):
        self.events = events
        self.store = dict(store or {})
        self.sets: dict[str, Any] = {}
        self.fail: dict[str, BaseException] = {}
        self.recovery: dict = {"recovery_performed": False}
        self.delete_result = 1

    async def _maybe_fail(self, name):
        self.events.append(f"db.{name}")
        if name in self.fail:
            raise self.fail[name]

    async def ping(self):
        await self._maybe_fail("ping")
        return True

    async def delete(self, key):
        await self._maybe_fail("delete")
        return self.delete_result

    async def delete_confirmed(self, key):
        await self._maybe_fail("delete_confirmed")
        self.store.pop(key, None)
        self.sets.pop(key, None)
        return True

    async def startup_recovery(self):
        await self._maybe_fail("startup_recovery")
        return self.recovery

    async def get(self, key):
        await self._maybe_fail("get")
        return self.store.get(key)

    async def set(self, key, value, expire=None):
        await self._maybe_fail("set")
        self.sets[key] = (value, expire)
        return True

    async def backup_to_file(self, *, archive_if_due=False):
        await self._maybe_fail("backup_to_file")

    async def schedule_periodic_sync(self, interval_minutes=None):
        await self._maybe_fail("schedule_periodic_sync")

    async def stop_periodic_sync(self):
        await self._maybe_fail("stop_periodic_sync")


class _QuietContext(LifespanContext):

    async def _cancel_route_background_tasks(self) -> None:  # noqa: D401
        return None


class Harness:

    def __init__(self, monkeypatch, *, stage2: bool = True):
        importlib.import_module("api.network.zones")
        self.mp = monkeypatch
        self.ev = Events()
        ev = self.ev
        self.db = FakeDB(ev, store={"system:admin_configured": True} if stage2 else {})
        existing = {"/etc/gadnet/.setup-complete"} if stage2 else set()
        self.os = OsProxy(existing, environ=dict(os.environ))
        self.os.environ.pop("WEB_CONCURRENCY", None)
        self.os.environ.pop("GUNICORN_WORKERS", None)
        self.os.environ.pop("GADNET_TEST_MOCK_ADMIN", None)
        self.separate_worker = False
        self.enforcement_in_web = True
        self.sse_relay_enabled = True

        mp = monkeypatch
        mp.setattr(lf, "os", self.os)
        mp.setattr(lf, "IS_WINDOWS", False)
        mp.setattr(lf, "IS_DEVELOPMENT", False)
        mp.setattr(lf, "LifespanContext", _QuietContext)
        mp.setattr(lf, "STARTUP_PHASES", {})
        mp.setattr(lf, "STARTUP_META", {"completed_at": None, "yield_at_ms": None})

        mp.setattr(lf, "_check_redis_connectivity", afn(ev, "redis_check", True))
        mp.setattr(lf, "_init_core_services", afn(ev, "core_services", 1.0))
        mp.setattr(lf, "_init_network_services", afn(ev, "network_services", 2.0))
        mp.setattr(lf, "_init_security_services", afn(ev, "security_services", 3.0))
        mp.setattr(lf, "_start_sni_pipeline", afn(ev, "sni_pipeline"))
        mp.setattr(lf, "_sni_mode_pubsub_listener", afn(ev, "sni_pubsub"))
        mp.setattr(lf, "traffic_acct_mode_pubsub_listener", afn(ev, "traffic_pubsub"))
        mp.setattr(lf, "config_changed_pubsub_listener", afn(ev, "config_pubsub"))
        mp.setattr(lf, "_init_crl_and_scheduler", afn(ev, "crl"))
        mp.setattr(lf, "_init_connection_rule_cleanup", afn(ev, "rule_cleanup"))
        mp.setattr(lf, "_watch_update_commit_requests", afn(ev, "update_watch"))
        mp.setattr(lf, "_check_backup_offsite_configured", afn(ev, "chk_backup"))
        mp.setattr(lf, "_check_observability_flags", afn(ev, "chk_obs"))
        mp.setattr(lf, "_check_openssl_pqc_posture", afn(ev, "chk_pqc"))
        mp.setattr(lf, "_check_pq_listener_misconfig", afn(ev, "chk_pq_listener"))
        mp.setattr(lf, "_check_p384_hybrid_availability", afn(ev, "chk_p384"))
        mp.setattr(lf, "_setup_sighup_handler", sfn(ev, "sighup"))
        mp.setattr(lf, "_log_startup_metrics", sfn(ev, "metrics"))

        from api.core import database

        mp.setattr(database, "is_db_initialized", lambda: True)
        mp.setattr(database, "db", self.db)

        h = self
        self.bus = obj(start=afn(ev, "bus.start"), emit=afn(ev, "bus.emit"))
        install_module(
            mp,
            "api.infrastructure.system.system_events",
            get_event_bus=lambda: h.bus,
            emit_from_fifo=afn(ev, "fifo"),
        )
        install_module(
            mp,
            "api.admin.voice.maintenance",
            start=sfn(ev, "voice_maintenance"),
        )
        patch_pkg(
            mp,
            "api.network.geoip_service",
            geoip_service=obj(
                initialize=afn(ev, "geoip.init"), close=sfn(ev, "geoip.close")
            ),
        )
        install_module(
            mp, "api.network.geoip_updates", update_loop=afn(ev, "geoip.update")
        )
        install_module(
            mp,
            "api.network.captive_portal.server_manager",
            start_http_server_for_setup=afn(ev, "http_early", True),
            ensure_captive_http_listener=afn(ev, "captive_listener", True),
        )
        install_module(
            mp,
            "api.registration.certificate.tls_probe",
            start_tls_probe_for_setup=afn(ev, "tls_probe", True),
        )
        install_module(
            mp,
            "api.infrastructure.logging.audit_logger",
            init_audit_chain_genesis=afn(ev, "audit_genesis"),
            start_audit_queue_drainer=sfn(ev, "audit_drainer.start"),
            stop_audit_queue_drainer=afn(ev, "audit_drainer.stop"),
            flush_audit_queue=afn(ev, "audit_flush"),
            audit_logger=obj(log_security_event=afn(ev, "audit_event")),
        )
        install_module(
            mp,
            "api.infrastructure.system.lbu_debounce",
            flush_lbu_commit_now=afn(ev, "lbu_flush", True),
            update_commit_due=lambda: False,
        )
        self.session_manager = obj(
            start=afn(ev, "session.start"), stop=afn(ev, "session.stop")
        )
        install_module(mp, "api.auth.session", session_manager=self.session_manager)

        sh = importlib.import_module("api.startup.startup_helpers")
        mp.setattr(sh, "restore_cert_firewall_rules", afn(ev, "3.1", 2))
        mp.setattr(sh, "restore_admin_bindings", afn(ev, "3.2", 1))
        mp.setattr(sh, "reconcile_zone_assignment_counters", afn(ev, "3.2b", 3))
        mp.setattr(sh, "restore_cross_bridge_admin_rules", afn(ev, "3.2c", 0))
        mp.setattr(sh, "check_dns_and_add_fallback", afn(ev, "dns_health", True))

        self.firewall_svc = obj(
            reconcile_isolation_rules=afn(ev, "isolation_reconcile", (True, "ok")),
            reconcile_mac_ip_pinning=afn(ev, "pinning_reconcile", (True, "ok")),
        )
        self.zone_manager = obj(
            _initialized=True,
            startup_network_ready=True,
            zones={"trusted": {}, "guest": {}},
            _firewall_svc=self.firewall_svc,
            dev_soft_initialize=afn(ev, "zm.dev_soft_init"),
        )
        self.firewall_manager = obj(last_init_error=None)
        patch_pkg(
            mp,
            "api.network",
            zone_manager=self.zone_manager,
            firewall_manager=self.firewall_manager,
        )
        patch_pkg(mp, "api.network.zones", zone_manager=self.zone_manager)
        self.setup_ap_manager = obj(
            admin_configured_key="system:admin_configured",
            reconcile_captive_dns_state=afn(ev, "3.4"),
        )
        install_module(
            mp, "api.network.wireless.setup_ap", setup_ap_manager=self.setup_ap_manager
        )
        install_module(mp, "api.admin.api", initialize_admin_api=afn(ev, "3.5"))
        install_module(
            mp,
            "api.certificates.openssl_cli",
            is_openssl_cli_pqc_available=lambda: True,
            is_openssl_cli_mlkem_available=lambda: True,
        )
        install_module(
            mp,
            "api.network.gateway_detector",
            gateway_detector=obj(get_cached_gateway=afn(ev, "gw_cached")),
        )
        install_module(
            mp,
            "api.admin.dashboard_panel_refresher",
            refresh_heavy_panels=afn(ev, "3.5.b0"),
        )
        install_module(
            mp, "api.admin.dashboard_prewarm", prewarm_dashboard=afn(ev, "3.5.b")
        )
        self.dns_filter_manager = obj(
            _initialized=True,
            RPZ_ENABLED=True,
            sync_zones=afn(ev, "3.6.sync"),
            regenerate_all_zones_if_changed=afn(ev, "3.6.regen", True),
        )
        patch_pkg(
            mp, "api.network.dns_filter", dns_filter_manager=self.dns_filter_manager
        )
        self.switch = obj(
            initialize=afn(ev, "3.7"),
            has_managed_switch=False,
            sync_zones_to_switch=afn(ev, "3.7.sync"),
        )
        self.switch_auto_sync = True
        install_module(
            mp,
            "api.network.switch.orchestrator",
            switch_orchestrator=self.switch,
            auto_sync_allowed=lambda: self.switch_auto_sync,
        )

        patch_pkg(
            mp,
            "api.startup",
            check_and_start_setup_ap=afn(ev, "setup_ap", (False, True)),
        )
        install_module(
            mp,
            "api.devices.manager",
            device_manager=obj(discover_devices=afn(ev, "discover", ["a", "b"])),
        )
        install_module(
            mp,
            "api.startup.restart_audit",
            replay_restart_log_to_audit=afn(ev, "restart_replay", 2),
        )
        install_module(mp, "api.dev.seed", seed_dev_data=afn(ev, "dev_seed", {"x": 2}))
        install_module(
            mp,
            "api.core.worker_mode",
            validate_web_worker_environment=validate_web_worker_environment,
            scheduler_runs_in_web=lambda: not h.separate_worker,
            is_separate_worker_mode=lambda: h.separate_worker,
        )
        install_module(
            mp,
            "api.core.enforcer_mode",
            enforcement_runs_in_web=lambda: h.enforcement_in_web,
        )
        patch_pkg(
            mp,
            "api.scheduling",
            setup_scheduler=sfn(ev, "scheduler.setup"),
            shutdown_scheduler=sfn(ev, "scheduler.shutdown"),
        )
        install_module(
            mp,
            "api.startup.web_side_jobs",
            start_web_side_jobs=sfn(ev, "web_side_jobs"),
        )

        async def recovery_withdrawal_loop():
            return None

        install_module(
            mp,
            "api.auth.recovery.withdrawal",
            withdrawal_retry_loop=recovery_withdrawal_loop,
        )
        install_module(
            mp,
            "api.monitoring.metrics",
            start_event_loop_lag_sampler=sfn(ev, "lag.start"),
            stop_event_loop_lag_sampler=afn(ev, "lag.stop"),
        )

        class _IPReconciler:
            async def run_once(self, force=False):
                ev.append(f"ip_reconcile(force={force})")

        install_module(
            mp, "api.auth.services.ip_reconciler", IPReconciler=_IPReconciler
        )

        class _Loop:
            def __init__(self, name):
                self.name = name

            async def start(self):
                ev.append(self.name)

        install_module(
            mp,
            "api.network.infrastructure.dhcp_decline_reconciler",
            DHCPDeclineReconciler=lambda: _Loop("decline_reconciler"),
        )
        install_module(
            mp,
            "api.network.infrastructure.dhcp_decline_watcher",
            DHCPDeclineWatcher=lambda: _Loop("decline_watcher"),
        )
        install_module(
            mp,
            "api.infrastructure.crypto.vapid",
            get_or_create_keypair=afn(ev, "vapid"),
        )
        install_module(
            mp,
            "api.infrastructure.notifications.push_worker",
            push_worker=afn(ev, "push_worker"),
        )
        self.websocket_mod = install_module(
            mp,
            "api.admin.routes.websocket",
            SSE_REDIS_RELAY_ENABLED=True,
            sse_redis_subscriber=afn(ev, "sse_sub"),
        )
        install_module(
            mp,
            "api.infrastructure.persistence.key_rotation_relay",
            keys_rotated_subscriber=afn(ev, "keys_rotated_sub"),
        )
        install_module(
            mp,
            "api.infrastructure.persistence.retention_manager",
            retention_manager=obj(
                start=afn(ev, "retention.start"), stop=afn(ev, "retention.stop")
            ),
        )
        install_module(
            mp,
            "api.admin.routes.pqc_status",
            compute_pqc_status_payload=afn(ev, "pqc_payload"),
        )

        from api.infrastructure.system import subprocess_manager

        mp.setattr(
            subprocess_manager,
            "cleanup_subprocesses",
            afn(ev, "subprocesses.cleanup"),
        )
        install_module(
            mp,
            "api.detection.spoof_tail",
            spoof_alert_producer=obj(stop=afn(ev, "spoof.stop")),
        )
        install_module(
            mp,
            "api.browser.listener",
            stop_browser_api_listener=afn(ev, "browser_listener.stop"),
        )
        install_module(
            mp,
            "api.browser.remote_connector",
            stop_remote_connector=afn(ev, "remote_connector.stop"),
        )
        install_module(
            mp,
            "api.network.dns_filter.scheduler_tasks",
            stop_conditional_monitor=afn(ev, "cond_monitor.stop"),
        )
        patch_pkg(
            mp,
            "api.network.tls_fingerprint",
            stop_tls_fingerprint_web_jobs=afn(ev, "tlsfp.stop"),
        )
        patch_pkg(
            mp,
            "api.detection",
            anomaly_detector=obj(stop=afn(ev, "anomaly.stop")),
        )
        install_module(
            mp,
            "api.network.cameras.preview",
            camera_preview_service=obj(shutdown=afn(ev, "camera_preview.stop")),
        )
        install_module(
            mp,
            "api.infrastructure.security.crypto_utils",
            shutdown_argon2_pool=sfn(ev, "argon2.stop"),
        )

    def app(self):
        return obj(state=obj())

    async def run(self, body=None):
        app = self.app()
        async with lf.create_lifespan(app):
            self.ev.append("YIELD")
            if body is not None:
                await body()
        return app


class AsyncioProxy:

    def __init__(self, sleep_script=None, wait_for_timeout: bool = False):
        import asyncio as _asyncio

        self._real = _asyncio
        self.sleeps: list[float] = []
        self.sleep_script = list(sleep_script or [])
        self.wait_for_timeout = wait_for_timeout
        self.exhausted_raises = _asyncio.CancelledError

    async def sleep(self, delay, *args, **kwargs):
        self.sleeps.append(delay)
        if self.sleep_script:
            step = self.sleep_script.pop(0)
        else:
            step = self.exhausted_raises
        if step is None:
            return
        if isinstance(step, type) and issubclass(step, BaseException):
            raise step()
        raise step

    async def wait_for(self, aw, timeout=None):
        if self.wait_for_timeout:
            if hasattr(aw, "close"):
                aw.close()
            else:
                aw.cancel()
                try:
                    await aw
                except BaseException:  # noqa: BLE001
                    pass
            raise TimeoutError()
        return await self._real.wait_for(aw, timeout)

    def __getattr__(self, item):
        return getattr(self._real, item)


class FakeTime:

    def __init__(self, step: float = 1.0, start: float = 1000.0):
        self.now = start
        self.step = step

    def _tick(self):
        self.now += self.step
        return self.now

    def time(self):
        return self._tick()

    def monotonic(self):
        return self._tick()

    def __getattr__(self, item):
        import time as _t

        return getattr(_t, item)
