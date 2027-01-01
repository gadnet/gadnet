from __future__ import annotations

import asyncio

import pytest
from _cov_startup_lifespan_helpers import (
    AsyncioProxy,
    Events,
    FakeTime,
    OsProxy,
    afn,
    install_module,
    obj,
    patch_pkg,
    sfn,
)

from api.core.lifespan_context import LifespanContext
from api.startup import lifespan as lf

class _Service:

    def __init__(self, ev, name, fail_times=0, invalidate_exc=None):
        self.ev = ev
        self.name = name
        self.fail_times = fail_times
        self.invalidate_exc = invalidate_exc

    async def start(self):
        self.ev.append(f"{self.name}.start")
        if self.fail_times:
            self.fail_times -= 1
            raise ConnectionError("redis warming up")

    async def invalidate_by_tags(self, tags):
        self.ev.append(f"{self.name}.invalidate:{tags[0]}")
        if self.invalidate_exc:
            raise self.invalidate_exc


def _core_env(
    monkeypatch, *, windows=False, cache_fail=0, inval_fail=0, invalidate_exc=None
):
    ev = Events()
    monkeypatch.setattr(lf, "IS_WINDOWS", windows)
    monkeypatch.setattr(lf, "IS_DEVELOPMENT", False)
    proxy = AsyncioProxy(sleep_script=[None] * 10)
    monkeypatch.setattr(lf, "asyncio", proxy)
    patch_pkg(monkeypatch, "api.i18n", init_i18n=sfn(ev, "i18n"))
    patch_pkg(
        monkeypatch,
        "api.cache",
        advanced_cache=_Service(ev, "cache", cache_fail, invalidate_exc),
        cache_invalidation_manager=_Service(ev, "inval", inval_fail),
        CRITICAL_ASSETS=["/static/a.css"],
        asset_cache_middleware=obj(preload_critical_assets=afn(ev, "assets")),
    )
    bus = obj(emit=afn(ev, "cache.ready"))
    return ev, bus, proxy


async def test_core_services_retry_then_succeed(monkeypatch):
    ev, bus, proxy = _core_env(
        monkeypatch, cache_fail=2, invalidate_exc=RuntimeError("tags")
    )
    ctx = LifespanContext()
    elapsed = await lf._init_core_services(ctx, bus)
    assert elapsed >= 0
    assert ev.count("cache.start") == 3
    assert "cache.invalidate:admin-shell" in ev and "cache.ready" in ev
    assert "assets" in ev and "i18n" in ev
    assert ctx.advanced_cache is not None and ctx.cache_invalidation_manager is not None
    assert proxy.sleeps == [0.1, 0.1]


async def test_core_services_windows_skips_asset_preload(monkeypatch):
    ev, bus, _ = _core_env(monkeypatch, windows=True)
    await lf._init_core_services(LifespanContext(), bus)
    assert "assets" not in ev


@pytest.mark.parametrize("which", ["cache", "inval"])
async def test_core_services_give_up_after_three_attempts(monkeypatch, which):
    kwargs = {"cache_fail": 5} if which == "cache" else {"inval_fail": 5}
    ev, bus, _ = _core_env(monkeypatch, **kwargs)
    with pytest.raises(RuntimeError, match="after 3 attempts"):
        await lf._init_core_services(LifespanContext(), bus)
    assert ev.count(f"{which}.start") == 3


async def test_core_services_timeout_is_runtime_error(monkeypatch):
    _, bus, proxy = _core_env(monkeypatch)
    proxy.wait_for_timeout = True
    with pytest.raises(RuntimeError, match="Core services initialization timeout"):
        await lf._init_core_services(LifespanContext(), bus)


class _Mgr:
    def __init__(self, ev, name, method, fails=0):
        self.ev = ev
        self.name = name
        self.fails = fails
        self.last_init_error = "stale"
        setattr(self, method, self._call)

    async def _call(self):
        self.ev.append(self.name)
        if self.fails:
            self.fails -= 1
            raise RuntimeError(f"{self.name} failed")


_BOOTSTRAPS = [
    "_bootstrap_smart_home",
    "_bootstrap_printing",
    "_bootstrap_cameras",
    "_bootstrap_connection_rule_scopes",
    "_bootstrap_geoblock",
    "_bootstrap_p2p_block",
    "_bootstrap_push_egress",
    "_bootstrap_browser_only",
    "_bootstrap_threat_ip",
    "_bootstrap_policy_roles",
    "_bootstrap_browser_api_listener",
    "_bootstrap_spoof_alerts",
    "_bootstrap_internet_access",
    "_bootstrap_ssh_access",
    "_bootstrap_port_watcher",
]


class Net:

    def __init__(
        self,
        monkeypatch,
        *,
        first_boot=False,
        bridge=True,
        zm_fails=0,
        fw_fails=0,
        reconcile="noop",
    ):
        self.ev = ev = Events()
        mp = monkeypatch
        mp.setattr(lf, "IS_WINDOWS", False)
        mp.setattr(lf, "IS_DEVELOPMENT", False)
        existing = set()
        if not first_boot:
            existing.add("/etc/gadnet/.first-boot-completed")
        if bridge:
            existing.add("/sys/class/net/br-lan")
        self.os = OsProxy(existing)
        mp.setattr(lf, "os", self.os)
        self.proxy = AsyncioProxy(sleep_script=[None] * 100)
        mp.setattr(lf, "asyncio", self.proxy)
        import api.startup.startup_helpers as sh

        mp.setattr(
            sh, "log_firewall_backend", afn(ev, "fw_backend", exc=RuntimeError("nft?"))
        )
        self.zm = _Mgr(ev, "zm.init", "initialize", zm_fails)
        self.fw = _Mgr(ev, "fw.init", "initialize_firewall", fw_fails)
        self.monitor = obj(start_monitoring=afn(ev, "monitor.start"))
        patch_pkg(
            mp,
            "api.network",
            zone_manager=self.zm,
            firewall_manager=self.fw,
            network_monitor=self.monitor,
        )
        install_module(
            mp,
            "api.network.gateway_detector",
            gateway_detector=obj(
                detect_gateway=afn(
                    ev,
                    "gw",
                    obj(
                        gateway_ip="1.2.3.4",
                        wan_interface="eth0",
                        detection_method="route",
                    ),
                )
            ),
        )
        install_module(
            mp,
            "api.network.nat_manager",
            get_nat_manager=lambda: obj(initialize=afn(ev, "nat.init")),
        )
        install_module(
            mp, "api.network.wireguard.service", start=afn(ev, "wireguard.start")
        )
        install_module(
            mp,
            "api.network.remote_access.service",
            start=afn(ev, "remote_access.start"),
        )
        self.marker_written = True
        net = self

        async def ensure_marker(reason):
            ev.append(f"marker:{reason}")
            return net.marker_written

        self.setup_ap = obj(
            reconcile_admin_flag=afn(ev, "reconcile", reconcile),
            admin_configured_key="system:admin_configured",
            _ensure_setup_complete_marker=ensure_marker,
        )
        install_module(
            mp, "api.network.wireless.setup_ap", setup_ap_manager=self.setup_ap
        )
        self.dhcp = obj(
            update_base_dnsmasq_for_flat_mode=afn(ev, "dhcp.base", True),
            reload_dnsmasq=afn(ev, "dhcp.reload"),
        )
        install_module(
            mp, "api.network.zones.services.dhcp_service", DHCPService=lambda: net.dhcp
        )
        install_module(
            mp,
            "api.core.admin_state",
            forget_admin_at_process_start=sfn(ev, "forget_admin_at_start"),
        )
        self.audit = []

        async def log_security_event(**kw):
            net.audit.append(kw["event_type"])

        install_module(
            mp,
            "api.infrastructure.logging.audit_logger",
            audit_logger=obj(log_security_event=log_security_event),
        )
        from api.core import database

        self.flag = None
        self.db_get_exc = None

        async def db_get(key):
            if net.db_get_exc:
                raise net.db_get_exc
            return net.flag

        mp.setattr(database, "db", obj(get=db_get))
        mp.setattr(lf, "_cleanup_stale_cache_keys", afn(ev, "cache_cleanup"))
        mp.setattr(
            lf, "_reconcile_device_info_key_case", afn(ev, "device_info_heal", 0)
        )
        for name in _BOOTSTRAPS:
            mp.setattr(lf, name, afn(ev, name))


async def test_network_services_happy_path_order(monkeypatch):
    n = Net(monkeypatch)
    elapsed = await lf._init_network_services(LifespanContext(), obj())
    ev = n.ev
    assert elapsed >= 0
    assert ev.before("fw.init", "zm.init") and ev.before("zm.init", "nat.init")
    for name in (
        "gw",
        "monitor.start",
        "reconcile",
        "cache_cleanup",
        "device_info_heal",
        "remote_access.start",
    ):
        assert name in ev
    idx = [ev.index(b) for b in _BOOTSTRAPS]
    assert idx == sorted(idx)
    assert ev.index("nat.init") < idx[0]
    assert n.zm.last_init_error is None and n.fw.last_init_error is None
    assert ev.before("wireguard.start", "remote_access.start")
    assert "dhcp_presence" not in ev


async def test_network_services_windows_returns_immediately(monkeypatch):
    n = Net(monkeypatch)
    monkeypatch.setattr(lf, "IS_WINDOWS", True)
    assert await lf._init_network_services(LifespanContext(), obj()) == 0.0
    assert n.ev == ["fw_backend"]


async def test_network_services_retries_and_degrades(monkeypatch):
    n = Net(monkeypatch, zm_fails=3, fw_fails=2)
    await lf._init_network_services(LifespanContext(), obj())
    assert n.ev.count("fw.init") == 3 and n.fw.last_init_error is None
    assert n.ev.count("zm.init") == 3
    assert n.zm.last_init_error == "zm.init failed"
    assert n.audit == ["system:startup:zone_manager_restore_failed"]
    assert n.proxy.sleeps.count(1.0) == 2 and n.proxy.sleeps.count(2.0) == 2


async def test_network_services_firewall_exhausted_is_audited(monkeypatch):
    n = Net(monkeypatch, fw_fails=3)
    n.audit_fail = True
    await lf._init_network_services(LifespanContext(), obj())
    assert n.fw.last_init_error == "fw.init failed"
    assert "system:startup:firewall_restore_failed" in n.audit
    assert "zm.init" in n.ev


async def test_restore_failure_audit_error_is_swallowed(monkeypatch):
    n = Net(monkeypatch, fw_fails=3)

    async def broken(**kw):
        raise ConnectionError("audit down")

    install_module(
        monkeypatch,
        "api.infrastructure.logging.audit_logger",
        audit_logger=obj(log_security_event=broken),
    )
    await lf._init_network_services(LifespanContext(), obj())
    assert n.fw.last_init_error == "fw.init failed"


async def test_first_boot_waits_for_bridge_and_broadcasts_presence(monkeypatch):
    n = Net(monkeypatch, first_boot=True)
    sent = []

    async def execute(cmd, ignore_errors=False):
        sent.append(cmd)

    install_module(
        monkeypatch, "api.network.zones.utils", _execute_validated_command=execute
    )
    ctx = LifespanContext()
    await lf._init_network_services(ctx, obj())
    await ctx.dhcp_presence_broadcast_task
    assert sent and sent[0][:4] == ["arping", "-U", "-c", "3"]
    assert 2 in n.proxy.sleeps


async def test_network_startup_uses_configured_lan_bridge(monkeypatch):
    from api.core import config

    n = Net(monkeypatch, bridge=False)
    n.os.existing.add("/sys/class/net/br-custom")
    original = config._get_system_value
    monkeypatch.setattr(
        config,
        "_get_system_value",
        lambda key, *args, **kwargs: (
            "br-custom" if key == "BRIDGE_LAN" else original(key, *args, **kwargs)
        ),
    )
    await lf._init_network_services(LifespanContext(), obj())
    assert "zm.init" in n.ev


async def test_presence_broadcast_failure_is_logged(monkeypatch):
    Net(monkeypatch, first_boot=True)
    install_module(
        monkeypatch,
        "api.network.zones.utils",
        _execute_validated_command=afn(Events(), "x", exc=OSError("arping")),
    )
    ctx = LifespanContext()
    await lf._init_network_services(ctx, obj())
    await ctx.dhcp_presence_broadcast_task


async def test_missing_bridge_degrades_zone_manager(monkeypatch):
    n = Net(monkeypatch, bridge=False)
    monkeypatch.setattr(lf, "time", FakeTime(step=1.0))
    await lf._init_network_services(LifespanContext(), obj())
    assert "zm.init" not in n.ev and "nat.init" not in n.ev
    assert "_bootstrap_spoof_alerts" in n.ev


async def test_dev_mode_skips_zone_manager(monkeypatch):
    n = Net(monkeypatch)
    monkeypatch.setattr(lf, "IS_DEVELOPMENT", True)
    await lf._init_network_services(LifespanContext(), obj())
    assert "zm.init" not in n.ev and "nat.init" in n.ev


async def test_optional_tasks_failures_are_tolerated(monkeypatch):
    n = Net(monkeypatch)
    install_module(
        monkeypatch,
        "api.network.gateway_detector",
        gateway_detector=obj(detect_gateway=afn(n.ev, "gw", None)),
    )
    install_module(
        monkeypatch,
        "api.network.nat_manager",
        get_nat_manager=lambda: obj(
            initialize=afn(n.ev, "nat.init", exc=OSError("nat"))
        ),
    )
    patch_pkg(
        monkeypatch,
        "api.network",
        network_monitor=obj(
            start_monitoring=afn(n.ev, "monitor.start", exc=RuntimeError("mon"))
        ),
    )
    n.setup_ap.reconcile_admin_flag = afn(n.ev, "reconcile", exc=RuntimeError("redis"))
    await lf._init_network_services(LifespanContext(), obj())
    assert "_bootstrap_spoof_alerts" in n.ev

    n = Net(monkeypatch)
    install_module(
        monkeypatch,
        "api.network.gateway_detector",
        gateway_detector=obj(detect_gateway=afn(n.ev, "gw", exc=OSError("route"))),
    )
    patch_pkg(monkeypatch, "api.network", network_monitor=None)
    install_module(
        monkeypatch,
        "api.network.monitor",
        get_network_monitor=lambda: obj(
            start_monitoring=afn(n.ev, "lazy_monitor.start")
        ),
    )
    await lf._init_network_services(LifespanContext(), obj())
    assert "lazy_monitor.start" in n.ev


async def test_reconcile_cleared_and_reasserted(monkeypatch):
    n = Net(monkeypatch, reconcile="cleared")
    await lf._init_network_services(LifespanContext(), obj())
    assert "dhcp.base" not in n.ev

    n = Net(monkeypatch, reconcile="reasserted")
    await lf._init_network_services(LifespanContext(), obj())
    assert n.ev.before("forget_admin_at_start", "dhcp.base")
    assert "dhcp.base" in n.ev
    assert "dhcp.reload" not in n.ev

    n = Net(monkeypatch, reconcile="reasserted")
    n.dhcp.update_base_dnsmasq_for_flat_mode = afn(n.ev, "dhcp.base", False)
    await lf._init_network_services(LifespanContext(), obj())
    assert "_bootstrap_spoof_alerts" in n.ev


async def test_reconcile_recreates_missing_setup_marker(monkeypatch):
    n = Net(monkeypatch)
    n.flag = True
    await lf._init_network_services(LifespanContext(), obj())
    assert "marker:lifespan_marker_recreate" in n.ev
    assert n.audit == ["setup_complete_marker_recreated"]

    n = Net(monkeypatch)
    n.flag = True
    n.marker_written = False
    await lf._init_network_services(LifespanContext(), obj())
    assert "marker:lifespan_marker_recreate" in n.ev and n.audit == []

    n = Net(monkeypatch)
    n.flag = True

    async def broken(**kw):
        raise RuntimeError("audit")

    install_module(
        monkeypatch,
        "api.infrastructure.logging.audit_logger",
        audit_logger=obj(log_security_event=broken),
    )
    await lf._init_network_services(LifespanContext(), obj())
    assert "marker:lifespan_marker_recreate" in n.ev

    n = Net(monkeypatch)
    n.db_get_exc = ConnectionError("redis")
    await lf._init_network_services(LifespanContext(), obj())
    assert not any(e.startswith("marker:") for e in n.ev)

    n = Net(monkeypatch)
    n.flag = True
    import os.path as _osp

    _real_exists = _osp.exists
    monkeypatch.setattr(
        _osp, "exists", lambda p: p == "/etc/gadnet/.setup-complete" or _real_exists(p)
    )
    await lf._init_network_services(LifespanContext(), obj())
    assert not any(e.startswith("marker:") for e in n.ev)


async def test_network_services_budget_warnings_and_timeout(monkeypatch):
    Net(monkeypatch)
    monkeypatch.setattr(lf, "time", FakeTime(step=40.0))
    assert await lf._init_network_services(LifespanContext(), obj()) > 0

    n = Net(monkeypatch)
    n.proxy.wait_for_timeout = True
    with pytest.raises(RuntimeError, match="Network services initialization timeout"):
        await lf._init_network_services(LifespanContext(), obj())

    n = Net(monkeypatch)
    monkeypatch.setattr(
        lf, "_bootstrap_smart_home", afn(n.ev, "sh", exc=OSError("bootstrap escaped"))
    )
    with pytest.raises(OSError):
        await lf._init_network_services(LifespanContext(), obj())


@pytest.fixture
def zm(monkeypatch):
    ev = Events()
    zone_manager = obj(
        device_service="DS",
        firewall_service=obj(_detect_wan_interface=afn(ev, "detect_wan")),
        zones={"trusted": {}},
        _dhcp_svc=obj(restart_dnsmasq=afn(ev, "dnsmasq.restart")),
    )
    patch_pkg(monkeypatch, "api.network.zones.manager", zone_manager=zone_manager)
    zone_manager.ev = ev
    return zone_manager


async def test_smart_home_bootstrap(monkeypatch, zm):
    calls = []

    async def reapply(**kw):
        calls.append(kw)
        return calls.__len__() == 1, "msg"

    install_module(
        monkeypatch,
        "api.network.smart_home.capabilities",
        reapply_smart_home_artefacts=reapply,
    )
    await lf._bootstrap_smart_home(LifespanContext())
    await lf._bootstrap_smart_home(LifespanContext())
    assert (
        calls[0]["reason"] == "lifespan_bootstrap"
        and calls[0]["zones_dict"] is zm.zones
    )
    zm.device_service = None
    await lf._bootstrap_smart_home(LifespanContext())
    assert len(calls) == 2
    install_module(monkeypatch, "api.network.smart_home.capabilities")
    zm.device_service = "DS"
    await lf._bootstrap_smart_home(LifespanContext())


@pytest.mark.parametrize(
    "fn,module,cls,attr",
    [
        (
            "_bootstrap_printing",
            "api.network.printing.mode_manager",
            "PrintModeManager",
            "_print_mode_manager",
        ),
        (
            "_bootstrap_cameras",
            "api.network.cameras.mode_manager",
            "CameraModeManager",
            "_camera_mode_manager",
        ),
        (
            "_bootstrap_browser_only",
            "api.network.browser.mode_manager",
            "BrowserOnlyManager",
            "_browser_only_manager",
        ),
    ],
)
async def test_mode_manager_bootstraps(monkeypatch, zm, fn, module, cls, attr):
    results = [(True, "ok"), (False, "partial"), RuntimeError("reconcile")]

    class Manager:
        def __init__(self, device_service, firewall_service, zones_dict):
            self.args = (device_service, firewall_service, zones_dict)

        async def reconcile_on_boot(self):
            r = results.pop(0)
            if isinstance(r, Exception):
                raise r
            return r

    install_module(monkeypatch, module, **{cls: Manager})
    for _ in range(3):
        await getattr(lf, fn)(LifespanContext())
    assert getattr(zm, attr).args == ("DS", zm.firewall_service, zm.zones)
    assert results == []
    zm.firewall_service = None
    setattr(zm, attr, None)
    await getattr(lf, fn)(LifespanContext())
    assert getattr(zm, attr) is None


@pytest.mark.parametrize(
    "fn,module,mgr_name,method,flag",
    [
        (
            "_bootstrap_geoblock",
            "api.network.geoblock_manager",
            "geoblock_manager",
            "apply_geoblock",
            "GEOBLOCK_ENABLED",
        ),
        (
            "_bootstrap_p2p_block",
            "api.network.p2p_block",
            "p2p_block_manager",
            "apply_p2p_block",
            "P2P_BLOCK_ENABLED",
        ),
    ],
)
async def test_feature_chain_bootstraps(
    monkeypatch, fn, module, mgr_name, method, flag
):
    import api.core.config as cfg

    net = obj(**{flag: False})
    monkeypatch.setattr(cfg, "get_config", lambda: obj(network=net))
    install_module(
        monkeypatch,
        "api.core.admin_state",
        is_admin_configured=afn(Events(), "adm", False),
    )
    seen = []

    async def apply(admin_configured):
        seen.append(admin_configured)
        if len(seen) > 1:
            raise RuntimeError("ipset")
        return {"applied": admin_configured}

    install_module(monkeypatch, module, **{mgr_name: obj(**{method: apply})})
    await getattr(lf, fn)(LifespanContext())
    assert seen == []
    setattr(net, flag, True)
    await getattr(lf, fn)(LifespanContext())
    await getattr(lf, fn)(LifespanContext())
    assert seen == [False, False]


def _push_env(monkeypatch, zm, *, enabled=True, admin=True, sync_changed=True):
    import api.core.config as cfg

    ev = zm.ev
    net = obj(
        PUSH_EGRESS_ALLOWLIST_ENABLED=enabled,
        push_service_domains_list=["fcm.googleapis.com"],
        push_egress_fcm_ports_list=[5228],
    )
    monkeypatch.setattr(cfg, "get_config", lambda: obj(network=net))
    install_module(
        monkeypatch, "api.core.admin_state", is_admin_configured=afn(ev, "adm", admin)
    )
    synced = []

    async def sync(domains):
        synced.append(list(domains))
        return sync_changed

    install_module(
        monkeypatch,
        "api.network.dns_filter.dnsmasq_ipset_generator",
        sync_push_service_ipsets=sync,
        warm_seed_push_ipsets=afn(ev, "warm", 3),
    )
    install_module(
        monkeypatch,
        "api.network.dns_filter.manager",
        dns_filter_manager=obj(regenerate_all_zones_if_changed=afn(ev, "regen", True)),
    )
    applied = []

    async def apply(firewall_service, enabled, fcm_ports):
        applied.append(enabled)
        return True, "ok"

    install_module(
        monkeypatch, "api.network.firewall_push_egress", apply_push_egress_rules=apply
    )
    return synced, applied


async def test_push_egress_active_stage2(monkeypatch, zm):
    synced, applied = _push_env(monkeypatch, zm)
    ctx = LifespanContext()
    await lf._bootstrap_push_egress(ctx)
    await ctx.push_egress_warm_task
    assert synced == [["fcm.googleapis.com"]] and applied == [True]
    assert zm.ev.before("detect_wan", "dnsmasq.restart")
    assert zm.ev.before("dnsmasq.restart", "warm")
    assert "regen" not in zm.ev


async def test_push_egress_stage1_tears_down(monkeypatch, zm):
    synced, applied = _push_env(monkeypatch, zm, admin=False, sync_changed=False)
    ctx = LifespanContext()
    await lf._bootstrap_push_egress(ctx)
    assert ctx.push_egress_warm_task is None
    assert synced == [[]] and applied == [False]
    assert (
        "warm" not in zm.ev and "regen" not in zm.ev and "dnsmasq.restart" not in zm.ev
    )


async def test_push_egress_skips_and_failures(monkeypatch, zm):
    _push_env(monkeypatch, zm)
    zm._dhcp_svc = obj(restart_dnsmasq=afn(zm.ev, "dnsmasq.restart", exc=OSError("rc")))
    ctx = LifespanContext()
    await lf._bootstrap_push_egress(ctx)
    await ctx.push_egress_warm_task
    zm.firewall_service = None
    ctx2 = LifespanContext()
    await lf._bootstrap_push_egress(ctx2)
    assert ctx2.push_egress_warm_task is None
    install_module(monkeypatch, "api.network.firewall_push_egress")
    zm.firewall_service = obj(_detect_wan_interface=afn(zm.ev, "detect_wan"))
    await lf._bootstrap_push_egress(LifespanContext())


async def test_push_egress_background_seed_handles_failure():
    ev = Events()
    await lf._push_egress_warm(
        ["a"],
        warm_seed=afn(ev, "warm", exc=RuntimeError("dns")),
    )
    assert ev == ["warm"]


async def test_policy_roles_bootstrap(monkeypatch):
    ev = Events()
    state = {"enabled": False, "admin": False, "written": ["child", "assisted"]}

    async def seed():
        ev.append("seed")
        if state["written"] is None:
            raise RuntimeError("redis")
        return state["written"]

    install_module(
        monkeypatch,
        "api.auth.roles.seed",
        seed_builtin_roles=seed,
        seed_enabled=lambda: state["enabled"],
    )

    async def is_admin():
        return state["admin"]

    install_module(monkeypatch, "api.core.admin_state", is_admin_configured=is_admin)
    await lf._bootstrap_policy_roles(LifespanContext())
    state["enabled"] = True
    await lf._bootstrap_policy_roles(LifespanContext())
    assert ev == []
    state["admin"] = True
    await lf._bootstrap_policy_roles(LifespanContext())
    state["written"] = []
    await lf._bootstrap_policy_roles(LifespanContext())
    state["written"] = None
    await lf._bootstrap_policy_roles(LifespanContext())
    assert ev == ["seed", "seed", "seed"]


async def test_browser_listener_and_spoof_bootstraps(monkeypatch):
    ev = Events()
    install_module(
        monkeypatch,
        "api.browser.listener",
        start_browser_api_listener=afn(ev, "listener"),
    )
    install_module(
        monkeypatch,
        "api.browser.remote_connector",
        start_remote_connector=afn(ev, "remote"),
    )
    install_module(
        monkeypatch,
        "api.detection.spoof_tail",
        spoof_alert_producer=obj(start=afn(ev, "spoof")),
    )
    await lf._bootstrap_browser_api_listener(LifespanContext())
    await lf._bootstrap_spoof_alerts(LifespanContext())
    assert ev == ["listener", "remote", "spoof"]
    install_module(
        monkeypatch,
        "api.browser.listener",
        start_browser_api_listener=afn(ev, "listener", exc=OSError("8445")),
    )
    install_module(
        monkeypatch,
        "api.detection.spoof_tail",
        spoof_alert_producer=obj(start=afn(ev, "spoof", exc=OSError("log"))),
    )
    await lf._bootstrap_browser_api_listener(LifespanContext())
    await lf._bootstrap_spoof_alerts(LifespanContext())
    assert ev.count("remote") == 1


async def test_connection_rule_scope_bootstrap(monkeypatch, zm):
    ev = Events()
    svc = obj(reconcile_connection_rules=None)
    install_module(monkeypatch, "api.network.ui.network_map", network_map_service=svc)
    svc.reconcile_connection_rule_scopes = afn(ev, "rescope", 4)
    await lf._bootstrap_connection_rule_scopes(LifespanContext())
    assert ev == ["rescope"]

    proxy = AsyncioProxy(wait_for_timeout=True)
    monkeypatch.setattr(lf, "asyncio", proxy)
    await lf._bootstrap_connection_rule_scopes(LifespanContext())
    monkeypatch.setattr(lf, "asyncio", asyncio)

    svc.reconcile_connection_rule_scopes = afn(
        ev, "rescope", exc=RuntimeError("iptables")
    )
    await lf._bootstrap_connection_rule_scopes(LifespanContext())
    zm.firewall_service = None
    await lf._bootstrap_connection_rule_scopes(LifespanContext())
    assert ev.count("rescope") == 2


def _sec_env(monkeypatch, *, web_owns_ml=True, windows=False, hostapd=True):
    ev = Events()
    monkeypatch.setattr(lf, "IS_WINDOWS", windows)
    patch_pkg(
        monkeypatch,
        "api.security",
        security_monitor=obj(start_monitoring=afn(ev, "secmon")),
    )
    patch_pkg(
        monkeypatch, "api.detection", anomaly_detector=obj(start=afn(ev, "anomaly"))
    )
    install_module(
        monkeypatch, "api.core.worker_mode", scheduler_runs_in_web=lambda: web_owns_ml
    )
    patch_pkg(
        monkeypatch,
        "api.certificates",
        certificate_rotation_manager=obj(start=afn(ev, "rotation")),
    )
    import shutil

    monkeypatch.setattr(
        shutil, "which", lambda name: "/usr/sbin/hostapd" if hostapd else None
    )
    install_module(
        monkeypatch,
        "api.network.wireless.hostapd_log_monitor",
        hostapd_log_monitor=obj(start_monitoring=afn(ev, "hostapd")),
    )
    return ev


async def test_security_services_all_started(monkeypatch):
    ev = _sec_env(monkeypatch)
    ctx = LifespanContext()
    await lf._init_security_services(ctx)
    assert sorted(ev) == ["anomaly", "hostapd", "rotation", "secmon"]
    assert ctx.anomaly_detector is not None and ctx.hostapd_log_monitor is not None


async def test_security_services_worker_owns_ml_and_no_hostapd(monkeypatch):
    ev = _sec_env(monkeypatch, web_owns_ml=False, hostapd=False)
    ctx = LifespanContext()
    await lf._init_security_services(ctx)
    assert "anomaly" not in ev and ctx.anomaly_detector is None
    assert "hostapd" not in ev
    ev = _sec_env(monkeypatch, windows=True)
    await lf._init_security_services(LifespanContext())
    assert "hostapd" not in ev


async def test_security_services_failure_and_timeout(monkeypatch):
    _sec_env(monkeypatch)
    patch_pkg(
        monkeypatch,
        "api.security",
        security_monitor=obj(
            start_monitoring=afn(Events(), "secmon", exc=OSError("x"))
        ),
    )
    with pytest.raises(OSError):
        await lf._init_security_services(LifespanContext())
    _sec_env(monkeypatch)
    monkeypatch.setattr(lf, "asyncio", AsyncioProxy(wait_for_timeout=True))
    with pytest.raises(RuntimeError, match="Security services initialization timeout"):
        await lf._init_security_services(LifespanContext())


class _CA:
    results: list = []
    exists = True
    bundle = True
    calls: list = []

    def __init__(self):
        cls = type(self)
        self.root_ca_cert = obj(exists=lambda: cls.exists)

    async def generate_all_crls(self):
        _CA.calls.append("crl")
        r = _CA.results.pop(0)
        if isinstance(r, Exception):
            raise r
        return r

    async def ensure_ca_bundle(self):
        _CA.calls.append("bundle")
        return _CA.bundle


_OK = {"success": True, "root_crl": {"revoked_count": 1}, "intermediate_crl": {}}
_BAD = {"success": False, "errors": ["sign"]}


def _crl_env(monkeypatch, results, *, exists=True, bundle=True, web=True):
    monkeypatch.setattr(_CA, "results", list(results))
    monkeypatch.setattr(_CA, "calls", [])
    monkeypatch.setattr(_CA, "exists", exists)
    monkeypatch.setattr(_CA, "bundle", bundle)
    patch_pkg(monkeypatch, "api.certificates", InternalCAManager=_CA)
    install_module(
        monkeypatch, "api.core.worker_mode", scheduler_runs_in_web=lambda: web
    )
    monkeypatch.setattr(
        lf, "get_config", lambda: obj(security=obj(CRL_REFRESH_HOURS=1))
    )
    emitted = Events()
    monkeypatch.setattr(
        lf, "_emit_pqc_crl_refresh_failed", afn(emitted, "crl_failed_event")
    )
    return emitted


async def test_crl_initial_generation_and_refresh_loop_recovers(monkeypatch):
    emitted = _crl_env(monkeypatch, [_OK, _BAD, _BAD, _OK, _OK])
    proxy = AsyncioProxy(sleep_script=[None, None, None, None])
    monkeypatch.setattr(lf, "asyncio", proxy)
    ctx = LifespanContext()
    await lf._init_crl_and_scheduler(ctx)
    assert _CA.calls[:2] == ["crl", "bundle"]
    await ctx.crl_refresh_task
    assert proxy.sleeps == [3600, 300, 900, 3600, 3600]
    assert emitted == ["crl_failed_event", "crl_failed_event"]
    assert _CA.calls.count("crl") == 5


async def test_crl_loop_survives_errors(monkeypatch):
    _crl_env(monkeypatch, [_OK, RuntimeError("ca locked")])
    proxy = AsyncioProxy(sleep_script=[None])
    monkeypatch.setattr(lf, "asyncio", proxy)
    ctx = LifespanContext()
    await lf._init_crl_and_scheduler(ctx)
    await ctx.crl_refresh_task
    assert proxy.sleeps == [3600, 3600]


async def test_crl_retry_exhaustion_returns_to_regular_cadence(monkeypatch):
    emitted = _crl_env(monkeypatch, [_OK, _BAD, _BAD, _BAD, _BAD, _OK])
    proxy = AsyncioProxy(sleep_script=[None] * 5)
    monkeypatch.setattr(lf, "asyncio", proxy)
    ctx = LifespanContext()
    await lf._init_crl_and_scheduler(ctx)
    await ctx.crl_refresh_task
    assert proxy.sleeps == [3600, 300, 900, 2700, 3600, 3600]
    assert emitted == ["crl_failed_event"] * 4
    assert _CA.calls.count("crl") == 6


async def test_crl_cancellation_during_backoff_stops_further_attempts(monkeypatch):
    emitted = _crl_env(monkeypatch, [_OK, _BAD])
    proxy = AsyncioProxy(sleep_script=[None])
    monkeypatch.setattr(lf, "asyncio", proxy)
    ctx = LifespanContext()
    await lf._init_crl_and_scheduler(ctx)
    await ctx.crl_refresh_task
    assert proxy.sleeps == [3600, 300]
    assert emitted == ["crl_failed_event"]
    assert _CA.calls == ["crl", "bundle", "crl"]


async def test_crl_initial_variants(monkeypatch):
    _crl_env(monkeypatch, [_BAD], bundle=False, web=False)
    ctx = LifespanContext()
    await lf._init_crl_and_scheduler(ctx)
    assert ctx.crl_refresh_task is None and _CA.calls == ["crl", "bundle"]

    _crl_env(monkeypatch, [], exists=False, web=False)
    await lf._init_crl_and_scheduler(LifespanContext())
    assert _CA.calls == []

    _crl_env(monkeypatch, [RuntimeError("disk")], web=False)
    await lf._init_crl_and_scheduler(LifespanContext())

    patch_pkg(monkeypatch, "api.certificates", InternalCAManager=None)
    install_module(
        monkeypatch, "api.core.worker_mode"
    )
    await lf._init_crl_and_scheduler(LifespanContext())


async def test_connection_rule_cleanup_loop(monkeypatch):
    ev = Events()
    install_module(
        monkeypatch,
        "api.network.ui.network_map",
        rebuild_rule_by_device_index=afn(ev, "rebuild", 3),
        network_map_service=obj(prune_expired_rules=afn(ev, "prune", 2)),
    )
    proxy = AsyncioProxy(sleep_script=[None, RuntimeError("tick"), None])
    monkeypatch.setattr(lf, "asyncio", proxy)
    ctx = LifespanContext()
    await lf._init_connection_rule_cleanup(ctx)
    await ctx.connection_rule_cleanup_task
    assert ev == ["rebuild", "prune", "prune"]
    assert proxy.sleeps == [300, 300, 300, 300]


async def test_connection_rule_cleanup_rebuild_failure(monkeypatch):
    ev = Events()
    install_module(
        monkeypatch,
        "api.network.ui.network_map",
        rebuild_rule_by_device_index=afn(ev, "rebuild", exc=RuntimeError("redis")),
        network_map_service=obj(prune_expired_rules=afn(ev, "prune", 0)),
    )
    monkeypatch.setattr(lf, "asyncio", AsyncioProxy(sleep_script=[]))
    ctx = LifespanContext()
    await lf._init_connection_rule_cleanup(ctx)
    await ctx.connection_rule_cleanup_task
    assert ev == ["rebuild"]
