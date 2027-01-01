import importlib
import os
import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from api.network.dns_filter.models import (
    CustomListAssignment,
    CustomListAssignmentScope,
    DNSListSource,
    DomainFilterPolicy,
    PolicyAssignment,
    PolicyAssignmentCreate,
    PolicyAssignmentScope,
)
from api.network.dns_filter.unbound_config_generator import (
    EVERYONE_TARGET,
    ScopedDomainList,
    UnboundConfigGenerator,
)

REPO = Path(__file__).resolve().parents[3]


@pytest.fixture
def gen(tmp_path):
    (tmp_path / "rpz").mkdir()
    (tmp_path / "conf.d").mkdir()
    return UnboundConfigGenerator(
        rpz_directory=str(tmp_path / "rpz"),
        conf_directory=str(tmp_path / "conf.d"),
        ttl=300,
    )


def _tags(text: str) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for ln in text.splitlines():
        ln = ln.strip()
        if ln.startswith("access-control-tag:"):
            block, tags = ln.split(":", 1)[1].strip().split(" ", 1)
            out[block] = set(tags.strip().strip('"').split())
    return out


async def _render(gen, tmp_path, **kwargs) -> dict[str, set[str]]:
    conf = tmp_path / "conf.d"
    with (
        patch(
            "api.network.dns_filter.unbound_config_generator.UNBOUND_TAGS_CONF",
            str(conf / "rpz-tags.conf"),
        ),
        patch(
            "api.network.dns_filter.unbound_config_generator.UNBOUND_RPZ_CONF",
            str(conf / "rpz-zones.conf"),
        ),
        patch(
            "api.network.dns_filter.unbound_config_generator.LEGACY_RPZ_CONF",
            str(conf / "rpz-zones-legacy.conf"),
        ),
        patch(
            "api.network.dns_filter.unbound_config_generator.UNBOUND_SAFE_SEARCH_CONF",
            str(conf / "gadnet-safe-search.conf"),
        ),
        patch(
            "api.network.dns_filter.unbound_config_generator.UNBOUND_INTERFACES_CONF",
            str(conf / "interfaces.conf"),
        ),
        patch.object(gen, "generate_all_category_rpz", AsyncMock()),
    ):
        defaults = {
            "policies": [],
            "assignments": [],
            "zone_subnets": {"guest": ["192.168.1.200/29"]},
            "device_ips": {"dev-1": "192.168.1.10", "dev-2": "192.168.1.11"},
            "category_domains": {},
            "client_netblocks": ["192.168.1.0/24", "192.168.1.200/29"],
            "front_listen": [],
        }
        defaults.update(kwargs)
        assert await gen.generate_full_config(**defaults) is True
    return _tags((conf / "rpz-tags.conf").read_text(encoding="utf-8"))


@pytest.mark.asyncio
async def test_list_naming_no_target_reaches_every_client_netblock(gen, tmp_path):
    everyone = ScopedDomainList(
        name="src-adguard",
        tag="gs_adguard",
        scope="source",
        targets=[EVERYONE_TARGET],
        blacklist={"googleads.g.doubleclick.net"},
    )
    device = ScopedDomainList(
        name="device-dev1",
        tag="gd_dev1",
        scope="device",
        targets=["dev-1"],
        blacklist={"only-dev1.example"},
    )
    tags = await _render(gen, tmp_path, scoped_lists=[everyone, device])

    assert "gs_adguard" in tags["192.168.1.0/24"]
    assert "gs_adguard" in tags["192.168.1.200/29"]
    assert {"gs_adguard", "gd_dev1"} <= tags["192.168.1.10"]
    assert [b for b, t in tags.items() if "gd_dev1" in t] == ["192.168.1.10"]
    assert "0.0.0.0/0" not in tags


@pytest.mark.asyncio
async def test_all_clients_policy_honours_its_exceptions(gen, tmp_path):
    policy = DomainFilterPolicy(policy_id="house", name="House")
    assignment = PolicyAssignment(
        policy_id="house",
        scope=PolicyAssignmentScope.ALL,
        excluded_device_uuids=["dev-2"],
    )
    tags = await _render(gen, tmp_path, policies=[policy], assignments=[assignment])
    tag = gen._sanitize_tag("house")
    assert tag in tags["192.168.1.0/24"]
    assert tag in tags["192.168.1.200/29"]
    assert tag not in tags["192.168.1.11"]


@pytest.mark.asyncio
async def test_all_clients_rule_without_client_netblocks_lands_nowhere(gen, tmp_path):
    everyone = ScopedDomainList(
        name="everyone",
        tag="ga_everyone",
        scope="zone",
        targets=[EVERYONE_TARGET],
        blacklist={"x.example"},
    )
    tags = await _render(
        gen, tmp_path, scoped_lists=[everyone], client_netblocks=["0.0.0.0/0"]
    )
    assert not [b for b, t in tags.items() if "ga_everyone" in t]


def test_nested_netblocks_inherit_every_enclosing_tag():
    ip_tags = {
        "192.168.1.0/24": ["all"],
        "192.168.1.200/29": ["zone"],
        "192.168.1.201": ["dev"],
        "10.0.0.0/24": ["other"],
    }
    UnboundConfigGenerator._inherit_subnet_tags(ip_tags, {"192.168.1.202": {"zone"}})
    assert set(ip_tags["192.168.1.200/29"]) == {"zone", "all"}
    assert set(ip_tags["192.168.1.201"]) == {"dev", "zone", "all"}
    assert set(ip_tags["192.168.1.202"]) == {"all"}
    assert ip_tags["10.0.0.0/24"] == ["other"]


@pytest.mark.asyncio
async def test_front_listener_config_never_repeats_or_opens_the_wan(gen, tmp_path):
    path = tmp_path / "interfaces.conf"
    with patch(
        "api.network.dns_filter.unbound_config_generator.UNBOUND_INTERFACES_CONF",
        str(path),
    ):
        assert await gen.generate_interfaces_config(
            ["192.168.20.1@5335", "192.168.20.1@5335"],
            ["192.168.1.0/24", "::/0"],
            {"guest": ["192.168.20.0/24"]},
        )
    text = path.read_text(encoding="utf-8")
    assert text.count("interface: 192.168.20.1@5335") == 1
    assert "access-control: 192.168.20.0/24 allow" in text
    assert "::/0" not in text


@pytest.mark.asyncio
async def test_front_inputs_leave_router_ip_to_the_template(monkeypatch):
    cm = importlib.import_module("api.network.dns_filter.category_manager")
    edz = importlib.import_module("api.network.dns_filter.encrypted_dns_zones")

    cfg = SimpleNamespace(
        network=SimpleNamespace(
            ROUTER_SUBNET="192.168.1.0/24",
            ROUTER_IP="192.168.1.1",
            IPV6_ENABLED=False,
        ),
        dns=SimpleNamespace(DNS_POLICY_FRONT_ENABLED=True, UNBOUND_FRONT_PORT=5335),
    )
    plan = SimpleNamespace(
        listen_ips=["192.168.1.1", "192.168.20.1"],
        source_cidrs=["192.168.20.0/24"],
    )
    monkeypatch.setattr("api.core.config.get_config", lambda: cfg)
    monkeypatch.setattr(edz, "build_listener_plan", lambda *a, **k: plan)
    monkeypatch.setattr(edz, "load_zone_net_info", AsyncMock(return_value={}))

    listen, netblocks = await cm.CategoryManager._build_front_inputs(
        {"guest": ["192.168.1.200/29"]}
    )
    assert listen == ["192.168.20.1@5335"]
    assert netblocks == ["192.168.1.0/24", "192.168.1.200/29", "192.168.20.0/24"]

    cfg.dns.DNS_POLICY_FRONT_ENABLED = False
    listen, _ = await cm.CategoryManager._build_front_inputs({})
    assert listen == []


def _manager(zone_ids, registry):
    from api.network.dns_filter import manager as m

    mgr = m.DNSFilterManager.__new__(m.DNSFilterManager)
    feed = DNSListSource(source_id="feed-aaaaaaaaaaaa", name="F", url="https://f/l")
    mgr.list_zone_assignments = AsyncMock(
        return_value=[
            SimpleNamespace(
                zone_id=z,
                enabled_sources=[feed.source_id],
                blacklist_enabled=True,
                whitelist_enabled=True,
            )
            for z in zone_ids
        ]
    )
    mgr.get_effective_domains_for_zone = AsyncMock(return_value=(set(), set()))
    mgr.list_assignments = AsyncMock(return_value=[])
    mgr.list_sources = AsyncMock(return_value=[feed])
    mgr.list_device_overrides = AsyncMock(return_value=[])
    mgr._read_source_rules = AsyncMock(return_value=(["ads.example"], []))
    mgr._all_zone_ids = AsyncMock(return_value=set(registry))
    return mgr


async def _feed_targets(mgr) -> list[str]:
    lists = await mgr.collect_scoped_domain_lists()
    return next(sl.targets for sl in lists if sl.name.startswith("src-feed"))


@pytest.mark.asyncio
async def test_source_in_every_zone_applies_to_every_client():
    mgr = _manager(["guest", "iot", "trusted"], {"guest", "iot", "trusted"})
    assert await _feed_targets(mgr) == [EVERYONE_TARGET]


@pytest.mark.asyncio
async def test_source_narrowed_to_some_zones_stays_on_those_zones():
    mgr = _manager(["guest"], {"guest", "iot", "trusted"})
    assert await _feed_targets(mgr) == ["guest"]


@pytest.mark.asyncio
async def test_unknown_zone_registry_never_widens_a_source():
    mgr = _manager(["guest"], set())
    assert await _feed_targets(mgr) == ["guest"]


@pytest.mark.asyncio
async def test_named_list_assigned_to_all_clients_is_one_everyone_list():
    from api.network.dns_filter import manager as m

    mgr = _manager([], set())
    mgr.list_sources = AsyncMock(return_value=[])
    mgr.list_assignments = AsyncMock(
        return_value=[
            CustomListAssignment(
                list_id="11111111-1111-1111-1111-111111111111",
                scope=CustomListAssignmentScope.ALL,
                action=m.CustomListAction.BLOCK,
            )
        ]
    )
    mgr.get_domains_from_assignments = AsyncMock(
        return_value=({"blocked.example"}, set())
    )
    lists = await mgr.collect_scoped_domain_lists()
    everyone = [sl for sl in lists if sl.name == "everyone"]
    assert len(everyone) == 1
    assert everyone[0].targets == [EVERYONE_TARGET]
    assert everyone[0].blacklist == {"blocked.example"}


def test_all_clients_assignment_names_no_target():
    PolicyAssignmentCreate(policy_id="p", scope=PolicyAssignmentScope.ALL)
    with pytest.raises(ValueError):
        PolicyAssignmentCreate(
            policy_id="p", scope=PolicyAssignmentScope.ALL, zone_id="guest"
        )
    with pytest.raises(ValueError):
        PolicyAssignmentCreate(policy_id="p", scope=PolicyAssignmentScope.ZONE)


def _fw(front_enabled=True):
    from api.network.firewall import FirewallManager

    cfg = SimpleNamespace(
        network=SimpleNamespace(
            IPTABLES_PATH="/sbin/iptables",
            ENABLE_DYNAMIC_FIREWALL=True,
            WAN_INTERFACE="eth0",
            ROUTER_IP="192.168.1.1",
            ROUTER_SUBNET="192.168.1.0/24",
            IPV6_ENABLED=False,
        ),
        dns=SimpleNamespace(
            ZT_FORCE_ROUTER_DNS=True,
            DNS_POLICY_FRONT_ENABLED=front_enabled,
            UNBOUND_FRONT_PORT=5335,
        ),
    )
    with patch("api.network.firewall.get_config", return_value=cfg):
        fm = FirewallManager()
    return fm, cfg


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "port",
    [5335, 53],
)
async def test_runtime_zone_refresh_rewrites_the_front_rules(port):
    fm, cfg = _fw()
    cfg.network.IPV6_ENABLED = True
    redirect = AsyncMock(return_value=port or 53)
    with (
        patch("api.network.firewall.get_config", return_value=cfg),
        patch.object(fm, "_apply_dns_policy_front_rules", redirect),
        patch.object(fm, "refresh_zones") as refresh,
    ):
        await fm.refresh_dns_zone_inputs()
    refresh.assert_called_once_with()
    redirect.assert_awaited_once_with("192.168.1.1", "eth0")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("completed", "started_with_admin", "redis_flag", "active"),
    [
        (True, None, None, True),
        (True, True, {"configured": False}, True),
        (True, False, {"configured": True}, False),
        (False, False, {"configured": True}, False),
        (False, None, {"configured": True}, True),
        (False, None, None, False),
    ],
)
async def test_policy_front_stage_decision(
    monkeypatch, tmp_path, completed, started_with_admin, redis_flag, active
):
    from api.core import admin_state, config

    marker = tmp_path / ".setup-complete"
    if completed:
        marker.touch()
    monkeypatch.setitem(config.SYSTEM_CONFIG, "SETUP_COMPLETE_MARKER", str(marker))
    monkeypatch.setattr(admin_state, "_ADMIN_AT_PROCESS_START", started_with_admin)
    get_flag = AsyncMock(return_value=redis_flag)
    monkeypatch.setattr(admin_state.db, "get", get_flag)

    fm, cfg = _fw()
    listening = AsyncMock(return_value=True)
    monkeypatch.setattr(fm, "_dns_front_listening", listening)
    with patch("api.network.firewall.get_config", return_value=cfg):
        reason = await fm._dns_policy_front_inactive_reason("192.168.1.1", 5335)

    assert (not reason) is active
    assert listening.await_count == int(active)
    if completed or started_with_admin is False:
        get_flag.assert_not_awaited()
    else:
        get_flag.assert_awaited_once_with(admin_state.ADMIN_CONFIGURED_KEY)


def _read(rel: str) -> str:
    return (REPO / rel).read_text(encoding="utf-8")


def test_front_template_listens_on_the_lan_and_forwards_to_dnsmasq():
    text = _read("router/system/config-templates/unbound.conf")
    assert "interface: 192.168.1.1@5335" in text
    assert "access-control: 192.168.1.0/24 allow" in text
    assert "do-not-query-localhost: no" in text
    assert "forward-no-cache" not in text
    assert "cache-min-ttl" not in text
    assert "prefetch: yes" in text
    assert 'module-config: "respip validator iterator"' in text
    bootstrap = _read("router/system/first-boot/lib/network/dhcp-dns.sh")
    assert "trust-anchor-file:" in bootstrap
    assert "val-permissive-mode: no" in bootstrap
    assert "/etc/unbound/conf.d/server-tls.conf" in bootstrap
    assert "private-address:" not in text


def test_first_boot_rewrites_exactly_the_template_defaults():
    sh = _read("router/system/first-boot/lib/network/dhcp-dns.sh")
    assert r"interface: 192\.168\.1\.1@5335$" in sh
    assert r"access-control: 192\.168\.1\.0/24 allow$" in sh


def test_resolver_template_does_recursion_and_validation():
    text = _read("router/system/config-templates/unbound-resolver.conf")
    assert "port: 5354" in text
    assert "interface: 127.0.0.1" in text
    assert 'module-config: "validator iterator"' in text
    assert 'include: "/etc/unbound/resolver.d/*.conf"' in text
    assert "control-port: 8954" in text
    assert "respip" not in text


@pytest.mark.parametrize("listens", [True, False])
def test_unbound_initd_selects_the_instance_by_config_and_checks_its_port(
    listens, tmp_path, monkeypatch
):
    for name, body in {
        "unbound-checkconf": "exit 0",
        "start-stop-daemon": r'printf "%s\n" "$*"',
    }.items():
        command = tmp_path / name
        command.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
        command.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")
    script = r"""
UNBOUND_CONF=/fixture/unbound-resolver.conf
UNBOUND_PIDFILE=/fixture/missing.pid
RC_SVCNAME=unbound-resolver
ebegin() { :; }
eend() { return "$1"; }
einfo() { :; }
ewarn() { :; }
default_status() { return 0; }
nc() { return "$NC_STATUS"; }
"""
    script += _read("router/system/init.d/unbound") + "\n"
    script += r"""
    _unbound_port() { printf '%s\n' 5354; }
    NC_STATUS="$1"
    stop || exit 5
    reload || exit 6
    status
"""
    result = subprocess.run(
        ["sh", "-c", script, "fixture", "0" if listens else "1"],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    assert result.returncode == (0 if listens else 1), result.stderr
    assert result.stdout.splitlines() == [
        "--stop --retry TERM/15/KILL/5 --exec /usr/sbin/unbound -- -c /fixture/unbound-resolver.conf",
        "--signal HUP --exec /usr/sbin/unbound -- -c /fixture/unbound-resolver.conf",
    ]


def test_dnsmasq_never_forwards_back_to_the_front():
    main = _read("router/system/first-boot/lib/network/dhcp-dns.sh")
    setup = _read("router/system/first-boot/config/dnsmasq-gadnet-setup.conf.template")
    assert "server=127.0.0.1#${UNBOUND_RESOLVER_PORT:-5354}" in main
    assert "server=127.0.0.1#${UNBOUND_RESOLVER_PORT}" in setup
    for text in (main, setup):
        assert "#${UNBOUND_PORT" not in text


def test_upstream_files_belong_to_the_resolver():
    dpm = importlib.import_module("api.network.dns_filter.dns_protocol_manager")

    cfg = SimpleNamespace(
        UNBOUND_CONF_DIR="/etc/unbound/conf.d",
        UNBOUND_RESOLVER_CONF_DIR="/etc/unbound/test-resolver.d",
    )
    with (
        patch.object(dpm, "_get_dns_config", return_value=cfg),
        patch("api.core.config.get_config", return_value=SimpleNamespace(dns=cfg)),
    ):
        forward, dnssec, doh, doq, tls = dpm._get_conf_paths()
        fallback = dpm._get_fallback_conf_path()
    for resolver_file in (forward, dnssec, fallback):
        assert (
            str(resolver_file.parent).replace("\\", "/")
            == cfg.UNBOUND_RESOLVER_CONF_DIR
        )
    for front_file in (doh, doq, tls):
        assert str(front_file.parent).replace("\\", "/") == "/etc/unbound/conf.d"


@pytest.mark.asyncio
async def test_monitor_attributes_front_log_lines_to_the_real_client(tmp_path):
    from api.network.dns_filter.dns_query_monitor import DNSQueryMonitor

    mon = DNSQueryMonitor(log_path=str(tmp_path / "unbound.log"))
    seen: list[tuple[str, str]] = []

    async def trigger(domain, source_ip):
        seen.append((domain, source_ip))

    with (
        patch(
            "api.network.dns_filter.conditional_manager.conditional_block_manager"
            ".check_trigger",
            new=AsyncMock(side_effect=trigger),
        ),
        patch(
            "api.detection.fraud_analyzer.fraud_analyzer.check_fraud_trigger",
            new=AsyncMock(),
            create=True,
        ),
    ):
        await mon._process_line(
            "[1790540406] unbound[3633:0] info: 192.168.1.10 "
            "googleads.g.doubleclick.net. A IN"
        )
        await mon._process_line(
            "[1790540406] unbound[3633:0] info: 127.0.0.1 example.com. A IN"
        )
    assert seen == [("googleads.g.doubleclick.net", "192.168.1.10")]


@pytest.mark.asyncio
async def test_identical_render_writes_nothing_and_owes_no_reload(gen, tmp_path):
    everyone = ScopedDomainList(
        name="src-adguard",
        tag="gs_adguard",
        scope="source",
        targets=[EVERYONE_TARGET],
        blacklist={"ads.example"},
    )
    gen.begin_transaction()
    await _render(gen, tmp_path, scoped_lists=[everyone])
    await gen.commit_transaction()
    assert gen.changed_paths and gen.reload_pending
    gen.reload_pending = False

    rpz = tmp_path / "rpz" / "src-adguard.rpz"
    mtime = rpz.stat().st_mtime_ns
    gen.begin_transaction()
    await _render(gen, tmp_path, scoped_lists=[everyone])
    await gen.commit_transaction()
    assert gen.changed_paths == set()
    assert gen.reload_pending is False
    assert rpz.stat().st_mtime_ns == mtime

    everyone.blacklist.add("more-ads.example")
    gen.begin_transaction()
    await _render(gen, tmp_path, scoped_lists=[everyone])
    await gen.commit_transaction()
    assert rpz in gen.changed_paths and gen.reload_pending


@pytest.mark.asyncio
async def test_a_failed_reload_is_retried_even_if_nothing_changes(gen, tmp_path):
    lists = [
        ScopedDomainList(
            name="device-dev1",
            tag="gd_dev1",
            scope="device",
            targets=["dev-1"],
            blacklist={"x.example"},
        )
    ]
    gen.begin_transaction()
    await _render(gen, tmp_path, scoped_lists=lists)
    await gen.commit_transaction()
    assert gen.reload_pending
    gen.begin_transaction()
    await _render(gen, tmp_path, scoped_lists=lists)
    await gen.commit_transaction()
    assert gen.changed_paths == set() and gen.reload_pending
