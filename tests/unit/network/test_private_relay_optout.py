from __future__ import annotations

import importlib
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

ucg = importlib.import_module("api.network.dns_filter.unbound_config_generator")
from api.network.dns_filter.unbound_config_generator import UnboundConfigGenerator


def test_enabled_body_nxdomains_exactly_the_two_relay_names():
    body = UnboundConfigGenerator.render_private_relay_config(True)
    assert body.count("always_nxdomain") == 2
    assert 'local-zone: "mask.icloud.com." always_nxdomain' in body
    assert 'local-zone: "mask-h2.icloud.com." always_nxdomain' in body
    assert "server:" in body


def test_disabled_body_has_no_directives():
    body = UnboundConfigGenerator.render_private_relay_config(False)
    assert "local-zone" not in body and "server:" not in body


@pytest.fixture
def gen(tmp_path):
    conf = tmp_path / "gadnet-private-relay.conf"
    g = UnboundConfigGenerator(
        rpz_directory=str(tmp_path), conf_directory=str(tmp_path), ttl=300
    )
    with patch.object(ucg, "UNBOUND_PRIVATE_RELAY_CONF", str(conf)):
        yield g, conf


@pytest.mark.asyncio
async def test_sync_writes_once_then_is_a_no_op(gen):
    g, conf = gen
    assert await g.sync_private_relay_config(True) is True
    assert "always_nxdomain" in conf.read_text()
    assert await g.sync_private_relay_config(True) is False


@pytest.mark.asyncio
async def test_switching_off_clears_the_directives(gen):
    g, conf = gen
    await g.sync_private_relay_config(True)
    assert await g.sync_private_relay_config(False) is True
    assert "local-zone" not in conf.read_text()
    assert await g.sync_private_relay_config(False) is False


@pytest.mark.asyncio
async def test_off_with_no_file_writes_nothing(gen):
    g, conf = gen
    assert await g.sync_private_relay_config(False) is False
    assert not conf.exists()


@pytest.mark.asyncio
async def test_no_policy_router_still_reloads_for_a_relay_change(monkeypatch):
    from api.core.config import SYSTEM_CONFIG
    from api.network.dns_filter.category_manager import CategoryManager

    monkeypatch.setitem(SYSTEM_CONFIG, "DNS_BLOCK_ICLOUD_PRIVATE_RELAY", "true")
    monkeypatch.setitem(SYSTEM_CONFIG, "DNS_BLOCK_DOH_CANARY", "true")
    cm = CategoryManager.__new__(CategoryManager)
    gen = ucg.unbound_config_generator
    with patch.object(
        cm, "_get_all_category_domains", AsyncMock(return_value={})
    ), patch.object(
        cm, "_conditional_tags", AsyncMock(return_value=({}, {}))
    ), patch.object(
        cm, "list_policies", AsyncMock(return_value=[])
    ), patch.object(
        cm, "list_policy_assignments", AsyncMock(return_value=[])
    ), patch.object(
        cm, "_build_role_ips", AsyncMock(return_value={})
    ), patch(
        "api.network.dns_filter.manager.dns_filter_manager"
    ) as mgr, patch.object(
        gen, "sync_private_relay_config", AsyncMock(return_value=True)
    ) as sync, patch.object(
        gen, "clear_safe_search_if_active", AsyncMock(return_value=False)
    ), patch.object(
        gen, "generate_interfaces_config", AsyncMock(return_value=True)
    ), patch.object(
        gen, "check_config", AsyncMock(return_value=(True, ""))
    ), patch.object(
        gen, "reload_unbound", AsyncMock(return_value=True)
    ) as reload:
        mgr._initialized = False
        mgr.get_settings = AsyncMock(return_value=SimpleNamespace())
        mgr.collect_scoped_domain_lists = AsyncMock(return_value=[])
        ok, msg = await cm._apply_category_config_unlocked({}, {}, {})

    assert ok is True and "Private Relay" in msg
    assert sync.await_args.args == (True,)
    assert sync.await_args.kwargs["doh_canary"] is True
    reload.assert_awaited_once()


@pytest.mark.asyncio
async def test_no_policy_router_without_change_does_not_reload():
    from api.network.dns_filter.category_manager import CategoryManager

    cm = CategoryManager.__new__(CategoryManager)
    gen = ucg.unbound_config_generator
    with patch.object(
        cm, "_get_all_category_domains", AsyncMock(return_value={})
    ), patch.object(
        cm, "_conditional_tags", AsyncMock(return_value=({}, {}))
    ), patch.object(
        cm, "list_policies", AsyncMock(return_value=[])
    ), patch.object(
        cm, "list_policy_assignments", AsyncMock(return_value=[])
    ), patch.object(
        cm, "_build_role_ips", AsyncMock(return_value={})
    ), patch(
        "api.network.dns_filter.manager.dns_filter_manager"
    ) as mgr, patch.object(
        gen, "sync_private_relay_config", AsyncMock(return_value=False)
    ), patch.object(
        gen, "clear_safe_search_if_active", AsyncMock(return_value=False)
    ), patch.object(
        gen, "generate_interfaces_config", AsyncMock(return_value=True)
    ), patch.object(
        gen, "reload_unbound", AsyncMock(return_value=True)
    ) as reload:
        mgr._initialized = False
        mgr.get_settings = AsyncMock(return_value=SimpleNamespace())
        mgr.collect_scoped_domain_lists = AsyncMock(return_value=[])
        ok, msg = await cm._apply_category_config_unlocked({}, {}, {})

    assert ok is True and msg == "No active policies to apply"
    reload.assert_not_awaited()


def test_canary_and_doh_hosts_are_nxdomained():
    from api.network.doh_blocklist import DOH_HOSTNAMES

    body = UnboundConfigGenerator.render_private_relay_config(
        False, doh_canary=True, doh_hostnames=DOH_HOSTNAMES
    )
    assert 'local-zone: "use-application-dns.net." always_nxdomain' in body
    assert 'local-zone: "cloudflare-dns.com." always_nxdomain' in body
    assert 'local-zone: "dns.google." always_nxdomain' in body
    assert "mask.icloud.com" not in body
    assert body.count("always_nxdomain") == 1 + len(set(DOH_HOSTNAMES))


def test_invalid_or_duplicate_host_names_are_dropped():
    body = UnboundConfigGenerator.render_private_relay_config(
        True,
        doh_hostnames=["dns.google", "DNS.GOOGLE.", 'evil" always_refuse', ""],
    )
    assert body.count('"dns.google."') == 1
    assert "evil" not in body
    assert body.count("always_nxdomain") == 3


def test_doh_hosts_never_cover_the_routers_own_upstream_probe_paths():
    from api.network.doh_blocklist import DOH_HOSTNAMES

    assert "one.one.one.one" not in DOH_HOSTNAMES
    assert all(name.count(".") >= 1 for name in DOH_HOSTNAMES)


@pytest.mark.asyncio
async def test_canary_alone_writes_the_file(gen):
    g, conf = gen
    assert await g.sync_private_relay_config(False, doh_canary=True) is True
    assert "use-application-dns.net" in conf.read_text()
    assert await g.sync_private_relay_config(False) is True
    assert "local-zone" not in conf.read_text()
