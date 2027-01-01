from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest import mock

import pytest

from api.core import config as cfg
from api.network import firewall as fw_mod
from api.network import firewall_nft as fwn
from api.network.firewall import FirewallManager
from api.network.firewall_models import FirewallAction, FirewallChain, FirewallRule
from api.network.netfilter import names, nft


@pytest.fixture
def nft_mode(monkeypatch):
    monkeypatch.setitem(cfg.SYSTEM_CONFIG, "FIREWALL_BACKEND", "nftables")
    monkeypatch.setitem(cfg.SYSTEM_CONFIG, "NETWORK_MODE", "flat")

    async def _no_iptables(*args, **kwargs):  # pragma: no cover
        raise AssertionError(f"iptables executor called in nft mode: {args}")

    monkeypatch.setattr(FirewallManager, "_execute_command", _no_iptables)
    from api.infrastructure.logging.audit_logger import audit_logger

    monkeypatch.setattr(audit_logger, "log_security_event", mock.AsyncMock())
    monkeypatch.setattr(audit_logger, "log_event", mock.AsyncMock())


def _rule(rule_id: str, **kw: Any) -> FirewallRule:
    data: dict[str, Any] = {
        "rule_id": rule_id,
        "chain": FirewallChain.FORWARD,
        "action": FirewallAction.DROP,
        "created_at": datetime.now(UTC),
        "created_by": "test",
    }
    data.update(kw)
    return FirewallRule(**data)


def _listing(chain: str, *rules: tuple[int, str]) -> dict[str, Any]:
    return {
        f"chain inet gadnet {chain}": {
            "nftables": [
                {
                    "rule": {
                        "family": "inet",
                        "table": "gadnet",
                        "chain": chain,
                        "handle": handle,
                        "comment": comment,
                        "expr": [
                            {"counter": {"packets": 3, "bytes": 99}},
                            {"drop": None},
                        ],
                    }
                }
                for handle, comment in rules
            ]
        }
    }


def test_mac_only_rule_covers_both_families() -> None:
    text = fwn.render_rule(
        _rule("device_x", source_mac="AA:BB:CC:00:11:22", interface_out="br-guest"),
        "Device access",
    )
    assert "meta nfproto" not in text
    assert 'oifname "br-guest" ether saddr aa:bb:cc:00:11:22 counter drop' in text
    assert text.endswith('comment "gadnet:device_x:Device access"')


def test_address_rule_keeps_its_family() -> None:
    v4 = fwn.render_rule(
        _rule("ip_x", action=FirewallAction.ACCEPT, source_ip="192.168.1.8"), ""
    )
    assert v4.startswith("meta nfproto ipv4 ip saddr 192.168.1.8 counter accept")
    v6 = fwn.render_rule(
        _rule(
            "netmap_x", source_mac="aa:bb:cc:00:11:22", dest_ip="fd00::1", family="ipv6"
        ),
        "",
    )
    assert v6.startswith("meta nfproto ipv6 ip6 daddr fd00::1 ether saddr")


def test_render_refuses_what_iptables_refused() -> None:
    with pytest.raises(ValueError):
        fwn.render_rule(_rule("x", source_ip="fd00::1"), "")
    with pytest.raises(ValueError):
        fwn.render_rule(_rule("x", source_ip="10.0.0.1", dest_port="80"), "")
    with pytest.raises(ValueError):
        fwn.render_rule(
            _rule("x", chain=FirewallChain.OUTPUT, source_ip="10.0.0.1"), ""
        )
        fwn.rule_chain(_rule("x", chain=FirewallChain.OUTPUT))


def test_reject_and_port_range() -> None:
    text = fwn.render_rule(
        _rule(
            "port_x",
            chain=FirewallChain.INPUT,
            action=FirewallAction.REJECT,
            source_ip="10.0.0.5",
            protocol="udp",
            dest_port="5000:5010",
        ),
        "",
    )
    assert "udp dport 5000-5010 counter reject with icmpx type port-unreachable" in text


@pytest.mark.asyncio
async def test_apply_rule_replaces_same_tag_atomically(nft_mode) -> None:
    fm = FirewallManager()
    listings = _listing(
        fwn.FW_FORWARD_DROP_RULES, (7, "gadnet:device_a:old"), (8, "gadnet:other")
    )
    with nft.capture(listings) as rec:
        ok = await fm._apply_rule(
            _rule("device_a", source_mac="aa:bb:cc:00:11:22", interface_out="br-lan")
        )
    assert ok is True
    assert len(rec.scripts) == 1
    script = rec.text
    assert f"delete rule inet gadnet {fwn.FW_FORWARD_DROP_RULES} handle 7" in script
    assert "handle 8" not in script
    assert (
        f'insert rule inet gadnet {fwn.FW_FORWARD_DROP_RULES} oifname "br-lan" ether saddr'
        in (script)
    )


@pytest.mark.asyncio
async def test_remove_rule_by_handle_and_absent_counts_as_removed(nft_mode) -> None:
    fm = FirewallManager()
    rule = _rule("cert_a", chain=FirewallChain.INPUT, source_ip="192.168.1.8")
    listings = _listing(fwn.FW_INPUT_RULES, (12, "gadnet:cert_a:Admin access"))
    with nft.capture(listings) as rec:
        assert await fm._remove_rule(rule) is True
    assert rec.text.strip() == f"delete rule inet gadnet {fwn.FW_INPUT_RULES} handle 12"
    with nft.capture() as rec:
        assert await fm._remove_rule(rule) is True
    assert rec.scripts == []


@pytest.mark.asyncio
async def test_prefix_rule_ids_do_not_collide(nft_mode) -> None:
    fm = FirewallManager()
    rule = _rule("cert_a", chain=FirewallChain.INPUT, source_ip="192.168.1.8")
    listings = _listing(
        fwn.FW_INPUT_RULES, (3, "gadnet:cert_ab:x"), (4, "gadnet:cert_a")
    )
    with nft.capture(listings) as rec:
        await fm._remove_rule(rule)
    assert "handle 4" in rec.text and "handle 3" not in rec.text


def _dns_patches(monkeypatch, *, admin=True, listening=True, force=False):
    monkeypatch.setattr("api.core.admin_state.admin_at_process_start", lambda: None)
    monkeypatch.setattr("api.core.admin_state.household_surface_active", lambda: False)
    monkeypatch.setattr(
        "api.core.admin_state.probe_admin_flag", mock.AsyncMock(return_value=admin)
    )
    monkeypatch.setattr(
        FirewallManager, "_dns_front_listening", mock.AsyncMock(return_value=listening)
    )
    conf = cfg.get_config()
    monkeypatch.setattr(conf.dns, "ZT_FORCE_ROUTER_DNS", force)
    monkeypatch.setattr(conf.dns, "DNS_POLICY_FRONT_ENABLED", True)
    monkeypatch.setattr(conf.network, "IPV6_ENABLED", True)
    monkeypatch.setattr(
        FirewallManager,
        "_resolve_doh_block_zones",
        mock.AsyncMock(return_value=([], [])),
    )


def _chain_rules(text: str, chain: str) -> list[str]:
    prefix = f"add rule inet gadnet {chain} "
    return [ln[len(prefix) :] for ln in text.splitlines() if ln.startswith(prefix)]


@pytest.mark.asyncio
async def test_dns_front_live_rule_text(nft_mode, monkeypatch) -> None:
    _dns_patches(monkeypatch)
    fm = FirewallManager()
    port = fm._dns_front_port()
    with nft.capture() as rec:
        got = await fm._apply_dns_policy_front_rules("192.168.1.1", "eth0")
    assert got == port
    assert _chain_rules(rec.text, names.DNS_FRONT_DNAT) == [
        f'iifname "br-lan" ip daddr 192.168.1.1 {p} dport 53 counter '
        f'dnat ip to 192.168.1.1:{port} comment "gadnet:dns_policy_front"'
        for p in ("udp", "tcp")
    ]
    accepts = _chain_rules(rec.text, fwn.FW_INPUT_DNS)
    assert len(accepts) == 4
    assert all(a.startswith('iifname "br-lan" ') for a in accepts)
    assert all("ct status dnat meter fw_dns_front_" in a for a in accepts)
    assert all(f"dport {port} " in a for a in accepts)
    assert sum("ip6 saddr" in a for a in accepts) == 2


@pytest.mark.asyncio
@pytest.mark.parametrize("batched", [False, True])
@pytest.mark.parametrize("ipv6", [False, True])
@pytest.mark.parametrize("front_port", [None, 5335])
async def test_dns_meter_migration_is_atomic(batched, ipv6, front_port) -> None:
    rules = fwn.render_dns_front_accept(
        client_ifaces=("br-lan",), front_port=front_port, ipv6=ipv6
    )
    with nft.capture() as rec:
        if batched:
            async with fwn.batch(flush=()):
                await fwn.write_chains({fwn.FW_INPUT_DNS: rules})
        else:
            await fwn.write_chains({fwn.FW_INPUT_DNS: rules})
    assert len(rec.scripts) == 1
    lines = rec.scripts[0].splitlines()
    flush = lines.index(f"flush chain inet gadnet {fwn.FW_INPUT_DNS}")
    migrated = []
    for suffix in ("udp", "tcp", "v6_udp", "v6_tcp"):
        command = f"destroy set inet gadnet fw_dns_front_{suffix}"
        assert lines.count(command) == 1
        migrated.append(lines.index(command))
    assert all(index > flush for index in migrated)
    additions = [
        index
        for index, line in enumerate(lines)
        if line.startswith(f"add rule inet gadnet {fwn.FW_INPUT_DNS} ")
    ]
    assert all(index > max(migrated) for index in additions)
    expected = (4 if ipv6 else 2) if front_port else 0
    assert len(additions) == expected


@pytest.mark.asyncio
async def test_other_owner_chains_do_not_destroy_dns_meters() -> None:
    with nft.capture() as rec:
        await fwn.write_chains({fwn.FW_FORWARD_RULES: ["counter drop"]})
    assert "destroy set" not in rec.text


@pytest.mark.asyncio
async def test_refresh_dns_scope_uses_latest_zone_snapshot(nft_mode, monkeypatch):
    _dns_patches(monkeypatch)
    fm = FirewallManager()
    fm.zones = {}
    from api.network.firewall_models import ZoneConfig

    zones = {
        "lab": ZoneConfig(
            zone_name="lab", interface="client-lab", subnet="192.0.2.0/24"
        )
    }
    monkeypatch.setattr(fm, "_init_zones", lambda: zones)
    with nft.capture() as added:
        await fm.refresh_dns_zone_inputs()
    assert '"client-lab"' in added.text
    zones = {}
    with nft.capture() as removed:
        await fm.refresh_dns_zone_inputs()
    assert f"flush chain inet gadnet {names.DNS_FRONT_DNAT}" in removed.text
    assert '"client-lab"' not in removed.text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("admin", "listening", "enabled"),
    [(False, True, True), (True, False, True), (True, True, False)],
)
async def test_dns_front_preconditions_fail_open(
    nft_mode, monkeypatch, admin, listening, enabled
) -> None:
    _dns_patches(monkeypatch, admin=admin, listening=listening)
    monkeypatch.setattr(cfg.get_config().dns, "DNS_POLICY_FRONT_ENABLED", enabled)
    fm = FirewallManager()
    with nft.capture() as rec:
        assert await fm._apply_dns_policy_front_rules("192.168.1.1", "eth0") == 53
    assert f"flush chain inet gadnet {names.DNS_FRONT_DNAT}" in rec.text
    assert _chain_rules(rec.text, names.DNS_FRONT_DNAT) == []
    assert _chain_rules(rec.text, fwn.FW_INPUT_DNS) == []


@pytest.mark.asyncio
async def test_force_dns_follows_front_port_and_blocks_doh(
    nft_mode, monkeypatch
) -> None:
    _dns_patches(monkeypatch, force=True, listening=False)
    fm = FirewallManager()
    with nft.capture() as rec:
        await fm._apply_dns_force_routing_rules("br-lan", "192.168.1.1", "eth0", 53)
    dnat = _chain_rules(rec.text, names.DNS_FRONT_DNAT)
    assert dnat[0] == (
        'iifname "br-lan" ip daddr != 192.168.1.1 udp dport 53 counter '
        'dnat ip to 192.168.1.1:53 comment "F16.C1 force-router-dns"'
    )
    assert any("redirect to :53" in r and "force-router-dns v6" in r for r in dnat)
    doh = _chain_rules(rec.text, fwn.FW_FORWARD_DOH)
    labels = [r.rsplit("comment ", 1)[1] for r in doh]
    assert labels == [
        '"FW-HIGH-02 doh-block"',
        '"FW-HIGH-02 doh-block v6"',
        '"FW-HIGH-02 doh3-block"',
        '"FW-HIGH-02 doh3-block v6"',
        '"FW-HIGH-02 dot-block"',
        '"FW-HIGH-02 dot-block v6"',
        '"FW-HIGH-02 doq-block"',
        '"FW-HIGH-02 doq-block v6"',
    ]


@pytest.mark.asyncio
async def test_force_off_keeps_the_doh_block(nft_mode, monkeypatch) -> None:
    _dns_patches(monkeypatch, force=False)
    fm = FirewallManager()
    with nft.capture() as rec:
        await fm._apply_dns_force_routing_rules("br-lan", "192.168.1.1", "eth0", 5335)
    doh = _chain_rules(rec.text, fwn.FW_FORWARD_DOH)
    assert any("FW-HIGH-02 doh-block" in r for r in doh)
    assert not any("F16.C1" in r for r in _chain_rules(rec.text, names.DNS_FRONT_DNAT))


@pytest.mark.asyncio
async def test_initialize_is_one_transaction(nft_mode, monkeypatch) -> None:
    _dns_patches(monkeypatch, force=True)
    monkeypatch.setattr(
        FirewallManager, "enabled", property(lambda self: True), raising=False
    )
    monkeypatch.setattr(
        FirewallManager,
        "_vouched_transitional_admins",
        mock.AsyncMock(return_value=[]),
    )

    async def _replay(self, **kw):
        await self._apply_rule(
            _rule(
                "device_old",
                source_mac="aa:bb:cc:00:00:01",
                created_at=datetime.now(UTC) - timedelta(hours=1),
            )
        )
        await self._apply_rule(_rule("device_new", source_mac="aa:bb:cc:00:00:02"))
        return 2

    monkeypatch.setattr(FirewallManager, "_replay_netmap_rules", _replay)
    monkeypatch.setattr(
        FirewallManager, "_replay_persisted_rules", mock.AsyncMock(return_value=0)
    )
    fm = FirewallManager()
    with nft.capture() as rec:
        await fm.initialize_firewall()
    assert len(rec.scripts) == 1
    text = rec.text
    for chain in fwn.INIT_FLUSHED:
        assert f"flush chain inet gadnet {chain}" in text
    fwd = _chain_rules(text, fwn.FW_FORWARD_DROP_RULES)
    assert [re.search(r'comment "gadnet:([a-z_]+)', r).group(1) for r in fwd] == [
        "device_new",
        "device_old",
    ]
    assert "insert rule" not in text


@pytest.mark.asyncio
async def test_initialize_failure_applies_nothing(nft_mode, monkeypatch) -> None:
    monkeypatch.setattr(
        FirewallManager, "enabled", property(lambda self: True), raising=False
    )
    monkeypatch.setattr(
        FirewallManager,
        "_apply_base_rules",
        mock.AsyncMock(side_effect=RuntimeError("boom")),
    )
    fm = FirewallManager()
    with nft.capture() as rec:
        with pytest.raises(fw_mod.NetworkError):
            await fm.initialize_firewall()
    assert rec.scripts == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "failed_stage",
    [
        "_nft_apply_household_inputs",
        "_apply_dns_policy_front_rules",
        "_apply_dns_force_routing_rules",
    ],
)
async def test_real_base_failure_discards_initialization_batch(
    nft_mode, monkeypatch, failed_stage
) -> None:
    monkeypatch.setattr(FirewallManager, "enabled", property(lambda self: True))
    monkeypatch.setattr(fw_mod, "resolve_network_mode", mock.AsyncMock())
    monkeypatch.setattr(
        "api.core.admin_state.is_admin_configured", mock.AsyncMock(return_value=False)
    )
    fm = FirewallManager()
    fm._is_flat_mode = lambda: False
    fm.assert_inter_zone_symmetry = lambda: None
    fm._apply_dns_policy_front_rules = mock.AsyncMock(return_value=5335)
    fm._apply_dns_force_routing_rules = mock.AsyncMock()
    for stage in (
        "_apply_zone_rules",
        "_apply_inter_zone_rules",
        "_replay_netmap_rules",
        "_replay_persisted_rules",
    ):
        monkeypatch.setattr(fm, stage, mock.AsyncMock())
    monkeypatch.setattr(fm, "_count_installed_rules", mock.AsyncMock(return_value=0))
    monkeypatch.setattr(
        fm, failed_stage, mock.AsyncMock(side_effect=nft.NftError("install failed"))
    )

    with nft.capture() as rec:
        with pytest.raises(fw_mod.NetworkError, match="install failed"):
            await fm.initialize_firewall()

    assert rec.scripts == []
    fm._apply_zone_rules.assert_not_awaited()
    fwn.audit_logger.log_security_event.assert_not_awaited()

    assert not fwn.in_batch()
    if failed_stage == "_apply_dns_policy_front_rules":
        fm._apply_dns_force_routing_rules.assert_not_awaited()


@pytest.mark.asyncio
async def test_counts_come_from_the_table(nft_mode) -> None:
    fm = FirewallManager()
    table = {
        "table inet gadnet": {
            "nftables": [
                {
                    "rule": {
                        "family": "inet",
                        "table": "gadnet",
                        "chain": fwn.FW_FORWARD_RULES,
                        "handle": 1,
                        "expr": [
                            {"counter": {"packets": 5, "bytes": 50}},
                            {"drop": None},
                        ],
                    }
                },
                {
                    "rule": {
                        "family": "inet",
                        "table": "gadnet",
                        "chain": fwn.FW_INPUT_RULES,
                        "handle": 2,
                        "expr": [
                            {"counter": {"packets": 7, "bytes": 70}},
                            {"accept": None},
                        ],
                    }
                },
            ]
        }
    }
    with nft.capture(table):
        assert await fm._count_installed_rules("ipv4") == 2
        stats = await fm.get_statistics()
    assert stats["rules"]["total"] == 2
    assert stats["packets"] == {"accepted": 7, "dropped": 5, "rejected": 0}
    assert stats["rules"]["by_chain"][fwn.FW_FORWARD_RULES] == 1


def test_ownership_is_chain_membership() -> None:
    owned = nft.NftRule("inet", "gadnet", fwn.FW_POST_FLAT, 1, "", 0, 0, [])
    foreign = nft.NftRule(
        "inet", "gadnet", names.ZONES_FORWARD, 1, "gadnet:fw:base", 0, 0, []
    )
    assert FirewallManager._nft_rule_is_owned(owned)
    assert not FirewallManager._nft_rule_is_owned(foreign)


@pytest.mark.asyncio
async def test_unzoned_exempt_and_unexempt(nft_mode) -> None:
    fm = FirewallManager()
    with nft.capture() as rec:
        assert (
            await fm.exempt_unzoned_source("192.168.1.166", "aa:bb:cc:00:11:22")
            is False
        )
    assert rec.scripts == []
    live = _listing(names.UNZONED_SRC, (1, ""), (2, ""))
    with nft.capture(live) as rec:
        assert await fm.exempt_unzoned_source("192.168.1.166", "aa:bb:cc:00:11:22")
    assert rec.text.startswith(
        "insert rule inet gadnet UNZONED_SRC ip saddr 192.168.1.166"
    )
    tagged = _listing(
        names.UNZONED_SRC,
        (5, "gadnet:fw:unzoned_exempt:192.168.1.166:aa:bb:cc:00:11:22"),
        (6, "gadnet:fw:unzoned_exempt:192.168.1.16:aa:bb:cc:00:11:33"),
    )
    with nft.capture(tagged) as rec:
        assert await fm.unexempt_unzoned_source("192.168.1.166") == 1
    assert "handle 5" in rec.text and "handle 6" not in rec.text


@pytest.mark.asyncio
async def test_ddos_chains(nft_mode) -> None:
    fm = FirewallManager()
    with nft.capture() as rec:
        assert await fm.add_ddos_protection() is True
    protect = _chain_rules(rec.text, names.DDOS_PROTECT)
    assert protect[-1] == "meta nfproto ipv4 counter drop"
    head = _chain_rules(rec.text, fwn.FW_INPUT_DDOS)
    assert head[0] == "ct state invalid counter drop"
    assert f"jump {names.DDOS_PROTECT}" in head[1]


def test_enc_dns_argv_translation() -> None:
    from api.network.dns_filter import encrypted_dns_zones as edz

    assert edz.argv_to_nft(
        [
            "-i",
            "br-lan",
            "-s",
            "192.168.1.16/28",
            "-p",
            "tcp",
            "--dport",
            "443",
            "-j",
            "ACCEPT",
        ]
    ) == (
        'meta nfproto ipv4 iifname "br-lan" ip saddr 192.168.1.16/28 '
        "tcp dport 443 counter accept"
    )
    assert edz.argv_to_nft(
        [
            "-i",
            "br-lan",
            "-p",
            "udp",
            "--dport",
            "853",
            "-j",
            "REJECT",
            "--reject-with",
            "icmp-port-unreachable",
        ]
    ).endswith("udp dport 853 counter reject with icmp type port-unreachable")
    assert edz.argv_to_nft(
        [
            "-i",
            "br-lan",
            "-m",
            "iprange",
            "--src-range",
            "192.168.1.2-192.168.1.10",
            "-d",
            "192.168.1.1",
            "-p",
            "tcp",
            "--dport",
            "443",
            "-j",
            "REDIRECT",
            "--to-ports",
            "8443",
        ]
    ) == (
        'meta nfproto ipv4 iifname "br-lan" ip saddr 192.168.1.2-192.168.1.10 '
        "ip daddr 192.168.1.1 tcp dport 443 counter redirect to :8443"
    )
    with pytest.raises(ValueError):
        edz.argv_to_nft(["-m", "string", "-j", "ACCEPT"])


@pytest.mark.asyncio
async def test_enc_dns_writes_both_chains_whole(nft_mode, monkeypatch) -> None:
    from api.network.dns_filter import encrypted_dns_zones as edz

    monkeypatch.setitem(cfg.SYSTEM_CONFIG, "GADNET_HOSTNAME", "gadnet")
    monkeypatch.setattr(edz, "stage2_confirmed", mock.AsyncMock(return_value=True))

    async def _no_cmd(*a, **k):  # pragma: no cover
        raise AssertionError(f"iptables command in nft mode: {a}")

    monkeypatch.setattr("api.network.zones.utils._execute_validated_command", _no_cmd)
    with nft.capture() as rec:
        ok, msg = await edz.apply_encrypted_dns_firewall(
            doh_zones=["trusted"], doh_port=443, doq_zones=[], doq_port=853
        )
    assert ok, msg
    enc = _chain_rules(rec.text, names.ENC_DNS)
    assert enc[-1] == "meta nfproto ipv4 counter return"
    assert any("reject with tcp reset" in r for r in enc)
    redirect = _chain_rules(rec.text, names.ADMIN_HTTPS)
    assert len(redirect) == 1 and redirect[0].endswith("redirect to :8443")


@pytest.mark.asyncio
async def test_default_backend_is_nftables() -> None:
    from api.network.netfilter import is_nftables

    assert cfg.SYSTEM_CONFIG.get("FIREWALL_BACKEND", "nftables") == "nftables"
    assert is_nftables() is True


def test_forward_blocks_go_early_accepts_stay_late() -> None:
    drop = _rule("device_d", source_mac="aa:bb:cc:00:11:22")
    log = _rule("netmap_l", action=FirewallAction.LOG, source_mac="aa:bb:cc:00:11:22")
    accept = _rule("ip_a", action=FirewallAction.ACCEPT, source_ip="192.168.1.8")
    assert fwn.rule_chain(drop) == fwn.FW_FORWARD_DROP_RULES
    assert fwn.rule_chain(log) == fwn.FW_FORWARD_DROP_RULES
    assert fwn.rule_chain(accept) == fwn.FW_FORWARD_RULES
    early = fwn.DISPATCH[names.FW_FORWARD_EARLY]
    assert early == (fwn.FW_FORWARD_DDOS, fwn.FW_FORWARD_DOH, fwn.FW_FORWARD_DROP_RULES)
    order = names.FORWARD_DISPATCH
    for acceptor in (names.PUSH_EGRESS, names.PRINTER_PINHOLE, names.CAMERA_PINHOLE):
        assert order.index(names.FW_FORWARD_EARLY) < order.index(acceptor)
    assert order.index(names.BASE_RULES_FORWARD) < order.index(names.FW_FORWARD_POST)
