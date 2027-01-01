from __future__ import annotations

from unittest.mock import patch

import pytest

import api.core.config as config_module
from api.network.captive_portal import setup_https_grant
from api.network.dns_filter import dnsmasq_ipset_generator as gen
from api.network.netfilter import nft

pytestmark = pytest.mark.asyncio


@pytest.fixture(autouse=True)
def nft_backend(monkeypatch):
    monkeypatch.setitem(config_module.SYSTEM_CONFIG, "FIREWALL_BACKEND", "nftables")


def test_nftset_line_format():
    (line,) = gen._set_lines(["a.example", "b.example"], "G_PUSH_V4", "G_PUSH_V6")
    assert line == (
        "nftset=/a.example/b.example/4#inet#gadnet#G_PUSH_V4,6#inet#gadnet#G_PUSH_V6"
    )


def test_nftset_lines_stay_under_the_dnsmasq_line_limit():
    domains = [f"subdomain-{i:04d}.example-bank-domain.com" for i in range(400)]
    lines = gen._set_lines(domains, "G_COND_V4_deadbeef", "G_COND_V6_deadbeef")
    assert len(lines) > 1
    assert all(len(ln) <= gen._IPSET_LINE_MAX_CHARS for ln in lines)
    assert all(ln.startswith("nftset=/") for ln in lines)
    joined = "/".join(ln.split("/", 1)[1].rsplit("/", 1)[0] for ln in lines)
    assert joined.split("/") == domains


async def test_push_config_and_sets(tmp_path):
    conf = tmp_path / "ipset-push.conf"
    with patch.object(gen, "DNSMASQ_IPSET_PUSH_CONF", str(conf)), nft.capture() as rec:
        assert await gen.sync_push_service_ipsets(["fcm.googleapis.com"])
        assert not await gen.sync_push_service_ipsets(["fcm.googleapis.com"])
    assert (
        "nftset=/fcm.googleapis.com/4#inet#gadnet#G_PUSH_V4,6#inet#gadnet#G_PUSH_V6"
        in conf.read_text()
    )
    assert (
        "add set inet gadnet G_PUSH_V4 { type ipv4_addr; flags interval; auto-merge; }"
        in rec.text
    )


async def test_conditional_sets_are_interval_address_sets():
    with nft.capture() as rec:
        await gen.ensure_ipset_exists("G_COND_V4_deadbeef", is_v6=False)
        await gen.ensure_ipset_exists("G_COND_V6_deadbeef", is_v6=True)
    assert rec.scripts == [
        "add set inet gadnet G_COND_V4_deadbeef "
        "{ type ipv4_addr; flags interval; auto-merge; }\n",
        "add set inet gadnet G_COND_V6_deadbeef "
        "{ type ipv6_addr; flags interval; auto-merge; }\n",
    ]


async def test_static_sets_use_the_skeleton_declaration():
    assert gen.nft_set_spec("G_SETUP_PIN") == ("ipv4_addr", ("timeout",))
    assert gen.nft_set_spec("G_TRIG_V6", True) == ("ipv6_addr", ("interval",))


async def test_add_member_declares_and_adds_in_one_transaction():
    with nft.capture() as rec:
        assert await gen.add_ipset_member("G_COND_V6_deadbeef", "2001:db8::9")
        assert not await gen.add_ipset_member("G_COND_V4_deadbeef", "1.2.3.4; flush")
    assert len(rec.scripts) == 1
    assert rec.scripts[0].splitlines()[-1] == (
        "add element inet gadnet G_COND_V6_deadbeef { 2001:db8::9 }"
    )


async def test_members_expand_auto_merged_intervals():
    listing = {
        "nftables": [
            {
                "set": {
                    "name": "G_TRIG_V4",
                    "type": "ipv4_addr",
                    "elem": [
                        "192.0.2.9",
                        {"prefix": {"addr": "192.0.2.20", "len": 31}},
                        {"range": ["198.51.100.1", "198.51.100.3"]},
                        {"prefix": {"addr": "17.0.0.0", "len": 8}},
                    ],
                }
            }
        ]
    }
    with nft.capture({"set inet gadnet G_TRIG_V4": listing}):
        members = await gen.get_ipset_members("G_TRIG_V4")
    assert members == [
        "192.0.2.9",
        "192.0.2.20",
        "192.0.2.21",
        "198.51.100.1",
        "198.51.100.2",
        "198.51.100.3",
        "17.0.0.0/8",
    ]


async def test_missing_set_reads_empty():
    async def missing(op, args, stdin):
        raise nft.NftError("Error: No such file or directory")

    nft.set_runner(missing)
    try:
        assert await gen.get_ipset_members("G_COND_V4_deadbeef") == []
    finally:
        nft.set_runner(None)


async def test_cidr_seed_is_one_transaction_and_skips_garbage():
    with nft.capture() as rec:
        added = await gen.warm_seed_os_allowlist_ipsets(
            [], ["17.0.0.0/8", "2620:149::/32", "bogus/99", "192.0.2.7"]
        )
    assert added == 3
    assert len(rec.scripts) == 1
    assert "add element inet gadnet G_OSALLOW_V4 { 17.0.0.0/8, 192.0.2.7 }" in rec.text
    assert "add element inet gadnet G_OSALLOW_V6 { 2620:149::/32 }" in rec.text


async def test_warm_seed_batches_resolved_answers():
    async def fake_getaddrinfo(host, port, **kw):
        return [
            (0, 0, 0, "", ("192.0.2.1", 443)),
            (0, 0, 0, "", ("2001:db8::1", 443, 0, 0)),
        ]

    import asyncio

    loop = asyncio.get_event_loop()
    with patch.object(loop, "getaddrinfo", fake_getaddrinfo), nft.capture() as rec:
        n = await gen.warm_seed_push_ipsets(["a.example", "b.example"])
    assert n == 2
    elem_lines = [ln for ln in rec.text.splitlines() if ln.startswith("add element")]
    assert elem_lines == [
        "add element inet gadnet G_PUSH_V4 { 192.0.2.1 }",
        "add element inet gadnet G_PUSH_V6 { 2001:db8::1 }",
    ]


@pytest.fixture
def device(tmp_path):
    with (
        patch.object(setup_https_grant, "IS_WINDOWS", False),
        patch.object(setup_https_grant, "_setup_complete", return_value=False),
    ):
        yield


async def test_grant_refreshes_the_element_timeout(device):
    with nft.capture() as rec:
        assert await setup_https_grant.grant_setup_https("::ffff:192.168.1.195")
    lines = rec.text.splitlines()
    assert lines == [
        "add set inet gadnet G_SETUP_PIN { type ipv4_addr; flags timeout; }",
        "destroy element inet gadnet G_SETUP_PIN { 192.168.1.195 }",
        "add element inet gadnet G_SETUP_PIN { 192.168.1.195 timeout "
        f"{setup_https_grant.grant_ttl_seconds()}s }}",
    ]


async def test_grant_failure_never_raises(device):
    async def fail(op, args, stdin):
        raise nft.NftError("nope")

    nft.set_runner(fail)
    try:
        assert not await setup_https_grant.grant_setup_https("192.168.1.195")
        await setup_https_grant.flush_grant_set()
    finally:
        nft.set_runner(None)


async def test_flush_and_exemption(device):
    with nft.capture() as rec:
        await setup_https_grant.flush_grant_set()
    assert "flush set inet gadnet G_SETUP_PIN" in rec.text
    assert setup_https_grant.reject_exemption_nft() == "ip saddr != @G_SETUP_PIN"
    assert setup_https_grant.reject_exemption_nft(ipv6=True) == ""


def test_no_nftset_lines_for_a_dnsmasq_that_cannot_read_them(monkeypatch, tmp_path):
    from api.network.dns_filter import dnsmasq_ipset_generator as gen
    from api.network.netfilter import backend

    flag = tmp_path / "degraded"
    monkeypatch.setattr(backend, "_DEGRADED_FILE", str(flag))
    assert gen._set_lines(["bank.example"], "G_A_V4", "G_A_V6")
    flag.write_text("dnsmasq_no_nftset\n", encoding="ascii")
    assert gen._set_lines(["bank.example"], "G_A_V4", "G_A_V6") == []
