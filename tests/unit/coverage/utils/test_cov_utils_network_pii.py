from __future__ import annotations

import importlib
import logging
from ipaddress import IPv4Address
from types import SimpleNamespace

import pytest

from api.infrastructure.logging.logger_factory import RedactingFilter
from api.utils import pii
from api.utils.network import is_ip_in_any_zone


class _ZM:
    def __init__(self, zones=None, fail=False):
        self.zones = zones or []
        self.fail = fail

    async def list_zones(self):
        if self.fail:
            raise RuntimeError("zone manager not initialised")
        return self.zones


@pytest.fixture
def zone_env(monkeypatch):
    import api.core.config as cfg

    zones_pkg = importlib.import_module("api.network.zones")
    conf = {"ROUTER_IP": "10.9.0.1", "SETUP_AP_IP": "10.99.0.1"}
    monkeypatch.setattr(
        cfg, "_get_system_value", lambda k, d=None, *a, **kw: conf.get(k, d)
    )

    def install(zm):
        monkeypatch.setattr(zones_pkg, "zone_manager", zm)

    return install


def _zone(name, subnet):
    return SimpleNamespace(name=name, subnet=subnet)


async def test_returns_zone_containing_address(zone_env):
    trusted = _zone("trusted", "10.9.0.0/24")
    guest = _zone("guest", "10.9.1.0/24")
    zone_env(_ZM([guest, trusted]))
    assert await is_ip_in_any_zone(IPv4Address("10.9.0.50")) is trusted
    assert await is_ip_in_any_zone(IPv4Address("10.9.1.7")) is guest


async def test_router_and_setup_ap_addresses_are_never_claimed(zone_env):
    zone_env(_ZM([_zone("lan", "10.9.0.0/16")]))
    assert await is_ip_in_any_zone(IPv4Address("10.9.0.1")) is None
    assert await is_ip_in_any_zone(IPv4Address("10.99.0.1")) is None


async def test_skips_empty_bad_and_non_matching_subnets(zone_env):
    zone_env(
        _ZM(
            [
                _zone("empty", ""),
                _zone("none", None),
                _zone("garbage", "not-a-subnet"),
                _zone("v6", "fd00::/64"),
                _zone("other", "172.16.0.0/24"),
                _zone("host-bits", "10.9.5.77/24"),
            ]
        )
    )
    assert await is_ip_in_any_zone(IPv4Address("192.0.2.1")) is None
    hit = await is_ip_in_any_zone(IPv4Address("10.9.5.3"))
    assert hit is not None and hit.name == "host-bits"


async def test_zone_manager_failure_is_no_match(zone_env):
    zone_env(_ZM(fail=True))
    assert await is_ip_in_any_zone(IPv4Address("10.9.0.50")) is None


@pytest.mark.parametrize("empty", [None, ""])
def test_all_helpers_pass_through_empty(empty):
    assert pii.mask_mac(empty) == empty
    assert pii.mask_email(empty) == empty
    assert pii.mask_ip_subnet(empty) == empty
    assert pii.redact_secrets_inline(empty) == empty


def test_mask_mac_keeps_oui_for_both_separators():
    assert pii.mask_mac("aa:bb:cc:dd:ee:ff") == "aa:bb:cc:XX:XX:XX"
    assert pii.mask_mac("AA-BB-CC-DD-EE-FF") == "AA-BB-CC-XX-XX-XX"
    line = "lease 11:22:33:44:55:66 and 77:88:99:aa:bb:cc"
    assert pii.mask_mac(line) == "lease 11:22:33:XX:XX:XX and 77:88:99:XX:XX:XX"
    assert pii.mask_mac("no mac here") == "no mac here"


def test_mask_email_keeps_first_char_and_domain():
    assert pii.mask_email("alice.smith@example.com") == "a***@example.com"
    assert (
        pii.mask_email("to a@b.io, cc Bob+x@mail.example.org")
        == "to a***@b.io, cc B***@mail.example.org"
    )
    assert pii.mask_email("user@localhost") == "user@localhost"


def test_mask_email_leaves_long_log_fields_intact():
    prefix = "a" * 65_536
    assert pii.mask_email(f"{prefix} mailbox=user@example.org") == (
        f"{prefix} mailbox=u***@example.org"
    )


def test_mask_ip_subnet_truncates_v4_and_v6():
    assert pii.mask_ip_subnet("192.168.1.77") == "192.168.1.0/24"
    assert pii.mask_ip_subnet("2001:db8:abcd:12::1") == "2001:db8:abcd::/48"
    assert pii.mask_ip_subnet("not-an-ip") == "_redact_(invalid_ip)_"


def test_redact_secrets_inline_masks_mac_and_email_together():
    out = pii.redact_secrets_inline("bob@example.com on de:ad:be:ef:00:01")
    assert out == "b***@example.com on de:ad:be:XX:XX:XX"
    assert "ef:00:01" not in out


def test_redacting_filter_withholds_messages_when_masking_fails(monkeypatch):
    def fail(value):
        raise RuntimeError("redaction unavailable")

    monkeypatch.setattr(pii, "redact_secrets_inline", fail)
    record = logging.LogRecord(
        "test", logging.INFO, __file__, 1, "Email %s", ("user@example.org",), None
    )
    record.exc_text = "user@example.org"
    record.stack_info = "user@example.org"
    assert RedactingFilter().filter(record)
    assert record.getMessage() == "[log message withheld: redaction failed]"
    assert record.exc_text is None
    assert record.stack_info is None
