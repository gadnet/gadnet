import ipaddress
from unittest.mock import Mock

import pytest

from api.network.dns_filter import parsers


@pytest.mark.parametrize(
    "value",
    [
        "127.0.0.1",
        "0.0.0.0",
        "255.255.255.255",
        "::1",
        "2001:db8::1",
        "fe80::1%eth0",
        "::ffff:192.0.2.1",
    ],
)
def test_addresses_are_still_excluded(value):
    assert parsers.normalize_domain(value) is None


@pytest.mark.parametrize(
    "value", ["example.com", "123.example.com", "xn--bcher-kva.example", "_srv.example"]
)
def test_hostnames_do_not_raise_expected_ip_exceptions(monkeypatch, value):
    validator = Mock(side_effect=AssertionError("Ordinary hostname reached IP parser"))
    monkeypatch.setattr(parsers.ipaddress, "ip_address", validator)
    assert parsers.normalize_domain(value) == value
    validator.assert_not_called()


@pytest.mark.parametrize("value", ["1.2.3", "999.1.2.3", "1.2.3.4.5", "01.2.3.4"])
def test_numeric_dns_names_still_receive_real_ip_validation(monkeypatch, value):
    validator = Mock(wraps=ipaddress.ip_address)
    monkeypatch.setattr(parsers.ipaddress, "ip_address", validator)
    assert parsers.normalize_domain(value) == value
    validator.assert_called_once_with(value)
