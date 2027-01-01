#!/usr/bin/env python3

from ipaddress import IPv4Address

import pytest
from pydantic import ValidationError

from api.network.dns_filter.local_records_models import (
    ALLOWED_LOCAL_TLDS,
    RESERVED_HOSTNAMES,
    LocalDnsRecord,
    _validate_local_domain,
)


class TestAllowedTLDs:
    @pytest.mark.parametrize(
        "domain",
        [
            "nas.lan",
            "printer.internal",
            "study.home.arpa",
            "mail.gadnet.local",
            "deeply.nested.gadnet.local",
            "nas.gadnet",
            "printer.gadnet",
        ],
    )
    def test_allowed_domain_is_accepted(self, domain: str) -> None:
        record = LocalDnsRecord(
            domain=domain, ip=IPv4Address("192.168.1.20"), created_by="admin"
        )
        assert record.domain == domain

    @pytest.mark.parametrize(
        "domain",
        [
            "evil.com",
            "bank.example.org",
            "router.local",
            "thing.test",
        ],
    )
    def test_disallowed_tld_is_rejected(self, domain: str) -> None:
        with pytest.raises(ValidationError) as exc_info:
            LocalDnsRecord(
                domain=domain, ip=IPv4Address("192.168.1.20"), created_by="admin"
            )
        msg = str(exc_info.value)
        assert "TLD" in msg or "not in the allowed" in msg or "not allowed" in msg

    def test_constants_match_validator(self) -> None:
        assert "lan" in ALLOWED_LOCAL_TLDS
        assert "internal" in ALLOWED_LOCAL_TLDS
        assert "home.arpa" in ALLOWED_LOCAL_TLDS
        assert "gadnet" in ALLOWED_LOCAL_TLDS
        assert "local" not in ALLOWED_LOCAL_TLDS


class TestReservedNames:
    @pytest.mark.parametrize("name", sorted(RESERVED_HOSTNAMES))
    def test_reserved_name_is_rejected(self, name: str) -> None:
        with pytest.raises(ValidationError):
            LocalDnsRecord(
                domain=name, ip=IPv4Address("192.168.1.20"), created_by="admin"
            )

    def test_subdomain_of_reserved_is_allowed(self) -> None:
        record = LocalDnsRecord(
            domain="alt-admin.gadnet.local",
            ip=IPv4Address("192.168.1.21"),
            created_by="admin",
        )
        assert record.domain == "alt-admin.gadnet.local"


class TestRFC1035:
    def test_uppercase_is_normalised(self) -> None:
        record = LocalDnsRecord(
            domain="MyHost.Lan",
            ip=IPv4Address("192.168.1.20"),
            created_by="admin",
        )
        assert record.domain == "myhost.lan"

    def test_single_label_rejected(self) -> None:
        with pytest.raises(ValidationError):
            LocalDnsRecord(
                domain="lan", ip=IPv4Address("192.168.1.20"), created_by="admin"
            )

    def test_too_long_rejected(self) -> None:
        too_long = ("a" * 60 + ".") * 5 + "lan"
        with pytest.raises(ValidationError):
            LocalDnsRecord(
                domain=too_long,
                ip=IPv4Address("192.168.1.20"),
                created_by="admin",
            )

    def test_leading_trailing_dots_stripped(self) -> None:
        domain = _validate_local_domain(".nas.lan.")
        assert domain == "nas.lan"


class TestExtraSans:
    def test_extra_sans_run_through_same_validator(self) -> None:
        record = LocalDnsRecord(
            domain="nas.lan",
            ip=IPv4Address("192.168.1.20"),
            created_by="admin",
            extra_sans=["alt.lan", "other.internal"],
        )
        assert record.extra_sans == ["alt.lan", "other.internal"]

    def test_extra_sans_reject_disallowed_tld(self) -> None:
        with pytest.raises(ValidationError):
            LocalDnsRecord(
                domain="nas.lan",
                ip=IPv4Address("192.168.1.20"),
                created_by="admin",
                extra_sans=["evil.com"],
            )


class TestDefaults:
    def test_auto_renew_defaults_true(self) -> None:
        record = LocalDnsRecord(
            domain="nas.lan",
            ip=IPv4Address("192.168.1.20"),
            created_by="admin",
        )
        assert record.auto_renew is True
        assert record.status == "active"
        assert record.cert_serial is None
        assert record.cert_expiry is None


def test_dns_retention_roundtrips_without_changing_legacy_default_dump():
    record = LocalDnsRecord(
        custom_domain=True,
        domain="app.example.com",
        ip="192.168.1.20",
        created_by="admin",
    )
    legacy = record.model_dump(mode="json")
    assert "retain_dns_on_revocation" not in legacy
    assert LocalDnsRecord(**legacy).model_dump(mode="json") == legacy
    record.retain_dns_on_revocation = True
    saved = record.model_dump(mode="json")
    assert saved["retain_dns_on_revocation"] is True
    assert LocalDnsRecord(**saved).retain_dns_on_revocation is True
    restored = LocalDnsRecord(**saved)
    restored.retain_dns_on_revocation = False
    assert restored.model_dump(mode="json") == legacy
