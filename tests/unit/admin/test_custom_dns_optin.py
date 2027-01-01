#!/usr/bin/env python3

from ipaddress import IPv4Address

import pytest
from pydantic import ValidationError

from api.admin.models.responses import (
    IssueCustomCertRequest,
    IssueCustomCertResponse,
)


class TestIssueCustomCertRequestValidator:

    def test_register_dns_without_ip_rejected(self):
        with pytest.raises(ValidationError) as exc_info:
            IssueCustomCertRequest(
                domain="router.example.com",
                register_dns=True,
                register_dns_ip=None,
            )
        assert "register_dns_ip is required" in str(exc_info.value)

    def test_register_dns_with_local_tld_rejected(self):
        with pytest.raises(ValidationError) as exc_info:
            IssueCustomCertRequest(
                domain="nas.gadnet",
                register_dns=True,
                register_dns_ip="192.168.1.60",
            )
        assert "Use the Local Domains tab" in str(exc_info.value)

    def test_register_dns_with_lan_tld_rejected(self):
        with pytest.raises(ValidationError) as exc_info:
            IssueCustomCertRequest(
                domain="nas.lan",
                register_dns=True,
                register_dns_ip="192.168.1.60",
            )
        assert "Use the Local Domains tab" in str(exc_info.value)

    def test_register_dns_with_external_fqdn_accepted(self):
        req = IssueCustomCertRequest(
            domain="mynas.example.com",
            register_dns=True,
            register_dns_ip="192.168.1.60",
        )
        assert req.register_dns is True
        assert req.register_dns_ip == IPv4Address("192.168.1.60")
        assert req.domain == "mynas.example.com"

    def test_no_dns_optin_means_no_ip_required(self):
        req = IssueCustomCertRequest(domain="router.example.com")
        assert req.register_dns is False
        assert req.register_dns_ip is None

    def test_no_dns_optin_local_tld_still_works(self):
        req = IssueCustomCertRequest(
            domain="nas.gadnet",
            register_dns=False,
        )
        assert req.domain == "nas.gadnet"


class TestIssueCustomCertResponseDnsFields:

    def test_default_dns_fields(self):
        resp = IssueCustomCertResponse(
            serial_number="42",
            fingerprint_sha256="a" * 64,
            expiry_date="2027-01-01T00:00:00+00:00",
            cert_pem="-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE-----\n",
            key_pem="-----BEGIN PRIVATE KEY-----\nY\n-----END PRIVATE KEY-----\n",
            common_name="router.example.com",
            download_url="/admin/api/certificates/custom/42/download",
        )
        assert resp.dns_record_registered is False
        assert resp.dns_warning is None

    def test_dns_warning_round_trip(self):
        resp = IssueCustomCertResponse(
            serial_number="42",
            fingerprint_sha256="a" * 64,
            expiry_date="2027-01-01T00:00:00+00:00",
            cert_pem="-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE-----\n",
            key_pem="-----BEGIN PRIVATE KEY-----\nY\n-----END PRIVATE KEY-----\n",
            common_name="router.example.com",
            download_url="/admin/api/certificates/custom/42/download",
            dns_record_registered=False,
            dns_warning="DNS A-record could not be activated; cert was issued.",
        )
        assert resp.dns_record_registered is False
        assert "could not be activated" in resp.dns_warning
