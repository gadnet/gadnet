import hashlib
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch
from urllib.request import parse_http_list, parse_keqv_list

import pytest
from pydantic import ValidationError
from tests.unit.network.test_pre_admin_dhcp_gate import _make_isolation_zone

from api.certificates import acme_client as acme
from api.core.exceptions import ValidationError as DNSValidationError
from api.network.cameras.capabilities import _digest_header
from api.network.dns_filter.dns_protocol_models import (
    UpstreamProtocol,
    UpstreamResolver,
    UpstreamResolverCreate,
    UpstreamResolverUpdate,
)
from api.network.zones.services.dhcp_service import DHCPService
from api.registration.certificate.network_routes import generate_scep_profile


@pytest.mark.parametrize(
    "algorithm",
    ["MD5", "MD5-sess", "SHA-256", "SHA-256-sess", "SHA-512-256", "SHA-512-256-sess"],
)
@pytest.mark.parametrize("qop", ["auth", "auth-int", "auth-int, auth"])
def test_digest_matches_negotiated_algorithm_and_qop(algorithm, qop):
    with patch(
        "api.network.cameras.capabilities.secrets.token_hex", return_value="cnonce"
    ):
        result = _digest_header(
            challenge=f'Digest realm="camera, room", nonce="nonce", algorithm={algorithm}, qop="{qop}"',
            username="user",
            password="pass",
            method="GET",
            uri="/stream",
        )
    fields = parse_keqv_list(parse_http_list(result.removeprefix("Digest ")))
    digest_name = {"MD5": "md5", "SHA-256": "sha256", "SHA-512-256": "sha512_256"}[
        algorithm.removesuffix("-sess")
    ]

    def h(text):
        return hashlib.new(digest_name, text.encode()).hexdigest()

    selected = "auth" if "auth" in qop.split(", ") else "auth-int"
    a1 = h("user:camera, room:pass")
    if algorithm.endswith("-sess"):
        a1 = h(f"{a1}:nonce:cnonce")
    a2 = h("GET:/stream" + (":" + h("") if selected == "auth-int" else ""))
    assert fields["response"] == h(f"{a1}:nonce:00000001:cnonce:{selected}:{a2}")
    assert fields["algorithm"] == algorithm
    assert fields["qop"] == selected
    assert fields["realm"] == "camera, room"


def test_digest_known_md5_vector():
    with patch(
        "api.network.cameras.capabilities.secrets.token_hex", return_value="0a4f113b"
    ):
        result = _digest_header(
            challenge='Digest realm="testrealm@host.com", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", qop="auth"',
            username="Mufasa",
            password="Circle Of Life",
            method="GET",
            uri="/dir/index.html",
        )
    assert 'response="6629fae49393a05397450978507c4ef1"' in result


@pytest.mark.parametrize("extra", ["algorithm=unknown", 'qop="unknown"'])
def test_digest_rejects_unsupported_offer(extra):
    assert (
        _digest_header(
            challenge=f'Digest realm="r", nonce="n", {extra}',
            username="u",
            password="p",
            method="GET",
            uri="/",
        )
        is None
    )


def test_retry_after_both_forms_and_no_early_cap():
    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime(2026, 10, 21, 12, 0, tzinfo=UTC).astimezone(tz or UTC)

    with patch.object(acme, "datetime", Clock):
        parse = acme.ACMEClient._retry_after_delay
        assert parse({"Retry-After": "120"}, 2) == 120
        assert parse({"retry-after": "Wed, 21 Oct 2026 12:02:00 GMT"}, 2) == 120
        for value in ("NaN", "Infinity", "1.5", "-1", "bad"):
            assert parse({"Retry-After": value}, 2) == 2


@pytest.mark.parametrize("model", [UpstreamResolver, UpstreamResolverCreate])
def test_doq_requires_authenticated_hostname(model):
    with pytest.raises(ValidationError):
        model(name="test", address="192.168.1.2", protocol=UpstreamProtocol.DOQ)
    assert (
        model(
            name="test",
            address="192.168.1.2",
            protocol=UpstreamProtocol.DOQ,
            tls_hostname="dns.example",
        ).tls_hostname
        == "dns.example"
    )
    with pytest.raises(ValidationError):
        UpstreamResolverUpdate(protocol=UpstreamProtocol.DOQ, tls_hostname=" ")


@pytest.mark.asyncio
async def test_doq_generator_and_apply_reject_legacy_unauthenticated_settings():
    from api.network.dns_filter.dns_protocol_manager import DNSProtocolManager

    manager = DNSProtocolManager()
    settings = SimpleNamespace(
        upstream_protocol=UpstreamProtocol.DOQ,
        upstream_resolvers=[
            SimpleNamespace(name="legacy", enabled=True, tls_hostname=None)
        ],
    )
    with pytest.raises(DNSValidationError, match="authentication hostname"):
        manager.generate_forward_zone_config(settings)
    with patch.object(manager, "get_settings", AsyncMock(return_value=settings)):
        success, message = await manager.apply_configuration()
    assert not success and "requires TLS hostname" in message


@pytest.mark.parametrize("trusted", [False, True])
@pytest.mark.parametrize("flat", [False, True])
def test_capport_advertisement_requires_explicit_trust(trusted, flat):
    from api.core.config import _get_system_value as real_value

    def value(name, default=None, value_type=None):
        return (
            trusted
            if name == "CAPTIVE_PORTAL_API_TRUSTED"
            else real_value(name, default, value_type)
        )

    with patch(
        "api.network.zones.services.dhcp_service._get_system_value", side_effect=value
    ), patch("api.core.config._get_system_value", side_effect=value), patch.object(
        DHCPService, "_get_zone_ipv6_subnet", return_value="fd00:99::/64"
    ):
        text = DHCPService().generate_dhcp_config(
            _make_isolation_zone(), flat_mode=flat
        )
    assert (",114,https://" in text) is trusted
    if not flat:
        assert ("option6:103," in text) is trusted


@pytest.mark.asyncio
async def test_retired_scep_profile_has_no_side_effects():
    with patch(
        "api.registration.certificate.network_routes.db.get", AsyncMock()
    ) as get:
        reply = await generate_scep_profile(None, None)
    assert reply.status_code == 410
    assert b'"success":false' in reply.body
    get.assert_not_awaited()
