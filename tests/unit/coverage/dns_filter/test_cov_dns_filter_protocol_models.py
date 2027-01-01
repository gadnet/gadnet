import pytest
from pydantic import ValidationError

from api.network.dns_filter import dns_protocol_models as pm

LONG_HOST = ".".join(["a" * 60] * 5)


@pytest.mark.parametrize(
    ("cls", "kwargs", "message"),
    [
        (
            pm.UpstreamResolver,
            {"name": "r", "address": "nope", "protocol": "plain"},
            "Invalid IP",
        ),
        (
            pm.UpstreamResolver,
            {"name": " ", "address": "1.1.1.1", "protocol": "plain"},
            "cannot be empty",
        ),
        (
            pm.UpstreamResolver,
            {"name": "r", "address": "1.1.1.1", "tls_hostname": LONG_HOST},
            "too long",
        ),
        (
            pm.UpstreamResolver,
            {"name": "r", "address": "1.1.1.1", "tls_hostname": "bad host!"},
            "Invalid TLS",
        ),
        (
            pm.UpstreamResolver,
            {"name": "r", "address": "1.1.1.1", "tls_hostname": "  "},
            "requires tls_hostname",
        ),
        (
            pm.UpstreamResolverCreate,
            {"name": "r", "address": "x", "protocol": "plain"},
            "Invalid IP",
        ),
        (
            pm.UpstreamResolverCreate,
            {"name": "r", "address": "10.0.0.1"},
            "requires tls_hostname",
        ),
        (
            pm.UpstreamResolverCreate,
            {"name": "r", "address": "9.9.9.9", "tls_hostname": "dns.quad9.net"},
            "confirm_external",
        ),
        (
            pm.UpstreamResolverUpdate,
            {"protocol": "dot", "tls_hostname": "  "},
            "non-empty",
        ),
        (
            pm.DNSProtocolSettings,
            {"dot_health_probe_name": "bad name!"},
            "Invalid DoT probe",
        ),
        (pm.DNSProtocolSettings, {"dot_health_probe_name": "a" * 254}, "at most 253"),
        (
            pm.DNSProtocolSettings,
            {
                "dnssec_mode": "strict",
                "allow_plain_fallback": True,
                "upstream_protocol": "dot",
            },
            "RFC-C-03",
        ),
        (
            pm.DNSProtocolSettingsUpdate,
            {"doh_server_endpoint": "no-slash"},
            "absolute path",
        ),
        (
            pm.DNSProtocolSettingsUpdate,
            {"doh_server_zones": ["isolation"]},
            "Unknown zone",
        ),
        (
            pm.DNSProtocolSettingsUpdate,
            {"dot_health_probe_name": "bad name!"},
            "Invalid DoT probe",
        ),
        (pm.InsecureDomainAdd, {"domain": " . "}, "cannot be empty"),
        (pm.InsecureDomainAdd, {"domain": "a" * 254}, "too long"),
        (pm.InsecureDomainAdd, {"domain": "bad..example"}, "Invalid domain"),
    ],
)
def test_protocol_validators_reject(cls, kwargs, message):
    with pytest.raises(ValidationError, match=message):
        cls(**kwargs)


def test_protocol_validators_accept():
    r = pm.UpstreamResolver(name=" r ", address=" 1.1.1.1 ", tls_hostname=" one.one ")
    assert (r.name, r.address, r.tls_hostname) == ("r", "1.1.1.1", "one.one")
    assert (
        pm.UpstreamResolver(
            name="r", address="1.1.1.1", protocol="plain", tls_hostname=" "
        ).tls_hostname
        is None
    )
    ok = pm.UpstreamResolverCreate(
        name="r", address="9.9.9.9", tls_hostname="dns.quad9.net", confirm_external=True
    )
    assert ok.address == "9.9.9.9"
    assert (
        pm.UpstreamResolverCreate(name="r", address="10.0.0.1", protocol="plain").port
        == 853
    )
    assert pm._is_public_ip("garbage") is False
    assert pm._is_public_ip("192.168.1.1") is False
    s = pm.DNSProtocolSettings(dot_health_probe_name=" Dns.Example. ")
    assert s.dot_health_probe_name == "dns.example"
    assert (
        pm.DNSProtocolSettings(dot_health_probe_name=" . ").dot_health_probe_name == ""
    )
    assert (
        pm.DNSProtocolSettings.model_validate(pm.DNSProtocolSettings()).doh_server_zones
        == []
    )
    upd = pm.DNSProtocolSettingsUpdate(
        doh_server_zones=["guest", "admin"],
        dot_health_probe_name=" . ",
        doh_server_endpoint="/q",
    )
    assert (
        upd.doh_server_zones == ["admin", "guest"] and upd.dot_health_probe_name == ""
    )
    assert (
        pm.DNSProtocolSettingsUpdate(dot_health_probe_name="").dot_health_probe_name
        == ""
    )
    assert (
        pm.DNSProtocolSettingsUpdate(
            dot_health_probe_name="X.Example"
        ).dot_health_probe_name
        == "x.example"
    )
    assert pm.InsecureDomainAdd(domain=" Corp.Example. ").domain == "corp.example"
