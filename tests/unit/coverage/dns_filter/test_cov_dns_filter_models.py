import pytest
from pydantic import ValidationError

from api.network.dns_filter import models as m

LONG = "x" * 101
LONG_URL = "https://e.example/" + "a" * 2050


@pytest.mark.parametrize(
    ("cls", "kwargs", "message"),
    [
        (m.DNSListSource, {"name": " ", "url": "https://a.example"}, "cannot be empty"),
        (m.DNSListSource, {"name": LONG, "url": "https://a.example"}, "<= 100"),
        (m.DNSListSource, {"name": "n", "url": " "}, "URL cannot be empty"),
        (m.DNSListSource, {"name": "n", "url": "ftp://a"}, "must start with"),
        (m.DNSListSource, {"name": "n", "url": LONG_URL}, "too long"),
        (
            m.DNSListSourceCreate,
            {"name": " ", "url": "https://a.example"},
            "cannot be empty",
        ),
        (m.DNSListSourceCreate, {"name": LONG, "url": "https://a.example"}, "<= 100"),
        (m.DNSListSourceCreate, {"name": "n", "url": ""}, "URL cannot be empty"),
        (m.DNSListSourceCreate, {"name": "n", "url": "gopher://a"}, "must start with"),
        (m.DNSListSourceCreate, {"name": "n", "url": LONG_URL}, "too long"),
        (m.DNSListSourceUpdate, {"name": " "}, "cannot be empty"),
        (m.DNSListSourceUpdate, {"name": LONG}, "<= 100"),
        (m.DNSListSourceUpdate, {"url": " "}, "URL cannot be empty"),
        (m.DNSListSourceUpdate, {"url": "file:///x"}, "must start with"),
        (m.DNSListSourceUpdate, {"url": LONG_URL}, "too long"),
        (
            m.CustomDomainList,
            {"name": " ", "list_type": "blacklist"},
            "cannot be empty",
        ),
        (m.ZoneDNSAssignment, {"zone_id": "bad zone"}, "alphanumeric"),
        (
            m.CategorySource,
            {"category": "adult", "name": "n", "source_url": " "},
            "URL cannot be empty",
        ),
        (
            m.CategorySource,
            {"category": "adult", "name": "n", "source_url": "ftp://x"},
            "must start with",
        ),
        (
            m.CategorySource,
            {"category": "adult", "name": "n", "source_url": LONG_URL},
            "too long",
        ),
        (
            m.CategorySourceCreate,
            {"category": "adult", "name": "n", "source_url": "ftp://x"},
            "must start with",
        ),
        (
            m.CategorySourceCreate,
            {"category": "adult", "name": "n", "source_url": LONG_URL},
            "too long",
        ),
        (m.CategorySourceUpdate, {"source_url": "ftp://x"}, "must start with"),
        (m.CategorySourceUpdate, {"source_url": LONG_URL}, "too long"),
        (m.DomainFilterPolicy, {"name": " "}, "cannot be empty"),
        (m.DomainFilterPolicy, {"name": LONG}, "<= 100"),
        (m.DomainFilterPolicyUpdate, {"custom_blacklist": ["not valid!"]}, "not valid"),
        (m.ConditionalRule, {"name": " "}, "cannot be empty"),
        (m.ConditionalRule, {"name": "r", "blocked_ports_tcp": ["1:2:3"]}, "too many"),
        (m.ConditionalRule, {"name": "r", "blocked_ports_tcp": ["abc"]}, "non-numeric"),
        (
            m.ConditionalRule,
            {"name": "r", "blocked_ports_udp": ["70000"]},
            "out of range",
        ),
        (
            m.ConditionalRule,
            {"name": "r", "blocked_ports_udp": ["20:10"]},
            "start > end",
        ),
        (
            m.ConditionalRuleCreate,
            {"name": "r", "trigger_domains": ["zip"]},
            "at least 2 labels",
        ),
        (
            m.ConditionalRuleUpdate,
            {"trigger_domains": ["a.example"], "blocked_domains": ["a.example"]},
            "both trigger_domains",
        ),
        (
            m.ConditionalActivation,
            {
                "rule_id": "r",
                "rule_name": "r",
                "zone_id": "z",
                "source_ip": "not-ip",
                "trigger_domain": "t",
                "expires_at": "2026-01-01T00:00:00Z",
            },
            "Invalid IP",
        ),
        (
            m.PolicyAssignment,
            {
                "policy_id": "p",
                "scope": "user",
                "username": "kid",
                "excluded_usernames": ["kid"],
            },
            "only exempt devices",
        ),
    ],
)
def test_validators_reject(cls, kwargs, message):
    with pytest.raises(ValidationError, match=message):
        cls(**kwargs)


def test_validators_accept_and_normalise():
    upd = m.DNSListSourceUpdate(name=" N ", url=" https://a.example ")
    assert (upd.name, upd.url) == ("N", "https://a.example")
    assert m.DNSListSourceUpdate().url is None
    assert m.CategorySourceUpdate(source_url=" https://x.example ").source_url == (
        "https://x.example"
    )
    assert m.CategorySourceUpdate().source_url is None
    assert (
        m.CategorySourceCreate(
            category="adult", name="n", source_url="https://x.example"
        ).source_url
        == "https://x.example"
    )
    rule = m.ConditionalRule(
        name=" r ",
        blocked_ports_tcp=[" 3389 ", "", "5900:5906"],
        blocked_domains=["  "],
    )
    assert rule.name == "r" and rule.blocked_ports_tcp == ["3389", "5900:5906"]
    assert rule.blocked_domains == []
    stored = m.ConditionalRule(name="r", trigger_domains=["Weird_Legacy..Value."])
    assert stored.trigger_domains == ["weird_legacy..value"]
    create = m.ConditionalRuleCreate(name="r", trigger_domains=["", "Bank.Example"])
    assert create.trigger_domains == ["bank.example"]
    assert m.ConditionalRuleUpdate(trigger_domains=None).trigger_domains is None
    act = m.ConditionalActivation(
        rule_id="r",
        rule_name="r",
        zone_id="z",
        source_ip="manual",
        trigger_domain="t",
        expires_at="2026-01-01T00:00:00Z",
    )
    assert act.source_ip == "manual"
    cb = m.ContentBlockingDefaults(
        exempt_sites=None, third_party_cookie_sites=["A.example"]
    )
    assert cb.exempt_sites == [] and cb.third_party_cookie_sites == ["a.example"]
    assert m._canonical_domain_list(None) is None
    assert m._stored_domain_list(None) is None
    with pytest.raises(ValueError):
        m._stored_domain("   ")
