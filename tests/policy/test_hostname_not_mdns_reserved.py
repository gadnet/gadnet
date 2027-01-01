import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]

SYSTEM_CONF = REPO_ROOT / "config" / "system.conf"
UNBOUND_TEMPLATE = REPO_ROOT / "router" / "system" / "config-templates" / "unbound.conf"
DHCP_DNS_SH = (
    REPO_ROOT / "router" / "system" / "first-boot" / "lib" / "network" / "dhcp-dns.sh"
)
PREADMIN_TEMPLATE = (
    REPO_ROOT
    / "router"
    / "system"
    / "first-boot"
    / "config"
    / "dnsmasq-gadnet-setup.conf.template"
)


def _exported(conf_text: str, name: str) -> str:
    match = re.search(rf'^export {name}="([^"]*)"', conf_text, re.MULTILINE)
    assert match, f"{name} not found in system.conf"
    return match.group(1)


@pytest.mark.parametrize("var", ["GADNET_HOSTNAME", "DEFAULT_HOSTNAME"])
def test_router_hostname_is_not_under_mdns_reserved_local(var):
    value = _exported(SYSTEM_CONF.read_text(encoding="utf-8"), var)
    assert not value.endswith(".local"), (
        f"{var}={value!r} sits under `.local`, which RFC 6762 reserves for mDNS. "
        "Phones resolve such names over multicast and never query dnsmasq, so "
        "setup.<name> returns NXDOMAIN and first-boot onboarding cannot finish."
    )


def test_hostname_and_default_hostname_agree():
    text = SYSTEM_CONF.read_text(encoding="utf-8")
    assert _exported(text, "GADNET_HOSTNAME") == _exported(text, "DEFAULT_HOSTNAME")


def test_dnssec_insecure_domain_tracks_the_hostname():
    text = SYSTEM_CONF.read_text(encoding="utf-8")
    domains = _exported(text, "DNSSEC_INSECURE_DOMAINS").split(",")
    assert domains[0] == _exported(
        text, "GADNET_HOSTNAME"
    ), "the DNSSEC carve-out must name the zone the router actually serves"
    legacy = _exported(text, "LEGACY_HOSTNAME")
    if legacy:
        assert legacy in domains, "the legacy name is still answered locally"


def test_hostname_has_two_labels():
    text = SYSTEM_CONF.read_text(encoding="utf-8")
    hostname = _exported(text, "GADNET_HOSTNAME")
    assert "." in hostname.strip("."), hostname
    assert _exported(text, "DEFAULT_HOSTNAME") == hostname


def test_unbound_forward_zone_is_not_local():
    text = UNBOUND_TEMPLATE.read_text(encoding="utf-8")
    zone = re.search(r'^\s*name:\s*"([^"]+)"', text, re.MULTILINE)
    assert zone, "unbound template has no forward-zone name"
    assert not zone.group(1).endswith(".local")


def test_dnsmasq_local_zone_and_search_domain_come_from_system_conf():
    text = DHCP_DNS_SH.read_text(encoding="utf-8")
    assert "local=/${GADNET_HOSTNAME}/" in text, (
        "the local zone must follow GADNET_HOSTNAME (rule 50); a hardcoded "
        "value forwards the local zone upstream after a rename"
    )
    assert (
        "domain=${GADNET_HOSTNAME}" in text
    ), "the DHCP search domain must follow GADNET_HOSTNAME (rule 50)"
    assert "local=/local/" in text


def test_unbound_forward_zone_name_is_injected_at_first_boot():
    text = DHCP_DNS_SH.read_text(encoding="utf-8")
    assert "${GADNET_HOSTNAME}" in text and "/etc/unbound/unbound.conf" in text
    assert re.search(
        r"sed -i .*name:.*\$\{GADNET_HOSTNAME\}.*\n?\s*/etc/unbound/unbound\.conf",
        text,
    ), "no sed injection rewriting the unbound forward-zone name was found"


def test_preadmin_dnsmasq_search_domain_is_not_hardcoded():
    text = PREADMIN_TEMPLATE.read_text(encoding="utf-8")
    assert "dhcp-option=option:domain-search,${GADNET_HOSTNAME}" in text


def _cookie_domain_for(hostname: str):
    pytest.importorskip("pydantic")
    from api.core import config as config_module

    original = config_module._get_system_value

    def fake(name, default=None, **kwargs):
        if name == "GADNET_HOSTNAME":
            return hostname
        return original(name, default, **kwargs)

    config_module._get_system_value = fake
    try:
        security = config_module.get_config().security
        return type(security).COOKIE_DOMAIN.func(security)
    finally:
        config_module._get_system_value = original


def test_cookie_domain_is_host_only_for_a_dotless_hostname():
    assert _cookie_domain_for("gadnet") is None


def test_cookie_domain_stays_host_only_for_a_dotted_hostname():
    assert _cookie_domain_for("gadnet.lan") is None
    assert _cookie_domain_for("router.example") is None


def test_portal_redirect_host_does_not_read_cookie_domain():
    source = (
        REPO_ROOT / "router/api" / "network" / "captive_portal" / "portal.py"
    ).read_text(encoding="utf-8")
    assert "COOKIE_DOMAIN.lstrip" not in source
