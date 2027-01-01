from __future__ import annotations

import importlib
import shutil
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from api.network.dns_filter.dns_protocol_manager import DNSProtocolManager
from api.network.dns_filter.dns_protocol_models import (
    DNSProtocolSettings,
    DNSSECMode,
    UpstreamProtocol,
    UpstreamResolver,
)

_REPO_ROOT = Path(__file__).resolve().parents[1]
_KEYWORDS_PATH = _REPO_ROOT / "tests" / "fixtures" / "unbound-keywords.txt"
_TEMPLATE_PATH = _REPO_ROOT / "router" / "system" / "config-templates" / "unbound.conf"


def _load_allowed_keywords() -> set[str]:
    keywords: set[str] = set()
    for raw in _KEYWORDS_PATH.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        keywords.add(line)
    return keywords


_ALLOWED = _load_allowed_keywords()


def _extract_keywords(rendered: str) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    for idx, raw in enumerate(rendered.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        first = line.split(None, 1)[0]
        if not first.endswith(":"):
            continue
        keyword = first[:-1]
        if not keyword:
            continue
        out.append((idx, keyword))
    return out


def _assert_all_keywords_known(rendered: str, label: str) -> None:
    unknown: list[tuple[int, str]] = [
        (n, k) for n, k in _extract_keywords(rendered) if k not in _ALLOWED
    ]
    assert not unknown, (
        f"{label}: rendered config contains directives that are not in "
        f"Unbound's grammar: {unknown}. This is the shape of bug that "
        f"caused the 2026-05-20 boot loop. Verify the keyword name "
        f"against NLnetLabs/unbound util/configlexer.lex and update "
        f"tests/fixtures/unbound-keywords.txt if the floor was bumped."
    )


def _settings(**overrides) -> DNSProtocolSettings:
    base: dict = {
        "upstream_protocol": UpstreamProtocol.DOT,
        "upstream_resolvers": [
            UpstreamResolver(
                name="Primary",
                address="1.1.1.1",
                port=853,
                tls_hostname="cloudflare-dns.com",
                enabled=True,
                priority=10,
                protocol=UpstreamProtocol.DOT,
            )
        ],
    }
    base.update(overrides)
    return DNSProtocolSettings(**base)


def _mock_system_values():
    mapping = {
        "ROUTER_IP": "192.168.1.1",
        "ROUTER_SUBNET": "192.168.1.0/24",
        "TRUSTED_GATEWAY": "192.168.10.1",
        "TRUSTED_SUBNET": "192.168.10.0/24",
        "ISOLATION_GATEWAY": "192.168.20.1",
        "ISOLATION_SUBNET": "192.168.20.0/24",
        "GADNET_HOSTNAME": "gadnet.local",
    }

    def fake(key, default="", typ=str):
        return mapping.get(key, default)

    return fake


def test_base_template_only_uses_real_unbound_directives():
    template = _TEMPLATE_PATH.read_text(encoding="utf-8")
    _assert_all_keywords_known(template, label="unbound.conf template")


def test_base_template_declares_local_zone_non_forward():
    template = _TEMPLATE_PATH.read_text(encoding="utf-8")
    assert 'local-zone: "local." static' in template, (
        'unbound.conf template MUST declare `local-zone: "local." static` '
        "to satisfy RFC 6762 §11 / RFC 6761 §6.3 — without it, unicast "
        "`.local` queries recurse to the configured DoT upstream and "
        "leak LAN topology. See audit-reports/mdns-audit.md MDNS-HIGH-01."
    )


def test_base_template_does_not_carry_invented_directives():
    template = _TEMPLATE_PATH.read_text(encoding="utf-8")
    invented = (
        "tls-min-version:",
        "tls-idle-timeout:",
        "tls-protocols:",
    )
    for name in invented:
        assert name not in template, (
            f"Template carries directive `{name}` rejected by the pinned "
            f"unbound 1.25.1 binary — see 2026-05-19 / 2026-05-20 "
            f"boot-loop incidents."
        )


def test_doh_server_config_only_uses_real_directives():
    mgr = DNSProtocolManager()
    with patch(
        "api.network.dns_filter.dns_protocol_manager._get_system_value",
        side_effect=_mock_system_values(),
    ):
        rendered = mgr.generate_doh_server_config(_settings(doh_server_enabled=True))
    assert "https-port" in rendered
    assert "local-data" in rendered
    _assert_all_keywords_known(rendered, label="doh-server.conf")


def test_doq_server_config_only_uses_real_directives():
    mgr = DNSProtocolManager()
    with (
        patch(
            "api.network.dns_filter.dns_protocol_manager._get_system_value",
            side_effect=_mock_system_values(),
        ),
        patch(
            "api.network.dns_filter.dns_protocol_manager.unbound_supports_doq_server",
            return_value=True,
        ),
    ):
        rendered = mgr.generate_doq_server_config(_settings(doq_server_enabled=True))
    assert "quic-port" in rendered
    assert "local-data" in rendered
    _assert_all_keywords_known(rendered, label="doq-server.conf")


def test_server_tls_overrides_only_use_real_directives():
    mgr = DNSProtocolManager()
    rendered = mgr.generate_unbound_server_overrides(_settings())
    _assert_all_keywords_known(rendered, label="server-tls.conf")


def test_server_tls_overrides_with_cookie_and_front_validator(tmp_path, monkeypatch):
    dpm = importlib.import_module("api.network.dns_filter.dns_protocol_manager")

    secret = tmp_path / "cookie-secret"
    secret.write_text("00" * 16 + "\n")
    monkeypatch.setattr(dpm, "COOKIE_SECRET_PATH", str(secret))
    values = {"DNS_FRONT_DNSSEC_VALIDATION": True, "GADNET_HOSTNAME": "gadnet.lan"}
    monkeypatch.setattr(
        dpm,
        "_get_system_value",
        lambda key, default=None, typ=str: values.get(key, default),
    )
    rendered = DNSProtocolManager().generate_unbound_server_overrides(
        _settings(domain_insecure_list=["corp.example"])
    )
    assert "answer-cookie: yes" in rendered
    assert "cookie-secret-file:" in rendered
    assert 'module-config: "respip validator iterator"' in rendered
    assert "val-permissive-mode: no" in rendered
    assert 'domain-insecure: "gadnet.lan"' in rendered
    _assert_all_keywords_known(rendered, label="server-tls.conf (cookie + validator)")


@pytest.mark.parametrize(
    "enabled,mode,opt_in,validator,permissive",
    [
        (True, DNSSECMode.STRICT, False, True, False),
        (True, DNSSECMode.PERMISSIVE, False, True, True),
        (False, DNSSECMode.STRICT, False, False, None),
        (False, DNSSECMode.STRICT, True, True, True),
    ],
)
def test_front_validator_matches_dnssec_policy(
    monkeypatch, enabled, mode, opt_in, validator, permissive
):
    dpm = importlib.import_module("api.network.dns_filter.dns_protocol_manager")

    monkeypatch.setattr(
        dpm,
        "_get_system_value",
        lambda key, default=None, typ=str: (
            opt_in if key == "DNS_FRONT_DNSSEC_VALIDATION" else default
        ),
    )
    rendered = DNSProtocolManager().generate_unbound_server_overrides(
        _settings(dnssec_enabled=enabled, dnssec_mode=mode)
    )
    if validator:
        assert 'module-config: "respip validator iterator"' in rendered
        assert "trust-anchor-file:" in rendered
        assert f"val-permissive-mode: {'yes' if permissive else 'no'}" in rendered
    else:
        assert 'module-config: "respip iterator"' in rendered
        assert "trust-anchor-file:" not in rendered


def test_dnssec_settings_only_use_real_directives():
    with patch(
        "api.network.dns_filter.dns_protocol_manager._get_system_value",
        side_effect=_mock_system_values(),
    ):
        rendered = DNSProtocolManager().generate_dnssec_config(
            _settings(domain_insecure_list=["corp.example"])
        )
    _assert_all_keywords_known(rendered, label="resolver.d/dnssec-settings.conf")


def test_resolver_template_only_uses_real_unbound_directives():
    template = (_TEMPLATE_PATH.parent / "unbound-resolver.conf").read_text(
        encoding="utf-8"
    )
    _assert_all_keywords_known(template, label="unbound-resolver.conf template")


def test_locally_answered_zones_carry_an_soa():
    from api.network.dns_filter.unbound_config_generator import (
        UnboundConfigGenerator,
    )

    rendered = UnboundConfigGenerator.render_private_relay_config(
        True, doh_canary=True, doh_hostnames=("dns.google",)
    )
    _assert_all_keywords_known(rendered, label="private-relay.conf")
    zones = [ln for ln in rendered.splitlines() if "always_nxdomain" in ln]
    soas = [
        ln for ln in rendered.splitlines() if " IN SOA localhost. nobody.invalid." in ln
    ]
    assert zones and len(soas) == len(zones)
    assert 'local-data: "dns.google. 300 IN SOA' in rendered

    template = _TEMPLATE_PATH.read_text(encoding="utf-8")
    assert 'local-data: "local. 300 IN SOA localhost. nobody.invalid.' in template


def test_template_does_not_cap_messages_below_the_default():
    for name in ("unbound.conf", "unbound-resolver.conf"):
        text = (_TEMPLATE_PATH.parent / name).read_text(encoding="utf-8")
        assert not any(
            ln.strip().startswith("msg-buffer-size:") for ln in text.splitlines()
        ), name


def test_unbound_checkconf_accepts_template(tmp_path: Path):
    checkconf = shutil.which("unbound-checkconf")
    if not checkconf:
        pytest.skip("unbound-checkconf not installed locally")

    conf_path = tmp_path / "unbound.conf"
    conf_path.write_text(_TEMPLATE_PATH.read_text(encoding="utf-8"), encoding="utf-8")
    result = subprocess.run(
        [checkconf, str(conf_path)], capture_output=True, text=True, timeout=20
    )
    assert result.returncode == 0, (
        f"unbound-checkconf rejected template:\n"
        f"stdout: {result.stdout}\n"
        f"stderr: {result.stderr}"
    )
