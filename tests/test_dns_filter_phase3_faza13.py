#!/usr/bin/env python3

from __future__ import annotations

import inspect
from pathlib import Path

import pytest

@pytest.mark.parametrize(
    "module_path",
    [
        "api.admin.routes.dns_filter",
        "api.admin.routes.dns_categories",
        "api.admin.routes.dns_conditional",
    ],
)
def test_no_dict_response_model_remains(module_path: str) -> None:
    fn_path = Path("router") / (module_path.replace(".", "/") + ".py")
    full = Path(__file__).resolve().parent.parent / fn_path
    src = full.read_text(encoding="utf-8")
    assert "response_model=dict" not in src, (
        f"F-DNS.13.1 regression: {module_path} still has "
        f"response_model=dict — migrate to a typed envelope from "
        f"api.network.dns_filter.api_response_models."
    )


def test_api_response_models_module_present() -> None:
    from api.network.dns_filter import api_response_models as m

    expected = {
        "DNSSourceListResponse",
        "DNSSourceResponse",
        "BulkAddResponse",
        "ApplyResponse",
        "SettingsResponse",
        "CategorySourceListResponse",
        "PolicyResponse",
        "EffectivePolicyResponse",
        "KidsPresetResponse",
        "ConditionalRuleListResponse",
        "TestTriggerResponse",
        "EchObservationListResponse",
        "C2SuspectListResponse",
    }
    missing = expected - set(m.__all__)
    assert not missing, f"Missing envelope exports: {missing}"


def test_success_envelope_shared_base() -> None:
    from api.network.dns_filter.api_envelopes import (
        SuccessEnvelope,
        _SuccessEnvelope,
    )
    from api.network.dns_filter.dns_protocol_models import _SuccessEnvelope as legacy

    assert SuccessEnvelope is _SuccessEnvelope
    assert legacy is SuccessEnvelope


def test_kids_preset_template_builds() -> None:
    from api.network.dns_filter.category_manager import CategoryManager

    template = CategoryManager._build_kids_preset_template()
    assert template.policy_id == "template_kids_preset"
    assert template.is_template is True
    rules_by_cat = {r.category.value: r for r in template.category_rules}
    for cat in ("malware", "phishing", "adult", "gambling", "drugs", "violence"):
        assert cat in rules_by_cat, f"kids preset missing block for {cat}"
        assert rules_by_cat[cat].schedule is None
    for cat in ("social_networks", "streaming", "games"):
        assert cat in rules_by_cat
        sched = rules_by_cat[cat].schedule
        assert sched is not None, f"kids preset {cat} missing schedule"


def test_kids_preset_endpoint_registered() -> None:
    from api.admin.routes.dns_categories import create_policy_from_kids_preset

    src = inspect.getsource(create_policy_from_kids_preset)
    assert "from-kids-preset" in src
    assert "status_code=201" in src
    assert "missing_recommendations" in src


def test_cookie_secret_path_constant() -> None:
    import importlib

    m = importlib.import_module("api.network.dns_filter.dns_protocol_manager")
    assert hasattr(m, "COOKIE_SECRET_PATH")
    assert m.COOKIE_SECRET_PATH.startswith("/etc/unbound/")
    assert "cookie-secret" in m.COOKIE_SECRET_PATH


def test_cookie_directive_in_generator(tmp_path, monkeypatch) -> None:
    import importlib

    m = importlib.import_module("api.network.dns_filter.dns_protocol_manager")
    from api.network.dns_filter.dns_protocol_models import DNSProtocolSettings

    settings = DNSProtocolSettings(dnssec_enabled=True)
    mgr = m.DNSProtocolManager()

    assert "cookie" not in mgr.generate_dnssec_config(settings)

    monkeypatch.setattr(
        m, "COOKIE_SECRET_PATH", str(tmp_path / "absent" / "cookie-secret")
    )
    out = mgr.generate_unbound_server_overrides(settings)
    assert "    answer-cookie: yes" in out
    assert "cookie-secret-file" not in out
    assert not any(line.strip().startswith("cookie:") for line in out.splitlines())

    fake_present = tmp_path / "cookie-secret"
    fake_present.write_text("deadbeef" * 4)
    monkeypatch.setattr(m, "COOKIE_SECRET_PATH", str(fake_present))
    out2 = mgr.generate_unbound_server_overrides(settings)
    assert "    answer-cookie: yes" in out2
    assert f'cookie-secret-file: "{fake_present}"' in out2


def test_unreadable_cookie_directory_is_not_a_missing_secret(monkeypatch) -> None:
    import importlib

    m = importlib.import_module("api.network.dns_filter.dns_protocol_manager")
    mgr = m.DNSProtocolManager()

    def _denied(self, *args, **kwargs):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(m.Path, "stat", _denied)
    assert m._cookie_secret_state() == "unknown"

    audits: list[str] = []
    monkeypatch.setattr(
        mgr, "_schedule_audit", lambda event, *_a, **_k: audits.append(event)
    )
    out = mgr._front_cookie_directives()
    assert "    answer-cookie: yes" in out
    assert not any("cookie-secret-file" in line for line in out)
    assert audits == []

    monkeypatch.setattr(m, "_cookie_secret_state", lambda: "missing")
    mgr._front_cookie_directives()
    assert audits == ["dns_unbound_cookie_secret_missing"]


def test_cookie_secret_build_step_present() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    build = repo_root / "image" / "build-lib" / "alpine-packages.sh"
    first_boot = (
        repo_root
        / "router"
        / "system"
        / "first-boot"
        / "lib"
        / "services"
        / "dns-cookies.sh"
    )

    build_text = build.read_text(encoding="utf-8")
    assert "/etc/unbound/cookie-secret.d" in build_text, (
        "F-DNS.13.3 regression: alpine-packages.sh no longer reserves the "
        "/etc/unbound/cookie-secret.d directory; first-boot will fail to "
        "place the cookie secret."
    )

    assert first_boot.is_file(), (
        "F-DNS.13.3 regression: router/system/first-boot/lib/services/"
        "dns-cookies.sh is missing — DNS Cookies secret generation has no "
        "first-boot owner. The image will ship without a persistent "
        "cookie-secret and Unbound will regenerate one per boot."
    )
    fb_text = first_boot.read_text(encoding="utf-8")
    assert "head -c 16 /dev/urandom" in fb_text, (
        "F-DNS.13.3 regression: dns-cookies.sh no longer draws 16 bytes "
        "from /dev/urandom for the cookie secret."
    )
    assert 'DNS_COOKIE_DIR="/etc/unbound/cookie-secret.d"' in fb_text, (
        "F-DNS.13.3 regression: dns-cookies.sh no longer points at the "
        "/etc/unbound/cookie-secret.d directory."
    )
    assert "/cookie-secret" in fb_text, (
        "F-DNS.13.3 regression: dns-cookies.sh no longer writes a "
        "cookie-secret file under DNS_COOKIE_DIR."
    )


def test_ech_extension_constant() -> None:
    from api.network.dns_filter.ech_observer import ECH_EXTENSION_TYPE

    assert ECH_EXTENSION_TYPE == 0xFE0D


def test_ech_parser_detects_extension() -> None:
    import struct

    from api.network.dns_filter.ech_observer import parse_ech_from_client_hello

    payload = (
        b"\x03\x03"
        + b"\x00" * 32
        + b"\x00"
        + b"\x00\x02\x13\x01"
        + b"\x01\x00"
        + struct.pack("!H", 4)
        + struct.pack("!HH", 0xFE0D, 0)
    )
    hs = b"\x01" + struct.pack("!I", len(payload))[1:] + payload
    has_ech, _outer = parse_ech_from_client_hello(hs)
    assert has_ech is True


def test_ech_observer_throttles_per_pair() -> None:
    from api.network.dns_filter.ech_observer import _EchObserver

    obs = _EchObserver()
    assert obs._check_throttle(("192.0.2.1", "1.1.1.1")) is True
    assert obs._check_throttle(("192.0.2.1", "1.1.1.1")) is False


def test_ech_endpoint_registered() -> None:
    from api.admin.routes.dns_filter import list_ech_observations

    src = inspect.getsource(list_ech_observations)
    assert "/dns-filter/ech/observed" in src
    assert "ech_observer" in src
    assert "list_recent" in src


def test_anti_phishing_formats_present() -> None:
    from api.network.dns_filter.models import ListFormat

    assert ListFormat.GSB_API_V4.value == "gsb_api_v4"
    assert ListFormat.OPENPHISH.value == "openphish"


def test_source_auth_scheme_enum() -> None:
    from api.network.dns_filter.models import SourceAuthScheme

    values = {s.value for s in SourceAuthScheme}
    assert {"none", "header", "query"} <= values


def test_anti_phishing_urls_in_trusted_sources() -> None:
    from api.network.dns_filter.manager import DNSFilterManager

    sources = DNSFilterManager.TRUSTED_SOURCES
    assert "https://openphish.com/feed.txt" in sources
    assert "https://safebrowsing.googleapis.com/v4/threatMatches:find" in sources


def test_dns_list_source_gains_auth_fields() -> None:
    from api.network.dns_filter.models import DNSListSource, SourceAuthScheme

    src = DNSListSource(name="t", url="https://example.com/feed.txt")
    assert src.auth_scheme == SourceAuthScheme.NONE
    assert src.api_key_secret_ref is None


def test_openphish_parser_extracts_hosts() -> None:
    from api.network.dns_filter.parsers import parse_openphish

    feed = (
        "https://attacker.example.com/login\n"
        "https://malicious.test/path?x=1\n"
        "# comment line\n"
        "\n"
        "not-a-url\n"
    )
    domains = parse_openphish(feed)
    assert "attacker.example.com" in domains
    assert "malicious.test" in domains


def test_doh_block_settings_present() -> None:
    from api.network.dns_filter.models import DNSFilterSettings

    s = DNSFilterSettings()
    assert s.doh_block_zones == []


def test_doh_audit_event_emitted_in_firewall() -> None:
    fw = (
        Path(__file__).resolve().parent.parent
        / "router"
        / "api"
        / "network"
        / "firewall_nft.py"
    )
    text = fw.read_text(encoding="utf-8")
    assert "dns_doh_bypass_blocked" in text


def test_c2_settings_off_by_default() -> None:
    from api.network.dns_filter.models import DNSFilterSettings

    s = DNSFilterSettings()
    assert s.c2_enabled is False
    assert s.c2_window_seconds == 300
    assert s.c2_subdomain_threshold == 200


def test_c2_resolve_registered_domain_naive() -> None:
    from api.network.dns_filter.c2_beacon_detector import (
        _resolve_registered_domain,
    )

    assert _resolve_registered_domain("a.b.c.example.com") == "example.com"
    assert _resolve_registered_domain("example.com") == "example.com"
    assert _resolve_registered_domain("") == ""
    assert _resolve_registered_domain("invalid") == ""


@pytest.mark.asyncio
async def test_c2_aggregator_emits_at_threshold() -> None:
    from api.network.dns_filter.c2_beacon_detector import _C2BeaconDetector

    det = _C2BeaconDetector()
    det.configure(enabled=True, window_seconds=300, threshold=10)

    for i in range(15):
        await det.observe("192.0.2.1", f"sub{i}.example.com")

    suspects = det.list_recent(50)
    assert len(suspects) >= 1
    assert suspects[0]["registered_domain"] == "example.com"
    assert suspects[0]["unique_subdomains"] >= 10


@pytest.mark.asyncio
async def test_c2_aggregator_disabled_no_emit() -> None:
    from api.network.dns_filter.c2_beacon_detector import _C2BeaconDetector

    det = _C2BeaconDetector()
    det.configure(enabled=False)

    for i in range(300):
        await det.observe("192.0.2.1", f"sub{i}.example.com")

    assert det.list_recent(50) == []


def test_c2_endpoint_registered() -> None:
    from api.admin.routes.dns_filter import list_c2_suspects

    src = inspect.getsource(list_c2_suspects)
    assert "c2_beacon_detector" in src
    assert "list_recent" in src


def test_new_modules_importable() -> None:
    import api.network.dns_filter.api_envelopes  # noqa: F401
    import api.network.dns_filter.api_response_models  # noqa: F401
    import api.network.dns_filter.c2_beacon_detector  # noqa: F401
    import api.network.dns_filter.ech_observer  # noqa: F401
