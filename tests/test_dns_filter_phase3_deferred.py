#!/usr/bin/env python3

from __future__ import annotations

import inspect
from pathlib import Path

import pytest

@pytest.mark.parametrize(
    ("module_path", "fn_name"),
    [
        ("api.admin.routes.dns_filter", "delete_source"),
        ("api.admin.routes.dns_filter", "delete_custom_domain"),
        ("api.admin.routes.dns_filter", "delete_domain_list"),
        ("api.admin.routes.dns_filter", "delete_assignment"),
        ("api.admin.routes.dns_filter", "delete_device_override"),
        ("api.admin.routes.dns_protocol", "delete_resolver"),
        ("api.admin.routes.dns_protocol", "remove_insecure_domain"),
        ("api.admin.routes.dns_categories", "delete_category_source"),
        ("api.admin.routes.dns_categories", "delete_policy"),
        ("api.admin.routes.dns_categories", "delete_policy_assignment"),
        ("api.admin.routes.dns_conditional", "delete_conditional_rule"),
    ],
)
def test_delete_endpoint_returns_204(module_path: str, fn_name: str) -> None:
    mod = __import__(module_path, fromlist=[fn_name])
    fn = getattr(mod, fn_name)
    src = inspect.getsource(fn)
    assert "status_code=204" in src, (
        f"D-API-001 regression: {module_path}.{fn_name} no longer "
        f"declares status_code=204 on the decorator."
    )
    if fn_name == "delete_policy_assignment":
        assert "return await _delete_policy_assignment(" in src
        src = inspect.getsource(mod._delete_policy_assignment)
    assert "Response(status_code=204)" in src, (
        f"D-API-001 regression: {module_path}.{fn_name} body no longer "
        f"returns Response(status_code=204)."
    )


def test_shared_auth_handle_response_supports_204() -> None:
    src = Path("router/api/static/js/shared-auth.js").read_text(encoding="utf-8")
    assert "response.status === 204" in src, (
        "D-API-001 regression: shared-auth.js handleResponse no longer "
        "checks for HTTP 204; DELETE endpoints will fail in browsers."
    )


def test_dns_protocol_fetch_helper_supports_204() -> None:
    src = Path("router/api/static/js/dns-protocol.js").read_text(encoding="utf-8")
    assert "window.APIClient.request" in src, (
        "D-API-001 regression: dns-protocol.js _fetch no longer routes "
        "through window.APIClient.request; CSRF and 204 handling will break."
    )
    assert "data === null" in src and "{ success: true }" in src, (
        "D-API-001 regression: dns-protocol.js _fetch no longer promotes "
        "APIClient's null (HTTP 204) into { success: true }; DELETE callers "
        "branching on res.success will throw."
    )


def test_dns_protocol_uses_typed_response_models() -> None:
    src = Path("router/api/admin/routes/dns_protocol.py").read_text(encoding="utf-8")
    assert "response_model=dict" not in src, (
        "D-API-004 regression: dns_protocol.py uses response_model=dict "
        "again. Define a typed response in dns_protocol_models.py."
    )


def test_dns_protocol_response_models_exported() -> None:
    from api.network.dns_filter import dns_protocol_models as m

    expected = {
        "DNSProtocolSettingsResponse",
        "DNSProtocolSettingsUpdateResponse",
        "UpstreamResolverListResponse",
        "UpstreamResolverResponse",
        "UpstreamResolverBatchResponse",
        "ResolverPresetsResponse",
        "ApplyResponse",
        "DNSProtocolStatusResponse",
        "ResolverHealthResponse",
        "DNSSECStatusResponse",
        "InsecureDomainListResponse",
        "InsecureDomainResponse",
    }
    missing = expected - set(m.__all__)
    assert not missing, (
        f"D-API-004 regression: response models missing from __all__: "
        f"{sorted(missing)}"
    )


def test_private_address_block_emitted_for_rebinding() -> None:
    src = Path("router/api/network/dns_filter/dns_protocol_manager.py").read_text(
        encoding="utf-8"
    )
    for cidr in (
        '"10.0.0.0/8"',
        '"172.16.0.0/12"',
        '"192.168.0.0/16"',
        '"100.64.0.0/10"',
        '"fc00::/7"',
        '"fe80::/10"',
        '"::1/128"',
    ):
        assert cidr in src, (
            f"§4.6 regression: dns_protocol_manager no longer carries CIDR "
            f"literal {cidr} in its private-address tuple."
        )
    assert 'f"    private-address: {cidr}"' in src, (
        "§4.6 regression: dns_protocol_manager no longer emits "
        "`private-address:` template line in generate_dnssec_config."
    )
    assert 'private-domain: "home.arpa."' in src, (
        "§4.6 regression: home.arpa. (RFC 8375) no longer in private-domain "
        "whitelist; LAN names risk getting rebinding-blocked."
    )


def test_nrd_source_in_trusted_sources() -> None:
    from api.network.dns_filter.manager import DNSFilterManager

    nrd_marker = "xRuffKez/NRD"
    matches = [u for u in DNSFilterManager.TRUSTED_SOURCES if nrd_marker in u]
    assert matches, (
        f"§4.2 regression: no TRUSTED_SOURCES entry contains '{nrd_marker}'. "
        f"The NRD phishing feed must remain in the allowlist for SSRF "
        f"validation to admit operator-created sources pointing at it."
    )


def test_safe_search_helpers_present() -> None:
    import importlib

    ucg_mod = importlib.import_module("api.network.dns_filter.unbound_config_generator")

    assert hasattr(ucg_mod, "SAFE_SEARCH_REDIRECTS"), (
        "§4.1 regression: SAFE_SEARCH_REDIRECTS map missing from "
        "unbound_config_generator."
    )
    targets = {b for _, b in ucg_mod.SAFE_SEARCH_REDIRECTS}
    expected_substrings = (
        "forcesafesearch.google.com",
        "strict.bing.com",
        "restrictmoderate.youtube.com",
        "safe.duckduckgo.com",
    )
    for needle in expected_substrings:
        assert any(needle in t for t in targets), (
            f"§4.1 regression: SAFE_SEARCH_REDIRECTS no longer covers "
            f"{needle} — at least one major search engine fell out."
        )

    assert hasattr(
        ucg_mod.UnboundConfigGenerator, "generate_safe_search_config"
    ), "§4.1 regression: generate_safe_search_config method removed."


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("zones", "router_wide", "youtube_strict", "expected_netblocks"),
    [
        ([], False, False, []),
        (["guest"], False, False, ["192.0.2.0/24"]),
        (["guest"], False, True, ["192.0.2.0/24"]),
        (["guest"], True, True, []),
    ],
)
async def test_safe_search_wired_into_full_config(
    tmp_path, monkeypatch, zones, router_wide, youtube_strict, expected_netblocks
) -> None:
    from unittest.mock import AsyncMock

    from api.network.dns_filter.unbound_config_generator import UnboundConfigGenerator

    generator = UnboundConfigGenerator(
        rpz_directory=str(tmp_path / "rpz"), conf_directory=str(tmp_path / "conf")
    )
    expected_order = [
        "generate_all_category_rpz",
        "generate_tags_config",
        "generate_rpz_zones_config",
        "_retire_legacy_rpz_conf",
        "generate_safe_search_config",
    ]
    calls = []

    def recorder(name):
        async def record(*args, **kwargs):
            assert generator._lock.locked()
            calls.append((name, args, kwargs))
            return True

        return record

    for name in expected_order:
        monkeypatch.setattr(generator, name, AsyncMock(side_effect=recorder(name)))

    assert (
        await generator.generate_full_config(
            [],
            [],
            {"guest": ["192.0.2.0/24"]},
            {},
            {},
            safe_search_zones=zones,
            safe_search_router_wide=router_wide,
            safe_search_youtube_strict=youtube_strict,
        )
        is True
    )
    assert [name for name, _, _ in calls] == expected_order
    assert calls[-1][1] == ()
    assert calls[-1][2] == {
        "tagged_netblocks": expected_netblocks,
        "router_wide": router_wide,
        "youtube_strict": youtube_strict,
    }
    assert not generator._lock.locked()


def test_dns_filter_settings_has_safe_search_zones() -> None:
    from api.network.dns_filter.models import DNSFilterSettings

    fields = DNSFilterSettings.model_fields
    assert "safe_search_zones" in fields, (
        "§4.1 regression: DNSFilterSettings.safe_search_zones missing — "
        "the toggle has nowhere to live."
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("domain", "observed"),
    [
        ("apрle.com", True),
        ("plain.example", False),
        ("пример.рф", False),
        ("xn--0.example", False),
    ],
)
@pytest.mark.parametrize("log_format", ["dnsmasq", "unbound"])
async def test_query_monitor_calls_idn_homograph_check(
    monkeypatch, domain, observed, log_format
) -> None:
    import importlib
    from unittest.mock import AsyncMock, Mock

    from api.detection.fraud_analyzer import fraud_analyzer
    from api.infrastructure.logging.audit_logger import audit_logger
    from api.network.dns_filter.c2_beacon_detector import c2_beacon_detector
    from api.network.dns_filter.conditional_manager import conditional_block_manager

    qm = importlib.import_module("api.network.dns_filter.dns_query_monitor")
    monitor = qm.DNSQueryMonitor()
    audit = AsyncMock()
    monkeypatch.setattr(audit_logger, "log_security_event", audit)
    monkeypatch.setattr(monitor, "_record_query_observations", Mock())
    monkeypatch.setattr(c2_beacon_detector, "observe", AsyncMock())
    monkeypatch.setattr(conditional_block_manager, "check_trigger", AsyncMock())
    monkeypatch.setattr(fraud_analyzer, "check_fraud_trigger", AsyncMock())
    from api.infrastructure.notifications import dispatch

    monkeypatch.setattr(dispatch, "notify_admin_alert", AsyncMock())
    wire_domain = domain.encode("idna").decode("ascii")
    line = (
        f"May 17 13:19:57 dnsmasq[1]: 1 192.0.2.1/53 query[A] {wire_domain} from 192.0.2.1"
        if log_format == "dnsmasq"
        else f"[1790540406] unbound[1:0] info: 192.0.2.1 {wire_domain}. A IN"
    )
    await monitor._process_line(line)
    conditional_block_manager.check_trigger.assert_awaited_once_with(
        wire_domain, "192.0.2.1"
    )
    if not observed:
        audit.assert_not_awaited()
        return
    audit.assert_awaited_once()
    details = audit.await_args.kwargs
    assert details["event_type"] == "dns_idn_homograph_observed"
    assert details["details"]["domain"] == wire_domain
    assert details["details"]["mixed_label"] == domain.split(".")[0]
    assert details["details"]["source_ip"] == "192.0.2.1"


def test_schedule_picker_helpers_in_dns_filter_js() -> None:
    src = Path("router/api/static/js/dns-filter.js").read_text(encoding="utf-8")
    for name in ("_buildSchedulePicker", "_readSchedulePicker", "_scheduleRangeRow"):
        assert name in src, (
            f"D-FE-11 regression: dns-filter.js no longer defines {name}; "
            f"schedule UI is non-functional."
        )


def test_schedule_picker_placeholders_in_template() -> None:
    src = Path("router/api/templates/dns_filter.html").read_text(encoding="utf-8")
    assert (
        'id="policy-schedule-picker"' in src
    ), "D-FE-11 regression: policy modal lost schedule picker placeholder."
    assert 'id="conditional-rule-schedule-picker"' in src, (
        "D-FE-11 regression: conditional rule modal lost schedule picker "
        "placeholder."
    )


def test_dns_filter_js_toasts_use_translation_helper() -> None:
    import re

    src = Path("router/api/static/js/dns-filter.js").read_text(encoding="utf-8")
    pattern = re.compile(
        r"window\.Toast\.(?:success|error|warning|info)\(\s*['\"][A-Z][^'\"]+['\"]\s*\)"
    )
    matches = pattern.findall(src)
    assert not matches, (
        "D-FE-2/5/7/8/9 regression: hardcoded English Toast strings "
        f"reappeared in dns-filter.js: {matches[:3]}"
    )


def test_dns_filter_translation_keys_present_in_en_messages() -> None:
    import json

    en = json.loads(
        Path("router/api/static/data/i18n/en/messages.json").read_text(encoding="utf-8")
    )
    for key in (
        "dnsFilter.toast.sourceDeleted",
        "dnsFilter.toast.policyCreated",
        "dnsFilter.toast.allZonesApplied",
        "dnsFilter.confirm.applyAllTitle",
        "dnsFilter.schedule.day.monday",
    ):
        assert key in en, f"i18n EN message missing: {key}"


def test_dns_filter_translation_keys_present_in_pl_messages() -> None:
    import json

    pl = json.loads(
        Path("router/api/static/data/i18n/pl/messages.json").read_text(encoding="utf-8")
    )
    for key in (
        "dnsFilter.toast.sourceDeleted",
        "dnsFilter.toast.policyCreated",
        "dnsFilter.toast.allZonesApplied",
        "dnsFilter.confirm.applyAllTitle",
        "dnsFilter.schedule.day.monday",
    ):
        assert key in pl, f"i18n PL message missing: {key}"
