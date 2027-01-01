#!/usr/bin/env python3

from __future__ import annotations

import inspect
from unittest.mock import AsyncMock, MagicMock, patch

import pytest


def test_admin_transition_defers_dhcp_restart_to_batch() -> None:
    import api.network.wireless.setup_ap as setup_ap_mod

    src = inspect.getsource(
        setup_ap_mod.SetupAPManager._configure_post_admin_flat_zones
    )

    assert "isolation_zone" in src, (
        "Sanity: _configure_post_admin_flat_zones should still reference "
        "isolation_zone — admin-transition refresh removed?"
    )
    refresh = src.index("configure_dhcp(")
    assert "skip_restart=True" in src[refresh : refresh + 400]
    batch = src.find("_create_default_zones(require_dnsmasq_restart=True)", refresh)
    assert batch > refresh, (
        "CRIT-1: the isolation.conf refresh deferred its restart to the C6 "
        "batch, so _create_default_zones() must run after it. Without a full "
        "restart, /etc/dhcp/zones/isolation.conf (tag-if + DHCP option 114) "
        "is never loaded — post-admin unknown devices stay untagged and "
        "miss captive-portal detection."
    )


def test_captive_portal_url_uses_gadnet_hostname_in_flat_mode() -> None:
    from api.network.zones.services.dhcp_service import DHCPService

    src = inspect.getsource(DHCPService._generate_flat_dhcp_config)

    assert "admin.gadnet.local:8443" not in src, (
        "CRIT-2: flat mode still hardcodes admin.gadnet.local:8443. "
        "Replace with `self._captive_portal_url()` so the URL respects "
        "GADNET_HOSTNAME / GADNET_PORT overrides."
    )
    assert "_captive_portal_url" in src, (
        "Flat mode must emit the captive portal URL via the shared "
        "_captive_portal_url helper (single source of truth — VLAN mode "
        "already does)."
    )


def test_captive_portal_url_helper_honors_hostname_override() -> None:
    from api.network.zones.services import dhcp_service as dhcp_mod

    def _stub(name: str, default: str) -> str:
        return {"GADNET_HOSTNAME": "gadnet.test", "GADNET_PORT": "9443"}.get(
            name, default
        )

    with patch.object(dhcp_mod, "_get_system_value", side_effect=_stub):
        url = dhcp_mod.DHCPService._captive_portal_url()

    assert url == "https://admin.gadnet.test:9443/.well-known/captive-portal", (
        f"_captive_portal_url should compose host+port from system.conf "
        f"variables; got {url!r}"
    )


@pytest.mark.asyncio
async def test_dns_apply_emits_audit_event_on_success() -> None:
    import sys

    import api.network.dns_filter.dns_protocol_manager  # noqa: F401

    mgr_mod = sys.modules["api.network.dns_filter.dns_protocol_manager"]

    captured: list[dict] = []

    async def fake_log_security_event(**kwargs):
        captured.append(kwargs)

    fake_audit_logger = MagicMock()
    fake_audit_logger.log_security_event = fake_log_security_event

    fake_audit_module = MagicMock()
    fake_audit_module.audit_logger = fake_audit_logger

    with patch.dict(
        "sys.modules",
        {"api.infrastructure.logging.audit_logger": fake_audit_module},
    ):
        await mgr_mod.DNSProtocolManager._emit_audit(
            "dns_apply_succeeded",
            "medium",
            {"protocol": "dot", "resolver_count": 2},
        )

    assert len(captured) == 1, "Expected exactly one audit event"
    event = captured[0]
    assert event["event_type"] == "dns_apply_succeeded"
    assert event["severity"] == "medium"
    assert event["details"]["protocol"] == "dot"
    assert event["details"]["resolver_count"] == 2


def test_resolver_create_rejects_public_ip_without_confirmation() -> None:
    from pydantic import ValidationError

    from api.network.dns_filter.dns_protocol_models import UpstreamResolverCreate

    for public_addr in ("1.1.1.1", "8.8.8.8", "9.9.9.9"):
        with pytest.raises(ValidationError) as exc:
            UpstreamResolverCreate(
                name="Attacker",
                address=public_addr,
                tls_hostname="evil.example.com",
            )
        assert "public internet" in str(exc.value).lower(), (
            f"Public IP rejection message must mention 'public internet'; "
            f"got {exc.value}"
        )

    m = UpstreamResolverCreate(
        name="Cloudflare",
        address="1.1.1.1",
        tls_hostname="cloudflare-dns.com",
        confirm_external=True,
    )
    assert m.confirm_external is True
    assert m.address == "1.1.1.1"


def test_resolver_create_allows_private_ip_without_confirmation() -> None:
    from api.network.dns_filter.dns_protocol_models import UpstreamResolverCreate

    for private_addr in ("192.168.1.10", "10.0.0.5", "172.16.5.1", "127.0.0.1"):
        m = UpstreamResolverCreate(
            name="LAN resolver",
            address=private_addr,
            tls_hostname="internal.lan",
        )
        assert m.address == private_addr


def test_resolver_update_blocks_silent_repoint_to_public_ip() -> None:
    from pydantic import ValidationError

    from api.network.dns_filter.dns_protocol_models import UpstreamResolverUpdate

    with pytest.raises(ValidationError):
        UpstreamResolverUpdate(address="1.1.1.1")

    m = UpstreamResolverUpdate(address="1.1.1.1", confirm_external=True)
    assert m.address == "1.1.1.1"

    m2 = UpstreamResolverUpdate(name="Renamed only")
    assert m2.address is None
    assert m2.confirm_external is False


def test_iptables_base_dns_rate_defaults_match_system_conf() -> None:
    import re as _re
    from pathlib import Path

    sysconf = Path("config/system.conf").read_text(encoding="utf-8")
    init = Path("router/system/init.d/iptables-base").read_text(encoding="utf-8")

    def _export(name: str) -> str | None:
        m = _re.search(rf'^export\s+{name}="([^"]+)"', sysconf, _re.MULTILINE)
        return m.group(1) if m else None

    def _fallback(name: str) -> str | None:
        m = _re.search(rf'^{name}="\$\{{{name}:-([^}}]+)\}}"', init, _re.MULTILINE)
        return m.group(1) if m else None

    for var in (
        "DDOS_DNS_RATE",
        "DDOS_DNS_BURST",
        "DDOS_DNS_TCP_RATE",
        "DDOS_DNS_TCP_BURST",
        "DDOS_FWD_DNS_RATE",
        "DDOS_FWD_DNS_BURST",
    ):
        sys_val = _export(var)
        init_val = _fallback(var)
        assert sys_val is not None, f"{var}: missing in system.conf"
        assert init_val is not None, f"{var}: missing in iptables-base"
        assert sys_val == init_val, (
            f"FW-MED-05: {var} mismatch — system.conf={sys_val!r} vs "
            f"iptables-base fallback={init_val!r}"
        )


def test_unbound_template_has_private_address_directives() -> None:
    from pathlib import Path

    src = Path("router/system/config-templates/unbound-resolver.conf").read_text(
        encoding="utf-8"
    )
    required = [
        "private-address: 10.0.0.0/8",
        "private-address: 172.16.0.0/12",
        "private-address: 192.168.0.0/16",
        "private-address: 169.254.0.0/16",
        "private-address: 100.64.0.0/10",
        "private-address: fd00::/8",
        "private-address: fe80::/10",
    ]
    for line in required:
        assert line in src, f"SEC-MED: missing `{line}` in unbound-resolver.conf"


def test_doh_blocklist_covers_top_browser_trrs() -> None:
    from api.network.doh_blocklist import DOH_IPV4_BLOCKLIST, DOH_IPV6_BLOCKLIST

    must_have_v4 = {
        "1.1.1.1",
        "8.8.8.8",
        "9.9.9.9",
        "94.140.14.14",
    }
    flat = set(DOH_IPV4_BLOCKLIST)
    missing = must_have_v4 - flat
    assert (
        not missing
    ), f"FW-HIGH-02: DoH blocklist missing top providers: {sorted(missing)}"

    must_have_v6 = {"2606:4700:4700::1111", "2001:4860:4860::8888"}
    missing_v6 = must_have_v6 - set(DOH_IPV6_BLOCKLIST)
    assert not missing_v6, (
        f"FW-HIGH-02: DoH IPv6 blocklist missing: {sorted(missing_v6)} "
        f"— Happy-Eyeballs clients leak DoH over v6 unless these are present."
    )


def test_insecure_domain_validator_rejects_single_label() -> None:
    from pydantic import ValidationError

    from api.network.dns_filter.dns_protocol_models import InsecureDomainAdd

    for bad in ("com", "gov", "net", "local", "internal"):
        with pytest.raises(ValidationError):
            InsecureDomainAdd(domain=bad)

    for good in (
        "gadnet.local",
        "internal.example.org",
        "vpn.acme.co.uk",
        "lab.gadnet",
    ):
        m = InsecureDomainAdd(domain=good)
        assert m.domain == good


@pytest.mark.asyncio
async def test_insecure_domain_add_emits_high_severity_audit() -> None:
    import sys

    import api.network.dns_filter.dns_protocol_manager  # noqa: F401

    mgr_mod = sys.modules["api.network.dns_filter.dns_protocol_manager"]

    captured: list[dict] = []

    async def fake_emit(event_type, severity, details):
        captured.append(
            {"event_type": event_type, "severity": severity, "details": details}
        )

    fake_settings = MagicMock()
    fake_settings.domain_insecure_list = []
    fake_settings.updated_at = None

    inst = mgr_mod.DNSProtocolManager()
    inst._settings = fake_settings

    with (
        patch.object(inst, "get_settings", new=AsyncMock(return_value=fake_settings)),
        patch.object(inst, "_save_settings", new=AsyncMock()),
        patch.object(
            mgr_mod.DNSProtocolManager,
            "_emit_audit",
            new=AsyncMock(side_effect=fake_emit),
        ),
    ):
        await inst.add_insecure_domain("internal.example.org")

    assert any(
        e["event_type"] == "dnssec_insecure_domain_added"
        and e["severity"] == "high"
        and "domain" in e["details"]
        for e in captured
    ), f"Expected dnssec_insecure_domain_added@high audit; got {captured}"


def test_dnssec_anchor_bootstrap_surfaces_failures() -> None:
    from pathlib import Path

    init_script = Path("router/system/init.d/unbound").read_text(encoding="utf-8")
    first_boot = Path("router/system/first-boot/lib/network/dhcp-dns.sh").read_text(
        encoding="utf-8"
    )

    for src, label in (
        (init_script, "init.d/unbound"),
        (first_boot, "first-boot/lib/network/dhcp-dns.sh"),
    ):
        assert "unbound-anchor" in src, f"{label}: must still call unbound-anchor"
        assert "2>/dev/null || true" not in _slice_around(src, "unbound-anchor"), (
            f"{label}: unbound-anchor stderr must NOT be discarded — "
            f"surface failures so DNSSEC bootstrap breaks are visible."
        )
        assert "EMPTY" in src, (
            f"{label}: missing the empty-root.key warning — operator "
            f"will hit silent SERVFAIL with no clue."
        )


def _slice_around(s: str, needle: str, before: int = 50, after: int = 200) -> str:
    out = []
    start = 0
    while True:
        i = s.find(needle, start)
        if i == -1:
            break
        out.append(s[max(0, i - before) : i + len(needle) + after])
        start = i + len(needle)
    return "\n---\n".join(out)


def test_root_hints_download_is_structure_validated() -> None:
    from pathlib import Path

    init_script = Path("router/system/init.d/unbound").read_text()

    assert (
        "_validate_root_hints" in init_script
    ), "RFC-HIGH-02: init.d/unbound must define _validate_root_hints"
    assert (
        '_validate_root_hints "${root_hints}.tmp"' in init_script
        or "_validate_root_hints '${root_hints}.tmp'" in init_script
        or "_validate_root_hints ${root_hints}.tmp" in init_script
    ), (
        "RFC-HIGH-02: _validate_root_hints must guard the download "
        "before mv promotes it to the live path."
    )
    assert (
        "html" in init_script.lower()
    ), "_validate_root_hints must reject HTML markup tokens"


def test_zone_dns_is_router_helper_logic() -> None:
    from api.network.zones.services.firewall_service import _zone_dns_is_router

    class FakeZone:
        def __init__(self, dns_servers):
            self.dns_servers = dns_servers

    assert _zone_dns_is_router(FakeZone(None)) is True
    assert _zone_dns_is_router(FakeZone([])) is True

    assert _zone_dns_is_router(FakeZone(["router"])) is True
    assert _zone_dns_is_router(FakeZone(["gateway"])) is True

    assert _zone_dns_is_router(FakeZone(["192.168.1.1"])) is True
    assert _zone_dns_is_router(FakeZone(["10.0.0.1"])) is True

    assert _zone_dns_is_router(FakeZone(["1.1.1.1"])) is False
    assert _zone_dns_is_router(FakeZone(["8.8.8.8"])) is False

    assert _zone_dns_is_router(FakeZone(["192.168.1.1", "1.1.1.1"])) is False


def test_zt_force_router_dns_defaults_to_true() -> None:
    import inspect

    from api.core import config as cfg_mod

    src = inspect.getsource(cfg_mod)
    assert '_get_system_value("ZT_FORCE_ROUTER_DNS", "true", bool)' in src, (
        "FW-HIGH-03: ZT_FORCE_ROUTER_DNS default must be 'true' so devices "
        "cannot bypass RPZ via plain DNS to 8.8.8.8."
    )


@pytest.mark.asyncio
async def test_atomic_write_schedules_debounced_lbu_commit() -> None:
    from api.infrastructure.system import lbu_debounce
    from api.network.dns_filter import unbound_utils

    calls = []

    async def fake_priv_lbu_commit_async(**kwargs):
        calls.append(kwargs)

    with (
        patch.object(unbound_utils, "_atomic_write_sync", lambda p, c: None),
        patch.object(
            lbu_debounce,
            "priv_lbu_commit_async",
            new=AsyncMock(side_effect=fake_priv_lbu_commit_async),
        ),
        patch.object(lbu_debounce, "_LBU_COMMIT_DEBOUNCE_SECONDS", 0.05),
        patch.object(lbu_debounce, "_lbu_commit_task", None),
        patch.object(lbu_debounce, "_dirty", False),
        patch.object(lbu_debounce, "_first_pending_monotonic", None),
    ):
        from pathlib import Path

        await unbound_utils.atomic_write(Path("/etc/unbound/conf.d/a.conf"), "x")
        await unbound_utils.atomic_write(Path("/etc/unbound/conf.d/b.conf"), "y")
        await unbound_utils.atomic_write(Path("/etc/unbound/conf.d/c.conf"), "z")

        import asyncio as _asyncio

        await _asyncio.sleep(0.2)

    assert len(calls) == 1, (
        f"Expected exactly one debounced lbu commit; got {len(calls)} calls. "
        f"Multiple commits would be a perf regression on bulk apply."
    )


@pytest.mark.asyncio
async def test_lbu_commit_failure_does_not_break_apply() -> None:
    from api.infrastructure.system import lbu_debounce
    from api.network.dns_filter import unbound_utils

    async def boom(**kwargs):
        raise RuntimeError("LBU_MEDIA: no space left on device")

    with (
        patch.object(unbound_utils, "_atomic_write_sync", lambda p, c: None),
        patch.object(
            lbu_debounce,
            "priv_lbu_commit_async",
            new=AsyncMock(side_effect=boom),
        ),
        patch.object(lbu_debounce, "_LBU_COMMIT_DEBOUNCE_SECONDS", 0.05),
    ):
        from pathlib import Path

        await unbound_utils.atomic_write(Path("/etc/unbound/conf.d/a.conf"), "x")

        import asyncio as _asyncio

        await _asyncio.sleep(0.2)


@pytest.mark.asyncio
async def test_dns_apply_audit_failure_is_swallowed() -> None:
    import sys

    import api.network.dns_filter.dns_protocol_manager  # noqa: F401

    mgr_mod = sys.modules["api.network.dns_filter.dns_protocol_manager"]

    async def boom(**kwargs):
        raise RuntimeError("redis-down")

    fake_audit_logger = MagicMock()
    fake_audit_logger.log_security_event = boom

    fake_audit_module = MagicMock()
    fake_audit_module.audit_logger = fake_audit_logger

    with patch.dict(
        "sys.modules",
        {"api.infrastructure.logging.audit_logger": fake_audit_module},
    ):
        await mgr_mod.DNSProtocolManager._emit_audit(
            "dns_apply_failed", "high", {"error_class": "ValueError"}
        )
