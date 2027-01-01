from __future__ import annotations

import json
import time
from types import SimpleNamespace

import pytest
from _cov_admin_routes_b_helpers import admin_user, module, patch_audit
from fastapi import HTTPException

import api.admin.routes.dns_protocol as dp
from api.infrastructure.middleware.rate_limiting.types import RateLimitStatus
from api.network.dns_filter.dns_protocol_models import (
    DNSProtocolSettings,
    DNSProtocolSettingsUpdate,
    DNSProtocolStatus,
    DNSSECMode,
    DNSSECStatus,
    InsecureDomainAdd,
    ResolverHealthStatus,
    ResolverPreset,
    ResolverReorder,
    UpstreamProtocol,
    UpstreamResolver,
    UpstreamResolverCreate,
    UpstreamResolverUpdate,
)
from api.network.dns_filter.encrypted_dns_zones import DoQUnsupportedError

RID = "12345678-1234-1234-1234-123456789abc"


def _resolver(address="192.168.1.53"):
    return UpstreamResolver(
        resolver_id=RID,
        name="Home",
        address=address,
        tls_hostname="dns.example",
        protocol=UpstreamProtocol.DOT,
    )


def _dnssec():
    return DNSSECStatus(enabled=True, mode=list(DNSSECMode)[0])


class FakeManager:
    def __init__(self):
        self.fail: Exception | None = None
        self.found = True
        self.resolver = _resolver()
        self.calls: list[tuple] = []

    def _go(self, name, *args):
        self.calls.append((name, args))
        if self.fail is not None:
            raise self.fail

    async def get_settings(self):
        self._go("get_settings")
        return DNSProtocolSettings()

    async def update_settings(self, request, updated_by):
        self._go("update_settings", updated_by)
        return DNSProtocolSettings()

    async def list_resolvers(self):
        self._go("list_resolvers")
        return [self.resolver]

    async def add_resolver(self, request):
        self._go("add_resolver")
        return self.resolver

    async def update_resolver(self, rid, request):
        self._go("update_resolver", rid)
        return self.resolver if self.found else None

    async def delete_resolver(self, rid):
        self._go("delete_resolver", rid)
        return self.found

    async def reorder_resolvers(self, ids):
        self._go("reorder_resolvers", ids)
        return [self.resolver]

    def get_presets(self):
        self._go("get_presets")
        return {"cloudflare": [{"address": "1.1.1.1"}]}

    async def add_from_preset(self, preset):
        self._go("add_from_preset", preset)
        return [self.resolver]

    async def apply_configuration(self):
        self._go("apply_configuration")
        return True, "applied"

    async def get_status(self):
        self._go("get_status")
        return DNSProtocolStatus(active_protocol=UpstreamProtocol.DOT, dnssec=_dnssec())

    async def check_all_resolvers_health(self):
        self._go("health")
        return [
            ResolverHealthStatus(resolver_id=RID, address="1.1.1.1", reachable=True)
        ]

    async def get_dnssec_status(self):
        self._go("dnssec")
        return _dnssec()

    async def update_trust_anchor(self):
        self._go("anchor")
        return True, "anchor refreshed"

    async def list_insecure_domains(self):
        self._go("list_insecure")
        return ["gadnet.local"]

    async def add_insecure_domain(self, domain):
        self._go("add_insecure", domain)
        return ["gadnet.local", domain]

    async def remove_insecure_domain(self, domain):
        self._go("remove_insecure", domain)
        return self.found


@pytest.fixture
def env(monkeypatch):
    mgr = FakeManager()
    monkeypatch.setattr(dp, "dns_protocol_manager", mgr)
    audit = patch_audit(monkeypatch)
    return SimpleNamespace(mgr=mgr, audit=audit, u=admin_user())


async def test_reads_happy_path(env):
    u = env.u
    assert (await dp.get_settings(current_user=u)).success is True
    lst = await dp.list_resolvers(current_user=u)
    assert lst.total == 1 and lst.resolvers[0].name == "Home"
    assert "cloudflare" in (await dp.get_resolver_presets(current_user=u)).presets
    st = await dp.get_status(current_user=u)
    assert st.status.active_protocol == UpstreamProtocol.DOT
    assert (await dp.check_resolvers_health(current_user=u)).resolvers[0].reachable
    assert (await dp.get_dnssec_status(current_user=u)).dnssec.enabled is True
    ins = await dp.list_insecure_domains(current_user=u)
    assert (ins.total, ins.domains) == (1, ["gadnet.local"])


@pytest.mark.parametrize(
    "call",
    [
        lambda u: dp.get_settings(current_user=u),
        lambda u: dp.list_resolvers(current_user=u),
        lambda u: dp.get_resolver_presets(current_user=u),
        lambda u: dp.get_status(current_user=u),
        lambda u: dp.check_resolvers_health(current_user=u),
        lambda u: dp.get_dnssec_status(current_user=u),
        lambda u: dp.list_insecure_domains(current_user=u),
        lambda u: dp.update_settings(
            request=DNSProtocolSettingsUpdate(), current_user=u
        ),
        lambda u: dp.reorder_resolvers(
            request=ResolverReorder(resolver_ids=[RID]), current_user=u
        ),
        lambda u: dp.add_from_preset(preset=list(ResolverPreset)[0], current_user=u),
        lambda u: dp.update_trust_anchor(current_user=u),
        lambda u: dp.add_insecure_domain(
            request=InsecureDomainAdd(domain="example.com"), current_user=u
        ),
        lambda u: dp.remove_insecure_domain(domain="example.com", current_user=u),
        lambda u: dp.delete_resolver(resolver_id=RID, current_user=u),
        lambda u: dp.update_resolver(
            request=UpstreamResolverUpdate(), resolver_id=RID, current_user=u
        ),
    ],
)
async def test_manager_errors_become_500(env, call):
    env.mgr.fail = RuntimeError("unbound down")
    with pytest.raises(HTTPException) as exc:
        await call(env.u)
    assert exc.value.status_code == 500


async def test_update_settings_success_and_doq_unsupported(env):
    out = await dp.update_settings(
        request=DNSProtocolSettingsUpdate(), current_user=env.u
    )
    assert out.success is True
    assert ("update_settings", ("admin",)) in env.mgr.calls
    env.mgr.fail = DoQUnsupportedError("no quic")
    with pytest.raises(HTTPException) as exc:
        await dp.update_settings(
            request=DNSProtocolSettingsUpdate(), current_user=env.u
        )
    assert exc.value.status_code == 422


async def test_add_resolver_private_and_public_severity(env):
    req = UpstreamResolverCreate(
        name="Home", address="192.168.1.53", tls_hostname="dns.example"
    )
    out = await dp.add_resolver(request=req, current_user=env.u)
    assert out.resolver.address == "192.168.1.53"
    ev = env.audit.events("log_security_event")[-1]
    assert (ev["event_type"], ev["severity"]) == ("dns_resolver_created", "high")

    env.mgr.resolver = _resolver("9.9.9.9")
    pub = UpstreamResolverCreate(
        name="Quad9",
        address="9.9.9.9",
        tls_hostname="dns.quad9.net",
        confirm_external=True,
    )
    await dp.add_resolver(request=pub, current_user=env.u)
    ev = env.audit.events("log_security_event")[-1]
    assert (ev["event_type"], ev["severity"]) == (
        "dns_resolver_created_external",
        "critical",
    )
    env.mgr.fail = RuntimeError("x")
    with pytest.raises(HTTPException) as exc:
        await dp.add_resolver(request=req, current_user=env.u)
    assert exc.value.status_code == 500


async def test_update_resolver_paths(env):
    out = await dp.update_resolver(
        request=UpstreamResolverUpdate(), resolver_id=RID, current_user=env.u
    )
    assert out.success is True
    assert env.audit.event_types()[-1] == "dns_resolver_updated"
    env.mgr.found = False
    with pytest.raises(HTTPException) as exc:
        await dp.update_resolver(
            request=UpstreamResolverUpdate(), resolver_id=RID, current_user=env.u
        )
    assert exc.value.status_code == 404


async def test_update_resolver_validation_error_is_422(env):
    from pydantic import ValidationError

    try:
        UpstreamResolver(name="x", address="not-an-ip")
    except ValidationError as ve:
        env.mgr.fail = ve
    with pytest.raises(HTTPException) as exc:
        await dp.update_resolver(
            request=UpstreamResolverUpdate(), resolver_id=RID, current_user=env.u
        )
    assert exc.value.status_code == 422


async def test_delete_resolver_paths(env):
    resp = await dp.delete_resolver(resolver_id=RID, current_user=env.u)
    assert resp.status_code == 204
    assert env.audit.event_types() == ["dns_resolver_deleted"]
    env.mgr.found = False
    with pytest.raises(HTTPException) as exc:
        await dp.delete_resolver(resolver_id=RID, current_user=env.u)
    assert exc.value.status_code == 404


async def test_batch_and_insecure_success(env):
    u = env.u
    out = await dp.reorder_resolvers(
        request=ResolverReorder(resolver_ids=[RID]), current_user=u
    )
    assert out.resolvers[0].resolver_id == RID
    preset = list(ResolverPreset)[0]
    out = await dp.add_from_preset(preset=preset, current_user=u)
    assert preset.value in out.message
    anchor = await dp.update_trust_anchor(current_user=u)
    assert (anchor.success, anchor.message) == (True, "anchor refreshed")
    added = await dp.add_insecure_domain(
        request=InsecureDomainAdd(domain="example.com"), current_user=u
    )
    assert "example.com" in added.domains
    resp = await dp.remove_insecure_domain(domain="example.com", current_user=u)
    assert resp.status_code == 204
    env.mgr.found = False
    with pytest.raises(HTTPException) as exc:
        await dp.remove_insecure_domain(domain="gadnet.local", current_user=u)
    assert exc.value.status_code == 422


async def test_apply_rate_limited_and_allowed(env, monkeypatch):
    results = [
        (RateLimitStatus.ALLOWED, {}),
        (RateLimitStatus.LIMITED, {"reset_at": time.time() + 20}),
    ]
    seen = []

    async def check_rate_limit(identifier, max_requests, window_seconds):
        seen.append((identifier, max_requests))
        return results.pop(0)

    monkeypatch.setattr(dp.redis_rate_limiter, "check_rate_limit", check_rate_limit)
    out = await dp.apply_configuration(current_user=env.u)
    assert (out.success, out.message) == (True, "applied")
    with pytest.raises(HTTPException) as exc:
        await dp.apply_configuration(current_user=env.u)
    assert exc.value.status_code == 429
    assert seen[0] == ("admin:dns_protocol_apply", 1)


async def test_apply_manager_failure(env, monkeypatch):
    async def allow(**kwargs):
        return RateLimitStatus.ALLOWED, {}

    monkeypatch.setattr(dp.redis_rate_limiter, "check_rate_limit", allow)
    env.mgr.fail = RuntimeError("checkconf failed")
    with pytest.raises(HTTPException) as exc:
        await dp.apply_configuration(current_user=env.u)
    assert exc.value.status_code == 500


class _AuditDb:
    def __init__(self, payloads):
        self.payloads = payloads

    async def zrevrangebyscore(self, key, lo, hi, offset, count):
        return [f"k{i}" for i in range(len(self.payloads))]

    async def mget(self, keys):
        return list(self.payloads)


async def test_audit_events_filtering(env, monkeypatch):
    payloads = [
        None,
        "not-json{",
        json.dumps({"event_type": "user_login"}),
        json.dumps(
            {
                "event_type": "dns_apply_success",
                "severity": "info",
                "username": "admin",
                "details": {"x": 1},
                "timestamp": 12.5,
            }
        ),
        {"event_type": "dns_doq_listener_down", "details": "bad", "timestamp": "x"},
        {"event_type": "dns_port_desync_warning"},
    ] + [{"event_type": "dns_apply_x"}] * 12
    monkeypatch.setattr(module("api.core.database"), "db", _AuditDb(payloads))
    out = await dp.get_recent_apply_audit_events(current_user=env.u)
    assert len(out.events) == 10
    first = out.events[0]
    assert (first.event_type, first.details, first.timestamp) == (
        "dns_apply_success",
        {"x": 1},
        12.5,
    )
    second = out.events[1]
    assert (second.details, second.timestamp) == ({}, None)
    assert out.events[2].event_type == "dns_port_desync_warning"
