import asyncio
import datetime as _dt
import importlib
import ipaddress
import ssl
import struct
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from _cov_dns_filter_helpers import FakeAudit, fake_db  # noqa: F401
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID

from api.core.config import SYSTEM_CONFIG
from api.core.exceptions import ValidationError
from api.network.dns_filter.dns_protocol_models import (
    DNSProtocolSettings,
    DNSProtocolSettingsUpdate,
    DNSSECMode,
    ResolverPreset,
    UpstreamProtocol,
    UpstreamResolver,
    UpstreamResolverCreate,
    UpstreamResolverUpdate,
)
from api.network.dns_filter.encrypted_dns_zones import ListenerPlan, ZoneListener

dpm = importlib.import_module("api.network.dns_filter.dns_protocol_manager")


class _DnsCfg:

    def __init__(self, real, **overrides):
        self._real = real
        self._over = overrides

    def __getattr__(self, name):
        if name in self._over:
            return self._over[name]
        return getattr(self._real, name)


def _write_cert(path: Path, ips: list[str]) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "gadnet.lan")])
    now = _dt.datetime.now(_dt.UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + _dt.timedelta(days=1))
    )
    if ips:
        builder = builder.add_extension(
            x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.ip_address(ip)) for ip in ips]
            ),
            critical=False,
        )
    cert = builder.sign(key, hashes.SHA256())
    path.write_bytes(cert.public_bytes(Encoding.PEM))


def _plan(*zones, flat=False, skipped=()):
    listeners = [
        ZoneListener(zone_id=z, listen_ip=ip, bridge="br-" + z, source_cidrs=(cidr,))
        for z, ip, cidr in zones
    ]
    return ListenerPlan(flat_mode=flat, listeners=listeners, skipped=list(skipped))


@pytest.fixture
def env(fake_db, tmp_path, monkeypatch):  # noqa: F811
    front = tmp_path / "front"
    resolver = tmp_path / "resolver"
    front.mkdir()
    resolver.mkdir()
    monkeypatch.setattr(dpm, "_get_conf_dir", lambda: front)
    monkeypatch.setattr(
        dpm, "resolver_forward_conf_path", lambda: resolver / "forward-upstream.conf"
    )
    cert = tmp_path / "unbound.pem"
    anchor = tmp_path / "root.key"
    cfg = _DnsCfg(
        dpm.get_config().dns,
        UNBOUND_TLS_CERT_PATH=str(cert),
        UNBOUND_TRUST_ANCHOR_PATH=str(anchor),
        DNS_HEALTH_CHECK_TIMEOUT=1.0,
    )
    monkeypatch.setattr(dpm, "_get_dns_config", lambda: cfg)
    monkeypatch.setattr(dpm, "COOKIE_SECRET_PATH", str(tmp_path / "cookie"))
    audit = FakeAudit()
    al = importlib.import_module("api.infrastructure.logging.audit_logger")
    monkeypatch.setattr(al, "audit_logger", audit)

    async def _write(path, content, *, commit, skip_if_unchanged):
        assert not commit and not skip_if_unchanged
        Path(path).write_text(content)

    monkeypatch.setattr(dpm, "atomic_write", _write)

    async def _remove(path, *, force):
        Path(path).unlink(missing_ok=force)

    monkeypatch.setattr(dpm, "priv_remove_async", _remove)
    monkeypatch.setattr(dpm, "schedule_lbu_commit_debounced", MagicMock())
    run = AsyncMock(return_value=(0, b"", b""))
    monkeypatch.setattr(dpm, "run_command_with_timeout", run)
    monkeypatch.setattr(dpm, "unbound_supports_doq_server", lambda: True)
    monkeypatch.setattr(dpm, "load_zone_net_info", AsyncMock(return_value={}))
    monkeypatch.setattr(dpm, "is_flat_mode", lambda: False)
    monkeypatch.setattr(dpm, "stage2_confirmed", AsyncMock(return_value=True))
    monkeypatch.setattr(dpm, "reload_unbound", AsyncMock(return_value=True))
    monkeypatch.setattr(dpm, "reload_unbound_resolver", AsyncMock(return_value=True))
    monkeypatch.setattr(
        dpm, "validate_unbound_config", AsyncMock(return_value=(True, "ok"))
    )
    monkeypatch.setattr(
        dpm, "apply_encrypted_dns_firewall", AsyncMock(return_value=(True, "ok"))
    )
    monkeypatch.setattr(
        dpm, "apply_admin_https_redirect", AsyncMock(return_value=(True, "ok"))
    )
    monkeypatch.setattr(dpm, "_DNSMASQ_DISCOVERY_PATH", tmp_path / "encrypted-dns.conf")
    m = dpm.DNSProtocolManager()
    return SimpleNamespace(
        mgr=m,
        db=fake_db,
        front=front,
        resolver=resolver,
        cert=cert,
        anchor=anchor,
        audit=audit,
        run=run,
        tmp=tmp_path,
    )


async def test_load_settings_defaults_and_stored(env, monkeypatch):
    monkeypatch.setitem(SYSTEM_CONFIG, "GADNET_HOSTNAME", "router.lan")
    s = await env.mgr.get_settings()
    assert s.domain_insecure_list[0] == "router.lan"
    assert len(s.upstream_resolvers) == 2
    assert env.mgr.REDIS_KEY in env.db.store
    stored = dict(env.db.store[env.mgr.REDIS_KEY])
    stored["domain_insecure_list"] = ["other.lan"]
    env.db.store[env.mgr.REDIS_KEY] = stored
    loaded = await env.mgr._load_settings()
    assert loaded.domain_insecure_list == ["router.lan", "other.lan"]
    env.db.store[env.mgr.REDIS_KEY] = {"dnssec_mode": "nonsense"}
    fallback = await env.mgr._load_settings()
    assert fallback.domain_insecure_list[0] == "router.lan"


async def test_initialize_and_drift(env, monkeypatch):
    bus = SimpleNamespace(subscribe=AsyncMock())
    events = importlib.import_module("api.infrastructure.system.system_events")
    monkeypatch.setattr(events, "get_event_bus", lambda: bus)
    (env.front / "doh-server.conf").write_text("server:\n    https-port: 443\n")
    assert await env.mgr.initialize() is True
    assert await env.mgr.initialize() is True
    bus.subscribe.assert_awaited_once()
    handler = bus.subscribe.await_args.args[1]
    await handler(None)
    assert dpm.apply_admin_https_redirect.await_count == 2
    drift, msg = env.mgr._detect_doh_drift(env.mgr._settings)
    assert drift and "enabled" in msg
    (env.front / "doh-server.conf").write_text("# DoH Server disabled\n")
    assert env.mgr._detect_doh_drift(env.mgr._settings) == (False, "")
    (env.front / "doh-server.conf").unlink()
    assert env.mgr._detect_doh_drift(env.mgr._settings) == (False, "")
    await env.mgr._subscribe_firewall_reset()
    bus.subscribe.assert_awaited_once()

    broken = dpm.DNSProtocolManager()
    broken._load_settings = AsyncMock(side_effect=RuntimeError("redis"))
    assert await broken.initialize() is False


async def test_resync_firewall_paths(env, monkeypatch):
    await env.mgr._resync_encrypted_dns_firewall("x")
    env.mgr._settings = await env.mgr.get_settings()
    dpm.apply_admin_https_redirect.return_value = (False, "nope")
    await env.mgr._resync_encrypted_dns_firewall("x")
    dpm.apply_admin_https_redirect.side_effect = RuntimeError("boom")
    await env.mgr._resync_encrypted_dns_firewall("x")
    env.mgr._settings.doh_server_zones = ["trusted"]
    dpm.apply_encrypted_dns_firewall.return_value = (False, "fw")
    await env.mgr._resync_encrypted_dns_firewall("x")
    kwargs = dpm.apply_encrypted_dns_firewall.await_args.kwargs
    assert kwargs["doh_zones"] == ["trusted"]
    dpm.apply_encrypted_dns_firewall.side_effect = RuntimeError("fw")
    await env.mgr._resync_encrypted_dns_firewall("x")
    assert dpm.apply_encrypted_dns_firewall.await_count == 2


async def test_update_settings_zones(env, monkeypatch):
    s = await env.mgr.update_settings(
        DNSProtocolSettingsUpdate(doh_server_enabled=True), updated_by="admin"
    )
    assert s.doh_server_zones == list(dpm.ENCRYPTED_DNS_ZONE_IDS)
    assert s.updated_by == "admin"
    s = await env.mgr.update_settings(
        DNSProtocolSettingsUpdate(doq_server_zones=["guest"], dnssec_enabled=False)
    )
    assert s.doq_server_zones == ["guest"] and s.doq_server_enabled
    assert s.dnssec_enabled is False
    monkeypatch.setattr(dpm, "unbound_supports_doq_server", lambda: False)
    with pytest.raises(dpm.DoQUnsupportedError):
        await env.mgr.update_settings(
            DNSProtocolSettingsUpdate(doq_server_enabled=True)
        )


async def test_resolver_management(env):
    r = await env.mgr.add_resolver(
        UpstreamResolverCreate(
            name="Mine", address="203.0.113.9", tls_hostname="dns.example", priority=5
        )
    )
    assert (await env.mgr.list_resolvers())[0].resolver_id == r.resolver_id
    upd = await env.mgr.update_resolver(
        r.resolver_id, UpstreamResolverUpdate(port=8853)
    )
    assert upd.port == 8853
    assert await env.mgr.update_resolver("nope", UpstreamResolverUpdate()) is None
    ids = [x.resolver_id for x in await env.mgr.list_resolvers()]
    reordered = await env.mgr.reorder_resolvers(list(reversed(ids)) + ["ghost"])
    assert [x.resolver_id for x in reordered] == list(reversed(ids))
    added = await env.mgr.add_from_preset(ResolverPreset.QUAD9)
    assert {a.address for a in added} == {"9.9.9.9", "149.112.112.112"}
    assert await env.mgr.add_from_preset(ResolverPreset.QUAD9) == []
    assert await env.mgr.add_from_preset(ResolverPreset.CUSTOM) == []
    assert set(env.mgr.get_presets()) == {"cloudflare", "google", "quad9"}
    assert await env.mgr.delete_resolver(r.resolver_id) is True
    assert await env.mgr.delete_resolver(r.resolver_id) is False


async def test_insecure_domains(env, monkeypatch):
    monkeypatch.setitem(SYSTEM_CONFIG, "GADNET_HOSTNAME", "gadnet.lan")
    lst = await env.mgr.add_insecure_domain(" Corp.Example. ")
    assert "corp.example" in lst
    await env.mgr.add_insecure_domain("corp.example")
    assert env.audit.types() == ["dnssec_insecure_domain_added"]
    assert await env.mgr.list_insecure_domains() == lst
    assert await env.mgr.remove_insecure_domain("missing.example") is False
    assert await env.mgr.remove_insecure_domain("gadnet.lan") is False
    assert await env.mgr.remove_insecure_domain("corp.example") is True
    assert env.audit.types()[-1] == "dnssec_insecure_domain_removed"


def _settings(**kw):
    base = {
        "upstream_resolvers": [
            UpstreamResolver(
                name="A", address="1.1.1.1", tls_hostname="one.one", priority=2
            ),
            UpstreamResolver(
                name="B", address="9.9.9.9", tls_hostname="quad9", priority=1
            ),
            UpstreamResolver(
                name="C", address="8.8.8.8", enabled=False, tls_hostname="g"
            ),
        ]
    }
    base.update(kw)
    return DNSProtocolSettings(**base)


def test_forward_zone_variants(env, monkeypatch, tmp_path):
    s = _settings()
    out = env.mgr.generate_forward_zone_config(s)
    assert out.index("9.9.9.9@853#quad9") < out.index("1.1.1.1@853#one.one")
    assert "8.8.8.8" not in out and "forward-tls-upstream: yes" in out
    s.upstream_protocol = UpstreamProtocol.PLAIN
    out = env.mgr.generate_forward_zone_config(s)
    assert "    forward-addr: 1.1.1.1\n" in out and "tls-cert-bundle" not in out
    s.upstream_protocol = UpstreamProtocol.DOQ
    caps = tmp_path / "caps"
    monkeypatch.setitem(SYSTEM_CONFIG, "UNBOUND_CAPS_PATH", str(caps))
    with pytest.raises(ValidationError, match="DoQ upstream"):
        env.mgr.generate_forward_zone_config(s)
    caps.write_text("X=1\nUNBOUND_SUPPORTS_DOQ_UPSTREAM=0\n")
    assert dpm._unbound_supports_doq_upstream() is False
    caps.write_text("UNBOUND_SUPPORTS_DOQ_UPSTREAM=1\n")
    s.upstream_resolvers[0].tls_hostname = None
    with pytest.raises(ValidationError, match="TLS authentication hostname"):
        env.mgr.generate_forward_zone_config(s)
    s.upstream_resolvers[0].tls_hostname = "one.one"
    out = env.mgr.generate_forward_zone_config(s)
    assert "forward-quic-upstream: yes" in out
    assert "forward-addr: 1.1.1.1@853#one.one\n" in out


def test_fallback_and_overrides(env):
    s = _settings(allow_plain_fallback=True, dnssec_mode=DNSSECMode.PERMISSIVE)
    out = env.mgr.generate_plain_fallback_forward_config(s)
    assert "forward-addr: 9.9.9.9" in out and "forward-first: no" in out
    s.allow_plain_fallback = False
    assert env.mgr.generate_plain_fallback_forward_config(s) == ""
    s.dot_tls_idle_timeout_sec = 7
    over = env.mgr.generate_unbound_server_overrides(s)
    assert "tcp-idle-timeout: 7000" in over


async def test_dnssec_config(env, tmp_path):
    s = _settings(domain_insecure_list=["corp.example"])
    out = env.mgr.generate_dnssec_config(s)
    assert "val-permissive-mode: no" in out
    assert "cookie" not in out
    front = env.mgr.generate_unbound_server_overrides(s)
    assert "answer-cookie: yes" in front and "cookie-secret-file" not in front
    await asyncio.sleep(0)
    assert "dns_unbound_cookie_secret_missing" in env.audit.types()
    (tmp_path / "cookie").write_text("ab")
    front = env.mgr.generate_unbound_server_overrides(s)
    assert f'cookie-secret-file: "{tmp_path / "cookie"}"' in front
    s.dnssec_mode = DNSSECMode.PERMISSIVE
    out = env.mgr.generate_dnssec_config(s)
    assert "val-permissive-mode: yes" in out
    assert 'domain-insecure: "corp.example"' in out
    s.dnssec_enabled = False
    assert "val-permissive-mode: yes" in env.mgr.generate_dnssec_config(s)


def test_dnssec_config_without_loop(env, monkeypatch):
    monkeypatch.setitem(SYSTEM_CONFIG, "GADNET_HOSTNAME", "gadnet.lan")
    s = _settings(domain_insecure_list=["gadnet.lan"])
    out = env.mgr.generate_dnssec_config(s)
    assert 'private-domain: "gadnet.lan"' in out


def test_doh_doq_generation(env, monkeypatch):
    s = _settings()
    assert env.mgr.generate_doh_server_config(s) == "# DoH Server disabled\n"
    assert env.mgr.generate_doq_server_config(s) == "# DoQ Server disabled\n"
    s.doh_server_zones = list(dpm.ENCRYPTED_DNS_ZONE_IDS)
    s.doq_server_zones = list(dpm.ENCRYPTED_DNS_ZONE_IDS)
    s.doh_response_padding_enabled = True
    s.doh_discovery_enabled = True
    every = _plan(
        *[
            (z, "192.168.1.1", f"10.0.{i}.0/24")
            for i, z in enumerate(dpm.ENCRYPTED_DNS_ZONE_IDS)
        ],
        flat=True,
        skipped=[("x", "missing key")],
    )
    doh = env.mgr.generate_doh_server_config(s, plan=every, doq_plan=every)
    assert doh.count("interface: 192.168.1.1@") == 1
    assert "pad-responses: yes" in doh and "# skipped x: missing key" in doh
    assert "local-zone" in doh or "local-data" in doh
    empty = _plan(skipped=[("trusted", "no gateway")])
    assert "no enabled zone could be placed" in env.mgr.generate_doh_server_config(
        s, plan=empty
    )
    doq = env.mgr.generate_doq_server_config(s, plan=every, doh_plan=empty)
    assert "quic-port" in doq and "local-data" in doq
    doq2 = env.mgr.generate_doq_server_config(s, plan=every, doh_plan=every)
    assert "local-data" not in doq2
    assert "no enabled zone" in env.mgr.generate_doq_server_config(s, plan=empty)
    monkeypatch.setattr(dpm, "unbound_supports_doq_server", lambda: False)
    assert "no DNS-over-QUIC support" in env.mgr.generate_doq_server_config(s)
    s.doh_discovery_enabled = False
    assert env.mgr._ddr_directives(s, every, every) == []


def test_enumerate_zone_listeners():
    assert dpm._enumerate_zone_listeners([]) == []
    plan = _plan(("trusted", "10.0.1.1", "10.0.1.0/24"), skipped=[("iot", "missing")])
    rows = dpm._enumerate_zone_listeners(["trusted", "iot"], plan)
    assert [(r.bridge_label, r.active) for r in rows] == [
        ("trusted", True),
        ("iot", False),
    ]
    assert rows[1].missing_key == "missing"


def test_cert_san_and_conf_serves(tmp_path):
    cert = tmp_path / "c.pem"
    assert dpm._verify_cert_san_covers_bridges(cert, set()) == (True, set())
    assert dpm._verify_cert_san_covers_bridges(cert, {"10.0.0.1"}) == (
        False,
        {"10.0.0.1"},
    )
    _write_cert(cert, ["10.0.0.1"])
    assert dpm._verify_cert_san_covers_bridges(cert, {"10.0.0.1", "10.0.0.2"}) == (
        False,
        {"10.0.0.2"},
    )
    assert dpm._verify_cert_san_covers_bridges(cert, {"10.0.0.1"}) == (True, set())
    _write_cert(cert, [])
    assert dpm._verify_cert_san_covers_bridges(cert, {"10.0.0.1"})[0] is False
    conf = tmp_path / "x.conf"
    assert dpm._conf_serves(conf, "https-port") is False
    conf.write_text("https-port: 443")
    assert dpm._conf_serves(conf, "https-port") is True


async def test_apply_validation_failures(env):
    s = await env.mgr.get_settings()
    for r in s.upstream_resolvers:
        r.enabled = False
    assert (await env.mgr.apply_configuration())[0] is False
    s.upstream_resolvers[0].enabled = True
    s.upstream_resolvers[0].tls_hostname = None
    ok, msg = await env.mgr.apply_configuration()
    assert not ok and "requires TLS hostname" in msg
    s.upstream_resolvers[0].tls_hostname = "dns.example"
    s.allow_plain_fallback = True
    s.dnssec_mode = DNSSECMode.STRICT
    ok, msg = await env.mgr.apply_configuration()
    assert not ok and "RFC-C-03" in msg
    assert "dns_apply_rejected_strict_fallback_conflict" in env.audit.types()


async def test_apply_success_and_doq_lifecycle(env, monkeypatch):
    s = await env.mgr.get_settings()
    s.doh_server_zones = ["trusted"]
    s.doq_server_zones = ["trusted"]
    s.doh_discovery_enabled = True
    s.doh_server_port = 4443
    s.allow_plain_fallback = True
    s.dnssec_mode = DNSSECMode.PERMISSIVE
    plan = _plan(("trusted", "10.0.1.1", "10.0.1.0/24"))
    monkeypatch.setattr(dpm, "build_listener_plan", lambda *a, **k: plan)
    _write_cert(env.cert, ["10.0.1.1"])
    (env.front / "doq-server.conf").write_text("# DoQ Server disabled\n")
    (env.resolver / "forward-upstream.conf").write_text("old")
    ok, msg = await env.mgr.apply_configuration()
    assert ok, msg
    assert "forward-zone" in (env.resolver / "forward-upstream.conf").read_text()
    assert (env.resolver / "forward-fallback.conf.disabled").exists()
    assert "quic-port" in (env.front / "doq-server.conf").read_text()
    types = env.audit.types()
    assert "dns_port_desync_warning" in types
    assert "dns_apply_succeeded" in types and "dns_doq_listener_started" in types
    snippet = (env.tmp / "encrypted-dns.conf").read_text()
    assert "zone_trusted" in snippet
    reload_call = [c for c in env.run.await_args_list if "dnsmasq" in c.args[0]]
    assert reload_call
    s.doq_server_zones = []
    s.allow_plain_fallback = False
    ok, _ = await env.mgr.apply_configuration()
    assert ok
    assert "dns_doq_listener_stopped" in env.audit.types()
    assert not (env.resolver / "forward-fallback.conf.disabled").exists()


async def test_apply_failure_rollbacks(env, monkeypatch):
    s = await env.mgr.get_settings()
    s.doh_server_zones = ["trusted"]
    plan = _plan(("trusted", "10.0.1.1", "10.0.1.0/24"))
    monkeypatch.setattr(dpm, "build_listener_plan", lambda *a, **k: plan)
    fwd = env.resolver / "forward-upstream.conf"
    fwd.write_text("previous")

    fallback = env.resolver / "forward-fallback.conf.disabled"
    fallback.write_text("previous fallback")
    doh = env.front / "doh-server.conf"
    env.run.return_value = (1, b"", b"syntax error")
    ok, msg = await env.mgr.apply_configuration()
    assert not ok and "syntax error" in msg
    assert fwd.read_text() == "previous"
    assert fallback.read_text() == "previous fallback"
    assert not doh.exists()
    dpm.schedule_lbu_commit_debounced.assert_not_called()
    dpm.reload_unbound_resolver.assert_not_awaited()
    env.run.return_value = (0, b"", b"")
    _write_cert(env.cert, ["10.9.9.9"])
    ok, msg = await env.mgr.apply_configuration()
    assert not ok and "10.0.1.1" in msg
    assert fwd.read_text() == "previous"
    _write_cert(env.cert, ["10.0.1.1"])

    async def _reload_front(*, force=False):
        if force:
            assert fwd.read_text() == "previous"
            assert fallback.read_text() == "previous fallback"
            assert not doh.exists()
        return force

    dpm.reload_unbound.side_effect = _reload_front
    ok, msg = await env.mgr.apply_configuration()
    assert not ok and "reload" in msg
    assert "dns_apply_reload_failed" in env.audit.types()
    assert dpm.reload_unbound_resolver.await_count == 2
    assert dpm.reload_unbound.await_count == 2
    dpm.reload_unbound.assert_awaited_with(force=True)
    dpm.schedule_lbu_commit_debounced.assert_not_called()
    dpm.reload_unbound.side_effect = None
    monkeypatch.setattr(dpm, "atomic_write", AsyncMock(side_effect=OSError("ro")))
    ok, msg = await env.mgr.apply_configuration()
    assert not ok and "ro" in msg
    assert env.audit.events[-1]["details"] == {"error_class": "OSError"}


async def test_apply_persists_only_accepted_changes(env):
    async def _reload_front():
        dpm.schedule_lbu_commit_debounced.assert_not_called()
        assert dpm.lbu_commit_guard().locked()
        return True

    dpm.reload_unbound.side_effect = _reload_front
    assert (await env.mgr.apply_configuration())[0]
    dpm.schedule_lbu_commit_debounced.assert_called_once()

    dpm.schedule_lbu_commit_debounced.reset_mock()
    assert (await env.mgr.apply_configuration())[0]
    dpm.schedule_lbu_commit_debounced.assert_not_called()


async def test_cancelled_apply_finishes_before_releasing_lock(env):
    reloading = asyncio.Event()
    finish_reload = asyncio.Event()

    async def _reload_front():
        reloading.set()
        await finish_reload.wait()
        return True

    dpm.reload_unbound.side_effect = _reload_front
    apply = asyncio.create_task(env.mgr.apply_configuration())
    await asyncio.wait_for(reloading.wait(), timeout=5)
    apply.cancel()
    await asyncio.sleep(0)
    assert env.mgr._apply_lock.locked()
    assert not apply.done()
    finish_reload.set()
    with pytest.raises(asyncio.CancelledError):
        await apply
    assert not env.mgr._apply_lock.locked()
    dpm.schedule_lbu_commit_debounced.assert_called_once()


async def test_apply_firewall_and_discovery_failures_are_soft(env, monkeypatch):
    dpm.apply_encrypted_dns_firewall.return_value = (False, "iptables")
    env.mgr._write_discovery_snippet = AsyncMock(side_effect=OSError("disk"))
    ok, _ = await env.mgr.apply_configuration()
    assert ok
    assert "dns_encrypted_listener_firewall_failed" in env.audit.types()


async def test_check_config_variants(env):
    env.run.return_value = (1, b"stdout err", b"")
    assert await env.mgr._check_config() == (False, "stdout err")
    env.run.return_value = (1, b"", b"")
    assert await env.mgr._check_config() == (False, "Unknown error")
    env.run.side_effect = RuntimeError("no doas")
    assert await env.mgr._check_config() == (False, "no doas")


async def test_emit_audit_failure_is_swallowed(env, monkeypatch):
    al = importlib.import_module("api.infrastructure.logging.audit_logger")
    monkeypatch.setattr(
        al,
        "audit_logger",
        SimpleNamespace(log_security_event=AsyncMock(side_effect=RuntimeError)),
    )
    await dpm.DNSProtocolManager._emit_audit("x", "low", {})
    al.audit_logger.log_security_event.assert_awaited_once()


async def test_sync_encrypted_dns_firewall(env, monkeypatch):
    s = await env.mgr.get_settings()
    s.doq_server_zones = ["guest"]
    monkeypatch.setattr(dpm, "unbound_supports_doq_server", lambda: False)
    await env.mgr.sync_encrypted_dns_firewall()
    assert dpm.apply_encrypted_dns_firewall.await_args.kwargs["doq_zones"] == []


def test_build_dns_query():
    q = dpm.DNSProtocolManager._build_dns_a_query("a.example.")
    assert q[12:] == b"\x01a\x07example\x00\x00\x01\x00\x01"
    with pytest.raises(ValueError):
        dpm.DNSProtocolManager._build_dns_a_query("x" * 64 + ".com")


class _Writer:
    def __init__(self):
        self.data = b""
        self.closed = False

    def write(self, b):
        self.data += b

    async def drain(self):
        return None

    def close(self):
        self.closed = True

    async def wait_closed(self):
        return None


def _reader(payload: bytes) -> asyncio.StreamReader:
    r = asyncio.StreamReader()
    r.feed_data(payload)
    r.feed_eof()
    return r


def _dot_probe_reply(name: str, flags: int = 0x8180) -> bytes:
    query = dpm.DNSProtocolManager._build_dns_a_query(name)
    body = query[:2] + struct.pack(">H", flags) + query[4:]
    return struct.pack(">H", len(body)) + body


async def test_probe_dot_resolves(monkeypatch):
    monkeypatch.setattr(dpm.secrets, "randbits", lambda _: 1)
    probe = dpm.DNSProtocolManager._probe_dot_resolves
    w = _Writer()
    assert await probe(_reader(_dot_probe_reply("a.example")), w, "a.example", 1)
    assert w.data[2:4] != b""
    assert not await probe(
        _reader(_dot_probe_reply("a.b", flags=0x8182)), _Writer(), "a.b", 1
    )
    assert not await probe(_reader(struct.pack(">H", 4) + b"1234"), _Writer(), "a.b", 1)
    assert not await probe(_reader(b"\x00"), _Writer(), "a.b", 1)
    assert not await probe(_reader(b""), _Writer(), "x" * 70 + ".com", 1)


async def test_check_resolver_health(env, monkeypatch):
    monkeypatch.setattr(dpm.secrets, "randbits", lambda _: 1)
    s = await env.mgr.get_settings()
    s.dot_health_probe_name = "probe.example"
    dot = UpstreamResolver(name="D", address="9.9.9.9", tls_hostname="dns.quad9.net")
    plain = UpstreamResolver(
        name="P", address="9.9.9.9", port=53, protocol=UpstreamProtocol.PLAIN
    )
    ssl_mod = importlib.import_module("api.certificates.ssl_manager")
    monkeypatch.setattr(ssl_mod, "apply_strict_tls_options", lambda ctx: None)

    async def _open(host, port, ssl=None, server_hostname=None):
        return _reader(_dot_probe_reply("probe.example")), _Writer()

    monkeypatch.setattr(dpm.asyncio, "open_connection", _open)
    res = await env.mgr.check_resolver_health(dot)
    assert res.reachable and res.tls_valid and res.resolves
    assert res.probe_status == "ok"
    s.dot_health_probe_name = ""
    assert (await env.mgr.check_resolver_health(dot)).probe_status == "disabled"
    res = await env.mgr.check_resolver_health(plain)
    assert res.reachable and res.tls_valid is None and res.probe_status == "skipped"

    async def _ssl_fail(*a, **k):
        raise ssl.SSLError("bad cert")

    monkeypatch.setattr(dpm.asyncio, "open_connection", _ssl_fail)
    res = await env.mgr.check_resolver_health(dot)
    assert (
        res.reachable is True and res.tls_valid is False and res.latency_ms is not None
    )

    async def _refused(*a, **k):
        raise ConnectionRefusedError

    monkeypatch.setattr(dpm.asyncio, "open_connection", _refused)
    res = await env.mgr.check_resolver_health(plain)
    assert res.reachable is False and res.latency_ms is None


async def test_cancelled_dot_probe_closes_connection(env, monkeypatch):
    settings = await env.mgr.get_settings()
    settings.dot_health_probe_name = "probe.example"
    resolver = UpstreamResolver(
        name="D", address="9.9.9.9", tls_hostname="dns.quad9.net"
    )
    writer = _Writer()
    probing = asyncio.Event()

    async def open_connection(*args, **kwargs):
        return asyncio.StreamReader(), writer

    async def stall(*args):
        probing.set()
        await asyncio.Future()

    monkeypatch.setattr(dpm.asyncio, "open_connection", open_connection)
    monkeypatch.setattr(env.mgr, "_probe_dot_resolves", stall)
    task = asyncio.create_task(env.mgr.check_resolver_health(resolver))
    await asyncio.wait_for(probing.wait(), timeout=1)

    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert writer.closed


async def test_check_all_and_status(env, monkeypatch):
    s = await env.mgr.get_settings()
    s.doh_server_zones = ["trusted"]
    calls = []

    async def _health(r):
        calls.append(r.address)
        if len(calls) == 1:
            raise RuntimeError("boom")
        return dpm.ResolverHealthStatus(
            resolver_id=r.resolver_id, address=r.address, reachable=True
        )

    monkeypatch.setattr(env.mgr, "check_resolver_health", _health)
    results = await env.mgr.check_all_resolvers_health()
    assert [r.reachable for r in results] == [False, True]

    env.anchor.write_text("anchor")
    stats = b"num.answer.secure=5\nnum.answer.bogus=1\nnum.answer.insecure=2\n"
    env.run.side_effect = [
        (0, stats, b""),
        (0, b"version: 1.25.1\nis running\n", b""),
    ]
    (env.front / "doh-server.conf").write_text("https-port: 443")
    plan = _plan(("trusted", "10.0.1.1", "10.0.1.0/24"))
    monkeypatch.setattr(dpm, "build_listener_plan", lambda *a, **k: plan)
    status = await env.mgr.get_status()
    assert status.unbound_running and status.unbound_version == "1.25.1"
    assert status.doh_server_active and not status.doq_server_active
    assert status.dnssec.num_queries_validated == 5
    assert status.dnssec.num_queries_bogus == 1
    assert status.dnssec.trust_anchor_exists
    assert status.network_mode == "vlan"
    assert [b.bridge_label for b in status.doh_listener_bridges] == ["trusted"]


async def test_dnssec_status_failure_and_anchor(env):
    env.run.side_effect = RuntimeError("no doas")
    st = await env.mgr.get_dnssec_status()
    assert st.num_queries_validated == 0 and st.trust_anchor_exists is False
    env.run.side_effect = None
    env.run.return_value = (1, b"", b"")
    assert await env.mgr.update_trust_anchor() == (True, "Trust anchor updated")
    env.run.return_value = (2, b"", b"anchor error")
    assert await env.mgr.update_trust_anchor() == (False, "anchor error")
    env.run.return_value = (2, b"", b"")
    assert await env.mgr.update_trust_anchor() == (False, "unbound-anchor failed")
    env.run.side_effect = OSError("x")
    assert await env.mgr.update_trust_anchor() == (False, "x")
