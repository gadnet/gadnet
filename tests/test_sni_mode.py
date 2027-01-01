#!/usr/bin/env python3

from __future__ import annotations

import struct
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, Mock, call

import pytest


def _build_client_hello(sni: str | None, *, with_ech: bool = False) -> bytes:
    extensions = b""
    if sni:
        sni_bytes = sni.encode("ascii")
        server_name_entry = b"\x00" + struct.pack("!H", len(sni_bytes)) + sni_bytes
        sni_list = struct.pack("!H", len(server_name_entry)) + server_name_entry
        extensions += struct.pack("!HH", 0x0000, len(sni_list)) + sni_list
    if with_ech:
        extensions += struct.pack("!HH", 0xFE0D, 1) + b"\x00"

    ext_block = struct.pack("!H", len(extensions)) + extensions

    body = b""
    body += b"\x03\x03"
    body += b"\x00" * 32
    body += b"\x00"
    body += struct.pack("!H", 2) + b"\x00\x2f"
    body += b"\x01\x00"
    body += ext_block

    handshake = b"\x01" + struct.pack("!I", len(body))[1:] + body
    record = b"\x16\x03\x03" + struct.pack("!H", len(handshake)) + handshake
    return record


class TestSniModeConfig:
    def test_resolver_returns_off_for_default(self, monkeypatch):
        from api.core import config as cfg_mod

        monkeypatch.setattr(cfg_mod, "_get_system_value", lambda k, d=None: d)
        assert cfg_mod._resolve_sni_mode() == "off"

    def test_resolver_accepts_monitor(self, monkeypatch):
        from api.core import config as cfg_mod

        monkeypatch.setattr(cfg_mod, "_get_system_value", lambda k, d=None: "monitor")
        assert cfg_mod._resolve_sni_mode() == "monitor"

    def test_resolver_accepts_hide_case_insensitive(self, monkeypatch):
        from api.core import config as cfg_mod

        monkeypatch.setattr(cfg_mod, "_get_system_value", lambda k, d=None: "HIDE")
        assert cfg_mod._resolve_sni_mode() == "hide"

    def test_resolver_rejects_unknown_value(self, monkeypatch):
        from api.core import config as cfg_mod

        monkeypatch.setattr(cfg_mod, "_get_system_value", lambda k, d=None: "lolnope")
        assert cfg_mod._resolve_sni_mode() == "off"


class TestSniParser:
    def test_parses_sni_without_ech(self):
        from api.network.tls_fingerprint.sni_parser import parse_ech_from_client_hello

        payload = _build_client_hello("example.com")
        has_ech, sni = parse_ech_from_client_hello(payload)
        assert has_ech is False
        assert sni == "example.com"

    def test_detects_ech_extension(self):
        from api.network.tls_fingerprint.sni_parser import parse_ech_from_client_hello

        payload = _build_client_hello("cloudflare-ech.com", with_ech=True)
        has_ech, sni = parse_ech_from_client_hello(payload)
        assert has_ech is True
        assert sni == "cloudflare-ech.com"

    def test_fails_open_on_malformed(self):
        from api.network.tls_fingerprint.sni_parser import parse_ech_from_client_hello

        has_ech, sni = parse_ech_from_client_hello(b"\x16\x03\x03\x00\x05garbage")
        assert has_ech is False
        assert sni is None

    def test_empty_payload(self):
        from api.network.tls_fingerprint.sni_parser import parse_ech_from_client_hello

        assert parse_ech_from_client_hello(b"") == (False, None)


class TestSniObserverThrottle:
    def test_throttle_window_derived_from_config(self, monkeypatch):
        from api.network.tls_fingerprint.sni_observer import _SniObserver

        class _SecStub:
            SNI_MONITOR_THROTTLE_PER_HOUR = 1

        class _CfgStub:
            security = _SecStub()

        from api.core import config as cfg_mod

        monkeypatch.setattr(cfg_mod, "get_config", lambda: _CfgStub())

        observer = _SniObserver()
        window = observer._throttle_window_seconds()
        assert window == 3600

    def test_throttle_blocks_repeats(self, monkeypatch):
        from api.network.tls_fingerprint.sni_observer import _SniObserver

        class _SecStub:
            SNI_MONITOR_THROTTLE_PER_HOUR = 1

        class _CfgStub:
            security = _SecStub()

        from api.core import config as cfg_mod

        monkeypatch.setattr(cfg_mod, "get_config", lambda: _CfgStub())

        observer = _SniObserver()
        key = ("192.0.2.1", "example.com")
        assert observer._check_throttle(key) is True
        assert observer._check_throttle(key) is False


async def test_sni_retention_updates_age_only_after_the_transaction(monkeypatch):
    from importlib import import_module

    from api.infrastructure.logging.audit_logger import audit_logger
    from api.infrastructure.security.crypto_utils import CryptoUtils

    observer_module = import_module("api.network.tls_fingerprint.sni_observer")
    clock = SimpleNamespace(monotonic=lambda: 100.0)
    real_clock = observer_module.time
    clock.time = real_clock.time
    monkeypatch.setattr(observer_module, "time", clock)
    monkeypatch.setattr(
        "api.core.config.get_config",
        lambda: SimpleNamespace(
            security=SimpleNamespace(
                SNI_MONITOR_RETENTION_HOURS=12, SNI_MONITOR_THROTTLE_PER_HOUR=1
            )
        ),
    )
    monkeypatch.setattr(audit_logger, "log_security_event", AsyncMock())
    monkeypatch.setattr(CryptoUtils, "encrypt_data", lambda _: "encrypted-entry")
    client = MagicMock(llen=AsyncMock(return_value=4))
    pipeline = SimpleNamespace(
        lpush=Mock(),
        ltrim=Mock(),
        expire=Mock(),
        execute=AsyncMock(side_effect=[[1, True, True, 1, True, True], OSError()]),
    )
    client.pipeline.return_value.__aenter__.return_value = pipeline
    available = AsyncMock(return_value=True)
    monkeypatch.setattr(
        "api.core.database.db",
        SimpleNamespace(
            redis_backend=SimpleNamespace(client=client),
            _should_attempt_redis=available,
        ),
    )
    observer = observer_module._SniObserver()
    assert observer.retention_write_age() is None

    await observer.observe(src_ip="192.0.2.9", dst_ip="192.0.2.10", sni="example.test")
    assert observer.retention_write_age() == 0
    client.pipeline.assert_called_once_with(transaction=True)
    assert pipeline.expire.call_args_list == [
        call("sni:observations:recent", 43_200),
        call("sni:observations:192.0.2.9", 43_200),
    ]
    assert pipeline.lpush.call_args_list[0] == call(
        "sni:observations:recent", "encrypted-entry"
    )

    clock.monotonic = lambda: 107.0
    await observer.observe(src_ip="192.0.2.9", dst_ip="192.0.2.10", sni="example.test")
    assert observer.retention_write_age() == 7
    assert await observer.retained_count() == 4
    client.llen.assert_awaited_once_with("sni:observations:recent")
    available.return_value = False
    assert await observer.retained_count() is None


class TestEchconfigVerifierParse:
    def test_extracts_ech_param(self):
        from api.network.dns_filter.echconfig_verifier import _extract_ech

        stdout = b'1 . alpn="h3,h2" ipv4hint=1.1.1.1 ech=AED+DQABcG9zdA==\n'
        assert _extract_ech(stdout) == "AED+DQABcG9zdA=="

    def test_returns_none_when_ech_absent(self):
        from api.network.dns_filter.echconfig_verifier import _extract_ech

        assert _extract_ech(b'1 . alpn="h2"\n') is None

    def test_returns_none_on_empty(self):
        from api.network.dns_filter.echconfig_verifier import _extract_ech

        assert _extract_ech(b"") is None


class TestEchconfigProbeArgv:

    @pytest.mark.parametrize(
        "hostname", ["-f/etc/shadow", "-k", "a b", "cf.com\n-f", "", "a..b"]
    )
    async def test_non_hostname_is_refused_before_exec(self, monkeypatch, hostname):
        from api.network.dns_filter import echconfig_verifier as ev

        spawn = AsyncMock()
        monkeypatch.setattr(ev.asyncio, "create_subprocess_exec", spawn)
        with pytest.raises(ValueError):
            await ev._dig_https_rr(hostname)
        spawn.assert_not_awaited()

    async def test_hostname_is_passed_as_query_name(self, monkeypatch):
        from api.network.dns_filter import echconfig_verifier as ev

        proc = AsyncMock()
        proc.communicate.return_value = (b"", b"")
        spawn = AsyncMock(return_value=proc)
        monkeypatch.setattr(ev.asyncio, "create_subprocess_exec", spawn)
        await ev._dig_https_rr("crypto.cloudflare.com")
        argv = list(spawn.await_args.args)
        assert argv[argv.index("-q") + 1] == "crypto.cloudflare.com"


@pytest.mark.parametrize(
    "mode_input,expected",
    [
        ("off", "off"),
        ("monitor", "monitor"),
        ("hide", "hide"),
        ("OFF", "off"),
        (" ", "off"),
        ("invalid", "off"),
    ],
)
def test_resolver_table(monkeypatch, mode_input, expected):
    from api.core import config as cfg_mod

    monkeypatch.setattr(cfg_mod, "_get_system_value", lambda k, d=None: mode_input)
    assert cfg_mod._resolve_sni_mode() == expected
