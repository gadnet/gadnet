import asyncio
import importlib
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_dns_filter_helpers import FakeAudit, fake_db  # noqa: F401

ev = importlib.import_module("api.network.dns_filter.echconfig_verifier")
eo = importlib.import_module("api.network.dns_filter.ech_observer")


class FakeProcess:
    def __init__(self, stdout=b"", hang=False):
        self.stdout = stdout
        self.hang = hang
        self.terminated = False

    async def communicate(self):
        if self.hang:
            await asyncio.sleep(10)
        return self.stdout, b""

    def terminate(self):
        self.terminated = True
        raise ProcessLookupError


@pytest.fixture
def audit(monkeypatch):
    a = FakeAudit()
    al = importlib.import_module("api.infrastructure.logging.audit_logger")
    monkeypatch.setattr(al, "audit_logger", a)
    return a


@pytest.fixture
def probe_cfg(monkeypatch):
    config = importlib.import_module("api.core.config")
    sec = SimpleNamespace(
        SNI_HIDE_VERIFY_PROBE_HOSTNAME="crypto.cloudflare.com",
        SNI_HIDE_VERIFY_INTERVAL_HOURS=0,
    )
    monkeypatch.setattr(config, "get_config", lambda: SimpleNamespace(security=sec))
    return sec


async def test_dig_https_rr(monkeypatch):
    calls = []

    async def _exec(*cmd, **kw):
        calls.append(cmd)
        return FakeProcess(b'1 . alpn="h2" ech=AEX+/w==\n')

    monkeypatch.setattr(asyncio, "create_subprocess_exec", _exec)
    out = await ev._dig_https_rr("crypto.cloudflare.com")
    assert out.startswith(b"1 .")
    assert calls[0][-2:] == ("crypto.cloudflare.com", "@127.0.0.1")
    with pytest.raises(ValueError):
        await ev._dig_https_rr("-f/etc/passwd")
    proc = FakeProcess(hang=True)

    async def _hang(*cmd, **kw):
        return proc

    monkeypatch.setattr(asyncio, "create_subprocess_exec", _hang)
    with pytest.raises(TimeoutError):
        await ev._dig_https_rr("a.example", timeout=0.01)
    assert proc.terminated


def test_extract_ech():
    assert ev._extract_ech(b"x ech=AbC+/= y") == "AbC+/="
    assert ev._extract_ech(b"alpn=h2") is None


async def test_run_once_intact_and_daily_info(
    fake_db, audit, probe_cfg, monkeypatch
):  # noqa: F811
    monkeypatch.setattr(ev, "_dig_https_rr", AsyncMock(return_value=b"ech=QUJD"))
    assert await ev.run_once() == (True, "QUJD")
    assert audit.types() == ["dns.echconfig_intact"]
    stored = fake_db.client.hashes[ev._LAST_CHECK_REDIS_KEY]
    assert stored["intact"] == "true" and stored["hostname"] == "crypto.cloudflare.com"
    assert await ev.get_last_check() == stored
    await ev.run_once()
    assert audit.types() == ["dns.echconfig_intact"]


async def test_run_once_stripped_and_failure(
    fake_db, audit, probe_cfg, monkeypatch
):  # noqa: F811
    monkeypatch.setattr(ev, "_dig_https_rr", AsyncMock(return_value=b'alpn="h2"'))
    assert await ev.run_once() == (False, None)
    assert audit.types() == ["dns.echconfig_stripped"]
    monkeypatch.setattr(ev, "_dig_https_rr", AsyncMock(side_effect=FileNotFoundError))
    assert await ev.run_once() == (False, None)
    assert audit.events[-1]["details"]["error"] == "FileNotFoundError"
    assert fake_db.client.hashes[ev._LAST_CHECK_REDIS_KEY]["intact"] == "false"


async def test_redis_unavailable_paths(
    fake_db, audit, probe_cfg, monkeypatch
):  # noqa: F811
    fake_db.redis_ok = False
    assert await ev.get_last_check() is None
    assert await ev._should_emit_daily_info() is True
    await ev._persist_last_check(intact=True, ech="x", hostname="h")
    assert fake_db.client.hashes == {}
    fake_db.redis_ok = True
    assert await ev.get_last_check() is None
    fake_db.client.hashes[ev._LAST_CHECK_REDIS_KEY] = {b"ts": b"1"}
    assert await ev.get_last_check() == {"ts": "1"}
    fake_db.client.fail = True
    assert await ev.get_last_check() is None
    assert await ev._should_emit_daily_info() is True
    await ev._persist_last_check(intact=True, ech=None, hostname="h")
    audit.log_security_event = AsyncMock(side_effect=RuntimeError)
    await ev._emit("x", severity="low", details={})
    audit.log_security_event.assert_awaited_once()


async def test_run_loop_cancel(probe_cfg, monkeypatch):
    calls = []

    async def _once():
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("cycle")
        raise asyncio.CancelledError

    monkeypatch.setattr(ev, "run_once", _once)
    real_sleep = asyncio.sleep

    async def _sleep(seconds):
        assert seconds == 3600
        await real_sleep(0)

    monkeypatch.setattr(ev.asyncio, "sleep", _sleep)
    with pytest.raises(asyncio.CancelledError):
        await ev.run_loop()
    assert len(calls) == 2


async def test_run_loop_cancel_during_sleep(probe_cfg, monkeypatch):
    monkeypatch.setattr(ev, "run_once", AsyncMock(return_value=(True, "x")))

    async def _sleep(seconds):
        raise asyncio.CancelledError

    monkeypatch.setattr(ev.asyncio, "sleep", _sleep)
    with pytest.raises(asyncio.CancelledError):
        await ev.run_loop()


async def test_ech_observer(audit, monkeypatch):
    obs = eo._EchObserver()
    monkeypatch.setattr(
        eo, "parse_ech_from_client_hello", lambda b: (b == b"ech", "public.example")
    )
    assert await obs.observe("10.0.0.1", "1.1.1.1", b"plain") is False
    assert await obs.observe("10.0.0.1", "1.1.1.1", b"ech") is True
    assert await obs.observe("10.0.0.1", "1.1.1.1", b"ech") is True
    assert audit.types() == ["dns_ech_observed"]
    assert audit.events[0]["details"]["outer_sni"] == "public.example"
    assert obs.get_stats() == {
        "observations_total": 2,
        "observations_throttled": 1,
        "tracked_pairs": 1,
    }
    await obs.observe("", "", b"ech")
    recent = obs.list_recent(limit=1)
    assert recent[0]["source_ip"] == "unknown"
    monkeypatch.setattr(eo, "_ECH_THROTTLE_MAX_KEYS", 1)
    await obs.observe("10.0.0.9", "2.2.2.2", b"ech")
    assert obs.get_stats()["tracked_pairs"] == 1
    audit.log_security_event = AsyncMock(side_effect=RuntimeError)
    assert await obs.observe("10.0.0.10", "3.3.3.3", b"ech") is True

    def _boom(b):
        raise ValueError("bad hello")

    monkeypatch.setattr(eo, "parse_ech_from_client_hello", _boom)
    assert await obs.observe("a", "b", b"x") is False
