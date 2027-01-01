from __future__ import annotations

import asyncio
import time
from unittest.mock import AsyncMock, patch

import pytest
from _cov_middleware_helpers import FakeDb, RaisingDb

from api.infrastructure.middleware.rate_limiting import enhanced as enh
from api.infrastructure.middleware.rate_limiting import limiter as lim

Level = enh.AuthRateLimitLevel


@pytest.fixture
def patch_webauthn_rate_limit():
    pass


@pytest.fixture
def fake_db(monkeypatch):
    db = FakeDb(None)
    monkeypatch.setattr(enh, "db", db)
    monkeypatch.setattr(lim, "db", db)
    return db


@pytest.fixture
def rl(monkeypatch, tmp_path, fake_db):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setenv("ZT_DATA_DIR", str(tmp_path))
    return enh.EnhancedAuthRateLimiter()


@pytest.fixture
def not_pre_admin():
    with patch(
        "api.infrastructure.setup.is_pre_admin_phase", AsyncMock(return_value=False)
    ):
        yield


def test_init_parses_tiers_and_thresholds(rl):
    login = rl.auth_limits["login"]
    assert login["critical"][0] == 1
    assert login["critical"][1] >= 300
    assert rl.auth_limits["webauthn"]["normal"][1] > 0
    assert set(rl.failure_thresholds) == {"elevated", "high", "critical", "blocked"}
    assert set(rl.block_durations) >= {"temporary", "permanent"}


def test_init_falls_back_to_system_values(monkeypatch, tmp_path, fake_db):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    with patch("api.core.config.get_config", side_effect=RuntimeError("no config")):
        limiter = enh.EnhancedAuthRateLimiter()
    assert limiter.failure_thresholds["blocked"] >= 1
    assert limiter.block_durations["temporary"] > 0


async def test_pre_admin_phase_bypass(rl):
    with patch(
        "api.infrastructure.setup.is_pre_admin_phase", AsyncMock(return_value=True)
    ):
        allowed, details = await rl.check_auth_rate_limit("1.1.1.1", "login")
    assert allowed is True
    assert details["reason"] == "pre_admin_phase_bypass"


async def test_permanently_blocked(rl, fake_db, not_pre_admin):
    fake_db.store["permanent_blocklist:2.2.2.2"] = {"reason": "x"}
    allowed, details = await rl.check_auth_rate_limit("2.2.2.2", "login")
    assert (allowed, details["reason"]) == (False, "permanently_blocked")


async def test_honeypot_blocks_and_records(rl, fake_db, not_pre_admin):
    allowed, details = await rl.check_auth_rate_limit(
        "3.3.3.3", "login", {"username": "Administrator", "password": "x"}
    )
    assert (allowed, details["reason"]) == (False, "honeypot_triggered")
    assert fake_db.store["threat_level:3.3.3.3"]["level"] == "blocked"
    assert fake_db.store["permanent_blocklist:3.3.3.3"]["reason"] == (
        "honeypot_triggered"
    )


async def test_suspicious_user_agent_is_honeypot(rl):
    assert await rl._check_honeypot({"user_agent": "EvilScanner/1.0"}) is True
    assert await rl._check_honeypot({"username": "alice", "user_agent": "Firefox"}) is (
        False
    )
    assert await rl._check_honeypot({"username": None}) is False


async def test_high_threat_level_denied(rl, fake_db, not_pre_admin):
    fake_db.store["threat_level:4.4.4.4"] = {"level": "high"}
    allowed, details = await rl.check_auth_rate_limit("4.4.4.4", "webauthn")
    assert allowed is False
    assert details == {
        "allowed": False,
        "reason": "threat_level_block",
        "threat_level": "high",
        "message": "Access denied due to high threat level",
    }


async def test_normal_allowed_then_rate_limited_escalates(rl, fake_db, not_pre_admin):
    rl.auth_limits["login"]["normal"] = (1, 60)
    allowed, details = await rl.check_auth_rate_limit("5.5.5.5", "unknown-type")
    assert allowed is True and details["threat_level"] == "normal"

    allowed, details = await rl.check_auth_rate_limit("5.5.5.5", "unknown-type")
    assert allowed is False
    assert details["reason"] == "rate_limit_exceeded"
    assert fake_db.store["threat_level:5.5.5.5"]["level"] == "elevated"


async def test_unconfirmed_counter_denies_login_without_escalation(
    rl, fake_db, not_pre_admin
):
    with patch.object(fake_db, "set", AsyncMock(return_value=False)) as save:
        allowed, details = await rl.check_auth_rate_limit("5.5.5.6", "login")

    assert allowed is False
    assert details["reason"] == "rate_limit_error"
    save.assert_awaited_once()
    assert save.await_args.args[0] == "rate_limit:sliding:auth:login:5.5.5.6"
    assert not fake_db.store


async def test_elevated_level_gets_progressive_delay(rl, fake_db, not_pre_admin):
    fake_db.store["threat_level:6.6.6.6"] = {"level": "elevated"}
    fake_db.store["auth_attempts:6.6.6.6"] = 3
    allowed, details = await rl.check_auth_rate_limit("6.6.6.6", "certificate")
    assert allowed is False
    assert details["reason"] == "progressive_delay"
    assert details["delay_seconds"] == 16


async def test_check_errors_fail_closed(rl, not_pre_admin):
    with patch.object(rl, "_is_permanently_blocked", side_effect=RuntimeError("x")):
        allowed, details = await rl.check_auth_rate_limit("7.7.7.7", "login")
    assert (allowed, details["reason"]) == (False, "rate_limit_error")


async def test_record_failures_escalate_to_blocklist(rl, fake_db):
    rl.failure_thresholds = {"elevated": 1, "high": 2, "critical": 3, "blocked": 4}
    seen = []
    for _ in range(4):
        await rl.record_auth_failure("8.8.8.8", "login", reason="bad pin")
        seen.append(fake_db.store["threat_level:8.8.8.8"]["level"])
    assert seen == ["elevated", "high", "critical", "blocked"]
    assert fake_db.store["auth_failures:8.8.8.8"]["count"] == 4
    assert "permanent_blocklist:8.8.8.8" in fake_db.store


async def test_record_success_steps_down(rl, fake_db):
    fake_db.store["threat_level:9"] = {"level": "high"}
    fake_db.store["auth_failures:9"] = {"count": 3}
    await rl.record_auth_success("9")
    assert "auth_failures:9" not in fake_db.store
    assert fake_db.store["threat_level:9"]["level"] == "elevated"
    await rl.record_auth_success("9")
    assert fake_db.store["threat_level:9"]["level"] == "normal"


async def test_record_success_keeps_critical(rl, fake_db):
    fake_db.store["threat_level:c"] = {"level": "critical"}
    fake_db.store["auth_failures:c"] = {"count": 30}
    await rl.record_auth_success("c")
    assert fake_db.store["auth_failures:c"] == {"count": 30}


async def test_escalation_chain_reaches_blocked(rl, fake_db):
    fake_db.store["threat_level:e"] = {"level": "critical"}
    await rl._escalate_threat_level("e")
    assert fake_db.store["threat_level:e"]["level"] == "blocked"
    assert fake_db.store["permanent_blocklist:e"]["reason"] == "rate_limit_escalation"


async def test_threat_cache_hit_and_expiry(rl, fake_db):
    fake_db.store["threat_level:k"] = {"level": "elevated"}
    assert await rl._get_threat_level("k") == Level.ELEVATED
    fake_db.store["threat_level:k"] = {"level": "high"}
    assert await rl._get_threat_level("k") == Level.ELEVATED
    rl._threat_level_cache["k"] = (Level.ELEVATED, time.monotonic() - 100)
    assert await rl._get_threat_level("k") == Level.HIGH


async def test_threat_cache_limits_live_entries_on_reads_and_writes(rl):
    rl.MAX_THREAT_CACHE_SIZE = 2
    for identifier in ("a", "b", "a", "c"):
        assert await rl._get_threat_level(identifier) == Level.NORMAL
    assert list(rl._threat_level_cache) == ["a", "c"]

    await rl._set_threat_level("d", Level.HIGH)
    assert list(rl._threat_level_cache) == ["c", "d"]


async def test_threat_cache_does_not_replace_a_newer_write(rl, fake_db, monkeypatch):
    started = asyncio.Event()
    resume = asyncio.Event()

    async def read(key):
        previous = fake_db.store.get(key)
        started.set()
        await resume.wait()
        return previous

    monkeypatch.setattr(fake_db, "get", read)
    pending = asyncio.create_task(rl._get_threat_level("user"))
    await started.wait()
    await rl._set_threat_level("user", Level.HIGH)
    resume.set()
    assert await pending == Level.HIGH
    assert await rl._get_threat_level("user") == Level.HIGH


async def test_webauthn_reuses_the_runtime_limiter():
    from api.auth.webauthn.manager import WebAuthnManager

    manager = WebAuthnManager()
    getter = enh.get_enhanced_auth_rate_limiter
    getter.cache_clear()
    try:
        with patch.object(enh, "EnhancedAuthRateLimiter") as constructor:
            check = AsyncMock(return_value=(True, {}))
            constructor.return_value.check_auth_rate_limit = check
            assert await manager._check_rate_limit("user", "authentication")
            assert await manager._check_rate_limit("user", "registration")
            constructor.assert_called_once_with(base_limiter=lim.unified_rate_limiter)
            assert check.await_count == 2
    finally:
        getter.cache_clear()


async def test_db_failures_degrade_safely(rl, monkeypatch):
    monkeypatch.setattr(enh, "db", RaisingDb(None))
    assert await rl._get_threat_level("z") == Level.NORMAL
    assert await rl._is_permanently_blocked("z") is False
    assert await rl._calculate_progressive_delay("z", Level.ELEVATED) == 0
    await rl._set_threat_level("z", Level.HIGH)
    await rl._add_to_blocklist("z", "r")
    await rl.record_auth_failure("z", "login")
    assert "z" not in rl._threat_level_cache
    assert await rl.get_rate_limit_status("z") == {}


async def test_record_success_and_honeypot_handler_errors(rl):
    with patch.object(rl, "_get_threat_level", side_effect=RuntimeError("x")):
        assert await rl.record_auth_success("q") is None
    with patch.object(rl, "_set_threat_level", side_effect=RuntimeError("x")):
        assert await rl._handle_honeypot_detection("q") is None


async def test_rate_limit_status(rl, fake_db):
    fake_db.store["auth_failures:s"] = {"count": 2}
    fake_db.store["threat_level:s"] = {"level": "elevated"}
    status = await rl.get_rate_limit_status("s")
    assert status["failure_count"] == 2
    assert status["threat_level"] == "elevated"
    assert status["is_blocked"] is False

    empty = await rl.get_rate_limit_status("none")
    assert empty["failure_count"] == 0


async def test_progressive_delay_capped(rl, fake_db):
    fake_db.store["auth_attempts:p"] = 50
    assert await rl._calculate_progressive_delay("p", Level.CRITICAL) == 300
