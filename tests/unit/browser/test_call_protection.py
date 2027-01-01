from __future__ import annotations

import fnmatch
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, patch

import pytest

from api.browser import call_state
from api.detection.models import CorrelationType, PushProtectionRule

SESSION = {"session_id": "sess-phone", "username": "anna", "user_uuid": "u-anna"}


class _FakeDB:
    def __init__(self) -> None:
        self.data: dict[str, object] = {}
        self.ttl: dict[str, int | None] = {}
        self.users: dict[str, dict] = {}

    async def get(self, key):
        return self.data.get(key)

    async def set(self, key, value, expire=None):
        self.data[key] = value
        self.ttl[key] = expire
        return True

    async def set_nx(self, key, value, expire=None):
        if key in self.data:
            return False
        return await self.set(key, value, expire)

    async def delete(self, key):
        return self.data.pop(key, None) is not None

    async def keys(self, pattern="*"):
        return [k for k in self.data if fnmatch.fnmatchcase(k, pattern)]

    async def get_user_by_username(self, username):
        return self.users.get(username)


@pytest.fixture
def fake_db():
    fake = _FakeDB()
    with (
        patch("api.browser.call_state.db", fake),
        patch("api.detection.fraud_analyzer.db", fake),
        patch("api.browser.heartbeat.db", fake),
    ):
        yield fake


def _report(state, seq=1, kind="cellular", caps=None):
    return call_state.parse_report(
        {"state": state, "kind": kind, "seq": seq, "capabilities": caps or []}
    )


def test_parse_report_validates_and_keeps_only_known_detectors():
    assert call_state.parse_report({"state": "dialling"}) is None
    assert call_state.parse_report({"state": "active", "seq": -1}) is None
    assert call_state.parse_report({"state": "active", "seq": True}) is None
    assert call_state.parse_report("active") is None
    report = call_state.parse_report(
        {
            "state": "active",
            "kind": "satellite",
            "seq": 5,
            "unknown_caller": "yes",
            "capabilities": ["audio_mode", "x-ray", 3],
            "number": "+48 600 000 000",
        }
    )
    assert report == call_state.CallReport(
        "active", "unknown", None, 5, "android", ("audio_mode",)
    )


@pytest.mark.asyncio
async def test_call_start_refresh_and_end_with_tail(fake_db):
    now = datetime(2026, 10, 15, 12, 0, tzinfo=UTC)
    first = await call_state.record("anna", "s1", _report("ringing", 1), now)
    assert first == call_state.Outcome(changed=True, started=True)
    again = await call_state.record("anna", "s1", _report("ringing", 2), now)
    assert again == call_state.Outcome(changed=False, started=False)
    answered = await call_state.record("anna", "s1", _report("active", 3), now)
    assert answered == call_state.Outcome(changed=True, started=False)
    assert fake_db.ttl["browser:call:anna"] == call_state.state_ttl_seconds()
    assert fake_db.data["browser:call:anna"]["since"] == now.isoformat()

    later = now + timedelta(seconds=90)
    ended = await call_state.record("anna", "s1", _report("idle", 4), later)
    assert ended == call_state.Outcome(changed=False, started=False)
    rec = fake_db.data["browser:call:anna"]
    assert rec["state"] == "ended"
    assert fake_db.ttl["browser:call:anna"] == call_state.tail_seconds()
    assert call_state.counts(rec, later + timedelta(seconds=60))
    assert not call_state.counts(
        rec, later + timedelta(seconds=call_state.tail_seconds() + 1)
    )


@pytest.mark.asyncio
async def test_end_without_tail_moves_the_snapshot(fake_db):
    now = datetime(2026, 10, 15, 12, 0, tzinfo=UTC)
    with patch.object(call_state, "tail_seconds", return_value=0):
        await call_state.record("anna", "s1", _report("active"), now)
        ended = await call_state.record("anna", "s1", _report("ended", 2), now)
    assert ended.changed
    assert "browser:call:anna" not in fake_db.data


@pytest.mark.asyncio
async def test_a_killed_app_lets_the_call_lapse(fake_db):
    now = datetime(2026, 10, 15, 12, 0, tzinfo=UTC)
    await call_state.record("anna", "s1", _report("active"), now)
    rec = fake_db.data["browser:call:anna"]
    assert call_state.in_call(rec, now + timedelta(seconds=60))
    assert not call_state.in_call(
        rec, now + timedelta(seconds=call_state.state_ttl_seconds() + 1)
    )


@pytest.mark.asyncio
async def test_another_phone_idle_does_not_end_the_call(fake_db):
    now = datetime(2026, 10, 15, 12, 0, tzinfo=UTC)
    await call_state.record("anna", "phone", _report("active"), now)
    await call_state.record("anna", "tablet", _report("idle"), now)
    assert fake_db.data["browser:call:anna"]["state"] == "active"


@pytest.mark.asyncio
async def test_out_of_order_report_is_ignored(fake_db):
    now = datetime(2026, 10, 15, 12, 0, tzinfo=UTC)
    await call_state.record("anna", "s1", _report("active", 10), now)
    stale = await call_state.record("anna", "s1", _report("ended", 9), now)
    assert stale == call_state.Outcome(changed=False, started=False)
    assert fake_db.data["browser:call:anna"]["state"] == "active"


@pytest.mark.asyncio
async def test_off_forgets_the_pulse_and_the_call(fake_db):
    now = datetime(2026, 10, 15, 12, 0, tzinfo=UTC)
    await call_state.record("anna", "s1", _report("active"), now)
    assert "browser:call_pulse:s1" in fake_db.data
    out = await call_state.record("anna", "s1", _report("off", 2), now)
    assert out.changed
    assert "browser:call_pulse:s1" not in fake_db.data
    assert "browser:call:anna" not in fake_db.data


@pytest.mark.asyncio
async def test_protection_status_active_then_stale(fake_db):
    now = datetime(2026, 10, 15, 12, 0, tzinfo=UTC)
    await call_state.record(
        "anna", "s1", _report("idle", caps=["audio_mode", "voice_playback"]), now
    )
    await call_state.record("bob", "s2", _report("idle"), now)
    rows = await call_state.protection_status("anna", now + timedelta(minutes=5))
    assert rows == [
        {
            "session_id": "s1",
            "status": "active",
            "last_report_seconds": 300,
            "capabilities": ["audio_mode", "voice_playback"],
        }
    ]
    late = now + timedelta(seconds=3 * call_state.pulse_seconds())
    assert (await call_state.protection_status("anna", late))[0]["status"] == "stale"


@pytest.mark.asyncio
async def test_forget_person_erases_only_that_person(fake_db):
    now = datetime(2026, 10, 15, 12, 0, tzinfo=UTC)
    await call_state.record("anna", "s1", _report("active"), now)
    await call_state.record("bob", "s2", _report("active"), now)
    await call_state.forget_person("anna")
    assert set(fake_db.data) == {"browser:call:bob", "browser:call_pulse:s2"}


def test_call_keys_are_encrypted_at_rest():
    from api.core.db_utils.constants import SENSITIVE_KEY_PREFIXES

    for prefix in (call_state.CALL_PREFIX, call_state.PULSE_PREFIX, "fraud:call_hit:"):
        assert prefix in SENSITIVE_KEY_PREFIXES


def _listener_client():
    from fastapi.testclient import TestClient

    from api.browser.listener import create_browser_api_app

    return TestClient(create_browser_api_app(), base_url="https://gadnet:8445")


@pytest.fixture
def route_env(fake_db):
    with (
        patch("api.browser.routes._limited", AsyncMock(return_value=False)),
        patch("api.browser.events.notify_browser_policy_dirty") as dirty,
        patch(
            "api.detection.fraud_analyzer.fraud_analyzer.on_call_started",
            AsyncMock(return_value=0),
        ) as started,
        patch(
            "api.browser.routes.audit_logger.log_security_event", AsyncMock()
        ) as audit,
    ):
        yield fake_db, dirty, started, audit


def test_call_state_needs_the_paired_browser(route_env):
    fake_db, _dirty, _started, _audit = route_env
    response = _listener_client().post("/browser/call-state", json={"state": "active"})
    assert response.status_code == 401
    assert not fake_db.data


def test_call_state_from_the_paired_phone(route_env):
    fake_db, dirty, started, audit = route_env
    client = _listener_client()
    with patch(
        "api.browser.listener.resolve_certificate", AsyncMock(return_value=SESSION)
    ):
        response = client.post(
            "/browser/call-state",
            json={"state": "active", "kind": "cellular", "seq": 1},
        )
        assert response.status_code == 200, response.text[:300]
        body = response.json()
        assert body["refresh_seconds"] == 60
        assert body["pulse_seconds"] == call_state.pulse_seconds()
        assert fake_db.data["browser:call:anna"]["session_id"] == "sess-phone"
        dirty.assert_called_once_with(["anna"], reason="call_state")
        started.assert_awaited_once_with("anna")
        assert audit.await_args.kwargs["event_type"] == "fraud_call_started"

        refused = client.post("/browser/call-state", json={"state": "dialling"})
        assert refused.status_code == 422


def test_call_state_is_404_when_switched_off(route_env):
    with (
        patch.object(call_state, "enabled", return_value=False),
        patch(
            "api.browser.listener.resolve_certificate", AsyncMock(return_value=SESSION)
        ),
    ):
        response = _listener_client().post(
            "/browser/call-state", json={"state": "active"}
        )
    assert response.status_code == 404
    assert response.json()["error"] == "call_protection_disabled"


def test_call_state_path_is_on_every_credential_list():
    from api.auth import middleware as auth_mw
    from api.browser import listener
    from api.infrastructure.middleware.csrf import exempt

    assert "/browser/call-state" in listener.CREDENTIAL_PATHS
    assert "/browser/call-state" in auth_mw._BROWSER_TUNNEL_PATHS
    assert any(
        "/browser/call-state" in v
        for v in vars(exempt).values()
        if isinstance(v, tuple)
    )


def _rule(**kw) -> PushProtectionRule:
    kw.setdefault("trigger_domain", "mbank.pl")
    kw.setdefault("correlation_type", CorrelationType.PERSON_CALL)
    return PushProtectionRule(name="Bank", **kw)


@pytest.fixture
def analyzer(fake_db):
    from api.detection.fraud_analyzer import FraudAnalyzer

    fa = FraudAnalyzer()
    fa._send_webpush = AsyncMock()  # type: ignore[method-assign]
    fa._trigger_conditional_block = AsyncMock()  # type: ignore[method-assign]
    return fa


def _in_call(fake_db, username="anna", session="s-phone"):
    fake_db.data[f"browser:call:{username}"] = {
        "state": "active",
        "kind": "cellular",
        "session_id": session,
        "since": datetime.now(UTC).isoformat(),
        "updated_at": datetime.now(UTC).isoformat(),
    }


@pytest.mark.asyncio
async def test_bank_on_the_laptop_during_a_call_on_the_phone(analyzer, fake_db):
    rule = _rule()
    analyzer._get_rules = AsyncMock(return_value=[rule])
    _in_call(fake_db)
    analyzer._addresses_by_person = AsyncMock(
        return_value={"anna": ["192.168.1.30", "192.168.1.50"], "bob": ["192.168.1.60"]}
    )
    await analyzer.check_fraud_trigger("online.mbank.pl", "192.168.1.50")
    analyzer._send_webpush.assert_awaited_once()
    args, kwargs = analyzer._send_webpush.await_args
    assert args[:2] == ("192.168.1.50", rule)
    assert set(kwargs["callers"]) == {"anna"}
    await analyzer.check_fraud_trigger("mbank.pl", "192.168.1.50")
    assert analyzer._send_webpush.await_count == 1


@pytest.mark.asyncio
async def test_no_call_no_alert_but_the_hit_is_remembered(analyzer, fake_db):
    analyzer._get_rules = AsyncMock(return_value=[_rule()])
    analyzer._addresses_by_person = AsyncMock(return_value={"anna": ["10.0.0.5"]})
    await analyzer.check_fraud_trigger("mbank.pl", "10.0.0.5")
    analyzer._send_webpush.assert_not_awaited()
    hits = fake_db.data["fraud:call_hit:ip:10.0.0.5"]
    assert hits[0]["domain"] == "mbank.pl"
    assert fake_db.ttl["fraud:call_hit:ip:10.0.0.5"] == call_state.lookback_seconds()


@pytest.mark.asyncio
async def test_someone_else_on_the_phone_is_not_a_match(analyzer, fake_db):
    analyzer._get_rules = AsyncMock(return_value=[_rule()])
    _in_call(fake_db, username="bob")
    analyzer._addresses_by_person = AsyncMock(
        return_value={"anna": ["10.0.0.5"], "bob": ["10.0.0.9"]}
    )
    await analyzer.check_fraud_trigger("mbank.pl", "10.0.0.5")
    analyzer._send_webpush.assert_not_awaited()


@pytest.mark.asyncio
async def test_gateway_names_the_person_without_the_address_map(analyzer, fake_db):
    analyzer._get_rules = AsyncMock(return_value=[_rule()])
    _in_call(fake_db)
    analyzer._addresses_by_person = AsyncMock(return_value={})
    await analyzer.check_fraud_trigger(
        "mbank.pl", "100.64.0.7", source="gateway", username="anna"
    )
    assert set(analyzer._send_webpush.await_args.kwargs["callers"]) == {"anna"}
    assert "fraud:call_hit:user:anna" in fake_db.data


@pytest.mark.asyncio
async def test_kill_switch_still_cuts_without_a_call(analyzer, fake_db):
    rule = _rule(blocked_domains=["anydesk.com"])
    analyzer._get_rules = AsyncMock(return_value=[rule])
    analyzer._addresses_by_person = AsyncMock(return_value={})
    await analyzer.check_fraud_trigger("mbank.pl", "10.0.0.5")
    analyzer._trigger_conditional_block.assert_awaited_once_with("10.0.0.5", rule)
    assert analyzer._send_webpush.await_args.kwargs["callers"] == {}


@pytest.mark.asyncio
async def test_call_after_the_bank_reports_the_earlier_hit(analyzer, fake_db):
    rule = _rule()
    other = _rule(correlation_type=CorrelationType.NONE, trigger_domain="pko.pl")
    analyzer._get_rules = AsyncMock(return_value=[rule, other])
    analyzer._addresses_by_person = AsyncMock(return_value={"anna": ["10.0.0.5"]})
    await analyzer.check_fraud_trigger("mbank.pl", "10.0.0.5")
    analyzer._send_webpush.reset_mock()
    _in_call(fake_db)

    assert await analyzer.on_call_started("anna") == 1
    args, kwargs = analyzer._send_webpush.await_args
    assert args[:2] == ("10.0.0.5", rule)
    assert kwargs["source"] == "call_start"
    assert set(kwargs["callers"]) == {"anna"}
    assert await analyzer.on_call_started("anna") == 0


@pytest.mark.asyncio
async def test_person_map_failure_names_nobody(analyzer, fake_db):
    analyzer._get_rules = AsyncMock(return_value=[_rule()])
    _in_call(fake_db)
    with patch(
        "api.network.dns_filter.category_manager.category_manager._build_zone_inputs",
        AsyncMock(side_effect=RuntimeError("zones down")),
    ):
        await analyzer.check_fraud_trigger("mbank.pl", "10.0.0.5")
    analyzer._send_webpush.assert_not_awaited()


@pytest.mark.asyncio
async def test_person_map_is_reused(analyzer, fake_db):
    with patch(
        "api.network.dns_filter.category_manager.category_manager._build_zone_inputs",
        AsyncMock(return_value=({}, {}, {"anna": ["10.0.0.5"]})),
    ) as build:
        assert await analyzer._addresses_by_person() == {"anna": ["10.0.0.5"]}
        assert await analyzer._addresses_by_person() == {"anna": ["10.0.0.5"]}
    assert build.await_count == 1


@pytest.mark.asyncio
async def test_call_alert_reaches_the_persons_devices(fake_db):
    from api.detection.fraud_analyzer import FraudAnalyzer

    fake_db.users["anna"] = {"uuid": "u-anna"}
    fa = FraudAnalyzer()
    with (
        patch(
            "api.detection.fraud_analyzer.active_admin_uuids",
            AsyncMock(return_value=frozenset({"u-admin"})),
        ),
        patch(
            "api.detection.fraud_analyzer.notify_targets", AsyncMock(return_value=2)
        ) as notify,
        patch(
            "api.detection.fraud_analyzer.audit_logger.log_security_event", AsyncMock()
        ) as audit,
    ):
        await fa._send_webpush(
            "10.0.0.5", _rule(), source="dns", callers={"anna": {"kind": "cellular"}}
        )
    kwargs = notify.await_args.kwargs
    assert "phone call" in kwargs["title"]
    assert "anna" in kwargs["body"]
    assert kwargs["subject_users"] == frozenset({"u-anna"})
    predicate = kwargs["predicate"]
    assert predicate({"user_uuid": "u-anna", "client_ip": "192.168.1.30"})
    assert predicate({"user_uuid": "u-admin"})
    assert not predicate({"user_uuid": "u-bob", "client_ip": "192.168.1.31"})
    assert audit.await_args.kwargs["details"]["call_of"] == ["anna"]


def test_empty_address_never_matches_address_less_subscriptions():
    from api.infrastructure.notifications.dispatch import admin_source_ip_or_users

    predicate = admin_source_ip_or_users(frozenset(), "", frozenset({"u-anna"}))
    assert not predicate({"user_uuid": "guest:1"})
    assert not predicate({"user_uuid": "guest:1", "client_ip": ""})
    assert predicate({"user_uuid": "u-anna"})


@pytest.mark.asyncio
async def test_snapshot_fraud_protection_block(fake_db):
    from api.browser import policy
    from api.detection.fraud_analyzer import fraud_analyzer

    rules = [
        _rule(trigger_domain="MBank.pl.", blocked_domains=["AnyDesk.com", ""]),
        _rule(trigger_domain="pko.pl", blocked_domains=["teamviewer.com"]),
    ]
    with patch.object(fraud_analyzer, "enabled_rules", AsyncMock(return_value=rules)):
        quiet = await policy.fraud_protection_block("anna")
        _in_call(fake_db)
        calling = await policy.fraud_protection_block("anna")
    assert quiet["trigger_domains"] == ["mbank.pl", "pko.pl"]
    assert quiet["remote_tool_domains"] == ["anydesk.com", "teamviewer.com"]
    assert quiet["call_active"] is False
    assert calling["call_active"] is True
    assert calling["refresh_seconds"] == call_state.REFRESH_SECONDS


@pytest.mark.asyncio
async def test_snapshot_block_degrades_without_rules(fake_db):
    from api.browser import policy
    from api.detection.fraud_analyzer import fraud_analyzer

    with patch.object(
        fraud_analyzer, "enabled_rules", AsyncMock(side_effect=RuntimeError("down"))
    ):
        block = await policy.fraud_protection_block("anna")
    assert block["trigger_domains"] == []
    assert block["call_protection"] is True


@pytest.mark.asyncio
async def test_silent_call_protection_alerts_the_admin_once(fake_db):
    from api.browser import heartbeat

    now = datetime(2026, 10, 15, 12, 0, tzinfo=UTC)
    old = (now - timedelta(seconds=3 * call_state.pulse_seconds())).isoformat()
    fake_db.data["browser:call_pulse:s1"] = {"username": "kid", "at": old}
    fake_db.data["browser:session:s1"] = {"session_id": "s1", "username": "kid"}
    fake_db.data["browser:session_seen:s1"] = {"ip": "10.0.0.7", "at": now.isoformat()}
    fake_db.data["browser:call_pulse:s2"] = {"username": "adult", "at": old}
    fake_db.data["browser:session:s2"] = {"session_id": "s2", "username": "adult"}
    fake_db.data["browser:session_seen:s2"] = {"ip": "10.0.0.8", "at": now.isoformat()}
    fake_db.data["browser:call_pulse:s3"] = {"username": "kid", "at": now.isoformat()}
    fake_db.data["browser:session:s3"] = {"session_id": "s3", "username": "kid"}

    async def monitored(username):
        return username == "kid"

    with (
        patch.object(heartbeat, "_monitored", monitored),
        patch.object(heartbeat, "address_is_live", AsyncMock(return_value=True)),
        patch.object(heartbeat, "_notify_call_protection", AsyncMock()) as notify,
    ):
        assert await heartbeat.check_silent_call_protection(now) == ["s1"]
        assert await heartbeat.check_silent_call_protection(now) == []
    notify.assert_awaited_once()


@pytest.mark.asyncio
async def test_silent_call_protection_skips_a_phone_away_from_home(fake_db):
    from api.browser import heartbeat

    now = datetime(2026, 10, 15, 12, 0, tzinfo=UTC)
    old = (now - timedelta(hours=2)).isoformat()
    fake_db.data["browser:call_pulse:s1"] = {"username": "kid", "at": old}
    fake_db.data["browser:session:s1"] = {"session_id": "s1", "username": "kid"}
    fake_db.data["browser:session_seen:s1"] = {"ip": "10.0.0.7", "at": old}
    with (
        patch.object(heartbeat, "_monitored", AsyncMock(return_value=True)),
        patch.object(heartbeat, "address_is_live", AsyncMock(return_value=False)),
    ):
        assert await heartbeat.check_silent_call_protection(now) == []


def test_call_protection_alert_is_in_the_catalogue():
    from api.infrastructure.notifications.alert_catalog import ALERTS_BY_ID

    assert ALERTS_BY_ID["call_protection_silent"].group == "household"


@pytest.mark.asyncio
async def test_gateway_hands_an_opened_host_to_push_protection_once():
    import asyncio

    from api.browser import gateway
    from api.detection.fraud_analyzer import fraud_analyzer

    gateway._fraud_checked.clear()
    with patch.object(fraud_analyzer, "check_fraud_trigger", AsyncMock()) as check:
        gateway._check_fraud("10.0.0.5", "online.mbank.pl", "anna")
        gateway._check_fraud("10.0.0.5", "online.mbank.pl", "anna")
        gateway._check_fraud(None, "online.mbank.pl", "anna")
        await asyncio.gather(*gateway._fraud_tasks)
    check.assert_awaited_once_with(
        "online.mbank.pl", "10.0.0.5", source="gateway", username="anna"
    )
    gateway._fraud_checked.clear()
