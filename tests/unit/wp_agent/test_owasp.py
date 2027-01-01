from __future__ import annotations

import json
import time
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock

import pytest

from api.wp_agent import ingest, owasp, platform_versions, store, vulnerabilities
from api.wp_agent.downloads import BadAnswerError
from api.wp_agent.models import SensorStatus, WPAgentRecord

AGENT = "550e8400-e29b-41d4-a716-446655440778"
NOW = datetime.now(UTC).isoformat(timespec="seconds")
CORE = {"6.4.1": "insecure", "7.1.5": "outdated", "7.2": "latest"}
PHP = [
    {"cycle": "8.4", "eol": "2099-12-31"},
    {"cycle": "7.4", "eol": "2022-11-28"},
    {"cycle": "9.9", "eol": False},
]
RELEASES = {
    "8.4.3": {"tags": []},
    "8.4.2": {"tags": ["security"]},
    "8.4.1": {"tags": ["security"]},
    "8.3.10": {"tags": ["security"]},
    "8.3.9": {"tags": ["security"]},
}


class FakeDB:
    def __init__(self) -> None:
        self.data: dict[str, object] = {}
        self.durable: list[str] = []

    async def get(self, key):
        return self.data.get(key)

    async def set(self, key, value, expire=None, durable=True, **_kw):
        self.data[key] = value
        if durable:
            self.durable.append(key)
        return True

    async def set_nx(self, key, value, expire=None, **_kw):
        return False if key in self.data else await self.set(key, value)

    async def delete(self, key):
        return self.data.pop(key, None) is not None


@pytest.fixture
async def host(monkeypatch):
    fake = FakeDB()
    for module in (store, vulnerabilities, platform_versions, ingest):
        monkeypatch.setattr(module, "db", fake)
    monkeypatch.setattr(ingest, "request_vulnerability_check", lambda: None)
    fake.audit = AsyncMock()
    fake.push = AsyncMock()
    monkeypatch.setattr(ingest.audit_logger, "log_security_event", fake.audit)
    monkeypatch.setattr(ingest, "_push_admin_alert", fake.push)
    monkeypatch.setattr(platform_versions, "_retry_after", {})
    conf = {"WP_AGENT_ENABLED": True}
    monkeypatch.setattr(
        "api.core.config._get_system_value", lambda k, d=None, t=None: conf.get(k, d)
    )
    fake.data[platform_versions._KEY] = platform_versions.PlatformVersions(
        core=CORE,
        core_checked_at=time.time(),
        php=platform_versions.read_php(json.dumps(PHP).encode()),
        php_checked_at=time.time(),
        php_fixes=platform_versions.read_php_fixes(json.dumps(RELEASES).encode()),
        php_fixes_checked_at=time.time(),
    ).model_dump_json()
    await store.save_agent(
        WPAgentRecord(
            agent_id=AGENT,
            label="Shop",
            status="online",
            created_by="admin",
            created_at=NOW,
        )
    )
    return fake


_seq = 0


async def _send(**fields) -> None:
    global _seq
    _seq += 1
    batch, rejected = ingest.parse_telemetry(
        {
            "seq": _seq,
            "boot_id": "boot-c-1",
            "timestamp": NOW,
            "host": {"hostname": "h", "wp_version": "7.2", "php_version": "8.4.2"}
            | fields.pop("host", {}),
        }
        | fields
    )
    assert rejected == []
    await ingest.ingest_telemetry_batch(AGENT, batch)


def _posture(state: str = "pass", **changed: str) -> list[dict]:
    items = [{"check": c, "state": changed.get(c, state)} for c in owasp.SETTINGS]
    web = {"requests": 90, "counts": {"sql_injection": 4}}
    return [{"site_id": "s", "items": items, "web": web}]


async def _report() -> dict:
    record = await store.get_agent(AGENT)
    report = await owasp.owasp_report(record)
    return {c.id: c for c in report.categories} | {"report": report}


async def _healthy() -> None:
    await _send(
        posture=_posture(),
        inventory={
            "items": [
                {"site_id": "s", "kind": "plugin", "slug": "shop", "version": "1.0"}
            ]
        },
    )
    known = vulnerabilities._Known(listed=True, checked_at=time.time())
    await store.db.set("wp_agent:vulndb:plugin:shop", known.model_dump_json())
    async with store.edit_agent(AGENT) as edit:
        edit.record.sensors = [
            SensorStatus(name=n, state="ok") for n in owasp._ALL_SENSORS
        ]
        edit.record.release_ok = True
        edit.record.pinned_baseline_hash = edit.record.latest_baseline_hash = "a" * 64


async def test_a_healthy_host_is_ok_and_design_is_never_judged(host) -> None:
    await _healthy()
    got = await _report()
    states = {k: v.state for k, v in got.items() if k != "report"}
    assert states.pop("A06") == "not_checkable"
    assert set(states.values()) == {"ok"}, states
    assert got["report"].attempts.counts == {"sql_injection": 4}


async def test_a_host_that_said_nothing_is_not_ok(host) -> None:
    host.data.pop(platform_versions._KEY)
    got = await _report()
    assert got["report"].posture_at is None
    assert got["report"].attempts is None
    assert not {c.state for k, c in got.items() if k != "report"} & {"ok"}


async def test_old_checks_prove_nothing(host) -> None:
    await _healthy()
    key = f"wp_agent:posture:{AGENT}"
    stored = json.loads(host.data[key])
    old = datetime.now(UTC) - timedelta(days=3)
    stored["sites"]["s"]["received_at"] = old.isoformat()
    host.data[key] = json.dumps(stored)
    got = await _report()
    assert got["report"].stale
    assert got["report"].attempts is None
    assert got["A04"].state == "unchecked"


@pytest.mark.parametrize("code", sorted(owasp.SETTINGS))
async def test_a_weak_setting_shows_in_its_category(host, code: str) -> None:
    await _healthy()
    await _send(posture=_posture(**{code: "fail"}))
    got = await _report()
    check = owasp.SETTINGS[code]
    want = "problem" if check.severity == "high" else "attention"
    assert got[check.category].state == want
    assert got[check.category].findings[0].code == code
    others = [
        c.state for k, c in got.items() if k not in ("report", "A06", check.category)
    ]
    assert set(others) == {"ok"}
    assert (await store.list_alerts(AGENT))[0] == 0, "a setting is not an event"


async def test_a_blind_sensor_makes_its_categories_partial(host) -> None:
    await _healthy()
    async with store.edit_agent(AGENT) as edit:
        edit.record.sensors = [s for s in edit.record.sensors if s.name != "web_log"]
    got = await _report()
    assert {k for k, c in got.items() if k != "report" and c.state == "partial"} == {
        "A01",
        "A05",
        "A07",
        "A09",
        "A10",
    }
    async with store.edit_agent(AGENT) as edit:
        edit.record.sensors.append(SensorStatus(name="web_log", state="error"))
    assert (await _report())["A09"].state == "problem"


async def test_web_events_name_addresses_in_the_alert_only(host) -> None:
    await _healthy()
    event = {
        "event_id": "web_1",
        "site_id": "s",
        "severity": "high",
        "type": "login_after_guessing",
        "count": 40,
        "remote_addrs": ["203.0.113.9"],
        "observed_at": NOW,
    }
    guess = event | {
        "event_id": "web_2",
        "severity": "medium",
        "type": "password_guessing",
        "path": "/wp-login.php",
    }
    await _send(web_anomalies=[event, guess])
    _, alerts = await store.list_alerts(AGENT)
    assert {tuple(a.remote_addrs) for a in alerts} == {("203.0.113.9",)}
    assert "203.0.113.9" not in str(host.audit.await_args_list)
    assert "203.0.113.9" not in str(host.push.await_args_list)
    host.push.assert_awaited_once()
    assert host.push.await_args.kwargs["alert_id"] == "wp_agent_web"
    got = await _report()
    assert got["A07"].state == "problem"
    assert [f.code for f in got["A07"].findings[:2]] == [
        "login_after_guessing",
        "password_guessing",
    ]


async def test_insecure_wordpress_raises_one_alert_until_the_update(
    host, monkeypatch
) -> None:
    monkeypatch.setattr(platform_versions, "refresh", AsyncMock(return_value=False))
    monkeypatch.setattr(vulnerabilities, "_refresh", AsyncMock())
    await _healthy()
    await _send(host={"wp_version": "6.4.1", "php_version": "7.4.33"})
    assert await ingest.check_vulnerabilities() == 1
    assert await ingest.check_vulnerabilities() == 0
    got = await _report()
    assert got["A03"].state == "problem"
    assert {f.code for f in got["A03"].findings if f.state == "fail"} == {
        "wordpress_version",
        "php_version",
    }
    await _send(host={"wp_version": "7.1.5"})
    await ingest.check_vulnerabilities()
    _, [alert] = await store.list_alerts(AGENT)
    assert alert.acknowledged
    assert alert.reason == "insecure_wordpress"
    assert (await _report())["A03"].state == "attention"
    await _send(host={"wp_version": "7.3-beta1"})
    assert (await _report())["A03"].state == "partial"


@pytest.mark.parametrize(
    ("version", "source", "state"),
    [
        ("8.3.9", "own", "fail"),
        ("8.3.9", "package", "unknown"),
        ("8.3.9", "", "unknown"),
        ("8.3.10", "own", "pass"),
        ("8.4.2", "own", "pass"),
        ("strange", "own", "unknown"),
    ],
)
async def test_missing_php_fixes_are_not_called_supported(
    host, version, source, state
) -> None:
    await _healthy()
    await _send(host={"php_version": version, "php_source": source})
    [found] = [f for f in (await _report())["A03"].findings if f.code == "php_fixes"]
    assert found.state == state
    if state == "fail":
        assert (found.severity, found.detail) == ("high", "8.3.9 -> 8.3.10")


async def test_without_the_list_of_releases_php_is_not_called_safe(host) -> None:
    stored = platform_versions.PlatformVersions.model_validate_json(
        host.data[platform_versions._KEY]
    )
    stored.php_fixes = {}
    host.data[platform_versions._KEY] = stored.model_dump_json()
    await _healthy()
    assert (await _report())["A03"].state == "partial"


async def test_hourly_counts_do_not_wear_the_card(host) -> None:
    await _send(posture=_posture())
    key = f"wp_agent:posture:{AGENT}"
    assert host.durable.count(key) == 1
    again = _posture()
    again[0]["web"]["requests"] = 91
    await _send(posture=again)
    assert host.durable.count(key) == 1
    assert (await _report())["report"].attempts.requests == 91
    await _send(posture=_posture(admin_login="fail"))
    assert host.durable.count(key) == 2


async def test_deleting_a_host_deletes_its_checks(host) -> None:
    await _send(posture=_posture())
    async with store.edit_agent(AGENT) as edit:
        edit.record.status = "revoked"
    await store.delete_agent_record(AGENT)
    assert not [k for k in host.data if AGENT in k]


@pytest.mark.parametrize(
    ("read", "body"),
    [
        (platform_versions.read_core, b"<html>"),
        (platform_versions.read_core, b"[]"),
        (platform_versions.read_core, b'{"6.4": "insecure"}'),
        (platform_versions.read_php, b'{"8.4": 1}'),
        (platform_versions.read_php, b'[{"cycle": "8.4", "eol": "soon"}]'),
        (platform_versions.read_php_fixes, b'{"error": "unknown version"}'),
        (platform_versions.read_php_fixes, b'{"8.4.1": {"tags": []}}'),
    ],
)
def test_a_wrong_answer_never_replaces_the_lists(read, body) -> None:
    with pytest.raises(BadAnswerError):
        read(body)


async def test_versions_are_downloaded_whole_and_once(host, monkeypatch) -> None:
    host.data.pop(platform_versions._KEY)
    asked: list[str] = []

    async def download(_session, url, _limit):
        asked.append(url)
        if "php.net" in url:
            return json.dumps(RELEASES).encode()
        return json.dumps(PHP if "php" in url else CORE).encode()

    monkeypatch.setattr(platform_versions, "download", download)
    assert await platform_versions.refresh()
    assert not await platform_versions.refresh()
    assert len(asked) == 3
    assert not any("7.2" in url or "8.4" in url for url in asked)
    known = await platform_versions.load()
    assert known.core_state("6.4.1") == "insecure"
    assert known.php_support("7.4.33")[0] == "ended"
    assert known.php_support("9.9.1")[0] == "unknown"

    host.data.pop(platform_versions._KEY)
    monkeypatch.setattr(
        platform_versions, "download", AsyncMock(side_effect=TimeoutError())
    )
    assert not await platform_versions.refresh()
    assert not await platform_versions.refresh()
    assert platform_versions.download.await_count == 3, "wait before asking again"


async def test_one_failing_version_source_does_not_block_the_others(
    host, monkeypatch
) -> None:
    host.data.pop(platform_versions._KEY)
    calls: list[str] = []

    async def flaky(_session, url, _limit):
        calls.append(url)
        if "php.net" in url:
            raise TimeoutError()
        return json.dumps(PHP if "php" in url else CORE).encode()

    monkeypatch.setattr(platform_versions, "download", flaky)
    assert await platform_versions.refresh()
    assert len(calls) == 3
    stored = await platform_versions.load()
    stored.core_checked_at = 0
    host.data[platform_versions._KEY] = stored.model_dump_json()
    calls.clear()
    assert await platform_versions.refresh()
    assert len(calls) == 1 and "php.net" not in calls[0]


async def test_eol_php_severity_depends_on_source(host) -> None:
    await _healthy()
    await _send(host={"php_version": "7.4.33", "php_source": "package"})
    got = await _report()
    [pkg] = [f for f in got["A03"].findings if f.code == "php_version"]
    assert (pkg.state, pkg.severity) == ("fail", "medium")
    assert got["A03"].state == "attention"

    await _send(host={"php_version": "7.4.33", "php_source": "own"})
    got = await _report()
    [own] = [f for f in got["A03"].findings if f.code == "php_version"]
    assert (own.state, own.severity) == ("fail", "high")
    assert got["A03"].state == "problem"


@pytest.mark.asyncio
async def test_differing_files_are_told_once_and_stay_after_the_alert(host) -> None:
    async with store.edit_agent(AGENT) as edit:
        edit.record.release_ok = False
        record = edit.record
    a08 = next(
        c for c in (await owasp.owasp_report(record)).categories if c.id == "A08"
    )
    assert ("official_files", "fail") in {(f.code, f.state) for f in a08.findings}
    assert a08.state == "attention"
