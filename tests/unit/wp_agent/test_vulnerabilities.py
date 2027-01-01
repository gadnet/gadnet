from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from api.wp_agent import ingest, platform_versions, store
from api.wp_agent import vulnerabilities as vuln
from api.wp_agent.models import (
    HostMeta,
    Inventory,
    InventoryItem,
    TelemetryBatch,
    WPAgentRecord,
)

HERE = Path(__file__).parent
AGENT = "550e8400-e29b-41d4-a716-446655440779"
NOW = datetime.now(UTC).isoformat()


class FakeDB:
    def __init__(self) -> None:
        self.data: dict[str, object] = {}

    async def get(self, key):
        return self.data.get(key)

    async def set(self, key, value, expire=None, **_kw):
        self.data[key] = value
        return True

    async def set_nx(self, key, value, expire=None, **_kw):
        return False if key in self.data else await self.set(key, value)

    async def delete(self, key):
        return self.data.pop(key, None) is not None


def _entry(uuid: str = "u1", score: str | None = "8.8", **operator) -> dict:
    return {
        "uuid": uuid,
        "name": f"Shop {uuid}",
        "operator": {
            "min_version": None,
            "min_operator": None,
            "max_version": None,
            "max_operator": None,
            "unfixed": "0",
            "closed": "0",
        }
        | operator,
        "source": [],
        "impact": {"cvss": {"score": score}} if score else [],
    }


def _answer(*entries: dict, name: str | None = "Shop", closed: int = 0) -> bytes:
    data = {"name": name, "closed": closed, "vulnerability": list(entries) or None}
    return json.dumps({"error": 0, "message": None, "data": data}).encode()


def _item(version: str = "1.0", slug: str = "shop") -> InventoryItem:
    return InventoryItem(site_id="s", kind="plugin", slug=slug, version=version)


def _judge(version: str, *entries: dict, **answer):
    return vuln.judge(_item(version), vuln.read_answer(_answer(*entries, **answer), 1))


@pytest.mark.parametrize(
    ("a", "b", "want"),
    [
        ("1.10", "1.9", 1),
        ("1.2", "1.2.0", 0),
        ("1.2", "1.2.1", -1),
        ("1.2-beta1", "1.2", -1),
        ("1.2-alpha", "1.2-beta", -1),
        ("1.2RC1", "1.2", -1),
        ("1.2-p1", "1.2", 1),
        ("5.3.2", "5.3.2", 0),
        ("2026.12.1", "3.0", 1),
        ("1.2-xyz", "1.2-dev", -1),
    ],
)
def test_versions_compare_like_wordpress(a: str, b: str, want: int) -> None:
    assert vuln.compare_versions(a, b) == want
    assert vuln.compare_versions(b, a) == -want


def test_a_real_answer_of_the_database() -> None:
    known = vuln.read_answer((HERE / "wpvulnerability_akismet.json").read_bytes(), 1)
    old = vuln.judge(_item("3.1.4", "akismet"), known)
    assert old.state == "vulnerable"
    assert "CVE-2015-9357" in [v.cve for v in old.vulnerabilities]
    assert old.fixed_in == "3.1.5"
    assert all(v.link.startswith("https://") for v in old.vulnerabilities if v.link)
    assert vuln.judge(_item("5.5", "akismet"), known).state == "clean"

    unknown = vuln.read_answer((HERE / "wpvulnerability_unknown.json").read_bytes(), 1)
    assert vuln.judge(_item(), unknown).state == "not_listed"


def test_ranges_and_the_version_that_fixes_them() -> None:
    lt = _entry(max_version="1.5", max_operator="lt")
    later = _entry("u2", "9.8", max_version="1.7", max_operator="lt")
    both = _judge("1.0", lt, later)
    assert (both.fixed_in, both.fixed_after, both.severity) == (
        "1.7",
        False,
        "critical",
    )
    assert [v.uuid for v in both.vulnerabilities] == ["u2", "u1"]
    assert _judge("1.7", lt, later).state == "clean"

    inclusive = _judge("1.5", _entry(max_version="1.5", max_operator="le"))
    assert (inclusive.fixed_in, inclusive.fixed_after) == ("1.5", True)
    window = _entry(
        min_version="2.0", min_operator="ge", max_version="2.4", max_operator="lt"
    )
    assert [_judge(v, window).state for v in ("1.9", "2.0", "2.4")] == [
        "clean",
        "vulnerable",
        "clean",
    ]


def test_an_unfixed_problem_offers_no_version() -> None:
    result = _judge("9.9", _entry(unfixed="1"), closed=1)
    assert (result.state, result.fixed_in, result.closed) == ("vulnerable", "", True)
    mixed = _judge(
        "1.0", _entry(max_version="1.5", max_operator="lt"), _entry("u2", unfixed="1")
    )
    assert mixed.fixed_in == ""


@pytest.mark.parametrize(
    "operator",
    [
        {},
        {"max_version": "1.5", "max_operator": "about"},
        {"max_version": "n/a", "max_operator": "lt"},
        {"max_version": "1.5", "max_operator": None},
    ],
)
def test_what_cannot_be_compared_is_not_called_safe(operator: dict) -> None:
    assert _judge("1.0", _entry(**operator)).state == "unclear"


def test_names_and_versions_from_a_host_are_not_trusted() -> None:
    known = vuln.read_answer(_answer(), 1)
    for slug in ("../../etc", "a/b", "Shop Pro", "a?x=1", ".hidden", "ż"):
        assert vuln.judge(_item(slug=slug), known).state == "not_checkable"
    assert vuln.judge(_item(version=""), known).state == "not_checkable"
    assert vuln.judge(_item(), None).state == "pending"


def test_missing_score_counts_as_high() -> None:
    lt = {"max_version": "2", "max_operator": "lt"}
    got = [
        _judge("1.0", _entry(score=s, **lt)).severity
        for s in (None, "0.0", "3.9", "4.0", "7.0", "9.0")
    ]
    assert got == ["high", "high", "low", "medium", "high", "critical"]


def test_only_links_to_known_sources_survive() -> None:
    assert vuln._safe_link("https://patchstack.com/x") == "https://patchstack.com/x"
    for bad in (
        "http://wpscan.com/x",
        "https://wpscan.com.evil.test/x",
        "https://evilwpscan.com/x",
        "https://wpscan.com@evil.test/",
        "javascript:alert(1)",
        "https://[",
        None,
    ):
        assert vuln._safe_link(bad) == ""
    assert vuln._text("Shop &lt; 5 <b>x</b>\n&#8211; XSS", 99) == "Shop < 5 x – XSS"


@pytest.mark.parametrize(
    "body",
    [
        b"<html>",
        b"[]",
        b'{"error":1,"data":null}',
        b'{"error":0,"data":{"name":"x"}}',
        b'{"error":0,"data":{"name":"x","vulnerability":"y"}}',
        b'{"error":0,"data":{"name":"x","vulnerability":[{}]}}',
    ],
)
def test_a_bad_answer_is_an_error(body: bytes) -> None:
    with pytest.raises(vuln.BadAnswerError):
        vuln.read_answer(body, 1)


@pytest.fixture
async def router(monkeypatch):
    fake = FakeDB()
    for module in (store, ingest, vuln):
        monkeypatch.setattr(module, "db", fake)
    monkeypatch.setattr(ingest.audit_logger, "log_security_event", AsyncMock())
    monkeypatch.setattr(ingest, "_push_admin_alert", AsyncMock())
    monkeypatch.setattr(ingest, "request_vulnerability_check", lambda: None)
    monkeypatch.setattr(vuln, "_REQUEST_SPACING_SECONDS", 0)
    monkeypatch.setattr(vuln, "_retry_after", {})
    conf = {"WP_AGENT_ENABLED": True}
    monkeypatch.setattr(
        "api.core.config._get_system_value", lambda k, d=None, t=None: conf.get(k, d)
    )
    await store.save_agent(
        WPAgentRecord(
            agent_id=AGENT,
            label="blog",
            status="online",
            created_by="admin",
            created_at=NOW,
        )
    )

    class Router:
        asked: list[str] = []
        answer: bytes | Exception = _answer(
            _entry(max_version="1.5", max_operator="lt")
        )
        seq = 0

        def __init__(self) -> None:
            self.asked, self.conf, self.db = [], conf, fake

        async def report(self, *items: InventoryItem) -> int:
            self.seq += 1
            await ingest.ingest_telemetry_batch(
                AGENT,
                TelemetryBatch(
                    seq=self.seq,
                    boot_id="boot-c-1",
                    timestamp=NOW,
                    host=HostMeta(hostname="h"),
                    inventory=Inventory(items=list(items)),
                ),
            )
            return await ingest.check_vulnerabilities()

    r = Router()

    async def download(_session, url: str, _limit: int) -> bytes:
        r.asked.append(url)
        if isinstance(r.answer, Exception):
            raise r.answer
        return r.answer

    monkeypatch.setattr(vuln, "download", download)
    monkeypatch.setattr(platform_versions, "db", fake)
    monkeypatch.setattr(platform_versions, "refresh", AsyncMock(return_value=False))
    return r


async def _open_alerts() -> list:
    return [a for a in (await store.list_alerts(AGENT))[1] if not a.acknowledged]


@pytest.mark.asyncio
async def test_one_alert_per_plugin_that_ends_with_the_update(router) -> None:
    assert await router.report(_item("1.0")) == 1
    [alert] = await _open_alerts()
    assert (alert.category, alert.severity) == ("vuln", "high")
    assert "update to 1.5" in alert.summary
    assert router.asked == ["https://www.wpvulnerability.net/plugin/shop/"]
    record = await store.get_agent(AGENT)
    assert (record.vulnerable_count, record.status) == (1, "degraded")
    push = ingest._push_admin_alert.await_args.kwargs
    assert push["alert_id"] == "wp_agent_vuln"

    assert await router.report(_item("1.1")) == 0
    assert len(router.asked) == 1, "a fresh answer is not asked for again"

    assert await router.report(_item("1.5")) == 0
    record = await store.get_agent(AGENT)
    assert (record.vulnerable_count, record.status) == (0, "online")
    assert await _open_alerts() == []
    assert await router.report(_item("1.0")) == 1


@pytest.mark.asyncio
async def test_a_removed_plugin_ends_its_alert(router) -> None:
    await router.report(_item("1.0"))
    await router.report()
    assert await _open_alerts() == []


@pytest.mark.asyncio
async def test_an_outage_is_shown_and_keeps_what_is_known(router) -> None:
    await router.report(_item("1.0"))
    router.answer = TimeoutError()
    others = [_item(slug=f"p{n}") for n in range(6)]
    await router.report(_item("1.0"), *others)
    assert len(router.asked) == 1 + 3, "stop after three failures in a row"
    report = await vuln.software_report(AGENT)
    assert report.database_error
    assert report.checked_at
    assert [i.state for i in report.items] == ["vulnerable"] + ["pending"] * 6
    assert len(await _open_alerts()) == 1

    router.db.data.pop("wp_agent:vulndb:plugin:shop")
    await ingest.check_vulnerabilities()
    assert len(await _open_alerts()) == 1


@pytest.mark.asyncio
async def test_switching_the_check_off_asks_nobody(router) -> None:
    await router.report(_item("1.0"))
    router.conf["WP_AGENT_VULN_CHECK_ENABLED"] = False
    await router.report(_item("1.0"), _item(slug="other"))
    assert len(router.asked) == 1
    assert await _open_alerts() == []
    assert (await store.get_agent(AGENT)).vulnerable_count is None
    report = await vuln.software_report(AGENT)
    assert (report.enabled, report.items) == (False, [])


@pytest.mark.asyncio
async def test_a_plain_http_address_is_refused(router) -> None:
    router.conf["WP_AGENT_VULN_API_URL"] = "http://db.invalid"
    await router.report(_item("1.0"))
    assert router.asked == []


@pytest.mark.asyncio
async def test_one_bad_list_entry_costs_that_entry_only() -> None:
    good = {"site_id": "s", "kind": "plugin", "slug": "shop", "version": "1.0"}
    batch, rejected = ingest.parse_telemetry(
        {
            "seq": 1,
            "boot_id": "boot-c-1",
            "timestamp": NOW,
            "host": {"hostname": "h"},
            "inventory": {"items": [good, good | {"kind": "core"}], "omitted": 2},
        }
    )
    assert [i.slug for i in batch.inventory.items] == ["shop"]
    assert (batch.inventory.omitted, len(rejected)) == (2, 1)
