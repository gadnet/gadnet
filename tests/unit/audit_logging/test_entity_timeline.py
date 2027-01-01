from __future__ import annotations

import importlib
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from api.admin.routes import _audit_query, _timeline_query
from api.admin.routes.timeline import timeline_router
from api.admin.voice.assistant_models import LAST_DEVICE
from api.admin.voice.command_intent import quick_plan_request
from api.admin.voice.entity_history import entity_history_snapshot
from api.auth.dependencies import rate_limit_dependency
from api.infrastructure.logging import audit_logger as audit_logger_mod
from api.infrastructure.logging.audit_entities import (
    entity_index_key,
    entity_refs,
    normalize_mac,
)
from api.infrastructure.logging.audit_logger import (
    AUDIT_INDEX_AUTH,
    AUDIT_INDEX_SECURITY,
)

MAC = "aa:bb:cc:dd:ee:01"


class _FakeUser:
    username = "admin"
    roles = ["admin"]

    def is_admin(self) -> bool:
        return True


class FakeDB:

    def __init__(self) -> None:
        self.zsets: dict[str, dict[str, float]] = {}
        self.rows: dict[str, Any] = {}
        self.expires: dict[str, int] = {}

    def _desc(self, key: str) -> list[tuple[str, float]]:
        return sorted(
            self.zsets.get(key, {}).items(), key=lambda p: (p[1], p[0]), reverse=True
        )

    async def zadd(self, key, member, score):
        self.zsets.setdefault(key, {})[member] = score
        return 1

    async def zremrangebyrank(self, key, start, stop):
        asc = list(reversed(self._desc(key)))
        n = len(asc)
        start = start if start >= 0 else n + start
        stop = stop if stop >= 0 else n + stop
        doomed = asc[max(start, 0) : stop + 1] if stop >= 0 else []
        for member, _ in doomed:
            del self.zsets[key][member]
        return len(doomed)

    async def expire(self, key, seconds):
        self.expires[key] = seconds
        return True

    async def zrevrange(self, key, start, end, withscores=False):
        desc = self._desc(key)
        n = len(desc)
        start = start if start >= 0 else n + start
        end = end if end >= 0 else n + end
        window = desc[max(start, 0) : end + 1]
        return window if withscores else [m for m, _ in window]

    async def zrevrangebyscore(
        self, key, min_score, max_score, offset=0, count=None, withscores=False
    ):
        members = [(m, s) for m, s in self._desc(key) if min_score <= s <= max_score]
        window = members[offset:] if count is None else members[offset : offset + count]
        return window if withscores else [m for m, _ in window]

    async def mget(self, keys):
        return [self.rows.get(k) for k in keys]

    async def set(self, *args, **kwargs):  # pragma: no cover
        raise AssertionError("the timeline must never write")


class _PrimaryReadClient:
    def __init__(self, database):
        self.database = database

    async def zrevrange(self, key, start, end, *, withscores):
        return await self.database.zrevrange(key, start, end, withscores)

    async def zrevrangebyscore(self, key, maximum, minimum, *, start, num, withscores):
        values = await self.database.zrevrangebyscore(
            key, minimum, maximum, start, num, withscores
        )
        return [(member.encode(), score) for member, score in values]


@pytest.fixture
def primary_fake(fake):
    fake.use_redis = True
    fake.redis_backend = SimpleNamespace(client=_PrimaryReadClient(fake))
    fake.mget_primary = fake.mget
    return fake


@pytest.fixture
def fake(monkeypatch) -> FakeDB:
    db = FakeDB()
    monkeypatch.setattr(_audit_query, "db", db)
    monkeypatch.setattr(_timeline_query, "db", db)
    database = importlib.import_module("api.core.database")
    monkeypatch.setattr(database, "db", db)
    monkeypatch.setattr(database, "is_db_initialized", lambda: True)
    settings = {
        "AUDIT_VIEW_SCAN_CAP": 2000,
        "AUDIT_VIEW_SCAN_CHUNK": 3,
        "AUDIT_ENTITY_INDEX_MAX": 1000,
    }
    config_mod = importlib.import_module("api.core.config")
    monkeypatch.setattr(
        config_mod,
        "_get_system_value",
        lambda key, default, _cast=None: settings.get(key, default),
    )
    db.settings = settings  # type: ignore[attr-defined]
    return db


@pytest.fixture
def client() -> TestClient:
    app = FastAPI()
    app.include_router(timeline_router, prefix="/admin/api")
    from api.auth.dependencies import get_current_user_from_request

    app.dependency_overrides[get_current_user_from_request] = lambda: _FakeUser()
    app.dependency_overrides[rate_limit_dependency] = lambda: None
    return TestClient(app)


def _event(uid: str, event_type: str, **details) -> dict:
    return {
        "event_id": uid,
        "event_type": event_type,
        "severity": "medium",
        "username": details.pop("actor", "admin"),
        "ip_address": "192.0.2.10",
        "timestamp": "2026-10-15T10:00:00+00:00",
        "details": details,
        "prev_hash": "x",
    }


async def _write(db: FakeDB, row: dict, score: float, *, indexed: bool = True):
    if "attempt_id" in row:
        key, index = f"auth_attempt:{row['attempt_id']}", AUDIT_INDEX_AUTH
    else:
        key, index = f"security_event:{row['event_id']}", AUDIT_INDEX_SECURITY
    db.rows[key] = row
    await db.zadd(index, key, score)
    if indexed:
        await audit_logger_mod._index_audit_entities(row, key, int(score), 100)
    return key


async def test_assistant_device_history_uses_index_and_older_fallback(primary_fake):
    base = 1_792_058_400_000_000_000
    await _write(
        primary_fake,
        _event(
            "ip",
            "device_ip_changed",
            device_mac=MAC,
            previous_ip="192.0.2.1",
            ip="192.0.2.2",
            reason="private internal reason",
        ),
        base + 3000,
    )
    await _write(
        primary_fake,
        _event("zone", "device_zone_assigned", device_mac=MAC, zone_id="guest"),
        base + 2000,
        indexed=False,
    )
    wrong = await _write(
        primary_fake,
        _event("wrong", "device_blocked", device_mac="aa:bb:cc:dd:ee:09"),
        base + 4000,
    )
    await primary_fake.zadd(entity_index_key("device", MAC), wrong, base + 4000)

    reply = await entity_history_snapshot("device", "Laptop", MAC, None, "pl")
    assert reply["success"]
    events = reply["data"]["events"]
    assert [event["event_type"] for event in events] == [
        "device_ip_changed",
        "device_zone_assigned",
    ]
    assert events[0]["ip"] == "192.0.2.2" and events[0]["previous_ip"] == "192.0.2.1"
    assert events[1]["zone"] == "guest"
    assert "private" not in repr(reply) and MAC not in repr(reply)
    assert "security_event:" not in repr(reply)

    filtered = await entity_history_snapshot("device", "Laptop", MAC, "zone", "en")
    assert [event["event_type"] for event in filtered["data"]["events"]] == [
        "device_zone_assigned"
    ]


async def test_assistant_device_history_distinguishes_empty_capped_and_unavailable(
    primary_fake,
):
    empty = await entity_history_snapshot("device", "Laptop", MAC, None, "en")
    assert empty["success"] and empty["data"]["events"] == []
    assert "retained history" in empty["message"]

    primary_fake.settings["AUDIT_VIEW_SCAN_CAP"] = 1
    await _write(
        primary_fake,
        _event("unrelated", "device_blocked", device_mac="aa:bb:cc:dd:ee:09"),
        10,
    )
    capped = await entity_history_snapshot("device", "Laptop", MAC, None, "en")
    assert capped["success"] and capped["data"]["scan_limited"]
    assert "read limit" in capped["message"]

    primary_fake.redis_backend.client = None
    unavailable = await entity_history_snapshot("device", "Laptop", MAC, None, "en")
    assert not unavailable["success"] and unavailable["data"] == {}
    assert "unavailable" in unavailable["message"]


@pytest.mark.parametrize(
    ("prompt", "language", "category", "expected"),
    [
        ("Historia DHCP dla Laptop", "pl", "dhcp", ("declined", "issued")),
        ("Show DHCP history for Laptop", "en", "dhcp", ("declined", "issued")),
        (
            "Kiedy DHCP przydzielił adres urządzeniu Laptop?",
            "pl",
            "dhcp_issued",
            ("issued",),
        ),
        (
            "When did DHCP assign an IP address to Laptop?",
            "en",
            "dhcp_issued",
            ("issued",),
        ),
    ],
)
async def test_named_device_dhcp_history_filters_before_limiting_results(
    primary_fake, prompt, language, category, expected
):
    base = 1_792_058_400_000_000_000
    await _write(
        primary_fake,
        _event("issued", "dhcp_lease_issued", mac=MAC, ip="192.0.2.9"),
        base + 1000,
        indexed=False,
    )
    await _write(
        primary_fake,
        _event("declined", "dhcp_lease_declined", mac=MAC, ip="192.0.2.9"),
        base + 2000,
    )
    for offset, event_type in enumerate(
        ("device_ip_changed", "device_static_ip_set", "dhcp_lease_renewed"), start=3
    ):
        await _write(
            primary_fake,
            _event(str(offset), event_type, mac=MAC, ip="192.0.2.11"),
            base + offset * 1000,
        )
    foreign = await _write(
        primary_fake,
        _event(
            "foreign", "dhcp_lease_issued", mac="aa:bb:cc:dd:ee:09", ip="192.0.2.12"
        ),
        base + 6000,
    )
    await primary_fake.zadd(entity_index_key("device", MAC), foreign, base + 6000)
    plan = quick_plan_request(prompt, "admin")
    assert plan is not None
    assert (plan.operation, plan.target, plan.device_view, plan.name) == (
        "get_device",
        "Laptop",
        "history",
        category,
    )
    result = await entity_history_snapshot("device", "Laptop", MAC, plan.name, language)
    assert result["success"]
    assert tuple(row["event_type"] for row in result["data"]["events"]) == tuple(
        f"dhcp_lease_{suffix}" for suffix in expected
    )
    assert (
        "192.0.2.11" not in result["message"] and "192.0.2.12" not in result["message"]
    )


@pytest.mark.parametrize(
    "prompt",
    [
        "A kiedy DHCP przydzielił mu adres?",
        "And when did DHCP assign an address to it?",
    ],
)
def test_dhcp_assignment_followup_requests_the_last_device(prompt):
    plan = quick_plan_request(prompt, "admin")
    assert plan is not None
    assert plan.target == LAST_DEVICE
    assert plan.name == "dhcp_issued"


async def test_assistant_account_and_zone_history_uses_exact_membership(primary_fake):
    base = 1_792_058_400_000_000_000
    await _write(
        primary_fake,
        {
            "attempt_id": "sign-in",
            "username": "ola",
            "success": False,
            "timestamp": "2026-10-15T10:00:00+00:00",
            "ip_address": "192.0.2.11",
            "failure_reason": "private cause",
        },
        base + 3000,
    )
    await _write(
        primary_fake,
        _event(
            "role",
            "user_policy_roles_changed",
            target_username="ola",
            actor="private-admin",
        ),
        base + 2000,
        indexed=False,
    )
    await _write(
        primary_fake,
        _event(
            "move",
            "device_zone_assigned",
            device_mac=MAC,
            zone_id="trusted",
            previous_zone_ids=["guest"],
        ),
        base + 1000,
    )
    await _write(
        primary_fake,
        _event("other", "zone_updated", zone_id="guests", device_mac=MAC),
        base + 4000,
    )
    await _write(
        primary_fake,
        _event("related", "auth_success", target_username="ola", actor="private-admin"),
        base + 5000,
    )

    account = await entity_history_snapshot("user", "Ola", "ola", None, "en")
    assert [event.get("event_type") for event in account["data"]["events"]] == [
        None,
        "auth_failure",
        "user_policy_roles_changed",
    ]
    assert (
        account["data"]["events"][0]["label"] == "Sign-in event related to the account"
    )
    assert "private" not in repr(account) and "192.0.2.11" not in repr(account)
    sign_ins = await entity_history_snapshot("user", "Ola", "ola", "sign_in", "pl")
    assert [event.get("event_type") for event in sign_ins["data"]["events"]] == [
        None,
        "auth_failure",
    ]
    zone = await entity_history_snapshot("zone", "Gość", "guest", None, "pl")
    assert [event["event_type"] for event in zone["data"]["events"]] == [
        "device_zone_assigned"
    ]
    assert zone["data"]["events"][0]["zone"] == "trusted" and MAC not in repr(zone)


def _get(client, kind, ident, **params):
    response = client.get(f"/admin/api/timeline/{kind}/{ident}", params=params)
    assert response.status_code == 200, response.text
    return response.json()


def test_refs_read_every_mac_spelling_and_the_previous_zone():
    refs = entity_refs(
        _event(
            "1",
            "device_zone_assigned",
            device_mac="AA-BB-CC-DD-EE-01",
            zone_id="guest",
            previous_zone_ids=["isolation"],
        )
    )
    assert ("device", MAC) in refs
    assert ("zone", "guest") in refs and ("zone", "isolation") in refs
    assert ("user", "admin") in refs
    assert ("device", MAC) in entity_refs(_event("2", "dhcp_lease_issued", mac=MAC))
    assert ("device", MAC) in entity_refs(
        _event("3", "device_auto_isolated", mac_address=MAC.upper())
    )


def test_refs_crud_target_id_follows_the_event_kind():
    move = entity_refs(_event("1", "device_move", target_id="iot", zone_id="iot"))
    assert ("zone", "iot") in move
    rename = entity_refs(_event("2", "device_rename", target_id=MAC))
    assert ("device", MAC) in rename
    assert ("zone", "iot") not in rename


def test_refs_skip_process_actors_and_addresses_in_user_slots():
    refs = entity_refs(_event("1", "dhcp_lease_issued", actor="system", mac=MAC))
    assert not any(kind == "user" for kind, _ in refs)
    assert not any(
        kind == "user" for kind, _ in entity_refs(_event("2", "x", actor="192.168.1.5"))
    )


def test_refs_auth_attempt_names_the_person():
    row = {"attempt_id": "a1", "username": "alice", "auth_method": "webauthn"}
    assert entity_refs(row) == {("user", "alice")}


def test_normalize_mac_rejects_non_macs():
    assert normalize_mac("aabbccddee01") == MAC
    assert normalize_mac("guest") is None
    assert normalize_mac(None) is None


@pytest.mark.asyncio
async def test_writer_indexes_each_entity_and_skips_noise(fake):
    key = await _write(
        fake, _event("1", "device_zone_assigned", device_mac=MAC, zone_id="iot"), 10
    )
    for kind, ident in (("device", MAC), ("zone", "iot"), ("user", "admin")):
        assert key in fake.zsets[entity_index_key(kind, ident)]
    assert fake.expires[entity_index_key("device", MAC)] >= 100

    await _write(fake, _event("2", "device_access_granted", mac_address=MAC), 11)
    assert "security_event:2" not in fake.zsets[entity_index_key("device", MAC)]


@pytest.mark.asyncio
async def test_writer_keeps_only_the_newest_members(fake):
    fake.settings["AUDIT_ENTITY_INDEX_MAX"] = 2
    for i in range(4):
        await _write(fake, _event(f"e{i}", "dhcp_lease_issued", mac=MAC), 10 + i)
    assert set(fake.zsets[entity_index_key("device", MAC)]) == {
        "security_event:e2",
        "security_event:e3",
    }


@pytest.mark.asyncio
async def test_device_timeline_newest_first_with_ip_and_zone_facts(fake, client):
    await _write(fake, _event("1", "dhcp_lease_issued", mac=MAC, ip="10.0.0.5"), 10)
    await _write(
        fake,
        _event(
            "2",
            "device_ip_changed",
            mac=MAC,
            ip="10.0.0.9",
            previous_ip="10.0.0.5",
        ),
        20,
    )
    await _write(
        fake,
        _event(
            "3",
            "device_zone_assigned",
            device_mac=MAC,
            zone_id="iot",
            previous_zone_ids=["isolation"],
            secret_token="never-shown",
        ),
        30,
    )
    await _write(fake, _event("4", "dhcp_lease_issued", mac="aa:bb:cc:dd:ee:02"), 40)

    body = _get(client, "device", MAC.upper().replace(":", "-"))
    assert body["entity_id"] == MAC
    assert [e["event_type"] for e in body["entries"]] == [
        "device_zone_assigned",
        "device_ip_changed",
        "dhcp_lease_issued",
    ]
    zone, ip_change, _lease = body["entries"]
    assert zone["category"] == "zone"
    assert zone["facts"]["previous_zone_ids"] == ["isolation"]
    assert "secret_token" not in zone["facts"]
    assert ip_change["category"] == "address"
    assert ip_change["facts"]["previous_ip"] == "10.0.0.5"
    assert body["has_more"] is False


@pytest.mark.asyncio
async def test_paging_crosses_from_index_to_scan_without_duplicates(fake, client):
    for i, score in enumerate((1, 2, 3)):
        await _write(
            fake,
            _event(f"old{i}", "user_updated", target_username="bob"),
            score,
            indexed=False,
        )
    await _write(
        fake, _event("noise", "user_updated", target_username="eve"), 4, indexed=False
    )
    for i, score in enumerate((10, 11, 12)):
        await _write(
            fake, _event(f"new{i}", "user_updated", target_username="bob"), score
        )

    seen: list[str] = []
    before = None
    for _ in range(5):
        params = {"limit": 2}
        if before:
            params["before"] = before
        body = _get(client, "user", "bob", **params)
        seen += [e["id"] for e in body["entries"]]
        if not body["has_more"]:
            break
        before = body["next_before"]
    assert seen == [
        "security_event:new2",
        "security_event:new1",
        "security_event:new0",
        "security_event:old2",
        "security_event:old1",
        "security_event:old0",
    ]


@pytest.mark.asyncio
async def test_category_filter_and_sign_ins(fake, client):
    await _write(
        fake,
        {
            "attempt_id": "a1",
            "username": "alice",
            "success": False,
            "auth_method": "webauthn",
            "failure_reason": "invalid_assertion",
        },
        5,
    )
    await _write(
        fake,
        _event(
            "1",
            "user_role_changed",
            target_username="alice",
            previous_roles=["user"],
            new_roles=["admin"],
        ),
        6,
    )
    body = _get(client, "user", "alice", category="sign_in")
    assert [e["event_type"] for e in body["entries"]] == ["auth_failure"]
    entry = body["entries"][0]
    assert entry["outcome"] == "failure"
    assert entry["facts"] == {"method": "webauthn", "reason": "invalid_assertion"}

    body = _get(client, "user", "alice")
    assert body["entries"][0]["facts"]["new_roles"] == ["admin"]


@pytest.mark.asyncio
async def test_scan_cap_reports_a_limited_page(fake, client):
    fake.settings["AUDIT_VIEW_SCAN_CAP"] = 3
    for i in range(6):
        await _write(
            fake,
            _event(f"n{i}", "x_event", target_username="eve"),
            10 + i,
            indexed=False,
        )
    await _write(
        fake, _event("hit", "user_updated", target_username="bob"), 1, indexed=False
    )
    body = _get(client, "user", "bob")
    assert body["entries"] == []
    assert body["scan_limited"] is True and body["has_more"] is True
    body = _get(client, "user", "bob", before=body["next_before"])
    assert body["scan_limited"] is True
    body = _get(client, "user", "bob", before=body["next_before"])
    assert [e["id"] for e in body["entries"]] == ["security_event:hit"]


def test_invalid_ids_are_400(client, fake):
    assert client.get("/admin/api/timeline/device/not-a-mac").status_code == 400
    assert client.get("/admin/api/timeline/user/system").status_code == 400
    assert client.get("/admin/api/timeline/printer/x").status_code == 422
