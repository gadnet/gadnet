import fnmatch
from unittest.mock import AsyncMock, patch

import pytest
from fastapi import HTTPException

from api.browser.notifications import (
    INDEX,
    PREFIX,
    acknowledge,
    devices,
    enqueue_native,
    max_pending,
    pending,
)
from api.infrastructure.notifications.dispatch import notify_admins, notify_targets


class DB:
    def __init__(self):
        self.rows = {
            "users:admin": {
                "uuid": "admin",
                "username": "admin",
                "is_active": True,
                "roles": ["admin"],
            },
            "users:member": {
                "uuid": "member",
                "username": "member",
                "is_active": True,
                "roles": ["member"],
            },
            "browser:session:a": {
                "session_id": "a",
                "user_uuid": "admin",
                "ip": "10.0.0.1",
            },
            "browser:session:b": {
                "session_id": "b",
                "user_uuid": "member",
                "ip": "10.0.0.2",
            },
        }
        self.rows.update(
            {"browser:notification_device:a": {}, "browser:notification_device:b": {}}
        )
        self.sets = {}
        self.queue = []

    async def scan(self, cursor=0, match="*", count=100):
        return 0, [k for k in self.rows if fnmatch.fnmatch(k, match)]

    async def mget(self, keys):
        return [self.rows.get(k) for k in keys]

    async def get(self, key):
        return self.rows.get(key)

    async def set(self, key, value, expire=None):
        self.rows[key] = value

    async def delete(self, key):
        self.rows.pop(key, None)

    async def sadd(self, key, *values):
        self.sets.setdefault(key, set()).update(values)

    async def smembers(self, key):
        return self.sets.get(key, set()).copy()

    async def srem(self, key, *values):
        self.sets.setdefault(key, set()).difference_update(values)

    async def expire(self, key, seconds):
        pass

    async def rpush(self, key, job):
        self.queue.append(job)


@pytest.mark.asyncio
async def test_devices_batch_receiver_and_last_seen_reads(monkeypatch):
    db = DB()
    db.rows["browser:session_seen:a"] = {"ip": "10.0.0.11"}
    db.rows["browser:session:b"]["last_seen_ip"] = "10.0.0.12"
    db.rows["browser:session:old"] = {
        "session_id": "old",
        "user_uuid": "member",
    }
    db.rows["browser:session:revoked"] = {
        "session_id": "revoked",
        "user_uuid": "member",
        "revoked": True,
    }
    db.rows["browser:notification_device:revoked"] = {}
    get = AsyncMock(wraps=db.get)
    mget = AsyncMock(wraps=db.mget)
    monkeypatch.setattr(db, "get", get)
    monkeypatch.setattr(db, "mget", mget)

    targets = await devices(db, lambda target: target["client_ip"].startswith("10."))

    assert [(row["session_id"], row["client_ip"]) for row in targets] == [
        ("a", "10.0.0.11"),
        ("b", "10.0.0.12"),
    ]
    get.assert_not_awaited()
    assert mget.await_args_list[-2].args == (
        [
            "browser:notification_device:a",
            "browser:notification_device:b",
            "browser:notification_device:old",
        ],
    )
    assert mget.await_args_list[-1].args == (
        ["browser:session_seen:a", "browser:session_seen:b"],
    )


@pytest.mark.asyncio
async def test_pending_reads_bounded_batches_and_cleans_index(monkeypatch):
    db = DB()
    session = db.rows["browser:session:b"]
    prefix = PREFIX + "b:"
    index = INDEX + "b"
    ids = [f"message_{number:08d}" for number in range(102)]
    db.sets[index] = set(ids)
    for mid in ids[:-1]:
        db.rows[prefix + mid] = {
            "id": mid,
            "created_at": "2026-01-01T00:00:00Z",
            "admin_only": mid == ids[-2],
        }
    read = AsyncMock(wraps=db.mget)
    monkeypatch.setattr(db, "mget", read)

    pending_rows = await pending(db, session, users={"member": {"roles": ["member"]}})

    assert [row["id"] for row in pending_rows] == ids[:-2]
    assert [len(call.args[0]) for call in read.await_args_list] == [100, 2]
    assert db.sets[index] == set(ids[:-2])
    assert prefix + ids[-2] not in db.rows


@pytest.mark.asyncio
async def test_click_links_follow_current_access_and_keep_the_subject():
    db = DB()
    await enqueue_native(
        db,
        predicate=lambda _: True,
        title="Notice",
        body="Details",
        notification_type="info",
        url="/admin/users#guardian",
    )
    assert (await pending(db, db.rows["browser:session:a"]))[0][
        "url"
    ] == "/admin/users#guardian"
    assert (await pending(db, db.rows["browser:session:b"]))[0]["url"] == "/member/"
    db.rows["users:admin"]["roles"] = ["member"]
    assert (await pending(db, db.rows["browser:session:a"]))[0]["url"] == "/member/"
    db.rows["users:member"]["roles"] = ["admin"]
    assert (await pending(db, db.rows["browser:session:b"]))[0][
        "url"
    ] == "/admin/users#guardian"
    db.rows["users:member"]["roles"] = ["member"]
    await enqueue_native(
        db,
        predicate=lambda _: True,
        title="Help",
        body="Explanation",
        notification_type="fraud_alert",
        url="/faq/phishing?rule=123",
        client_ip="10.0.0.2",
    )
    member_links = [r["url"] for r in await pending(db, db.rows["browser:session:b"])]
    assert "/faq/phishing?rule=123" in member_links


def test_encoded_admin_links_and_invalid_destinations_cannot_misroute_members():
    from api.browser.notifications import click_path_for_user

    member = {"roles": ["member"]}
    assert click_path_for_user("/%61dmin/users", member) == "/member/"
    for path in (
        "//evil.example",
        "/%2f%2fevil.example",
        "/member/%2e%2e/admin",
        "/%5cevil.example",
    ):
        assert click_path_for_user(path, member) == "/member/"
    assert click_path_for_user(None, {"roles": ["admin"]}, admin_only=True) == "/admin/"


@pytest.mark.asyncio
async def test_admin_alert_reaches_native_device_without_a_web_subscription():
    db = DB()
    assert (
        await notify_admins(
            db,
            notification_type="security",
            title="Alert",
            body="Private",
            severity="high",
        )
        == 1
    )
    assert (await pending(db, db.rows["browser:session:a"]))[0]["level"] == "alert"
    assert await pending(db, db.rows["browser:session:b"]) == []
    assert db.queue == []


@pytest.mark.asyncio
async def test_person_and_broadcast_targeting_and_device_scoped_ack():
    db = DB()
    assert (
        await notify_targets(
            db,
            predicate=lambda r: r["user_uuid"] == "member",
            notification_type="admin_message",
            title="Hi",
            body="Member",
        )
        == 1
    )
    rows = await pending(db, db.rows["browser:session:b"])
    mid = rows[0]["id"]
    assert await acknowledge(db, db.rows["browser:session:a"], [mid]) == 0
    assert len(await pending(db, db.rows["browser:session:b"])) == 1
    assert await acknowledge(db, db.rows["browser:session:b"], [mid]) == 1
    assert await pending(db, db.rows["browser:session:b"]) == []
    assert (
        await notify_targets(
            db,
            predicate=lambda r: True,
            notification_type="admin_message",
            title="Hi",
            body="Everyone",
        )
        == 2
    )


@pytest.mark.asyncio
async def test_admin_demotion_and_revocation_block_queued_messages():
    db = DB()
    await notify_admins(
        db, notification_type="security", title="Private", body="Private"
    )
    db.rows["users:admin"]["roles"] = ["member"]
    assert await pending(db, db.rows["browser:session:a"]) == []
    db.rows["browser:session:b"]["revoked"] = True
    assert (
        await enqueue_native(
            db,
            predicate=lambda r: True,
            notification_type="info",
            title="Title",
            body="Body",
        )
        == 1
    )
    assert await pending(db, db.rows["browser:session:b"]) == []


@pytest.mark.asyncio
async def test_inbox_bound_preserves_alerts_over_information():
    db = DB()
    session = db.rows["browser:session:b"]
    for i in range(max_pending()):
        mid = f"{i:024d}"
        db.rows[f"{PREFIX}b:{mid}"] = {
            "id": mid,
            "created_at": f"{i:04d}",
            "level": "alert",
            "admin_only": False,
        }
        await db.sadd(INDEX + "b", mid)
    assert (
        await enqueue_native(
            db,
            predicate=lambda r: r["user_uuid"] == "member",
            notification_type="info",
            title="Title",
            body="Body",
        )
        == 0
    )
    assert len(await pending(db, session)) == max_pending()


@pytest.mark.asyncio
async def test_repeated_notice_keeps_original_id_and_acknowledgement(monkeypatch):
    from api.browser import notifications as notices

    monkeypatch.setattr(notices, "coalesce_seconds", lambda: 60)
    db = DB()
    options = {
        "predicate": lambda _: True,
        "title": "Alert",
        "body": "Details",
        "notification_type": "security",
        "url": "/member/",
    }
    assert await enqueue_native(db, **options) == 2
    original = (await pending(db, db.rows["browser:session:a"]))[0]["id"]
    assert await enqueue_native(db, **options) == 2
    rows = await pending(db, db.rows["browser:session:a"])
    assert [row["id"] for row in rows] == [original]
    assert await acknowledge(db, db.rows["browser:session:a"], [original]) == 1
    assert await pending(db, db.rows["browser:session:a"]) == []
    assert len(await pending(db, db.rows["browser:session:b"])) == 1


@pytest.mark.asyncio
async def test_different_destinations_and_permissions_never_coalesce():
    db = DB()
    options = {
        "predicate": lambda _: True,
        "title": "Alert",
        "body": "Details",
        "notification_type": "security",
    }
    await enqueue_native(db, **options, url="/member/one")
    await enqueue_native(db, **options, url="/member/two")
    await enqueue_native(db, **options, url="/member/two", admin_only=True)
    assert len(await pending(db, db.rows["browser:session:a"])) == 3
    assert len(await pending(db, db.rows["browser:session:b"])) == 2


@pytest.mark.asyncio
@pytest.mark.parametrize("incoming_level", ["info", "alert"])
async def test_lowered_limit_restores_capacity_without_displacing_alerts_for_info(
    monkeypatch, incoming_level
):
    from api.browser import notifications as notices

    monkeypatch.setattr(notices, "max_pending", lambda: 10)
    db = DB()
    for i in range(15):
        mid = f"{i:024d}"
        db.rows[f"{PREFIX}b:{mid}"] = {
            "id": mid,
            "created_at": f"{i:04d}",
            "level": "alert",
            "admin_only": False,
        }
        await db.sadd(INDEX + "b", mid)
    queued = await enqueue_native(
        db,
        predicate=lambda r: r["user_uuid"] == "member",
        notification_type="test",
        title="New",
        body="Notice",
        level=incoming_level,
    )
    rows = await pending(db, db.rows["browser:session:b"])
    assert len(rows) == 10
    assert all(row["level"] == "alert" for row in rows)
    assert queued == (1 if incoming_level == "alert" else 0)
    assert len(await db.smembers(INDEX + "b")) == 10


@pytest.mark.asyncio
async def test_cookie_session_cannot_read_native_inbox_and_invalid_bearer_fails():
    from starlette.requests import Request

    from api.browser.routes import _notification_session

    request = Request({"type": "http", "headers": [], "client": ("10.0.0.1", 123)})
    with pytest.raises(HTTPException) as exc:
        await _notification_session(request)
    assert exc.value.status_code == 401


@pytest.mark.asyncio
async def test_custom_message_api_rejects_member_and_sends_only_to_selected_account(
    monkeypatch,
):
    from types import SimpleNamespace

    from fastapi import FastAPI
    from httpx import ASGITransport, AsyncClient

    import api.admin.routes.push_protection as pp
    from api.auth.dependencies import (
        get_current_user_from_request,
        rate_limit_dependency,
        verify_csrf_token_state_changing,
    )

    app = FastAPI()
    app.include_router(pp.push_protection_router)
    db = DB()
    monkeypatch.setattr(pp, "_get_db", lambda: db)
    monkeypatch.setattr(pp.audit_logger, "log_security_event", AsyncMock())

    async def csrf():
        return True

    async def rate():
        return True

    async def member():
        return SimpleNamespace(username="member", roles=["user"])

    async def admin():
        return SimpleNamespace(username="admin", roles=["admin"])

    app.dependency_overrides[verify_csrf_token_state_changing] = csrf
    app.dependency_overrides[rate_limit_dependency] = rate
    app.dependency_overrides[get_current_user_from_request] = member
    payload = {
        "audience": "user",
        "user_uuid": "member",
        "level": "alert",
        "title": "Own alert",
        "body": "Custom text",
    }
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test"
    ) as client:
        response = await client.post("/push-protection/messages", json=payload)
        assert response.status_code == 403
        app.dependency_overrides[get_current_user_from_request] = admin
        response = await client.post("/push-protection/messages", json=payload)
        assert response.status_code == 200 and response.json()["enqueued"] == 1
        assert await pending(db, db.rows["browser:session:a"]) == []
        assert (await pending(db, db.rows["browser:session:b"]))[0][
            "body"
        ] == "Custom text"
        payload["user_uuid"] = "unknown"
        assert (
            await client.post("/push-protection/messages", json=payload)
        ).status_code == 400
        payload["audience"] = "all"
        payload["level"] = "invalid"
        assert (
            await client.post("/push-protection/messages", json=payload)
        ).status_code == 422


@pytest.mark.asyncio
async def test_fraud_alert_admin_demotion_does_not_leak_another_device_incident():
    from api.infrastructure.notifications.dispatch import admin_or_source_ip

    db = DB()
    count = await notify_targets(
        db,
        predicate=admin_or_source_ip(frozenset({"admin"}), "10.0.0.2"),
        notification_type="fraud_alert",
        title="Fraud",
        body="Private incident",
        client_ip="10.0.0.2",
    )
    assert count == 2
    db.rows["users:admin"]["roles"] = ["user"]
    assert await pending(db, db.rows["browser:session:a"]) == []
    assert len(await pending(db, db.rows["browser:session:b"])) == 1


@pytest.mark.asyncio
async def test_invalid_native_bearer_is_rejected():
    from starlette.requests import Request

    from api.browser.routes import _notification_session

    request = Request(
        {
            "type": "http",
            "headers": [(b"authorization", b"Bearer invalid")],
            "client": ("10.0.0.1", 123),
        }
    )
    with patch(
        "api.browser.routes.store.verify_tunnel_token", AsyncMock(return_value=None)
    ):
        with pytest.raises(HTTPException) as exc:
            await _notification_session(request)
    assert exc.value.status_code == 401


@pytest.mark.asyncio
async def test_http_inbox_and_ack_are_bound_to_bearer_device(monkeypatch):
    from fastapi import FastAPI
    from httpx import ASGITransport, AsyncClient

    from api.browser import routes
    from api.core import database

    db = DB()
    await notify_targets(
        db,
        predicate=lambda r: r["user_uuid"] == "member",
        notification_type="admin_message",
        title="Hi",
        body="Private",
    )
    mid = (await pending(db, db.rows["browser:session:b"]))[0]["id"]

    async def token(value, ip):
        return {"session_id": value} if value in {"a", "b"} else None

    async def session(sid):
        return db.rows.get("browser:session:" + sid)

    monkeypatch.setattr(routes.store, "verify_tunnel_token", token)
    monkeypatch.setattr(routes.store, "get_session", session)
    monkeypatch.setattr(database, "db", db)
    app = FastAPI()
    app.include_router(routes.browser_router)
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test"
    ) as client:
        assert (await client.get("/browser/notifications")).status_code == 401
        a = {"Authorization": "Bearer a"}
        b = {"Authorization": "Bearer b"}
        assert (await client.get("/browser/notifications", headers=a)).json()[
            "notifications"
        ] == []
        assert (
            await client.post(
                "/browser/notifications/ack", headers=a, json={"ids": [mid]}
            )
        ).json()["acknowledged"] == 0
        assert (await client.get("/browser/notifications", headers=b)).json()[
            "notifications"
        ][0]["body"] == "Private"
        assert (
            await client.post(
                "/browser/notifications/ack", headers=b, json={"ids": "invalid"}
            )
        ).status_code == 422
        assert (
            await client.post(
                "/browser/notifications/ack", headers=b, json={"ids": [mid]}
            )
        ).json()["acknowledged"] == 1
        assert (await client.get("/browser/notifications", headers=b)).json()[
            "notifications"
        ] == []
        assert db.rows["browser:notification_device:b"]["displayed"] == 1
        db.rows["browser:session:b"]["revoked"] = True
        assert (
            await client.get("/browser/notifications", headers=b)
        ).status_code == 401


@pytest.mark.asyncio
async def test_old_browser_without_receiver_is_not_counted_as_a_target():
    db = DB()
    db.rows.pop("browser:notification_device:b")
    assert (
        await notify_targets(
            db,
            predicate=lambda r: r["user_uuid"] == "member",
            notification_type="info",
            title="Hi",
            body="Text",
        )
        == 0
    )


@pytest.mark.asyncio
async def test_push_coverage_includes_native_administrator_receiver(monkeypatch):
    from api.admin.routes import push_protection

    db = DB()
    monkeypatch.setattr(push_protection, "_get_db", lambda: db)
    result = await push_protection.get_push_coverage(current_user=None)
    assert result.subscriptions == 0
    assert result.native_devices == 1
    assert result.reachable
    assert result.warning == ""


@pytest.mark.asyncio
async def test_fraud_pipeline_queues_native_alerts_without_web_subscriptions(
    monkeypatch,
):
    from api.detection import fraud_analyzer
    from api.detection.models import PushProtectionRule

    db = DB()
    audit = AsyncMock()
    monkeypatch.setattr(fraud_analyzer, "db", db)
    monkeypatch.setattr(fraud_analyzer, "audit_logger", audit)
    await fraud_analyzer.FraudAnalyzer()._send_webpush(
        "10.0.0.2", PushProtectionRule(name="Warning", trigger_domain="example.com")
    )
    assert len(await pending(db, db.rows["browser:session:a"])) == 1
    assert len(await pending(db, db.rows["browser:session:b"])) == 1
    assert audit.log_security_event.call_args.kwargs["details"]["targets_count"] == 2


class PatternDB(DB):
    async def delete(self, key):
        self.rows.pop(key, None)
        self.sets.pop(key, None)

    async def delete_pattern(self, pattern):
        for key in [k for k in self.rows if fnmatch.fnmatch(k, pattern)]:
            self.rows.pop(key, None)


def _system_values(values):
    from api.core import config

    real = config._get_system_value

    def lookup(key, default=None, value_type=str):
        if key in values:
            config_value = values[key]
            if value_type is bool:
                return str(config_value).lower() in ("true", "1", "yes", "on")
            if value_type is int:
                return int(config_value)
            return str(config_value)
        return real(key, default, value_type)

    return patch("api.core.config._get_system_value", side_effect=lookup)


def _listener_client():
    from fastapi.testclient import TestClient

    from api.browser.listener import create_browser_api_app

    return TestClient(
        create_browser_api_app(),
        base_url="https://gadnet:8445",
        client=("192.168.1.20", 50000),
    )


def test_household_listener_serves_the_inbox_to_a_paired_browser(monkeypatch):
    from api.browser import routes
    from api.core import database

    db = PatternDB()
    session = db.rows["browser:session:b"]
    monkeypatch.setattr(database, "db", db)
    monkeypatch.setattr(routes.store, "get_session", AsyncMock(return_value=session))
    client = _listener_client()
    with patch(
        "api.browser.store.verify_tunnel_token",
        AsyncMock(return_value={"session_id": "b", "username": "member"}),
    ):
        got = client.get(
            "/browser/notifications", headers={"Authorization": "Bearer t"}
        )
        assert got.status_code == 200
        assert got.json() == {"notifications": []}
        ack = client.post(
            "/browser/notifications/ack",
            headers={"Authorization": "Bearer t"},
            json={"ids": []},
        )
        assert ack.status_code == 200
    assert "last_seen_at" in db.rows["browser:notification_device:b"]
    with patch("api.browser.store.verify_tunnel_token", AsyncMock(return_value=None)):
        assert client.get("/browser/notifications").status_code == 401


def test_household_certificate_reads_the_inbox_without_a_bearer(monkeypatch):
    from api.browser import routes
    from api.core import database

    db = PatternDB()
    monkeypatch.setattr(database, "db", db)
    monkeypatch.setattr(
        routes.store,
        "get_session",
        AsyncMock(return_value=db.rows["browser:session:b"]),
    )
    cert_session = {"session_id": "b", "username": "member", "user_uuid": "member"}
    with (
        patch(
            "api.browser.listener.resolve_certificate",
            AsyncMock(return_value=cert_session),
        ),
        patch("api.browser.store.touch_session_throttled", AsyncMock()),
    ):
        response = _listener_client().get("/browser/notifications")
    assert response.status_code == 200


@pytest.mark.asyncio
async def test_revoking_a_browser_session_drops_its_inbox(monkeypatch):
    from api.browser import store
    from api.browser.notifications import DEVICE, RECEIPT

    db = PatternDB()
    await enqueue_native(
        db,
        predicate=lambda r: r["user_uuid"] == "member",
        notification_type="admin_message",
        title="Hi",
        body="Private",
    )
    db.rows[f"{RECEIPT}b:old"] = {"displayed_at": "x"}
    assert await db.smembers(INDEX + "b")
    monkeypatch.setattr(store, "db", db)
    monkeypatch.setattr(
        store, "get_session", AsyncMock(return_value=dict(db.rows["browser:session:b"]))
    )
    with (
        patch("api.browser.certs.revoke_session_certs", AsyncMock()),
        patch("api.browser.remote_routes.revoke_remote_for_session", AsyncMock()),
    ):
        await store.revoke_session("b", reason="test")
    assert not any(k.startswith(PREFIX + "b:") for k in db.rows)
    assert DEVICE + "b" not in db.rows
    assert f"{RECEIPT}b:old" not in db.rows
    assert not await db.smembers(INDEX + "b")
    assert DEVICE + "a" in db.rows


@pytest.mark.asyncio
async def test_switching_native_notifications_off_stops_queueing_and_delivery():
    db = DB()
    await enqueue_native(
        db,
        predicate=lambda r: r["user_uuid"] == "member",
        notification_type="admin_message",
        title="Before",
        body="Queued",
    )
    with _system_values({"BROWSER_NOTIFICATIONS_ENABLED": "false"}):
        assert (
            await enqueue_native(
                db,
                predicate=lambda r: True,
                notification_type="admin_message",
                title="After",
                body="Dropped",
            )
            == 0
        )
        assert await pending(db, db.rows["browser:session:b"]) == []
    assert len(await pending(db, db.rows["browser:session:b"])) == 1


@pytest.mark.asyncio
async def test_backlog_limit_comes_from_settings():
    db = DB()
    with _system_values({"BROWSER_NOTIFICATION_MAX_PENDING": "10"}):
        for _ in range(12):
            await enqueue_native(
                db,
                predicate=lambda r: r["user_uuid"] == "member",
                notification_type="admin_message",
                title="T",
                body="B",
            )
        assert len(await pending(db, db.rows["browser:session:b"])) == 10


def test_client_settings_carry_admin_defaults_and_locks():
    from api.browser.notifications import client_settings

    with _system_values(
        {
            "BROWSER_NOTIFICATION_POLL_SECONDS": "30",
            "BROWSER_NOTIFY_ALERT_SOUND": "silent",
            "BROWSER_NOTIFY_ALERT_LOCKED": "true",
            "BROWSER_NOTIFY_AUTOSTART_DEFAULT": "false",
            "BROWSER_NOTIFY_INFO_SOUND": "nonsense",
        }
    ):
        block = client_settings()
    assert block["enabled"] is True
    assert block["poll_seconds"] == 30
    assert block["defaults"]["notificationAlertSound"] == "silent"
    assert block["defaults"]["notificationAutostart"] is False
    assert block["defaults"]["notificationInfoSound"] == "system"
    assert block["locked"] == ["notificationAlertSound"]
    with _system_values({"BROWSER_NOTIFICATION_POLL_SECONDS": "1"}):
        assert client_settings()["poll_seconds"] == 5


def test_notification_settings_section_validates_every_field():
    from api.admin.routes.settings_schema import (
        SECTION_ORDER,
        fields_for_section,
        get_field,
    )

    assert "notifications" in SECTION_ORDER
    keys = {f.key for f in fields_for_section("notifications")}
    for name in (
        "BROWSER_NOTIFICATIONS_ENABLED",
        "BROWSER_NOTIFICATION_POLL_SECONDS",
        "BROWSER_NOTIFY_ALERT_LOCKED",
        "PUSH_TTL_SECONDS",
        "WEBPUSH_PAGE_PATH",
        "FAQ_PAGE_PATH",
    ):
        assert name in keys
    for field in fields_for_section("notifications"):
        assert field.requires_restart == field.key.endswith("_PAGE_PATH")
        if not field.requires_restart:
            assert field.hot_reload_channel == f"config:changed:{field.key}"
    poll = get_field("BROWSER_NOTIFICATION_POLL_SECONDS")
    assert poll.validator("30") == "30"
    with pytest.raises(ValueError):
        poll.validator(2)
    sound = get_field("BROWSER_NOTIFY_INFO_SOUND")
    assert sound.validator("SILENT") == "silent"
    with pytest.raises(ValueError):
        sound.validator("loud")
    path = get_field("WEBPUSH_PAGE_PATH")
    assert path.validator("/powiadomienia/") == "/powiadomienia"
    for bad in ("/api/x", "/admin", "nope", "/a b", '/a"b', "/"):
        with pytest.raises(ValueError):
            path.validator(bad)


def test_config_change_is_reread_from_disk_not_taken_from_the_message():
    from api.core import config
    from api.core.config_hot_reload import apply_system_value_from_disk

    with (
        patch.object(
            config, "_load_system_conf", return_value={"PUSH_TTL_SECONDS": "120"}
        ),
        patch.dict(config.SYSTEM_CONFIG, {"PUSH_TTL_SECONDS": "86400"}),
    ):
        assert apply_system_value_from_disk("PUSH_TTL_SECONDS") is True
        assert config.SYSTEM_CONFIG["PUSH_TTL_SECONDS"] == "120"
        assert apply_system_value_from_disk("bad key; rm") is False


@pytest.mark.asyncio
@pytest.mark.parametrize("source_ip", ["10.0.0.2", ""])
async def test_call_alert_is_readable_on_the_persons_other_devices(source_ip):
    from api.infrastructure.notifications.dispatch import admin_source_ip_or_users

    db = DB()
    people = frozenset({"member"})
    for sid, user, ip in (("phone", "member", "10.0.0.3"), ("c", "other", "10.0.0.4")):
        db.rows[f"browser:session:{sid}"] = {
            "session_id": sid,
            "user_uuid": user,
            "ip": ip,
        }
        db.rows[f"browser:notification_device:{sid}"] = {}
    db.rows["users:other"] = {**db.rows["users:member"], "uuid": "other"}
    await notify_targets(
        db,
        predicate=admin_source_ip_or_users(frozenset(), source_ip, people),
        subject_users=people,
        notification_type="fraud_alert",
        title="Warning",
        body="Hang up",
        client_ip=source_ip,
    )
    read = {s: len(await pending(db, db.rows[f"browser:session:{s}"])) for s in "bc"}
    read["phone"] = len(await pending(db, db.rows["browser:session:phone"]))
    assert read == {"b": 1, "c": 0, "phone": 1}
