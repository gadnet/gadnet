from __future__ import annotations

import hashlib

import pytest

from api.routes.webpush import _subscription_key, webpush_router


def test_router_registers_the_expected_routes() -> None:
    paths = {r.path for r in webpush_router.routes}
    assert paths == {
        "/api/v1/push/vapid-public-key",
        "/api/v1/push/subscribe",
        "/api/v1/push/subscribe-guest",
        "/api/v1/push/unsubscribe",
        "/api/v1/push/client-error",
        "/api/v1/push/receipt",
        "/api/v1/push/rekey",
    }


def test_subscription_key_is_deterministic_per_endpoint() -> None:
    user = "user-uuid-abc"
    endpoint = "https://fcm.googleapis.com/fcm/send/abc123"
    expected_digest = hashlib.sha256(endpoint.encode("utf-8")).hexdigest()
    expected = f"push_subscription:{user}:{expected_digest}"
    assert _subscription_key(user, endpoint) == expected


def test_subscription_key_differs_per_endpoint() -> None:
    user = "user-uuid-abc"
    a = _subscription_key(user, "https://fcm.googleapis.com/fcm/send/a")
    b = _subscription_key(user, "https://fcm.googleapis.com/fcm/send/b")
    assert a != b


def _dependency_calls(route) -> set:
    seen: set = set()

    def walk(dependant) -> None:
        for sub in dependant.dependencies:
            if sub.call is not None:
                seen.add(sub.call)
            walk(sub)

    walk(route.dependant)
    return seen


def test_subscribe_and_unsubscribe_use_cookie_aware_auth() -> None:
    from api.auth.dependencies import (
        get_current_user,
        get_current_user_from_request,
    )

    routes = {r.path: r for r in webpush_router.routes}
    for path in ("/api/v1/push/subscribe", "/api/v1/push/unsubscribe"):
        calls = _dependency_calls(routes[path])
        assert get_current_user_from_request in calls, path
        assert get_current_user not in calls, path


@pytest.mark.asyncio
async def test_mock_admin_uuid_is_stable(monkeypatch) -> None:
    from api.auth import dependencies as deps
    from api.core import config as cfg
    from api.network import utilities as netutil

    monkeypatch.setenv("GADNET_TEST_MOCK_ADMIN", "1")
    monkeypatch.setattr(cfg, "ENVIRONMENT", "testing", raising=False)
    monkeypatch.setattr(netutil, "get_client_ip", lambda _req: "127.0.0.1")

    class _FakeClient:
        host = "127.0.0.1"

    class _FakeState:
        pass

    class _FakeRequest:
        client = _FakeClient()
        state = _FakeState()
        headers: dict = {}
        cookies: dict = {}

    req = _FakeRequest()
    user_a = await deps.get_current_user_from_request(req)
    user_b = await deps.get_current_user_from_request(req)

    assert user_a.uuid == user_b.uuid == deps._MOCK_ADMIN_UUID


@pytest.mark.asyncio
async def test_vapid_get_or_create_round_trip(monkeypatch) -> None:
    from api.infrastructure.crypto import vapid

    fake_store: dict[str, dict] = {}

    class _FakeDb:
        async def get(self, key: str) -> dict | None:
            return fake_store.get(key)

        async def set(self, key: str, value: dict, expire: int | None = None) -> None:
            fake_store[key] = value

    fake_db = _FakeDb()
    monkeypatch.setattr(vapid, "_get_db", lambda: fake_db)

    first = await vapid.get_or_create_keypair()
    second = await vapid.get_or_create_keypair()
    assert first.public_b64url == second.public_b64url
    assert first.private_pem == second.private_pem
    assert vapid.VAPID_KEYPAIR_KEY in fake_store
