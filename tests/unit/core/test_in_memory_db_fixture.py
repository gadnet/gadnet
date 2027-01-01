from uuid import uuid4

from tests.conftest import _InMemoryDb


async def test_missing_user_is_none():
    db = _InMemoryDb()
    assert await db.get_user_safe("missing-user") is None
    assert await db.get_user_by_username("missing-user") is None


async def test_user_lookup_supports_uuid_index_and_legacy_records():
    db = _InMemoryDb()
    user_id = str(uuid4())
    user = {"username": "alice", "uuid": user_id}
    await db.set(f"users:{user_id}", user)
    await db.set("username_index:alice", user_id)
    assert await db.get_user_safe(user_id) == user
    assert await db.get_user_safe("alice") == user
    assert await db.get_user_by_username("alice") == user
    legacy = {"username": "legacy", "uuid": str(uuid4())}
    await db.set("users:legacy", legacy)
    assert await db.get_user_safe("legacy") == legacy
