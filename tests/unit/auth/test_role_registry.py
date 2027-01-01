import asyncio
from unittest.mock import AsyncMock, patch

import pytest

from api.auth.roles.models import RoleCloneRequest, RoleCreateRequest, RoleUpdateRequest
from api.auth.roles.store import (
    RoleBuiltinError,
    RoleExistsError,
    RoleHasMembersError,
    RoleNotFoundError,
    RoleStore,
)


class _FakeDB:

    def __init__(self):
        self.kv: dict = {}
        self.sets: dict[str, set] = {}
        self.users: dict[str, dict] = {}

    async def get(self, key):
        return self.kv.get(key)

    async def set(self, key, value, expire=None):
        self.kv[key] = value
        if key.startswith("users:"):
            self.users[value["username"]] = value
        return True

    async def set_nx(self, key, value, expire=None):
        if key in self.kv:
            return False
        self.kv[key] = value
        return True

    async def delete(self, key):
        removed_set = self.sets.pop(key, None) is not None
        return self.kv.pop(key, None) is not None or removed_set

    async def exists(self, key):
        return key in self.kv

    async def mget(self, keys):
        return [self.kv.get(k) for k in keys]

    async def sadd(self, key, *members):
        self.sets.setdefault(key, set()).update(members)
        return len(members)

    async def srem(self, key, *members):
        self.sets.get(key, set()).difference_update(members)
        return len(members)

    async def smembers(self, key):
        return set(self.sets.get(key, set()))

    async def get_user_by_username(self, username):
        return self.users.get(username)


@pytest.fixture
def fake_db():
    db = _FakeDB()
    with patch("api.auth.roles.store.db", db):
        yield db


@pytest.mark.asyncio
async def test_create_get_update_and_list(fake_db):
    store = RoleStore()
    role = await store.create_role(
        RoleCreateRequest(slug="teen", name="Teen", description="d"), created_by="admin"
    )
    assert role.slug == "teen" and role.builtin is False
    with pytest.raises(RoleExistsError):
        await store.create_role(RoleCreateRequest(slug="teen", name="Again"))

    updated = await store.update_role("teen", RoleUpdateRequest(name="Teenager"))
    assert updated.name == "Teenager"
    assert (await store.get_role("teen")).name == "Teenager"
    with pytest.raises(RoleNotFoundError):
        await store.update_role("nope", RoleUpdateRequest(name="x"))

    await store.create_role(RoleCreateRequest(slug="child", name="Child"), builtin=True)
    listed = await store.list_roles()
    assert [r.slug for r in listed] == ["child", "teen"]
    assert await store.unknown_slugs(["child", "ghost"]) == ["ghost"]


@pytest.mark.asyncio
async def test_membership_sets_follow_policy_roles_writes(fake_db):
    store = RoleStore()
    await store.sync_user_roles("kid", [], ["child", "teen"])
    assert await store.members("child") == {"kid"}
    assert await store.members("teen") == {"kid"}
    await store.sync_user_roles("kid", ["child", "teen"], ["teen"])
    assert await store.members("child") == set()
    await store.forget_user("kid", ["teen"])
    assert await store.members("teen") == set()


@pytest.mark.asyncio
async def test_member_reads_run_concurrently_in_bounded_batches(fake_db):
    store = RoleStore()
    slugs = [f"role-{index}" for index in range(12)]
    reading = peak = 0

    async def read_members(slug):
        nonlocal reading, peak
        reading += 1
        peak = max(peak, reading)
        await asyncio.sleep(0)
        reading -= 1
        return {f"member-{slug}"}

    with (
        patch.object(store, "_index", AsyncMock(return_value=set(slugs))),
        patch.object(store, "members", side_effect=read_members),
    ):
        members = await store.members_by_role()

    assert members == {slug: {f"member-{slug}"} for slug in slugs}
    assert 1 < peak < len(slugs)


@pytest.mark.asyncio
async def test_delete_refuses_builtin_and_members_unless_forced(fake_db):
    store = RoleStore()
    await store.create_role(RoleCreateRequest(slug="child", name="Child"), builtin=True)
    with pytest.raises(RoleBuiltinError):
        await store.delete_role("child")

    await store.create_role(RoleCreateRequest(slug="teen", name="Teen"))
    await fake_db.set(
        "users:u1",
        {"uuid": "u1", "username": "kid", "policy_roles": ["teen", "child"]},
    )
    await store.sync_user_roles("kid", [], ["teen", "child"])
    with pytest.raises(RoleHasMembersError) as exc:
        await store.delete_role("teen")
    assert exc.value.members == ["kid"]

    removed = await store.delete_role("teen", force=True)
    assert removed == ["kid"]
    assert await store.get_role("teen") is None
    assert fake_db.users["kid"]["policy_roles"] == ["child"]
    assert await store.members("teen") == set()
    assert "teen" not in {r.slug for r in await store.list_roles()}


@pytest.mark.asyncio
async def test_clone_copies_defaults_as_a_custom_role(fake_db):
    store = RoleStore()
    src = await store.create_role(
        RoleCreateRequest(slug="child", name="Child", description="hard"), builtin=True
    )
    src.defaults.browser_only_default = True
    await store.replace_definition(src)
    clone = await store.clone_role("child", RoleCloneRequest(slug="teen", name="Teen"))
    assert clone.builtin is False
    assert clone.description == "hard"
    assert clone.defaults.browser_only_default is True
    with pytest.raises(RoleExistsError):
        await store.clone_role("child", RoleCloneRequest(slug="teen", name="Teen"))


@pytest.mark.asyncio
async def test_seed_is_idempotent_and_keeps_edits(fake_db):
    from api.auth.roles import seed

    with patch.object(seed, "_attach_template_policies", AsyncMock()), patch.object(
        seed, "seed_enabled", lambda: True
    ):
        assert sorted(await seed.seed_builtin_roles()) == ["assisted", "child"]
        store = RoleStore()
        await store.update_role("child", RoleUpdateRequest(name="My kid"))
        assert await seed.seed_builtin_roles() == []
        assert (await store.get_role("child")).name == "My kid"
        assert await seed.seed_builtin_roles(only="child", reset=True) == ["child"]
        assert (await store.get_role("child")).name == "Child"
        assert (await store.get_role("child")).builtin is True

    with patch.object(seed, "seed_enabled", lambda: False):
        assert await seed.seed_builtin_roles() == []


@pytest.mark.asyncio
async def test_templates_carry_a_session_policy_and_old_roles_gain_it_once(fake_db):
    from api.auth.roles import seed
    from api.auth.roles.models import RoleDefaults, RoleUpdateRequest

    assert seed.BUILTIN_TEMPLATES["child"].defaults.session_policy is not None
    assert seed.BUILTIN_TEMPLATES["child"].defaults.session_policy.allowed_zones == [
        "guest"
    ]
    assert seed.BUILTIN_TEMPLATES["assisted"].defaults.session_policy.allowed_zones == [
        "trusted"
    ]

    with patch.object(seed, "_attach_template_policies", AsyncMock()), patch.object(
        seed, "seed_enabled", lambda: True
    ), patch("api.auth.roles.seed.db", fake_db, create=True):
        await seed.seed_builtin_roles()
        store = RoleStore()
        old = await store.get_role("child")
        old.defaults.session_policy = None
        await store.replace_definition(old)
        fake_db.kv.pop("role_seed:session_policy_filled:child", None)

        assert await seed.seed_builtin_roles() == ["child"]
        filled = await store.get_role("child")
        assert filled.defaults.session_policy.timeout_minutes == 480
        assert filled.defaults.session_policy.allowed_zones == ["guest"]

        await store.update_role(
            "child", RoleUpdateRequest(defaults=RoleDefaults(session_policy=None))
        )
        assert await seed.seed_builtin_roles() == []
        assert (await store.get_role("child")).defaults.session_policy is None
