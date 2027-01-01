from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from api.admin.routes import internet_access as routes
from api.core.exceptions import HTTPValidationError, StorageError
from api.network.internet_access import service, templates
from api.network.internet_access.models import (
    InternetPolicy,
    InternetProfile,
    InternetProfileInput,
    InternetRule,
)

STUDY = "school-learning"


class _Db:
    def __init__(self, *, absent=True):
        self.rows = {}
        self.absent = absent

    async def get(self, key, *a, **kw):
        return self.rows.get(key)

    async def set(self, key, value, *a, **kw):
        self.rows[key] = value
        return True

    async def mget_primary(self, keys):
        return [self.rows.get(k) for k in keys]

    async def absence_confirmed_primary(self, key):
        return self.absent


@pytest.fixture
def db(monkeypatch):
    fake = _Db()
    monkeypatch.setattr(service, "db", fake)
    return fake


async def _study(db):
    policy = await service.load_policy()
    return [p for p in policy.profiles if p.template_id == STUDY]


async def test_first_start_stores_the_learning_profile(db):
    await templates.seed_ready_profiles()
    (profile,) = await _study(db)
    bundled = next(t for t in templates.load_templates() if t["id"] == STUDY)
    assert set(profile.domains) == set(bundled["domains"])
    assert len((await service.load_policy()).profiles) == 1
    await templates.seed_ready_profiles()
    assert len(await _study(db)) == 1


async def test_a_deleted_profile_is_not_brought_back(db):
    await templates.seed_ready_profiles()
    (profile,) = await _study(db)
    with patch(
        "api.network.internet_access.temporary.pending_profile_rules",
        AsyncMock(return_value=set()),
    ):
        assert await service.delete_profile(profile.profile_id, "admin") == []
    await templates.seed_ready_profiles()
    assert await _study(db) == []


async def test_profile_made_by_an_older_hub_is_adopted_with_its_edits(db):
    old = InternetProfile(name="Home Hub: school and learning", domains=["edu.example"])
    rule = InternetRule(
        scope="user", target="kid", mode="allowlist", profiles=[old.profile_id]
    )
    await service.save_policy(InternetPolicy(profiles=[old], rules=[rule]), "admin")
    await templates.seed_ready_profiles()
    policy = await service.load_policy()
    (profile,) = policy.profiles
    assert (profile.template_id, profile.profile_id) == (STUDY, old.profile_id)
    assert profile.domains == ["edu.example"]
    assert policy.rules[0].profiles == [old.profile_id]


async def test_unconfirmed_read_writes_nothing(db):
    db.absent = False
    with pytest.raises(StorageError):
        await templates.seed_ready_profiles()
    assert db.rows == {}


async def test_start_goes_on_when_seeding_fails(monkeypatch):
    monkeypatch.setattr(
        templates, "seed_ready_profiles", AsyncMock(side_effect=StorageError("down"))
    )
    reconcile = AsyncMock()
    monkeypatch.setattr(service, "reconcile", reconcile)
    monkeypatch.setattr(service, "_loop", AsyncMock())
    await service.start()
    await service.stop()
    reconcile.assert_awaited_once_with(force=True)


async def test_editing_keeps_the_template_and_unknown_templates_are_refused(db):
    await templates.seed_ready_profiles()
    (profile,) = await _study(db)
    admin = SimpleNamespace(username="admin")
    with (
        patch.object(routes, "_apply", AsyncMock(return_value=True)),
        patch.object(routes.audit_logger, "log_security_event", AsyncMock()),
    ):
        body = InternetProfileInput(name="Lekcje", domains=["edu.example"])
        await routes.update_internet_profile(body, profile.profile_id, admin)
        (edited,) = await _study(db)
        assert (edited.name, edited.domains) == ("Lekcje", ["edu.example"])
        with pytest.raises(HTTPValidationError):
            await routes.create_internet_profile(
                InternetProfileInput(
                    template_id="no-such", name="X", domains=["x.example"]
                ),
                admin,
            )


def test_the_hub_names_no_destination_of_its_own():
    root = templates._BUNDLED.parents[1] / "static" / "js"
    wizards = (root / "dashboard-hub-wizards.js").read_text(encoding="utf-8")
    assert f"STUDY_TEMPLATE_ID = '{STUDY}'" in wizards
    bundled = next(t for t in templates.load_templates() if t["id"] == STUDY)
    assert not [d for d in bundled["domains"] if f"'{d}'" in wizards]
