import pytest

from api.core.admin_state import admin_flag_configured


@pytest.mark.parametrize(
    ("flag", "expected"),
    [
        (None, False),
        (False, False),
        ("", False),
        ({}, False),
        ({"configured": False, "username": "admin"}, False),
        ({"configured": True, "username": "admin"}, True),
        ({"username": "admin"}, True),
        ("1", True),
        (True, True),
    ],
)
def test_admin_flag_configured(flag, expected):
    assert admin_flag_configured(flag) is expected


@pytest.mark.asyncio
async def test_login_state_honours_explicit_not_configured(monkeypatch):
    from api.auth import endpoints
    from api.core import database

    class _Db:
        async def get(self, key):
            return {"configured": False, "username": "admin"}

    async def _no_row(db, marker):
        return None

    async def _no_legacy(db):
        return
        yield  # pragma: no cover

    monkeypatch.setattr(database, "db", _Db())
    monkeypatch.setattr(endpoints, "_configured_admin_row", _no_row)
    monkeypatch.setattr(endpoints, "_legacy_admin_rows", _no_legacy)
    assert await endpoints._resolve_admin_login_state() == (False, None)
