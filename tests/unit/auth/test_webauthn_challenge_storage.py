from unittest.mock import AsyncMock

import pytest

from api.auth.webauthn import manager as wm
from api.core.exceptions import WebAuthnError


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "failure", ["primary_false", "alias_false", "primary_error", "alias_error"]
)
async def test_options_reject_incomplete_challenge_storage(monkeypatch, failure):
    store = {}
    calls = []

    async def write(key, value, expire=None):
        calls.append(key)
        selected = len(calls) == (2 if failure.startswith("alias") else 1)
        if selected:
            if failure.endswith("error"):
                raise OSError("storage unavailable")
            return False
        store[key] = value
        return True

    async def delete(key):
        return store.pop(key, None) is not None

    from types import SimpleNamespace

    monkeypatch.setattr(wm, "db", SimpleNamespace(set=write, delete=delete))
    manager = wm.WebAuthnManager()
    monkeypatch.setattr(manager, "_check_rate_limit", AsyncMock())
    monkeypatch.setattr(manager, "_get_user_credentials", AsyncMock(return_value=[]))
    with pytest.raises(WebAuthnError):
        await manager.generate_authentication_options(
            "chief", ceremony_binding="browser"
        )
    assert store == {}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "username, aliases", [(None, 1), ("chief", 2), ("anonymous", 1)]
)
async def test_options_publish_all_aliases_with_policy_ttl(
    monkeypatch, username, aliases
):
    from types import SimpleNamespace

    from api.auth.webauthn.utils import hash_ceremony_binding
    from api.core.config import get_config

    writes = AsyncMock(return_value=True)
    monkeypatch.setattr(wm, "db", SimpleNamespace(set=writes))
    manager = wm.WebAuthnManager()
    monkeypatch.setattr(manager, "_check_rate_limit", AsyncMock())
    monkeypatch.setattr(manager, "_get_user_credentials", AsyncMock(return_value=[]))
    options = await manager.generate_authentication_options(
        username, ceremony_binding="browser"
    )
    assert writes.await_count == aliases
    assert len({call.args[0] for call in writes.await_args_list}) == aliases
    for call in writes.await_args_list:
        assert call.args[0].endswith(":" + options["challenge"])
        assert call.args[1]["binding"] == hash_ceremony_binding("browser")
        assert call.kwargs["expire"] == get_config().security.WEBAUTHN_CHALLENGE_TIMEOUT


@pytest.mark.asyncio
async def test_cancelled_alias_write_removes_partial_challenge(monkeypatch):
    import asyncio
    from types import SimpleNamespace

    store = {}
    waiting = asyncio.Event()

    async def write(key, value, expire=None):
        if ":anonymous:" in key:
            waiting.set()
            await asyncio.Future()
        store[key] = value
        return True

    async def delete(key):
        return store.pop(key, None) is not None

    monkeypatch.setattr(wm, "db", SimpleNamespace(set=write, delete=delete))
    manager = wm.WebAuthnManager()
    monkeypatch.setattr(manager, "_check_rate_limit", AsyncMock())
    monkeypatch.setattr(manager, "_get_user_credentials", AsyncMock(return_value=[]))
    task = asyncio.create_task(manager.generate_authentication_options("chief"))
    try:
        await asyncio.wait_for(waiting.wait(), timeout=2)
        assert len(store) == 1
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, timeout=2)
        assert store == {}
    finally:
        if not task.done():
            task.cancel()
        await asyncio.gather(task, return_exceptions=True)


@pytest.mark.asyncio
async def test_credential_lookup_failure_does_not_publish_challenge(monkeypatch):
    from types import SimpleNamespace

    writes = AsyncMock(return_value=True)
    monkeypatch.setattr(wm, "db", SimpleNamespace(set=writes))
    manager = wm.WebAuthnManager()
    monkeypatch.setattr(manager, "_check_rate_limit", AsyncMock())
    monkeypatch.setattr(
        manager,
        "_get_user_credentials",
        AsyncMock(side_effect=OSError("credentials unavailable")),
    )
    with pytest.raises(WebAuthnError):
        await manager.generate_authentication_options("chief")
    writes.assert_not_awaited()
