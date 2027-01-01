from __future__ import annotations

import pytest

from api.auth.models import User
from api.network.ui import access


@pytest.fixture
def admin() -> User:
    return User(
        username="admin",
        full_name="Admin",
        email="admin@example.invalid",
        hashed_password="x",
        roles=["admin"],
    )


@pytest.fixture
def state(monkeypatch):
    settings = access.NetworkAccessSettings(
        allowed_networks=[
            access.AllowedNetwork(
                cidr="127.0.0.0/8", created_by="system", is_system=True
            ),
            access.AllowedNetwork(cidr="10.20.0.0/24", created_by="admin"),
        ]
    )
    events: list[dict] = []

    async def _get():
        return settings

    async def _save(_settings):
        return True

    async def _log(**kwargs):
        events.append(kwargs)
        return "id"

    monkeypatch.setattr(access, "get_network_access_settings", _get)
    monkeypatch.setattr(access, "_save_settings_to_redis", _save)
    monkeypatch.setattr(access.audit_logger, "log_security_event", _log)
    return events


@pytest.mark.asyncio
async def test_add_is_audited(state, admin) -> None:
    await access.add_network(
        access.AddNetworkRequest(cidr="10.30.0.7/24"), current_user=admin
    )
    assert state[-1]["event_type"] == "network_access_network_added"
    assert state[-1]["details"]["cidr"] == "10.30.0.0/24"
    assert state[-1]["username"] == "admin"
    assert state[-1]["severity"] == "high"


@pytest.mark.asyncio
async def test_remove_is_audited(state, admin) -> None:
    await access.remove_network(cidr="10.20.0.0%2F24", current_user=admin)
    assert state[-1]["event_type"] == "network_access_network_removed"
    assert state[-1]["details"] == {"cidr": "10.20.0.0/24"}


@pytest.mark.asyncio
async def test_toggle_is_audited_with_new_state(state, admin) -> None:
    await access.toggle_network(cidr="10.20.0.0/24", current_user=admin)
    assert state[-1]["event_type"] == "network_access_network_toggled"
    assert state[-1]["details"] == {"cidr": "10.20.0.0/24", "enabled": False}


@pytest.mark.asyncio
async def test_settings_update_is_audited(state, admin) -> None:
    await access.update_settings(
        access.UpdateSettingsRequest(use_static_config=False), current_user=admin
    )
    assert state[-1]["event_type"] == "network_access_settings_updated"
    assert state[-1]["details"]["use_static_config"] is False


@pytest.mark.asyncio
async def test_refused_removal_is_not_reported_as_a_change(state, admin) -> None:
    with pytest.raises(Exception):
        await access.remove_network(cidr="127.0.0.0/8", current_user=admin)
    assert state == []
