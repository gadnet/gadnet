import importlib.util
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi import FastAPI, HTTPException


@pytest.fixture
def api(monkeypatch):
    path = (
        Path(__file__).resolve().parents[3]
        / "router/api/admin/routes/remote_network.py"
    )
    name = "api.admin.routes.remote_network_api_test"
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(__import__("sys").modules, name, module)
    spec.loader.exec_module(module)
    app = FastAPI()
    app.include_router(module.remote_network_router, prefix="/admin/api")
    app.dependency_overrides[module.require_admin] = lambda: SimpleNamespace(
        username="admin"
    )
    app.dependency_overrides[module.verify_csrf_token_state_changing] = lambda: None
    monkeypatch.setattr(module, "fresh", AsyncMock())
    monkeypatch.setattr(module, "audit", AsyncMock())
    return app, module


@pytest.mark.asyncio
async def test_status_is_never_cached(api, monkeypatch):
    app, module = api
    monkeypatch.setattr(
        module.service, "status", AsyncMock(return_value={"server_available": True})
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="https://admin.gadnet.lan"
    ) as client:
        response = await client.get("/admin/api/remote-network")
    assert response.status_code == 200
    assert "no-store" in response.headers["cache-control"]


@pytest.mark.asyncio
async def test_invalid_provider_token_is_not_echoed_in_validation(api):
    app, module = api
    secret = "invalid-token-containing-SECRET-and-a-newline\n"
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="https://admin.gadnet.lan"
    ) as client:
        response = await client.put(
            "/admin/api/remote-network/ddns", json={"token": secret}
        )
    assert response.status_code == 422
    assert "SECRET" not in response.text
    module.fresh.assert_awaited_once()


@pytest.mark.asyncio
async def test_authorization_refusal_prevents_state_reads(api, monkeypatch):
    app, module = api

    def refused():
        raise HTTPException(403, "Admin required")

    app.dependency_overrides[module.require_admin] = refused
    read = AsyncMock()
    monkeypatch.setattr(module.service, "status", read)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="https://admin.gadnet.lan"
    ) as client:
        response = await client.get("/admin/api/remote-network")
    assert response.status_code == 403
    read.assert_not_awaited()


@pytest.mark.asyncio
async def test_csrf_refusal_prevents_saving(api, monkeypatch):
    app, module = api

    def refused():
        raise HTTPException(403, "CSRF required")

    app.dependency_overrides[module.verify_csrf_token_state_changing] = refused
    save = AsyncMock()
    monkeypatch.setattr(module.ddns, "save", save)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="https://admin.gadnet.lan"
    ) as client:
        response = await client.put("/admin/api/remote-network/ddns", json={})
    assert response.status_code == 403
    save.assert_not_awaited()


@pytest.mark.asyncio
async def test_profile_and_qr_are_one_time_uncacheable_response(api, monkeypatch):
    app, module = api
    profile = "[Interface]\nPrivateKey = test-only-private-key\n"
    monkeypatch.setattr(
        module.service,
        "create_peer",
        AsyncMock(return_value={"client_config": profile, "plan": {}}),
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="https://admin.gadnet.lan"
    ) as client:
        response = await client.post(
            "/admin/api/remote-network/peers",
            json={
                "name": "Phone",
                "grants": [{"device_mac": "02:11:22:33:44:55", "port": 443}],
            },
        )
    assert response.status_code == 200
    assert response.json()["client_config"] == profile
    assert response.json()["qr_png"]
    assert "no-store" in response.headers["cache-control"]
    assert "private" in response.headers["cache-control"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "state",
    ["updated", "provider_error", "wan_error", "public_ip_required", "disabled"],
)
async def test_ddns_check_reports_publication_outcome(api, monkeypatch, state):
    app, module = api
    monkeypatch.setattr(module.ddns, "update", AsyncMock(return_value={"state": state}))
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="https://admin.gadnet.lan"
    ) as client:
        response = await client.post("/admin/api/remote-network/ddns/check")
    assert response.status_code == 200
    assert response.json()["published"] == (state == "updated")
    assert response.json()["success"] == (state == "updated")


@pytest.mark.asyncio
async def test_ddns_save_distinguishes_saved_configuration_from_failed_publication(
    api, monkeypatch
):
    app, module = api
    monkeypatch.setattr(module.ddns, "save", AsyncMock(return_value={"enabled": True}))
    monkeypatch.setattr(
        module.ddns, "update", AsyncMock(return_value={"state": "provider_error"})
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="https://admin.gadnet.lan"
    ) as client:
        response = await client.put(
            "/admin/api/remote-network/ddns", json={"enabled": False}
        )
    assert response.status_code == 200
    assert response.json()["config_saved"] is True
    assert response.json()["published"] is False


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "url",
    [
        "http://relay.example.com",
        "wss://user:password@relay.example.com",
        "wss://relay.example.com/?secret=token",
    ],
)
async def test_custom_relay_rejects_insecure_or_credential_urls(api, url):
    app, module = api
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="https://admin.gadnet.lan"
    ) as client:
        response = await client.put(
            "/admin/api/remote-network/relay", json={"url": url}
        )
    assert response.status_code == 422
    module.fresh.assert_awaited_once()
    assert url not in response.text


@pytest.mark.asyncio
async def test_custom_relay_uses_central_validated_setting(api, monkeypatch):
    app, module = api
    from api.admin.routes import settings

    save = AsyncMock(return_value={"changed": ["BROWSER_REMOTE_RELAY_URL"]})
    monkeypatch.setattr(settings, "update_section", save)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="https://admin.gadnet.lan"
    ) as client:
        response = await client.put(
            "/admin/api/remote-network/relay",
            json={"url": "wss://relay.example.com/remote/v1/"},
        )
    assert response.status_code == 200
    assert response.json()["url"] == "wss://relay.example.com/remote/v1"
    args = save.await_args.args
    assert args[0] == "remote_access"
    assert args[1].values == {
        "BROWSER_REMOTE_RELAY_URL": "wss://relay.example.com/remote/v1"
    }
