from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest

SESSION = {"session_id": "sess-1", "username": "kid", "user_uuid": "u-kid"}


@pytest.fixture
def recorder():
    from api.network.ai_access import usage

    with (
        patch.object(usage.browser_usage_recorder, "record", return_value=True) as rec,
        patch.object(usage.browser_usage_recorder, "flush", AsyncMock()) as flush,
        patch("api.browser.routes._limited", AsyncMock(return_value=False)),
    ):
        yield rec, flush


def _listener_client():
    from fastapi.testclient import TestClient

    from api.browser.listener import create_browser_api_app

    return TestClient(create_browser_api_app(), base_url="https://gadnet:8445")


def test_listener_takes_a_report_from_the_paired_browser(recorder):
    rec, flush = recorder
    client = _listener_client()
    body = {
        "items": [
            {"host": "chatgpt.com", "blocked": True, "n": 3},
            {"service": "google-search-ai", "blocked": True, "n": 1},
            "not an item",
            {"host": "chatgpt.com", "n": "many"},
        ],
        "ip": "10.9.9.9",
    }
    with patch(
        "api.browser.listener.resolve_certificate", AsyncMock(return_value=SESSION)
    ):
        response = client.post("/browser/usage", json=body)
    assert response.status_code == 200, response.text[:200]
    assert response.json()["counted"] == 2
    calls = rec.call_args_list
    assert calls[0].args[1] == "chatgpt.com"
    assert calls[0].kwargs == {
        "blocked": True,
        "service_id": None,
        "count": 3,
    }
    assert calls[1].kwargs["service_id"] == "google-search-ai"
    assert all(c.args[0] != "10.9.9.9" for c in calls)
    flush.assert_awaited_once()


def test_report_without_a_paired_browser_is_401(recorder):
    rec, _flush = recorder
    client = _listener_client()
    response = client.post("/browser/usage", json={"items": []})
    assert response.status_code == 401
    rec.assert_not_called()


def test_oversized_report_is_refused(recorder):
    client = _listener_client()
    with patch(
        "api.browser.listener.resolve_certificate", AsyncMock(return_value=SESSION)
    ):
        response = client.post(
            "/browser/usage", json={"items": [{"host": "x.com"}] * 201}
        )
    assert response.status_code == 422


def test_count_is_capped(recorder):
    rec, _flush = recorder
    client = _listener_client()
    with patch(
        "api.browser.listener.resolve_certificate", AsyncMock(return_value=SESSION)
    ):
        client.post(
            "/browser/usage", json={"items": [{"host": "chatgpt.com", "n": 10**9}]}
        )
    assert rec.call_args.kwargs["count"] == 1000


def test_usage_path_is_on_every_credential_list():
    from api.auth import middleware as auth_mw
    from api.browser import listener
    from api.infrastructure.middleware.csrf import exempt

    assert "/browser/usage" in listener.CREDENTIAL_PATHS
    assert "/browser/usage" in auth_mw._BROWSER_TUNNEL_PATHS
    assert any(
        "/browser/usage" in v for v in vars(exempt).values() if isinstance(v, tuple)
    )


@pytest.mark.asyncio
async def test_snapshot_ai_access_block():
    from api.browser import policy

    controls = [{"service": "google-search-ai", "set_params": {"udm": "14"}}]
    with (
        patch(
            "api.browser.content_blocking._zone_inputs",
            AsyncMock(return_value=({"trusted": ["192.168.1.0/24"]}, {})),
        ),
        patch(
            "api.network.ai_access.service.browser_page_controls",
            AsyncMock(return_value=controls),
        ) as page_controls,
    ):
        block = await policy._ai_access("kid", ["child"], "192.168.1.40")
    assert block["page_controls"] == controls
    assert "chatgpt.com" in block["report_domains"]
    assert page_controls.await_args.kwargs["zone_ids"] == ["trusted"]
    assert page_controls.await_args.kwargs["roles"] == ["child"]


@pytest.mark.asyncio
async def test_snapshot_ai_access_block_degrades_to_empty():
    from api.browser import policy

    with patch(
        "api.browser.content_blocking._zone_inputs",
        AsyncMock(side_effect=RuntimeError("zones down")),
    ):
        block = await policy._ai_access("kid", [], "192.168.1.40")
    assert block == {"page_controls": [], "report_domains": [], "agents": []}
