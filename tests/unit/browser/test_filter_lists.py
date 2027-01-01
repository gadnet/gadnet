from __future__ import annotations

import asyncio
import hashlib
import json
from unittest.mock import AsyncMock, patch

import pytest

from api.browser import filter_lists as fl

GOOD = ("! Title: test\n" + "".join(f"||ads{i}.example^\n" for i in range(20))).encode()
TUNNEL = {"username": "kid", "session_id": "sess-1", "user_uuid": "u-1"}


def _conf(values: dict):
    def fake(key, default=None, cast=None):
        return values.get(key, default)

    return patch.object(fl, "_get_system_value", side_effect=fake)


def test_system_conf_only_seeds_the_default_lists():
    with _conf(
        {
            "BROWSER_CONTENT_FILTER_LISTS": "easylist, nope ,easylist,pl-ads,ubo-resources"
        }
    ):
        assert fl.system_conf_list_ids() == ["easylist", "pl-ads"]


def test_every_catalog_entry_is_https_and_has_a_valid_id():
    for list_id, spec in fl.CATALOG.items():
        assert spec.url.startswith("https://"), list_id
        assert fl.LIST_ID_RE.match(list_id), list_id


def _settings(enabled: bool, lists: list[str]):
    from types import SimpleNamespace

    from api.network.dns_filter.models import ContentBlockingDefaults

    cb = ContentBlockingDefaults(enabled=enabled, lists=lists)
    return patch(
        "api.network.dns_filter.manager.dns_filter_manager.get_settings",
        AsyncMock(return_value=SimpleNamespace(content_blocking=cb)),
    )


def _policies(*policies):
    return patch(
        "api.network.dns_filter.category_manager.category_manager.list_policies",
        AsyncMock(return_value=list(policies)),
    )


def test_lists_come_from_the_admin_settings_and_carry_the_resources():
    with _settings(True, ["easylist", "pl-ads"]), _policies():
        assert asyncio.run(fl.configured_list_ids()) == [
            "easylist",
            "pl-ads",
            "ubo-resources",
        ]


def test_no_lists_while_nobody_can_use_them_but_a_policy_is_enough():
    from api.network.dns_filter.models import ContentBlockingRules, DomainFilterPolicy

    with _settings(False, ["easylist"]), _policies():
        assert asyncio.run(fl.configured_list_ids()) == []
    kids = DomainFilterPolicy(
        name="kids", content_blocking=ContentBlockingRules(enabled=True)
    )
    with _settings(False, ["easylist"]), _policies(kids):
        assert asyncio.run(fl.configured_list_ids()) == ["easylist", "ubo-resources"]
    off = DomainFilterPolicy(
        name="off", enabled=False, content_blocking=ContentBlockingRules(enabled=True)
    )
    with _settings(False, ["easylist"]), _policies(off):
        assert asyncio.run(fl.configured_list_ids()) == []


@pytest.mark.parametrize(
    "body,reason",
    [
        (b"<!DOCTYPE html><html><body>rate limited</body></html>", "html"),
        (b"! only\n! comments\n||a^\n", "too_few_rules"),
        (b"\xff\xfe\x00bad", "not_utf8"),
        (GOOD, None),
    ],
)
def test_list_validation(body, reason):
    assert fl.validate_list_text(body) == reason


@pytest.mark.parametrize(
    "body,reason",
    [
        (b"[]", "not_resources"),
        (b"<html>", "not_json"),
        (b'{"scriptlets": [], "redirects": []}', "too_few_rules"),
        (
            json.dumps(
                {
                    "scriptlets": [{"name": f"s{i}"} for i in range(20)],
                    "redirects": [{"name": f"r{i}"} for i in range(20)],
                }
            ).encode(),
            None,
        ),
    ],
)
def test_resources_validation(body, reason):
    assert fl.validate_resources(body) == reason


def test_a_list_id_cannot_walk_out_of_the_directory():
    with pytest.raises(ValueError):
        fl.list_path("../etc/passwd")


@pytest.fixture
def lists_dir(tmp_path):
    with patch.object(fl, "lists_dir", return_value=tmp_path):
        yield tmp_path


def _serve(handler):
    from aiohttp import web
    from aiohttp.test_utils import TestServer

    app = web.Application()
    app.router.add_get("/{name}", handler)
    return TestServer(app)


def _run_refresh(server_url: str, ids: list[str], force=False):
    catalog = {
        list_id: fl.FilterListSpec(list_id, f"{server_url}/{list_id}", "ads", "test")
        for list_id in ids
    }
    with (
        patch.dict(fl.CATALOG, catalog),
        patch.object(fl, "configured_list_ids", AsyncMock(return_value=list(ids))),
        patch("api.core.admin_state.is_admin_configured", AsyncMock(return_value=True)),
    ):
        return asyncio.get_event_loop().run_until_complete(
            fl.refresh_filter_lists(force=force)
        )


def test_refresh_stores_lists_honours_etag_and_keeps_the_old_copy_on_failure(lists_dir):
    from aiohttp import web

    seen: list[str | None] = []
    state = {"html": False}

    async def handler(request):
        name = request.match_info["name"]
        seen.append(request.headers.get("If-None-Match"))
        if name == "big":
            return web.Response(body=b"x" * (fl.max_list_bytes() + 10))
        if state["html"]:
            return web.Response(body=b"<html>oops</html>", content_type="text/html")
        if request.headers.get("If-None-Match") == '"v1"':
            return web.Response(status=304)
        return web.Response(body=GOOD, headers={"ETag": '"v1"'})

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        server = _serve(handler)
        loop.run_until_complete(server.start_server())
        base = str(server.make_url("")).rstrip("/")

        first = _run_refresh(base, ["good", "big"], force=True)
        assert first == {"good": "updated", "big": "too_large"}
        assert (lists_dir / "good.txt").read_bytes() == GOOD
        assert not (lists_dir / "big.txt").exists()
        assert fl.read_index()["good"]["sha256"] == hashlib.sha256(GOOD).hexdigest()

        assert _run_refresh(base, ["good"], force=True) == {"good": "unchanged"}
        assert seen[-1] == '"v1"'
        calls = len(seen)
        assert _run_refresh(base, ["good"]) == {"good": "fresh"}
        assert len(seen) == calls

        state["html"] = True
        (lists_dir / "index.json").write_text("{}")
        assert _run_refresh(base, ["good"], force=True) == {"good": "html"}
        assert (lists_dir / "good.txt").read_bytes() == GOOD
        loop.run_until_complete(server.close())
    finally:
        loop.close()
        asyncio.set_event_loop(asyncio.new_event_loop())


def test_refresh_is_a_no_op_before_an_admin_exists(lists_dir):
    with patch(
        "api.core.admin_state.is_admin_configured", AsyncMock(return_value=False)
    ):
        assert asyncio.run(fl.refresh_filter_lists(force=True)) == {}


@pytest.fixture
def stored(lists_dir):
    (lists_dir / "easylist.txt").write_bytes(GOOD)
    sha = hashlib.sha256(GOOD).hexdigest()
    meta = {"sha256": sha, "size": len(GOOD), "updated_at": "2026-10-01T00:00:00Z"}
    (lists_dir / "index.json").write_text(json.dumps({"easylist": meta}))
    with patch.object(
        fl,
        "configured_list_ids",
        AsyncMock(return_value=["easylist", "pl-ads", "ubo-resources"]),
    ):
        yield sha


def _exercise(client, stored_sha):
    auth = {"Authorization": "Bearer opaque-tunnel-token"}
    verify = AsyncMock(return_value=dict(TUNNEL))
    with (
        patch("api.browser.store.verify_tunnel_token", verify),
        patch("api.browser.store.touch_session_throttled", AsyncMock()),
    ):
        index = client.get("/browser/filters/index", headers=auth)
        assert index.status_code == 200, index.text[:300]
        body = index.json()
        assert [row["id"] for row in body["lists"]] == ["easylist"]
        assert body["lists"][0]["sha256"] == stored_sha
        again = client.get(
            "/browser/filters/index",
            headers={**auth, "If-None-Match": index.headers["etag"]},
        )
        assert again.status_code == 304

        got = client.get("/browser/filters/easylist.txt", headers=auth)
        assert got.status_code == 200, got.text[:300]
        assert got.content == GOOD
        assert got.headers["etag"] == f'"{stored_sha}"'
        assert got.headers["content-type"].startswith("text/plain")
        same = client.get(
            "/browser/filters/easylist.txt",
            headers={**auth, "If-None-Match": f'"{stored_sha}"'},
        )
        assert same.status_code == 304
        assert (
            client.get("/browser/filters/pl-ads.txt", headers=auth).status_code == 404
        )
        assert (
            client.get("/browser/filters/ubo-filters.txt", headers=auth).status_code
            == 404
        )

    nobody = client.get("/browser/filters/easylist.txt")
    assert nobody.status_code == 401


def test_the_household_listener_serves_lists_to_a_paired_browser(stored):
    from fastapi.testclient import TestClient

    from api.browser.listener import create_browser_api_app

    client = TestClient(
        create_browser_api_app(),
        base_url="https://gadnet:8445",
        raise_server_exceptions=False,
    )
    _exercise(client, stored)


def test_the_main_app_serves_lists_to_a_tunnel_token(stored):
    from fastapi.testclient import TestClient

    from api.core.startup_state import StartupPhase, get_startup_state_manager

    manager = get_startup_state_manager()
    for phase in (
        StartupPhase.ENV_LOADING,
        StartupPhase.ENV_LOADED,
        StartupPhase.CONFIG_INITIALIZING,
        StartupPhase.CONFIG_READY,
    ):
        try:
            manager.set_phase(phase)
        except Exception:
            pass
    from api.app_factory import create_app

    with (
        patch("api.core.config.IS_WINDOWS", False),
        patch("api.core.admin_state.household_surface_active", return_value=True),
        patch(
            "api.auth.middleware.ValidationUtils.validate_network_access_async",
            AsyncMock(return_value=True),
        ),
    ):
        client = TestClient(
            create_app(),
            base_url="https://admin.gadnet:8443",
            raise_server_exceptions=False,
        )
        _exercise(client, stored)
