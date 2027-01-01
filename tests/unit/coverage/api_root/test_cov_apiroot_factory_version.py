from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from starlette.responses import Response

import api.core.config as core_config
import api.monitoring.metrics as metrics_mod
from api import app_factory, version

def test_create_app_refuses_before_config_ready(monkeypatch):
    from api.core import startup_state

    def _not_ready():
        raise RuntimeError("phase ENV_LOADING")

    monkeypatch.setattr(startup_state, "assert_config_ready", _not_ready)
    with pytest.raises(RuntimeError, match="Config not initialized before create_app"):
        app_factory.create_app()


def test_create_app_wires_lifespan_docs_off_and_core_routes(monkeypatch):
    calls = []
    monkeypatch.setattr(
        app_factory, "configure_middleware", lambda app: calls.append("mw")
    )
    monkeypatch.setattr(
        app_factory, "include_routers", lambda app: calls.append("routers")
    )
    monkeypatch.setattr(
        app_factory,
        "configure_exception_handlers",
        lambda app: calls.append("handlers"),
    )

    app = app_factory.create_app()

    assert calls == ["mw", "routers", "handlers"]
    assert app.router.lifespan_context is not None
    assert app.docs_url is None and app.redoc_url is None and app.openapi_url is None
    from api.core.route_inventory import route_paths

    paths = route_paths(app)
    assert {"/sw.js", "/metrics", "/static"} <= paths
    assert app.version == version.BACKEND_VERSION
    assert any(t["name"] == "health" for t in app.openapi_tags)


def test_openapi_metadata_is_independent_between_app_instances(monkeypatch):
    for hook in (
        "configure_middleware",
        "include_routers",
        "configure_exception_handlers",
    ):
        monkeypatch.setattr(app_factory, hook, lambda app: None)
    first = app_factory.create_app()
    expected_tags = [dict(tag) for tag in first.openapi_tags]
    first.openapi_tags[0]["description"] = "Application-specific customization"
    first.openapi_tags.append({"name": "custom", "description": "First instance only"})

    second = app_factory.create_app()
    assert second.openapi()["tags"] == expected_tags


def _sw_client(monkeypatch, *, dev):
    monkeypatch.setattr(core_config, "IS_DEVELOPMENT", dev)
    monkeypatch.setattr(core_config, "IS_WINDOWS", dev)
    app = FastAPI()
    app_factory._add_sw_route(app)
    return TestClient(app)


def test_sw_dev_mode_serves_self_unregistering_stub(monkeypatch):
    r = _sw_client(monkeypatch, dev=True).get("/sw.js")
    assert r.status_code == 200
    assert "unregister()" in r.text
    assert r.headers["Service-Worker-Allowed"] == "/"
    assert r.headers["Cache-Control"] == "no-store"


def test_sw_production_injects_hostname_push_path_and_cache_version(monkeypatch):
    monkeypatch.setitem(core_config.SYSTEM_CONFIG, "GADNET_HOSTNAME", "router.test")
    r = _sw_client(monkeypatch, dev=False).get("/sw.js")

    assert r.status_code == 200
    assert r.headers["Service-Worker-Allowed"] == "/"
    assert r.headers["Cache-Control"] == "no-cache"
    assert "{{" not in r.text
    assert r.headers["content-type"].startswith("application/javascript")


def test_sw_production_missing_file_is_404(monkeypatch, tmp_path):
    monkeypatch.setattr(app_factory, "__file__", str(tmp_path / "app_factory.py"))
    r = _sw_client(monkeypatch, dev=False).get("/sw.js")
    assert r.status_code == 404
    assert r.text == "// sw.js not found"


@pytest.mark.parametrize(
    ("peer", "status"),
    [
        ("127.0.0.1", 200),
        ("::1", 200),
        ("192.168.1.50", 404),
        ("testclient", 404),
    ],
)
def test_metrics_answers_loopback_only(monkeypatch, peer, status):
    async def _endpoint(request):
        return Response("metrics", media_type="text/plain")

    monkeypatch.setattr(metrics_mod, "metrics_endpoint", _endpoint)
    app = FastAPI()
    app_factory._add_metrics_route(app)

    r = TestClient(app, client=(peer, 1234)).get("/metrics")

    assert r.status_code == status
    if status == 200:
        assert r.text == "metrics"


def test_metrics_ignores_forwarding_headers(monkeypatch):
    async def _endpoint(request):
        return Response("metrics")

    monkeypatch.setattr(metrics_mod, "metrics_endpoint", _endpoint)
    app = FastAPI()
    app_factory._add_metrics_route(app)
    r = TestClient(app, client=("10.0.0.9", 1)).get(
        "/metrics", headers={"X-Forwarded-For": "127.0.0.1"}
    )
    assert r.status_code == 404


def test_static_mount_requires_directory(monkeypatch, tmp_path):
    monkeypatch.setattr(app_factory, "__file__", str(tmp_path / "app_factory.py"))
    with pytest.raises(RuntimeError, match="does not exist"):
        app_factory._mount_static_files(FastAPI())

    (tmp_path / "static").mkdir()
    (tmp_path / "static" / "a.txt").write_text("hi", encoding="utf-8")
    app = FastAPI()
    app_factory._mount_static_files(app)
    assert TestClient(app).get("/static/a.txt").text == "hi"


def _conf(monkeypatch, tmp_path, *texts):
    paths = []
    for i, text in enumerate(texts):
        p = tmp_path / f"system{i}.conf"
        if text is not None:
            p.write_text(text, encoding="utf-8")
        paths.append(str(p))
    monkeypatch.setattr(version, "_system_conf_paths", lambda: paths)


def test_version_reads_quoted_unquoted_and_export_forms(monkeypatch, tmp_path):
    _conf(
        monkeypatch,
        tmp_path,
        "# comment\n\nNOEQUALS\n"
        'export GADNET_VERSION="1.2.3" # inline after quote\n'
        "GADNET_FRONTEND_VERSION=4.5.6 # trailing comment\n"
        "OTHER=ignored\n",
    )
    assert version._read_version_keys() == {
        "GADNET_VERSION": "1.2.3",
        "GADNET_FRONTEND_VERSION": "4.5.6",
    }


def test_version_unterminated_quote_and_single_quotes(monkeypatch, tmp_path):
    _conf(
        monkeypatch,
        tmp_path,
        "GADNET_VERSION='9.9'\nGADNET_FRONTEND_VERSION=\"7.7\n",
    )
    assert version._read_version_keys() == {
        "GADNET_VERSION": "9.9",
        "GADNET_FRONTEND_VERSION": "7.7",
    }


def test_version_first_existing_file_wins(monkeypatch, tmp_path):
    _conf(monkeypatch, tmp_path, None, "GADNET_VERSION=2.0\n", "GADNET_VERSION=3.0\n")
    assert version._read_version_keys() == {"GADNET_VERSION": "2.0"}


def test_version_unreadable_file_falls_through_to_next(monkeypatch, tmp_path):
    first = tmp_path / "dir.conf"
    first.mkdir()
    second = tmp_path / "ok.conf"
    second.write_text("GADNET_FRONTEND_VERSION=5.0\n", encoding="utf-8")
    monkeypatch.setattr(
        version, "_system_conf_paths", lambda: [str(first), str(second)]
    )
    assert version._read_version_keys() == {"GADNET_FRONTEND_VERSION": "5.0"}


def test_version_no_file_returns_empty(monkeypatch, tmp_path):
    _conf(monkeypatch, tmp_path, None)
    assert version._read_version_keys() == {}


def test_system_conf_search_order_ends_with_repo_and_relative():
    paths = version._system_conf_paths()
    assert paths[0] == "/etc/gadnet/system.conf"
    assert paths[1] == "/opt/gadnet/config/system.conf"
    assert paths[2].replace("\\", "/").endswith("config/system.conf")
    assert paths[3] == "./config/system.conf"
