from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
DNSMASQ_SETUP_TEMPLATE = (
    REPO_ROOT
    / "router"
    / "system"
    / "first-boot"
    / "config"
    / "dnsmasq-gadnet-setup.conf.template"
)


def test_is_stage2_active_returns_false_when_marker_absent() -> None:
    from api.core import admin_state

    with patch("api.core.admin_state.os.path.isfile", return_value=False) as mocked:
        assert admin_state.is_stage2_active() is False
    mocked.assert_called_once()


def test_is_stage2_active_returns_true_when_marker_present() -> None:
    from api.core import admin_state

    with patch("api.core.admin_state.os.path.isfile", return_value=True):
        assert admin_state.is_stage2_active() is True


def test_is_stage2_active_reads_path_from_system_conf() -> None:
    from api.core import admin_state

    captured: dict[str, object] = {}

    def fake_isfile(path: str) -> bool:
        captured["path"] = path
        return False

    with (
        patch("api.core.admin_state.os.path.isfile", side_effect=fake_isfile),
        patch(
            "api.core.config._get_system_value",
            return_value="/custom/path/.stage2-active",
        ) as mocked_conf,
    ):
        admin_state.is_stage2_active()

    assert captured["path"] == "/custom/path/.stage2-active"
    mocked_conf.assert_called_once_with(
        "STAGE2_MARKER_PATH", "/etc/gadnet/.stage2-active"
    )


def _make_request(scheme: str = "https", path: str = "/") -> MagicMock:
    req = MagicMock()
    req.headers = {"host": "admin.gadnet"}
    req.url.scheme = scheme
    req.url.path = path
    req.scope = {}
    return req


@pytest.mark.asyncio
async def test_admin_routing_returns_410_when_marker_absent() -> None:
    from api.infrastructure.middleware.domain_routing import DomainRoutingMiddleware

    middleware = DomainRoutingMiddleware()
    request = _make_request()

    with patch(
        "api.core.admin_state.household_surface_active", return_value=False
    ) as is_active:
        response = await middleware._handle_admin_routing(request, AsyncMock())

    is_active.assert_called_once()
    assert response is not None
    assert response.status_code == 410


@pytest.mark.asyncio
async def test_admin_routing_410_body_carries_error_code_and_setup_url() -> None:
    import json

    from api.infrastructure.middleware.domain_routing import DomainRoutingMiddleware

    middleware = DomainRoutingMiddleware()
    request = _make_request()

    def fake_value(key: str, default: object | None = None, value_type: type = str):
        return {"GADNET_PORT": "9443"}.get(key, default)

    with (
        patch("api.core.admin_state.household_surface_active", return_value=False),
        patch(
            "api.infrastructure.middleware.domain_routing._get_system_value",
            side_effect=fake_value,
        ),
        patch(
            "api.infrastructure.middleware.domain_routing.router_hostname",
            return_value="router.example",
        ),
    ):
        response = await middleware._handle_admin_routing(request, AsyncMock())

    assert response is not None
    payload = json.loads(response.body)
    assert payload["error_code"] == "GAD-STAGE-0001-410GONE"
    assert payload["setup_url"] == "https://setup.router.example:9443/"
    assert "admin.router.example" in payload["message"]


@pytest.mark.asyncio
async def test_admin_routing_blocks_http_scheme_too() -> None:
    from api.infrastructure.middleware.domain_routing import DomainRoutingMiddleware

    middleware = DomainRoutingMiddleware()
    request = _make_request(scheme="http")

    with patch("api.core.admin_state.household_surface_active", return_value=False):
        response = await middleware._handle_admin_routing(request, AsyncMock())

    assert response is not None
    assert response.status_code == 410


@pytest.mark.asyncio
async def test_admin_routing_passes_through_when_marker_present() -> None:
    from api.infrastructure.middleware.domain_routing import DomainRoutingMiddleware

    middleware = DomainRoutingMiddleware()
    request = _make_request()

    with (
        patch("api.core.admin_state.household_surface_active", return_value=True),
        patch("api.infrastructure.middleware.domain_routing.get_config") as mocked_cfg,
    ):
        mocked_cfg.return_value.debug_mode = True
        response = await middleware._handle_admin_routing(request, AsyncMock())

    assert response is None
    assert request.scope["path"] == "/admin/"


@pytest.fixture
def device_markers(tmp_path):
    import api.core.config as config_module
    from api.core import admin_state

    real = config_module._get_system_value
    paths = {
        "STAGE2_MARKER_PATH": str(tmp_path / ".stage2-active"),
        "SETUP_COMPLETE_MARKER": str(tmp_path / ".setup-complete"),
    }

    def fake(key, default=None, *args, **kwargs):
        return paths[key] if key in paths else real(key, default, *args, **kwargs)

    saved = admin_state.admin_at_process_start()
    with patch.object(config_module, "_get_system_value", side_effect=fake):
        yield tmp_path
    admin_state._ADMIN_AT_PROCESS_START = saved


def _setup_request() -> MagicMock:
    req = MagicMock()
    req.headers = {"host": "setup.gadnet:8443"}
    req.url.path = "/"
    return req


@pytest.mark.asyncio
async def test_stage1_device_with_stage2_marker_keeps_setup_on_the_portal(
    device_markers,
) -> None:
    from api.core import admin_state
    from api.infrastructure.middleware.domain_routing import DomainRoutingMiddleware

    (device_markers / ".stage2-active").touch()
    admin_state.record_admin_at_process_start(False)
    middleware = DomainRoutingMiddleware()

    setup = await middleware._handle_setup_routing(_setup_request(), AsyncMock())
    assert setup is not None
    assert setup.headers["location"] == "http://setup.gadnet/captive-portal/portal"

    admin = await middleware._handle_admin_routing(_make_request(), AsyncMock())
    assert admin is not None and admin.status_code == 410


@pytest.mark.asyncio
async def test_generate_without_restart_still_keeps_admin_closed(
    device_markers,
) -> None:
    from api.core import admin_state
    from api.infrastructure.middleware.domain_routing import DomainRoutingMiddleware

    (device_markers / ".stage2-active").touch()
    (device_markers / ".setup-complete").touch()
    admin_state.record_admin_at_process_start(False)
    middleware = DomainRoutingMiddleware()

    admin = await middleware._handle_admin_routing(_make_request(), AsyncMock())
    assert admin is not None and admin.status_code == 410


@pytest.mark.asyncio
async def test_after_finalize_restart_setup_sends_the_admin_to_the_panel(
    device_markers,
) -> None:
    from api.core import admin_state
    from api.infrastructure.middleware.domain_routing import DomainRoutingMiddleware

    (device_markers / ".stage2-active").touch()
    (device_markers / ".setup-complete").touch()
    admin_state.record_admin_at_process_start(True)
    middleware = DomainRoutingMiddleware()

    setup = await middleware._handle_setup_routing(_setup_request(), AsyncMock())
    assert setup is not None
    assert "/admin/" in setup.headers["location"]
    assert setup.headers["location"].startswith("https://admin.")

    with patch("api.infrastructure.middleware.domain_routing.get_config") as mocked_cfg:
        mocked_cfg.return_value.debug_mode = True
        request = _make_request()
        admin = await middleware._handle_admin_routing(request, AsyncMock())
    assert admin is None
    assert request.scope["path"] == "/admin/"


def test_dnsmasq_setup_template_omits_admin_addresses() -> None:
    text = DNSMASQ_SETUP_TEMPLATE.read_text(encoding="utf-8")

    forbidden_patterns = [
        "address=/admin.${GADNET_HOSTNAME}/",
        "address=/admin.${BASE_NAME}/",
        "address=/admin-pq.${GADNET_HOSTNAME}/",
        "address=/admin-pq.${BASE_NAME}/",
        "host-record=admin.${GADNET_HOSTNAME},",
        "host-record=admin.${BASE_NAME},",
        "host-record=admin-pq.",
    ]
    for pattern in forbidden_patterns:
        assert pattern not in text, (
            f"pre-admin dnsmasq template must not declare {pattern!r} — "
            "admin.* must remain unresolvable until Stage 2 reboot"
        )


def test_dnsmasq_setup_template_keeps_setup_addresses() -> None:
    text = DNSMASQ_SETUP_TEMPLATE.read_text(encoding="utf-8")

    expected_patterns = [
        "host-record=setup.${GADNET_HOSTNAME},${ROUTER_IP}",
        "host-record=setup.${BASE_NAME},${ROUTER_IP}",
        "host-record=pki.${GADNET_HOSTNAME},${ROUTER_IP}",
    ]
    for pattern in expected_patterns:
        assert pattern in text, (
            f"pre-admin dnsmasq template must declare {pattern!r} — "
            "removing it would break the captive-portal first-boot path"
        )
