from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.infrastructure.middleware.admin_cert import AdminCertificateMiddleware


def _make_request(host: str = "admin.gadnet", path: str = "/") -> MagicMock:
    req = MagicMock()
    req.headers = {"host": host}
    req.url.path = path
    req.method = "GET"
    req.cookies = {}
    req.state = MagicMock()
    return req


async def _dispatch_with_env(
    *,
    is_windows: bool,
    is_production: bool,
    env_flag: str | None,
    client_ip: str,
) -> tuple[MagicMock, bool]:
    middleware = AdminCertificateMiddleware(app=MagicMock())
    call_next = AsyncMock(return_value="downstream-response")

    request = _make_request()

    env = {}
    if env_flag is not None:
        env["GADNET_DEV_CERT_BYPASS"] = env_flag

    with (
        patch("api.infrastructure.middleware.admin_cert.os.environ", env),
        patch(
            "api.infrastructure.middleware.admin_cert.get_client_ip",
            return_value=client_ip,
        ),
        patch("api.core.config.IS_WINDOWS", is_windows),
        patch("api.core.config.IS_PRODUCTION", is_production),
    ):
        try:
            await middleware.dispatch(request, call_next)
        except Exception:
            pass

    bypass_taken = (
        getattr(request.state, "windows_test_mode", False) is True
        and getattr(request.state, "device_uuid", None) == "windows-test-device"
    )
    return request, bypass_taken


@pytest.mark.asyncio
async def test_windows_dev_with_env_and_loopback_bypasses() -> None:
    _, bypass_taken = await _dispatch_with_env(
        is_windows=True,
        is_production=False,
        env_flag="1",
        client_ip="127.0.0.1",
    )
    assert bypass_taken, "bypass must fire when all four conditions hold"


@pytest.mark.asyncio
async def test_windows_dev_without_env_does_not_bypass() -> None:
    _, bypass_taken = await _dispatch_with_env(
        is_windows=True,
        is_production=False,
        env_flag=None,
        client_ip="127.0.0.1",
    )
    assert not bypass_taken, "missing GADNET_DEV_CERT_BYPASS must block bypass"


@pytest.mark.asyncio
async def test_windows_production_never_bypasses() -> None:
    _, bypass_taken = await _dispatch_with_env(
        is_windows=True,
        is_production=True,
        env_flag="1",
        client_ip="127.0.0.1",
    )
    assert not bypass_taken, "production must never bypass even with env flag set"


@pytest.mark.asyncio
async def test_windows_dev_non_loopback_does_not_bypass() -> None:
    _, bypass_taken = await _dispatch_with_env(
        is_windows=True,
        is_production=False,
        env_flag="1",
        client_ip="192.168.1.42",
    )
    assert not bypass_taken, "non-loopback client must not bypass"


@pytest.mark.asyncio
async def test_linux_never_bypasses() -> None:
    _, bypass_taken = await _dispatch_with_env(
        is_windows=False,
        is_production=False,
        env_flag="1",
        client_ip="127.0.0.1",
    )
    assert not bypass_taken, "non-Windows platform must not bypass"
