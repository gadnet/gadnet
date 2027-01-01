from __future__ import annotations

import pytest
from slowapi import Limiter
from slowapi.errors import RateLimitExceeded
from starlette.requests import Request

from api.auth import endpoints


def _fresh_limiter(monkeypatch: pytest.MonkeyPatch) -> Limiter:
    limiter = Limiter(key_func=lambda: "203.0.113.1")
    monkeypatch.setattr(endpoints, "limiter", limiter)
    monkeypatch.setattr(endpoints, "_RATE_LIMIT_WRAPPERS", {}, raising=False)
    return limiter


def _Request(endpoint, path: str = "/auth/refresh") -> Request:
    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": path,
            "headers": [],
            "client": ("203.0.113.1", 51234),
            "endpoint": endpoint,
        }
    )


async def refresh_token() -> None:
    pass


async def logout() -> None:
    pass


@pytest.mark.asyncio
async def test_sixty_calls_pass_and_the_sixty_first_is_refused(monkeypatch):
    limiter = _fresh_limiter(monkeypatch)

    for _ in range(60):
        await endpoints._apply_rate_limit(_Request(refresh_token), "60/minute")

    with pytest.raises(RateLimitExceeded):
        await endpoints._apply_rate_limit(_Request(refresh_token), "60/minute")

    name = f"{refresh_token.__module__}.{refresh_token.__name__}"
    assert len(limiter._route_limits[name]) == 1, (
        "slowapi holds one Limit per endpoint; the per-request re-registration "
        "that charged the n-th request n times is back"
    )


@pytest.mark.asyncio
async def test_five_per_minute_route_allows_exactly_five(monkeypatch):
    _fresh_limiter(monkeypatch)

    for _ in range(5):
        await endpoints._apply_rate_limit(_Request(logout, "/auth/logout"), "5/minute")

    with pytest.raises(RateLimitExceeded):
        await endpoints._apply_rate_limit(_Request(logout, "/auth/logout"), "5/minute")


@pytest.mark.asyncio
async def test_changed_limit_string_replaces_the_registration(monkeypatch):
    limiter = _fresh_limiter(monkeypatch)
    name = f"{refresh_token.__module__}.{refresh_token.__name__}"

    await endpoints._apply_rate_limit(_Request(refresh_token), "2/minute")
    await endpoints._apply_rate_limit(_Request(refresh_token), "2/minute")
    await endpoints._apply_rate_limit(_Request(refresh_token), "10/minute")

    assert len(limiter._route_limits[name]) == 1
    assert str(limiter._route_limits[name][0].limit) == "10 per 1 minute"


@pytest.mark.asyncio
async def test_endpoints_do_not_share_a_bucket(monkeypatch):
    _fresh_limiter(monkeypatch)
    for _ in range(5):
        await endpoints._apply_rate_limit(_Request(logout, "/auth/logout"), "5/minute")
    await endpoints._apply_rate_limit(_Request(refresh_token), "5/minute")
