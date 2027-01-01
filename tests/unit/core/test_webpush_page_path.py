from __future__ import annotations

import pytest

from api.core import config as cfg


@pytest.fixture
def set_path(monkeypatch):

    def _apply(value: str | None) -> None:
        snapshot = dict(cfg.SYSTEM_CONFIG)
        if value is None:
            snapshot.pop("WEBPUSH_PAGE_PATH", None)
        else:
            snapshot["WEBPUSH_PAGE_PATH"] = value
        monkeypatch.setattr(cfg, "SYSTEM_CONFIG", snapshot)

    return _apply


def test_defaults_when_key_absent(set_path) -> None:
    set_path(None)
    assert cfg.get_webpush_page_path() == cfg._WEBPUSH_PAGE_PATH_DEFAULT


@pytest.mark.parametrize(
    "value",
    ["/powiadomienia", "/start", "/opne", "/security/opt-in", "/a"],
)
def test_honours_operator_value(set_path, value: str) -> None:
    set_path(value)
    assert cfg.get_webpush_page_path() == value


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("/powiadomienia/", "/powiadomienia"),
        ("  /powiadomienia  ", "/powiadomienia"),
        ("/powiadomienia///", "/powiadomienia"),
    ],
)
def test_normalises_whitespace_and_trailing_slash(
    set_path, raw: str, expected: str
) -> None:
    set_path(raw)
    assert cfg.get_webpush_page_path() == expected


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "   ",
        "/",
        "powiadomienia",
        "//",
        "/x?y=1",
        "/x#frag",
        "/two words",
        "/" + "a" * 300,
    ],
)
def test_malformed_values_fall_back_without_raising(set_path, bad: str) -> None:
    set_path(bad)
    assert cfg.get_webpush_page_path() == cfg._WEBPUSH_PAGE_PATH_DEFAULT


@pytest.mark.parametrize(
    "reserved",
    [
        "/api",
        "/api/v1/push",
        "/admin",
        "/admin/push-protection",
        "/static",
        "/static/js",
        "/captive-portal/portal",
        "/metrics",
        "/health",
        "/sw.js",
        "/ADMIN/x",
    ],
)
def test_reserved_prefixes_fall_back(set_path, reserved: str) -> None:
    set_path(reserved)
    assert cfg.get_webpush_page_path() == cfg._WEBPUSH_PAGE_PATH_DEFAULT


def test_route_is_registered_at_the_resolved_path() -> None:
    try:
        from api.routes.user_dashboard import (
            WEBPUSH_PAGE_PATH,
            user_dashboard_router,
        )
    except (OSError, PermissionError) as exc:
        pytest.skip(f"route import needs writable runtime dirs: {exc}")

    assert cfg.get_webpush_page_path() == WEBPUSH_PAGE_PATH

    routes = {r.path: r for r in user_dashboard_router.routes}
    assert WEBPUSH_PAGE_PATH in routes
    assert routes[WEBPUSH_PAGE_PATH].name == "security_optin_page"


def test_prefix_guard_does_not_reject_lookalikes(set_path) -> None:
    for ok in ("/administracja", "/apis", "/healthcheck", "/statics"):
        set_path(ok)
        assert cfg.get_webpush_page_path() == ok
