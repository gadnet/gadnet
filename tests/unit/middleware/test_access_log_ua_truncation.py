from __future__ import annotations

import pytest

from api.infrastructure.middleware.access_log import (
    _UA_LOG_MAX_CHARS,
    _truncate_user_agent,
)

EDGE_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36 Edg/150.0.0.0"
)
CHROME_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36"
)
FIREFOX_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:141.0) Gecko/20100101 Firefox/141.0"
)


_truncate = _truncate_user_agent


@pytest.mark.parametrize(
    ("ua", "token"),
    [
        (EDGE_UA, "Edg/"),
        (CHROME_UA, "Chrome/"),
        (FIREFOX_UA, "Firefox/"),
    ],
)
def test_browser_token_survives_truncation(ua: str, token: str) -> None:
    assert token in _truncate(ua), f"{token} was cut out of the logged UA"


def test_edge_and_chrome_remain_distinguishable() -> None:
    assert _truncate(EDGE_UA) != _truncate(CHROME_UA)


def test_cap_is_above_the_chromium_ua_length() -> None:
    assert (
        len(EDGE_UA) <= _UA_LOG_MAX_CHARS
    ), "cap must clear a full desktop Chromium UA or the browser token is lost"


def test_absurdly_long_ua_is_still_bounded() -> None:
    out = _truncate("X" * 5000)
    assert len(out) == _UA_LOG_MAX_CHARS
    assert out.endswith("...")
