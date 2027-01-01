from api.devices.ua_display import friendly_from_headers, friendly_user_agent

_CHROME_WIN = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)
_EDGE_WIN = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.2210.91"
)
_FIREFOX_LINUX = (
    "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
)
_SAFARI_MAC = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/17.4.1 Safari/605.1.15"
)
_SAFARI_IOS = (
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1"
)
_CHROME_ANDROID = (
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36"
)


def test_chrome_windows():
    assert friendly_user_agent(_CHROME_WIN) == "Chrome 120 · Windows"


def test_edge_not_misdetected_as_chrome():
    assert friendly_user_agent(_EDGE_WIN) == "Edge 120 · Windows"


def test_firefox_linux():
    assert friendly_user_agent(_FIREFOX_LINUX) == "Firefox 128 · Linux"


def test_safari_macos():
    assert friendly_user_agent(_SAFARI_MAC) == "Safari 17 · macOS 10.15"


def test_safari_ios():
    assert friendly_user_agent(_SAFARI_IOS) == "Safari 17 · iOS 17"


def test_chrome_android():
    assert friendly_user_agent(_CHROME_ANDROID) == "Chrome 120 · Android 14"


def test_empty_and_none():
    assert friendly_user_agent("") == "Unknown"
    assert friendly_user_agent(None) == "Unknown"
    assert friendly_user_agent("garbage-string-no-tokens") == "Unknown"


def test_client_hints_disambiguate_windows_11():
    headers = {
        "user-agent": _CHROME_WIN,
        "sec-ch-ua-platform": '"Windows"',
        "sec-ch-ua-platform-version": '"15.0.0"',
    }
    assert friendly_from_headers(headers) == "Chrome 120 · Windows 11"


def test_client_hints_windows_10():
    headers = {
        "user-agent": _CHROME_WIN,
        "sec-ch-ua-platform-version": '"10.0.0"',
    }
    assert friendly_from_headers(headers) == "Chrome 120 · Windows 10"


def test_headers_none_or_empty():
    assert friendly_from_headers(None) == "Unknown"
    assert friendly_from_headers({}) == "Unknown"
