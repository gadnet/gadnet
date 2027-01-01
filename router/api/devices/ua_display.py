#!/usr/bin/env python3

from __future__ import annotations

import re
from collections.abc import Mapping

_UNKNOWN = "Unknown"
_SEP = " · "

_BROWSER_RULES: list[tuple[str, str, str]] = [
    ("Edge", r"edg(?:e|a|ios)?/(\d+)", "edg"),
    ("Opera", r"opr/(\d+)", "opr/"),
    ("Firefox", r"firefox/(\d+)", "firefox"),
    ("Samsung Internet", r"samsungbrowser/(\d+)", "samsungbrowser"),
    ("Chrome", r"chrome/(\d+)", "chrome"),
    ("Safari", r"version/(\d+)", "safari"),
]


def _browser(ua_lower: str) -> str:
    for label, ver_re, token in _BROWSER_RULES:
        if token not in ua_lower:
            continue
        if token == "chrome" and (
            "edg" in ua_lower or "opr/" in ua_lower or "samsungbrowser" in ua_lower
        ):
            continue
        if token == "safari" and "chrome" in ua_lower:
            continue
        m = re.search(ver_re, ua_lower)
        return f"{label} {m.group(1)}" if m else label
    return ""


def _os(ua: str, platform_version: str | None) -> str:
    ua_lower = ua.lower()

    if "iphone" in ua_lower or "ipad" in ua_lower or "ipod" in ua_lower:
        m = re.search(r"os (\d+)[_.](\d+)", ua_lower)
        return f"iOS {m.group(1)}" if m else "iOS"

    if "android" in ua_lower:
        m = re.search(r"android (\d+)", ua_lower)
        return f"Android {m.group(1)}" if m else "Android"

    if "cros" in ua_lower:
        return "ChromeOS"

    if "windows nt" in ua_lower:
        major = _platform_version_major(platform_version)
        if "windows nt 10.0" in ua_lower and major is not None:
            if major >= 13:
                return "Windows 11"
            if major >= 1:
                return "Windows 10"
        legacy = {
            "windows nt 6.3": "Windows 8.1",
            "windows nt 6.2": "Windows 8",
            "windows nt 6.1": "Windows 7",
        }
        for token, name in legacy.items():
            if token in ua_lower:
                return name
        return "Windows"

    if "macintosh" in ua_lower or "mac os" in ua_lower:
        m = re.search(r"mac os x (\d+)[_.](\d+)", ua_lower)
        return f"macOS {m.group(1)}.{m.group(2)}" if m else "macOS"

    if "linux" in ua_lower:
        return "Linux"

    return ""


def _platform_version_major(platform_version: str | None) -> int | None:
    if not platform_version:
        return None
    m = re.match(r'"?(\d+)', platform_version.strip())
    return int(m.group(1)) if m else None


def friendly_user_agent(user_agent: str | None) -> str:
    return friendly_client(user_agent, None, None)


def friendly_client(
    user_agent: str | None,
    platform: str | None = None,
    platform_version: str | None = None,
) -> str:
    if not user_agent:
        return _UNKNOWN

    browser = _browser(user_agent.lower())
    os_name = _os(user_agent, platform_version)

    parts = [p for p in (browser, os_name) if p]
    return _SEP.join(parts) if parts else _UNKNOWN


def friendly_from_headers(headers: Mapping[str, str] | None) -> str:
    if not headers:
        return _UNKNOWN
    return friendly_client(
        headers.get("user-agent"),
        headers.get("sec-ch-ua-platform"),
        headers.get("sec-ch-ua-platform-version"),
    )
