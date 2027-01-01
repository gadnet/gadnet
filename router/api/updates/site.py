from __future__ import annotations

from urllib.parse import quote, urlparse

from api.core.config import get_config


def update_site_origin() -> str | None:
    updates = get_config().updates
    site = (updates.SITE_URL or "").strip().rstrip("/")
    if site:
        return site
    parsed = urlparse(updates.MANIFEST_URL)
    if not parsed.scheme or not parsed.netloc:
        return None
    return f"{parsed.scheme}://{parsed.netloc}"


def client_app_page_url(platform: str | None, version: str | None) -> str | None:
    site = update_site_origin()
    if not platform or not version or not site:
        return None
    channel = get_config().updates.CHANNEL
    return (
        f"{site}/apps/{quote(channel, safe='')}/"
        f"{quote(platform, safe='')}/{quote(str(version), safe='')}"
    )
