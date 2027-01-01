#!/usr/bin/env python3

from __future__ import annotations

import re
import unicodedata
from urllib.parse import parse_qs, unquote, urlsplit

from ...core.config import _get_system_value
from .models import KeywordAction, KeywordMatch
from .models import ListEntryType as EntryType
from .parsers import normalize_domain_list

__all__ = [
    "ENTRY_TYPES",
    "SOCIAL_PLATFORMS",
    "EntryType",
    "KeywordAction",
    "KeywordMatch",
    "channel_aliases",
    "keyword_fold",
    "keyword_rules_max",
    "normalise_entries",
    "parse_entry_input",
]
ENTRY_TYPES: tuple[str, ...] = (
    "domain",
    "keyword",
    "url_pattern",
    "youtube_channel",
    "youtube_video",
    "social_handle",
)
SOCIAL_PLATFORMS: tuple[str, ...] = (
    "instagram",
    "tiktok",
    "x",
    "facebook",
    "snapchat",
    "reddit",
    "threads",
    "twitch",
)

_KEYWORD_FORBIDDEN = set('<>/\\"`')
_CHANNEL_PART = re.compile(r"^(UC[\w-]{22}|@[\w.-]{3,30}|(?:c|user):[\w.-]{1,100})$")
_CHANNEL_MAX_ALIASES = 4
_YOUTUBE_VIDEO = re.compile(r"^[\w-]{11}$")
_SOCIAL_HANDLE = re.compile(r"^(" + "|".join(SOCIAL_PLATFORMS) + r"):@?[\w.-]{1,64}$")
_URL_PATTERN = re.compile(r"^[a-z0-9.*-]+\.[a-z0-9*-]{2,}(/\S*)?$")

_RESERVED: dict[str, frozenset[str]] = {
    "instagram": frozenset(
        [
            "p",
            "reel",
            "reels",
            "explore",
            "accounts",
            "direct",
            "stories",
            "tv",
            "about",
            "legal",
            "developer",
            "web",
        ]
    ),
    "x": frozenset(
        [
            "home",
            "explore",
            "i",
            "search",
            "settings",
            "notifications",
            "messages",
            "compose",
            "intent",
            "share",
            "hashtag",
            "login",
            "logout",
            "signup",
            "tos",
            "privacy",
            "jobs",
        ]
    ),
    "facebook": frozenset(
        [
            "watch",
            "groups",
            "events",
            "marketplace",
            "gaming",
            "login",
            "share",
            "sharer",
            "sharer.php",
            "story.php",
            "photo",
            "photo.php",
            "reel",
            "reels",
            "pages",
            "help",
            "policies",
            "privacy",
            "settings",
            "people",
            "permalink.php",
            "hashtag",
            "search",
            "friends",
            "messages",
            "home.php",
        ]
    ),
    "twitch": frozenset(
        [
            "directory",
            "videos",
            "settings",
            "p",
            "search",
            "downloads",
            "jobs",
            "turbo",
            "subscriptions",
            "inventory",
            "wallet",
            "drops",
            "prime",
        ]
    ),
}
_SOCIAL_HOSTS = {
    "instagram.com": "instagram",
    "x.com": "x",
    "twitter.com": "x",
    "tiktok.com": "tiktok",
    "facebook.com": "facebook",
    "fb.com": "facebook",
    "snapchat.com": "snapchat",
    "reddit.com": "reddit",
    "threads.net": "threads",
    "threads.com": "threads",
    "twitch.tv": "twitch",
}
_FACEBOOK_ID_PAGES = ("profile.php", "permalink.php", "story.php")
_YOUTUBE_SITES = ("youtube.com", "youtube-nocookie.com", "youtu.be")
_HOST_PREFIXES = ("www.", "m.", "mobile.", "music.", "old.", "new.", "web.")


def keyword_rules_max() -> int:
    try:
        value = int(_get_system_value("KEYWORD_RULES_MAX", 500, int))
    except (TypeError, ValueError):
        value = 500
    return max(1, min(value, 5000))


def keyword_fold(term: str) -> str:
    decomposed = unicodedata.normalize("NFKD", term)
    stripped = "".join(c for c in decomposed if not unicodedata.combining(c))
    return stripped.replace("ł", "l").replace("Ł", "L").casefold()


def _normalise_keyword(value: str) -> str | None:
    term = " ".join(unicodedata.normalize("NFKC", value).split())
    if not 2 <= len(term) <= 64:
        return None
    if any(c in _KEYWORD_FORBIDDEN for c in term):
        return None
    return term


def _normalise_url_pattern(value: str) -> str | None:
    raw = value.strip()
    for prefix in ("https://", "http://"):
        if raw.lower().startswith(prefix):
            raw = raw[len(prefix) :]
    if not raw or len(raw) > 2048:
        return None
    host, sep, path = raw.partition("/")
    candidate = host.lower() + sep + path
    return candidate if _URL_PATTERN.match(candidate) else None


def _normalise_social(value: str) -> str | None:
    raw = value.strip()
    platform, sep, handle = raw.partition(":")
    if not sep:
        return None
    candidate = f"{platform.lower()}:{handle.strip().removeprefix('@')}"
    return candidate if _SOCIAL_HANDLE.match(candidate) else None


def _normalise_channel(value: str) -> str | None:
    parts: list[str] = []
    seen: set[str] = set()
    for piece in value.split("|"):
        part = piece.strip()
        if not part:
            continue
        kind, sep, name = part.partition(":")
        if sep and kind.lower() in ("c", "user"):
            part = f"{kind.lower()}:{name}"
        if not _CHANNEL_PART.match(part):
            return None
        key = part if part.startswith("UC") else part.lower()
        if key not in seen:
            seen.add(key)
            parts.append(part)
    ids = [p for p in parts if p.startswith("UC")]
    if not parts or len(ids) > 1 or len(parts) > _CHANNEL_MAX_ALIASES:
        return None
    return "|".join(ids + [p for p in parts if not p.startswith("UC")])


def channel_aliases(entry: str) -> list[str]:
    return [p for p in (entry or "").split("|") if p]


def _channel_key(entry: str) -> str:
    first = channel_aliases(entry)[0]
    return first if first.startswith("UC") else first.lower()


def _merge_channel(accepted: list[str], key: str, extra: str) -> None:
    for i, entry in enumerate(accepted):
        if _channel_key(entry) == key:
            merged = _normalise_channel(f"{entry}|{extra}")
            if merged:
                accepted[i] = merged
            return


def _site(host: str) -> str:
    host = host.lower().rstrip(".")
    for prefix in _HOST_PREFIXES:
        if host.startswith(prefix):
            return host[len(prefix) :]
    return host


def _youtube_from_url(site: str, segs: list[str], query: str) -> tuple[str, str] | None:
    if site == "youtu.be":
        if segs and _YOUTUBE_VIDEO.match(segs[0]):
            return "youtube_video", segs[0]
        return None
    if not segs:
        return None
    head = segs[0]
    if head == "watch":
        video = (parse_qs(query).get("v") or [""])[0]
        return ("youtube_video", video) if _YOUTUBE_VIDEO.match(video) else None
    if head in ("shorts", "embed", "live", "v") and len(segs) > 1:
        return ("youtube_video", segs[1]) if _YOUTUBE_VIDEO.match(segs[1]) else None
    if head == "channel" and len(segs) > 1:
        value = segs[1]
    elif head.startswith("@"):
        value = head
    elif head in ("c", "user") and len(segs) > 1:
        value = f"{head}:{segs[1]}"
    else:
        return None
    clean = _normalise_channel(value)
    return ("youtube_channel", clean) if clean else None


def _social_from_url(
    platform: str, segs: list[str], query: str
) -> tuple[str, str] | None:
    handle = ""
    if platform in ("tiktok", "threads"):
        if segs and segs[0].startswith("@"):
            handle = segs[0][1:]
    elif platform == "snapchat":
        if len(segs) > 1 and segs[0] == "add":
            handle = segs[1]
        elif segs and segs[0].startswith("@"):
            handle = segs[0][1:]
    elif platform == "reddit":
        if len(segs) > 1 and segs[0] in ("user", "u"):
            handle = segs[1]
    elif platform == "facebook" and segs and segs[0] in _FACEBOOK_ID_PAGES:
        handle = (parse_qs(query).get("id") or [""])[0]
    elif platform == "facebook" and len(segs) > 2 and segs[0] == "people":
        handle = segs[2]
    elif platform == "instagram" and len(segs) > 1 and segs[0] in ("stories", "_u"):
        handle = segs[1]
    elif segs and segs[0].lower() not in _RESERVED.get(platform, frozenset()):
        handle = segs[0]
    clean = _normalise_social(f"{platform}:{handle}") if handle else None
    return ("social_handle", clean) if clean else None


def _from_url(text: str) -> tuple[str, str] | None:
    raw = text if "://" in text else f"https://{text}"
    try:
        parts = urlsplit(raw)
        hostname = parts.hostname
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not hostname:
        return None
    site = _site(hostname)
    segs = [unquote(s) for s in parts.path.split("/") if s]
    if site in _YOUTUBE_SITES:
        return _youtube_from_url(site, segs, parts.query)
    platform = _SOCIAL_HOSTS.get(site)
    if platform:
        return _social_from_url(platform, segs, parts.query)
    return None


def _looks_like_url(text: str) -> bool:
    if "://" in text:
        return True
    if "/" not in text:
        return False
    site = _site(text.split("/", 1)[0])
    return site in _SOCIAL_HOSTS or site in _YOUTUBE_SITES


def _link_value(raw: str, entry_type: str) -> str:
    text = raw.strip()
    if _looks_like_url(text):
        found = _from_url(text)
        if found and found[0] == entry_type:
            return found[1]
    return text


def parse_entry_input(
    text: str, entry_type: str | None = None
) -> tuple[str, str] | None:
    raw = (text or "").strip()
    if not raw:
        return None
    if entry_type is not None:
        ok, _ = normalise_entries(entry_type, [raw])
        return (entry_type, ok[0]) if ok else None
    if _looks_like_url(raw):
        found = _from_url(raw)
        if found:
            return found
        ok, _ = normalise_entries("url_pattern", [raw])
        return ("url_pattern", ok[0]) if ok else None
    for guess in ("social_handle", "youtube_channel"):
        ok, _ = normalise_entries(guess, [raw])
        if ok:
            return guess, ok[0]
    if "." in raw and " " not in raw:
        ok, _ = normalise_entries("domain", [raw])
        if ok:
            return "domain", ok[0]
    ok, _ = normalise_entries("keyword", [raw])
    return ("keyword", ok[0]) if ok else None


def normalise_entries(
    entry_type: str, values: list[str]
) -> tuple[list[str], list[str]]:
    if entry_type == "domain":
        return normalize_domain_list(values)

    accepted: list[str] = []
    rejected: list[str] = []
    seen: set[str] = set()
    cap = keyword_rules_max() if entry_type == "keyword" else None

    for raw in values or []:
        if not isinstance(raw, str) or not raw.strip():
            continue
        clean: str | None
        key: str | None
        if entry_type == "keyword":
            clean = _normalise_keyword(raw)
            key = keyword_fold(clean) if clean else None
        elif entry_type == "url_pattern":
            clean = _normalise_url_pattern(raw)
            key = clean
        elif entry_type == "youtube_channel":
            clean = _normalise_channel(_link_value(raw, entry_type))
            key = _channel_key(clean) if clean else None
        elif entry_type == "youtube_video":
            value = _link_value(raw, entry_type)
            clean = value if _YOUTUBE_VIDEO.match(value) else None
            key = clean
        elif entry_type == "social_handle":
            clean = _normalise_social(_link_value(raw, entry_type))
            key = clean.lower() if clean else None
        else:
            raise ValueError(f"unknown entry type: {entry_type}")

        if clean is None or key is None:
            rejected.append(raw.strip()[:256])
            continue
        if key in seen:
            if entry_type == "youtube_channel":
                _merge_channel(accepted, key, clean)
            continue
        if cap is not None and len(accepted) >= cap:
            rejected.append(raw.strip()[:256])
            continue
        seen.add(key)
        accepted.append(clean)
    return accepted, rejected
