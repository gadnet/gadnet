from __future__ import annotations


def _opaque_tag(tag: str) -> str:
    tag = tag.strip()
    if tag[:2] in ("W/", "w/"):
        tag = tag[2:]
    return tag.strip().strip('"')


def if_none_match_matches(header_value: str | None, etag: str) -> bool:
    if not header_value:
        return False
    current = _opaque_tag(etag)
    for candidate in header_value.split(","):
        candidate = candidate.strip()
        if not candidate:
            continue
        if candidate == "*":
            return True
        if _opaque_tag(candidate) == current:
            return True
    return False
