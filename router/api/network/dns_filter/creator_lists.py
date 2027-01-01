#!/usr/bin/env python3

from __future__ import annotations

import asyncio
from typing import Any, Literal

from ...infrastructure.logging.logger_factory import get_module_logger
from .entry_types import parse_entry_input

_logger = get_module_logger(__name__)

MANAGED_BY = "system:creators"
AUTHOR_TYPES: tuple[str, ...] = ("youtube_channel", "youtube_video", "social_handle")
Mode = Literal["block", "allow"]
Scope = Literal["user", "role"]
MAX_LINES = 2000

_DESCRIPTION = (
    "Managed by the channels and profiles editor on the Users / Roles page. "
    "Edits here are overwritten."
)
_TYPE_NAMES = {
    "youtube_channel": "YouTube channels",
    "youtube_video": "YouTube videos",
    "social_handle": "Profiles",
}
_MODE_NAMES = {"block": "Blocked", "allow": "Only these"}


_LOCKS: dict[tuple[str, str], asyncio.Lock] = {}


def _lock(scope: str, target: str) -> asyncio.Lock:
    return _LOCKS.setdefault((scope, target), asyncio.Lock())


def _list_name(mode: str, entry_type: str, target: str) -> str:
    return f"{_MODE_NAMES[mode]} {_TYPE_NAMES[entry_type]} - {target}"[:100]


async def _assignments(scope: Scope, target: str) -> list[Any]:
    from .manager import dns_filter_manager

    if scope == "role":
        return list(await dns_filter_manager.get_assignments_for_role(target))
    return list(await dns_filter_manager.get_assignments_for_user(target))


async def _state(
    scope: Scope, target: str
) -> tuple[dict, list[dict], list[tuple[Any, Any]]]:
    from .manager import dns_filter_manager

    managed: dict[tuple[str, str], tuple[Any, Any]] = {}
    duplicates: list[tuple[Any, Any]] = []
    others: list[dict] = []
    for assignment in await _assignments(scope, target):
        if not assignment.list_id:
            continue
        named = await dns_filter_manager.get_custom_list(assignment.list_id)
        if named is None or named.entry_type not in AUTHOR_TYPES:
            continue
        mode = assignment.action.value
        if named.created_by == MANAGED_BY and assignment.created_by == MANAGED_BY:
            key = (mode, named.entry_type)
            if key in managed:
                duplicates.append((assignment, named))
            else:
                managed[key] = (assignment, named)
        else:
            others.append(
                {
                    "list_id": named.list_id,
                    "name": named.name,
                    "entry_type": named.entry_type,
                    "mode": mode,
                    "enabled": assignment.enabled,
                    "count": len(named.domains),
                }
            )
    return managed, others, duplicates


def _values(
    managed: dict, duplicates: list[tuple[Any, Any]], mode: str, entry_type: str
) -> list[str]:
    pair = managed.get((mode, entry_type))
    lists = [pair[1]] if pair else []
    lists += [
        named
        for a, named in duplicates
        if a.action.value == mode and named.entry_type == entry_type
    ]
    out: list[str] = []
    for named in lists:
        out.extend(v for v in named.domains if v not in out)
    return out


async def get_creators(scope: Scope, target: str) -> dict[str, Any]:
    managed, others, duplicates = await _state(scope, target)
    out: dict[str, Any] = {"block": [], "allow": [], "other_lists": others}
    for mode in ("block", "allow"):
        for entry_type in AUTHOR_TYPES:
            out[mode].extend(
                {"entry_type": entry_type, "value": v}
                for v in _values(managed, duplicates, mode, entry_type)
            )
    return out


def _group(
    lines: list[str], entries: list[tuple[str, str]]
) -> tuple[dict[str, list[str]], list[str]]:
    grouped: dict[str, list[str]] = {t: [] for t in AUTHOR_TYPES}
    rejected: list[str] = []
    for entry_type, value in entries[:MAX_LINES]:
        text = (value or "").strip()
        if not text:
            continue
        found = (
            parse_entry_input(text, entry_type) if entry_type in AUTHOR_TYPES else None
        )
        if found is None:
            rejected.append(text[:256])
            continue
        grouped[found[0]].append(found[1])
    for raw in lines[:MAX_LINES]:
        text = (raw or "").strip()
        if not text:
            continue
        found = parse_entry_input(text)
        if found is None or found[0] not in AUTHOR_TYPES:
            rejected.append(text[:256])
            continue
        grouped[found[0]].append(found[1])
    return grouped, rejected


async def set_creators(
    scope: Scope,
    target: str,
    mode: Mode,
    lines: list[str],
    entries: list[tuple[str, str]] | None = None,
) -> dict[str, Any]:
    async with _lock(scope, target):
        return await _set_creators(scope, target, mode, lines, entries or [])


async def _set_creators(
    scope: Scope,
    target: str,
    mode: Mode,
    lines: list[str],
    entries: list[tuple[str, str]],
) -> dict[str, Any]:
    from .manager import dns_filter_manager
    from .models import (
        CustomDomainListCreate,
        CustomDomainListUpdate,
        CustomListAction,
        CustomListAssignmentCreate,
        CustomListAssignmentScope,
        ListType,
    )

    grouped, rejected = _group(lines, entries)
    managed, _others, duplicates = await _state(scope, target)
    for assignment, named in duplicates:
        if assignment.action.value == mode:
            await dns_filter_manager.delete_assignment(assignment.assignment_id)
            await dns_filter_manager.delete_custom_list(named.list_id)
    saved: list[dict[str, str]] = []
    for entry_type in AUTHOR_TYPES:
        values = grouped[entry_type]
        pair = managed.get((mode, entry_type))
        if not values:
            if pair:
                await dns_filter_manager.delete_assignment(pair[0].assignment_id)
                await dns_filter_manager.delete_custom_list(pair[1].list_id)
            continue
        if pair:
            updated = await dns_filter_manager.update_custom_list(
                pair[1].list_id, CustomDomainListUpdate(domains=values)
            )
            named = updated or pair[1]
        else:
            named = await dns_filter_manager.create_custom_list(
                CustomDomainListCreate(
                    name=_list_name(mode, entry_type, target),
                    description=_DESCRIPTION,
                    list_type=(
                        ListType.WHITELIST if mode == "allow" else ListType.BLACKLIST
                    ),
                    entry_type=entry_type,
                    domains=values,
                ),
                created_by=MANAGED_BY,
            )
            target_field = {"role": target} if scope == "role" else {"username": target}
            try:
                await dns_filter_manager.create_assignment(
                    CustomListAssignmentCreate(
                        list_id=named.list_id,
                        scope=CustomListAssignmentScope(scope),
                        action=CustomListAction(mode),
                        **target_field,
                    ),
                    created_by=MANAGED_BY,
                )
            except Exception:
                await dns_filter_manager.delete_custom_list(named.list_id)
                raise
        rejected.extend(getattr(named, "rejected_domains", None) or [])
        saved.extend({"entry_type": entry_type, "value": v} for v in named.domains)
    return {"saved": saved, "rejected": rejected}


__all__ = [
    "AUTHOR_TYPES",
    "MANAGED_BY",
    "MAX_LINES",
    "get_creators",
    "set_creators",
]
