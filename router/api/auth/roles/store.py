#!/usr/bin/env python3

from __future__ import annotations

import asyncio
import re
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any

from ...core.config import _get_system_value
from ...core.database import db
from ...core.database_keys import DatabaseKeys
from ...infrastructure.logging.logger_factory import get_module_logger
from ..constants import POLICY_ROLE_SLUG_PATTERN, POLICY_ROLES_HARD_CAP
from ..security_lock import account_lock
from .models import (
    RoleCloneRequest,
    RoleCreateRequest,
    RoleDefaults,
    RoleDefinition,
    RoleUpdateRequest,
    merge_role_defaults,
)

_logger = get_module_logger(__name__)
_SLUG_RE = re.compile(POLICY_ROLE_SLUG_PATTERN)
_MEMBER_READ_BATCH_SIZE = 8
_INDEX_REBUILD_ATTEMPTED = False


class RoleNotFoundError(LookupError):
    pass


class RoleExistsError(ValueError):
    pass


class RoleBuiltinError(ValueError):
    pass


class RoleHasMembersError(ValueError):

    def __init__(self, slug: str, members: list[str]):
        super().__init__(f"role '{slug}' still has {len(members)} member(s)")
        self.members = members


def policy_roles_per_user_max() -> int:
    try:
        value = int(_get_system_value("POLICY_ROLES_PER_USER_MAX", 8, int))
    except (TypeError, ValueError):
        value = 8
    return max(1, min(value, POLICY_ROLES_HARD_CAP))


def normalise_slugs(slugs: list[str] | None) -> list[str]:
    out: list[str] = []
    for raw in slugs or []:
        if not isinstance(raw, str):
            continue
        slug = raw.strip().lower()
        if _SLUG_RE.match(slug) and slug not in out:
            out.append(slug)
    return out


class RoleStore:

    async def list_roles(
        self, *, require_complete: bool = False
    ) -> list[RoleDefinition]:
        if require_complete:
            indexed = await db.smembers_confirmed(
                DatabaseKeys.ROLES_INDEX, primary_only=True
            )
            if not indexed:
                prefix = DatabaseKeys.ROLE_PREFIX
                async for keys in db.iter_confirmed_key_batches(f"{prefix}*", 1024):
                    indexed.update(
                        slug
                        for key in keys
                        if key.startswith(prefix)
                        and _SLUG_RE.fullmatch(slug := key.removeprefix(prefix))
                    )
            definitions = await self.get_roles_confirmed(sorted(indexed))
            return sorted(
                (role for role in definitions if role is not None),
                key=lambda role: (not role.builtin, role.name.lower()),
            )
        slugs = sorted(await self._index())
        if not slugs:
            return []
        rows = await db.mget([DatabaseKeys.role_key(s) for s in slugs])
        roles: list[RoleDefinition] = []
        stale: list[str] = []
        for slug, row in zip(slugs, rows):
            if not row:
                stale.append(slug)
                continue
            try:
                roles.append(RoleDefinition(**row))
            except Exception as exc:
                _logger.warning("unreadable role %s: %s", slug, exc)
        if stale:
            await db.srem(DatabaseKeys.ROLES_INDEX, *stale)
        roles.sort(key=lambda r: (not r.builtin, r.name.lower()))
        return roles

    async def get_role(
        self, slug: str, *, require_complete: bool = False
    ) -> RoleDefinition | None:
        if require_complete:
            (role,) = await self.get_roles_confirmed([slug])
            return role
        row = await db.get(DatabaseKeys.role_key(slug))
        if not row:
            return None
        try:
            return RoleDefinition(**row)
        except Exception as exc:
            _logger.warning("unreadable role %s: %s", slug, exc)
            return None

    async def get_roles_confirmed(
        self, slugs: list[str]
    ) -> list[RoleDefinition | None]:
        if not slugs:
            return []
        rows = await db.mget_confirmed_records(
            [DatabaseKeys.role_key(slug) for slug in slugs]
        )
        roles = []
        for slug, row in zip(slugs, rows, strict=True):
            role = RoleDefinition.model_validate(row) if row is not None else None
            if role is not None and role.slug != slug:
                raise ValueError("Role definition does not match the requested slug")
            roles.append(role)
        return roles

    async def exists(self, slug: str) -> bool:
        return bool(await db.exists(DatabaseKeys.role_key(slug)))

    async def unknown_slugs(self, slugs: list[str]) -> list[str]:
        unknown: list[str] = []
        for slug in slugs:
            if not await self.exists(slug):
                unknown.append(slug)
        return unknown

    async def create_role(
        self,
        request: RoleCreateRequest,
        created_by: str | None = None,
        *,
        builtin: bool = False,
    ) -> RoleDefinition:
        role = RoleDefinition(
            slug=request.slug,
            name=request.name,
            description=request.description,
            builtin=builtin,
            defaults=request.defaults,
            created_by=created_by,
        )
        created = await db.set_nx(
            DatabaseKeys.role_key(role.slug), role.model_dump(mode="json")
        )
        if not created:
            raise RoleExistsError(f"role '{role.slug}' already exists")
        await db.sadd(DatabaseKeys.ROLES_INDEX, role.slug)
        return role

    async def update_role(
        self, slug: str, request: RoleUpdateRequest
    ) -> RoleDefinition:
        role = await self.get_role(slug)
        if role is None:
            raise RoleNotFoundError(slug)
        if request.name is not None:
            role.name = request.name
        if request.description is not None:
            role.description = request.description
        if request.defaults is not None:
            role.defaults = request.defaults
        role.updated_at = datetime.now(UTC)
        await db.set(DatabaseKeys.role_key(slug), role.model_dump(mode="json"))
        return role

    async def clone_role(
        self, slug: str, request: RoleCloneRequest, created_by: str | None = None
    ) -> RoleDefinition:
        source = await self.get_role(slug)
        if source is None:
            raise RoleNotFoundError(slug)
        return await self.create_role(
            RoleCreateRequest(
                slug=request.slug,
                name=request.name,
                description=(
                    request.description
                    if request.description is not None
                    else source.description
                ),
                defaults=source.defaults.model_copy(deep=True),
            ),
            created_by=created_by,
        )

    async def delete_role(self, slug: str, *, force: bool = False) -> list[str]:
        role = await self.get_role(slug)
        if role is None:
            raise RoleNotFoundError(slug)
        if role.builtin:
            raise RoleBuiltinError(f"built-in role '{slug}' cannot be deleted")
        members = sorted(await self.members(slug))
        if members and not force:
            raise RoleHasMembersError(slug, members)
        for username in members:
            await self._strip_role_from_user(username, slug)
        await db.delete(DatabaseKeys.role_members_key(slug))
        await db.delete(DatabaseKeys.role_key(slug))
        await db.srem(DatabaseKeys.ROLES_INDEX, slug)
        return members

    async def replace_definition(self, role: RoleDefinition) -> None:
        role.updated_at = datetime.now(UTC)
        await db.set(DatabaseKeys.role_key(role.slug), role.model_dump(mode="json"))
        await db.sadd(DatabaseKeys.ROLES_INDEX, role.slug)

    async def members(self, slug: str, *, require_complete: bool = False) -> set[str]:
        if require_complete:
            return {
                str(member)
                for member in await db.smembers_confirmed(
                    DatabaseKeys.role_members_key(slug), primary_only=True
                )
            }
        try:
            raw = await db.smembers(DatabaseKeys.role_members_key(slug))
        except Exception as exc:
            _logger.debug("role members read failed for %s: %s", slug, exc)
            return set()
        return {str(m) for m in raw or []}

    async def members_by_role(self) -> dict[str, set[str]]:
        out: dict[str, set[str]] = {}
        slugs = list(await self._index())
        for start in range(0, len(slugs), _MEMBER_READ_BATCH_SIZE):
            batch = slugs[start : start + _MEMBER_READ_BATCH_SIZE]
            members = await asyncio.gather(*(self.members(slug) for slug in batch))
            out.update(zip(batch, members, strict=True))
        return out

    async def dns_members_by_role(
        self, usernames: Iterable[str]
    ) -> dict[str, set[str]]:
        name_keys = {
            username: DatabaseKeys.username_index_key(username)
            for username in usernames
            if username
        }
        indexes = await self._read_dns_role_records(name_keys.values())
        account_keys: dict[str, str] = {}
        for username, key in name_keys.items():
            indexed_uuid = indexes[key]
            if indexed_uuid is None:
                account_keys[username] = DatabaseKeys.user_key_by_uuid(username)
            elif isinstance(indexed_uuid, str) and indexed_uuid:
                account_keys[username] = DatabaseKeys.user_key_by_uuid(indexed_uuid)
            else:
                raise ValueError("DNS account index is invalid")
        accounts = await self._read_dns_role_records(account_keys.values())
        members: dict[str, set[str]] = {}
        for username, account_key in account_keys.items():
            account = accounts[account_key]
            if account is None:
                continue
            if not isinstance(account, dict):
                raise ValueError("DNS policy account record is invalid")
            indexed_uuid = indexes[name_keys[username]]
            name = account.get("username")
            if (
                not account.get("is_active", True)
                or not isinstance(name, str)
                or name.casefold() != username.casefold()
                or (indexed_uuid is not None and account.get("uuid") != indexed_uuid)
            ):
                continue
            roles = account.get("policy_roles")
            if roles is not None and not isinstance(roles, list):
                raise ValueError("DNS policy roles are invalid")
            for slug in normalise_slugs(roles):
                members.setdefault(slug, set()).add(username)

        role_keys = {slug: DatabaseKeys.role_key(slug) for slug in members}
        definitions = await self._read_dns_role_records(role_keys.values())
        confirmed: dict[str, set[str]] = {}
        for slug, key in role_keys.items():
            row = definitions[key]
            if row is None:
                continue
            if RoleDefinition.model_validate(row).slug != slug:
                raise ValueError("DNS policy role does not match its registry key")
            confirmed[slug] = members[slug]
        return confirmed

    @staticmethod
    async def _read_dns_role_records(keys: Iterable[str]) -> dict[str, Any]:
        from ...core.config import IS_DEVELOPMENT, IS_WINDOWS

        ordered = list(dict.fromkeys(keys))
        if not ordered:
            return {}
        read = (
            db.mget_confirmed_records
            if IS_DEVELOPMENT or IS_WINDOWS
            else db.mget_primary
        )
        records: dict[str, Any] = {}
        for offset in range(0, len(ordered), 100):
            batch = ordered[offset : offset + 100]
            records.update(zip(batch, await read(batch), strict=True))
        return records

    async def sync_user_roles(
        self, username: str, old: list[str] | None, new: list[str] | None
    ) -> None:
        old_set = set(normalise_slugs(old))
        new_set = set(normalise_slugs(new))
        for slug in old_set - new_set:
            await db.srem(DatabaseKeys.role_members_key(slug), username)
        for slug in new_set - old_set:
            await db.sadd(DatabaseKeys.role_members_key(slug), username)

    async def forget_user(self, username: str, roles: list[str] | None) -> None:
        await self.sync_user_roles(username, roles, [])

    async def defaults_for(self, slugs: list[str]) -> RoleDefaults:
        found: list[RoleDefaults] = []
        for slug in normalise_slugs(slugs):
            role = await self.get_role(slug)
            if role is not None:
                found.append(role.defaults)
        return merge_role_defaults(found)

    async def _index(self) -> set[str]:
        try:
            raw = await db.smembers(DatabaseKeys.ROLES_INDEX)
        except Exception as exc:
            _logger.debug("role index read failed: %s", exc)
            return set()
        slugs = {str(s) for s in raw or []}
        if not slugs:
            slugs = await self._rebuild_index_once()
        return slugs

    async def _rebuild_index_once(self) -> set[str]:
        global _INDEX_REBUILD_ATTEMPTED
        if _INDEX_REBUILD_ATTEMPTED:
            return set()
        _INDEX_REBUILD_ATTEMPTED = True
        try:
            keys = await db.keys(f"{DatabaseKeys.ROLE_PREFIX}*")
        except Exception as exc:
            _logger.debug("role definition scan failed: %s", exc)
            return set()
        prefix_len = len(DatabaseKeys.ROLE_PREFIX)
        slugs = {
            str(k)[prefix_len:]
            for k in keys or []
            if _SLUG_RE.fullmatch(str(k)[prefix_len:])
        }
        if slugs:
            await db.sadd(DatabaseKeys.ROLES_INDEX, *sorted(slugs))
            _logger.warning(
                "roles:index was empty; rebuilt from %d role definition(s)",
                len(slugs),
            )
        return slugs

    @staticmethod
    async def _strip_role_from_user(username: str, slug: str) -> None:
        async with account_lock(username):
            row = await db.get_user_by_username(username)
            if not row:
                return
            current = normalise_slugs(row.get("policy_roles") or [])
            if slug not in current:
                return
            row["policy_roles"] = [s for s in current if s != slug]
            row["updated_at"] = datetime.now(UTC).isoformat()
            uuid = row.get("uuid")
            if uuid:
                await db.set(f"users:{uuid}", row)


role_store = RoleStore()


_BACKGROUND_TASKS: set = set()


def schedule_dns_reapply(reason: str) -> None:
    from ...infrastructure.tasks import spawn_bg

    async def _run() -> None:
        from ...network.dns_filter.category_manager import category_manager

        if not getattr(category_manager, "_initialized", False):
            return
        ok, msg = await category_manager._trigger_reapply()
        if not ok:
            _logger.warning("DNS re-apply after %s failed: %s", reason, msg)

    try:
        spawn_bg(
            _run(),
            f"dns-reapply:{reason}",
            registry=_BACKGROUND_TASKS,
            module_name=__name__,
        )
    except RuntimeError:
        pass
