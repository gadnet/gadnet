from __future__ import annotations

import asyncio
import re
import time
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from typing import TYPE_CHECKING, Any

from ...browser.policy_generation import GenerationWatch
from ...core.config import _get_system_value
from .assistant_models import STATUS_OPERATIONS
from .inventory_index import RecordIndex, _polish_genitive, index_snapshot, normalized
from .status_sources import optional_read

if TYPE_CHECKING:
    from ...network.zones.models import NetworkZone

_DEVICE_KINDS = (
    (r"laptop\w*|notebook\w*|komputer\w* przenosn\w*", {"laptop", "notebook"}),
    (
        r"telefon\w*|smartfon\w*|smartphone\w*|mobile|phone",
        {"phone", "mobile", "smartphone"},
    ),
    (r"drukark\w*|printer\w*", {"printer"}),
    (r"tablet\w*", {"tablet"}),
    (r"desktop\w*|komputer\w* stacjonarn\w*|pc", {"desktop", "pc"}),
)
_DEVICE_LINK_WORDS = frozenset(
    {"z", "w", "na", "u", "od", "the", "of", "in", "from", "at", "s"}
)
_PLANNING_CATALOG_FIELDS = ("policies", "profiles", "roles")
_HELP_SOURCE_TIMEOUT_SECONDS = 1.0
_HELP_DIRECTORY_TIMEOUT_SECONDS = 2.0
_HELP_RECENT_DEVICES_TIMEOUT_SECONDS = 0.4
_HELP_RECENT_DEVICE_CANDIDATES = 20
_USER_DIRECTORY_CACHE_KEY = "admin:voice:user_directory"
_USER_DIRECTORY_TTL_SECONDS = 15
_USER_DIRECTORY_TIMEOUT_SECONDS = 2.0
_ACCOUNT_SIGN_IN_SUBJECTS = (
    re.compile(
        r"(?:can|could) (?:the account (?:of|for) )?(?P<name>(?!you\b).+?) "
        r"(?:still )?(?:sign|log) in(?: to gadnet)?"
    ),
    re.compile(
        r"czy (?:konto )?(?P<name>(?!(?:mozesz|wiesz|myslisz)\b).+?) "
        r"(?:(?:jeszcze|nadal) )?moze "
        r"(?:(?:sie|jeszcze|nadal) ){0,3}zalogowac(?: sie)?(?: do gadnet)?"
    ),
)
_ZONE_NAME_ALIASES = {
    "zaufana": "trusted",
    "zaufanej": "trusted",
    "zaufanych": "trusted",
    "goscinna": "guest",
    "goscinnej": "guest",
    "goscinnych": "guest",
    "goscie": "guest",
    "gosci": "guest",
    "administracyjna": "admin",
    "administracyjnej": "admin",
    "izolowana": "isolation",
    "izolowanej": "isolation",
}


class Clarification(ValueError):
    pass


class AmbiguousDevice(Clarification):
    pass


def _owner_mention(value: str, text: str) -> re.Match[str] | None:
    alias = normalized(value)
    if not alias:
        return None
    genitive = " ".join(_polish_genitive(word) or word for word in alias.split())
    return re.search(
        rf"\b(?:{re.escape(alias)}(?:a|ia)?|{re.escape(genitive)})\b", text
    )


def _mentioned_alias_ids(text: str, aliases: dict[str, set[str]]) -> set[str] | None:
    spans: dict[tuple[int, int], set[str]] = {}
    for alias, ids in aliases.items():
        for hit in re.finditer(rf"(?<= ){re.escape(alias)}(?= )", text):
            spans.setdefault(hit.span(), set()).update(ids)
    matches = [
        ids
        for (start, end), ids in spans.items()
        if not any(
            outer_start <= start
            and end <= outer_end
            and (outer_start, outer_end) != (start, end)
            for outer_start, outer_end in spans
        )
    ]
    if any(len(ids) != 1 for ids in matches):
        return None
    return set().union(*matches)


@dataclass
class Inventory:
    devices: list[dict] = field(default_factory=list)
    users: list[dict] = field(default_factory=list)
    zones: list[dict] = field(default_factory=list)
    zone_records: list[NetworkZone] = field(
        default_factory=list, repr=False, compare=False, kw_only=True
    )
    policies: list[dict] = field(default_factory=list)
    profiles: list[dict] = field(default_factory=list)
    roles: list[dict] = field(default_factory=list)
    loaded_reads: frozenset[str] | None = field(default=None, repr=False)
    cache_user_directory: bool = field(default=False, repr=False, compare=False)
    _indexes: dict = field(default_factory=dict, repr=False, compare=False)

    def _index(self, kind: str) -> RecordIndex:
        rows = getattr(self, {"policy": "policies"}.get(kind, kind + "s"))
        cached = self._indexes.get(kind)
        if cached is None or cached[:2] != (id(rows), len(rows)):
            cached = (id(rows), len(rows), index_snapshot(kind, rows))
            self._indexes[kind] = cached
        return cached[2]

    def _described_phones(self, query: str) -> list[dict]:
        description = re.fullmatch(
            r"(?:telefon|telefo|phone|smartfon|smartphone|mobile)(?: (.+))?", query
        )
        if description is None:
            return []
        owner_query = description[1]
        owners = {
            user["id"]
            for user in self.users
            if any(
                owner_query in {alias, alias + "a"}
                for key in ("id", "username", "name")
                if (alias := normalized(user.get(key, "")))
            )
        }
        matches = []
        index = self._index("device")
        for number in sorted(index.phones):
            row = self.devices[number]
            owner = row.get("owner")
            if owner_query is None or (isinstance(owner, str) and owner in owners):
                matches.append(row)
        return matches

    def resolve(
        self,
        kind: str,
        query: str | None,
        references: dict,
        *,
        allow_account_inflection: bool = False,
        allow_role_inflection: bool = False,
    ) -> dict:
        if kind not in {"device", "user", "zone", "policy", "profile", "role"}:
            raise Clarification(
                "Wskaż urządzenie, osobę lub strefę. / Specify a device, person or zone."
            )
        if (
            not query
            or normalized(query)
            in {
                "it",
                "him",
                "her",
                "mu",
                "jej",
                "jego",
                "ten",
                "to",
                "temu",
                "poprzedni",
                "last",
            }
            or query == f"@last_{kind}"
        ):
            query = references.get(kind)
        if not query:
            raise Clarification(f"Który obiekt ({kind})? / Which {kind}?")
        rows = getattr(self, {"policy": "policies"}.get(kind, kind + "s"))
        needle = normalized(query)
        index = self._index(kind)
        matches = index.exact(needle)
        if not matches and kind == "zone":
            matches = [
                row for row in rows if row["id"] == _ZONE_NAME_ALIASES.get(needle)
            ]
        if not matches:
            matches = index.words(needle)
        if not matches and kind == "user" and allow_account_inflection:
            matches = index.inflected_account_name(needle)
        if not matches and kind == "role" and allow_role_inflection:
            identifiers = self._role_aliases().get(needle, set())
            matches = [row for row in rows if row["id"] in identifiers]
        if not matches and kind == "device":
            matches = self._described_phones(needle)
        if not matches and kind == "device" and len(needle) >= 6:
            matches = index.fuzzy(needle)
        if len(matches) != 1:
            names = ", ".join(
                row.get("name") or row.get("display_name") or row["id"]
                for row in matches[:5]
            )
            raise Clarification(
                (
                    f"Doprecyzuj / Choose: {names}"
                    if matches
                    else f"Nie znaleziono / Not found: {query}"
                )[:300]
            )
        return matches[0]

    def mentioned_read_zones(self, prompt: str) -> set[str] | None:
        text = f" {normalized(prompt)} "
        index = self._index("zone")
        aliases = {
            alias: {self.zones[position]["id"] for position in positions}
            for alias, positions in index.aliases.items()
            if alias
        }
        zone_ids = {row["id"] for row in self.zones}
        for alias, zone_id in _ZONE_NAME_ALIASES.items():
            if zone_id in zone_ids and alias not in aliases:
                aliases[alias] = {zone_id}
        return _mentioned_alias_ids(text, aliases)

    def mentioned_read_accounts(self, prompt: str) -> set[str] | None:
        index = self._index("user")
        aliases = {
            alias: {self.users[position]["id"] for position in positions}
            for alias, positions in index.aliases.items()
            if alias
        }
        for row, (name, _) in zip(self.users, index.names, strict=True):
            if name:
                first = name.split()[0]
                for form in {first, name}:
                    genitive = " ".join(
                        _polish_genitive(word) or word for word in form.split()
                    )
                    for alias in {form, genitive}:
                        aliases.setdefault(alias, set()).add(row["id"])
        question = normalized(prompt)
        for pattern in _ACCOUNT_SIGN_IN_SUBJECTS:
            if subject := pattern.fullmatch(question):
                matches = aliases.get(subject["name"], set())
                return set(matches) if len(matches) <= 1 else None
        return _mentioned_alias_ids(f" {question} ", aliases)

    def _role_aliases(self) -> dict[str, set[str]]:
        aliases: dict[str, set[str]] = {}
        for alias, positions in self._index("role").aliases.items():
            if alias:
                genitive = " ".join(
                    _polish_genitive(word) or word for word in alias.split()
                )
                for form in {alias, genitive}:
                    aliases.setdefault(form, set()).update(
                        self.roles[position]["id"] for position in positions
                    )
        return aliases

    def mentioned_read_roles(self, prompt: str) -> set[str] | None:
        return _mentioned_alias_ids(f" {normalized(prompt)} ", self._role_aliases())

    def dns_subject_name_overlaps(self, prompt: str) -> bool:
        text = f" {normalized(prompt)} "
        seen: set[str] = set()
        for kind in ("zone", "device", "user", "role"):
            aliases = (
                self._role_aliases() if kind == "role" else self._index(kind).aliases
            )
            mentioned = {alias for alias in aliases if alias and f" {alias} " in text}
            if mentioned & seen:
                return True
            seen.update(mentioned)
        return False

    def has_device_reference(self, prompt: str) -> bool:
        text = normalized(prompt)
        index = self._index("device")
        return bool(
            any(re.search(rf"\b(?:{pattern})\b", text) for pattern, _ in _DEVICE_KINDS)
            or index.mentioned_identifiers(text)
            or any(
                name and f" {name} " in f" {text} "
                for names in index.names
                for name in names
            )
        )

    def resolve_read_device(
        self,
        description: str,
        prompt: str,
        requester: str,
        *,
        owner_computer: bool = False,
    ) -> dict:
        query = normalized(description)
        text = normalized(prompt)
        if not query or f" {query} " not in f" {text} ":
            raise ValueError("Device description is not present in the request")
        ownership = {
            (row["id"], match.group())
            for row in self.users
            for value in (
                row.get("id", ""),
                row.get("username", ""),
                row.get("name", ""),
                "administrator" if "admin" in (row.get("roles") or []) else "",
            )
            if (match := _owner_mention(value, text))
        }
        ownership.update(
            (owner, match.group())
            for owner in self._index("device").owners.keys() | {requester}
            if (match := _owner_mention(owner, text))
        )
        owners = {owner for owner, _ in ownership}
        owner_words = {word for _, mention in ownership for word in mention.split()}
        if own := re.search(r"\b(?:moj\w*|my)\b", text):
            owners.add(requester)
            owner_words.add(own.group())

        for pattern, kinds in _DEVICE_KINDS:
            if re.search(rf"\b(?:{pattern})\b", query):
                break
        else:
            identifier = " ".join(
                word
                for word in query.split()
                if word not in owner_words | _DEVICE_LINK_WORDS
            )
            exact = self._index("device").exact(query)
            candidates = exact or (
                self._index("device").words(identifier) if identifier else []
            )
            return self._unique_read_device(
                [row for row in candidates if not owners or row.get("owner") in owners],
                description,
            )

        qualifiers = (
            set(re.sub(rf"\b(?:{pattern})\b", "", query).split())
            - owner_words
            - _DEVICE_LINK_WORDS
        )

        def matches_name(row: dict) -> bool:
            words = normalized(
                f"{row.get('name', '')} {row.get('hostname', '')}"
            ).split()
            return all(
                any(
                    word == alias or (len(word) >= 5 and word[:4] == alias[:4])
                    for alias in words
                )
                for word in qualifiers
            )

        candidates = [
            row
            for row in self.devices
            if (not owners or row.get("owner") in owners)
            and matches_name(row)
            and (
                normalized(row.get("type", "")) in kinds
                or re.search(rf"\b(?:{pattern})\b", normalized(row.get("name", "")))
            )
        ]
        explicit = self._index("device").exact(query)
        if explicit:
            candidates = [row for row in candidates if row in explicit]
        if (
            owner_computer
            and not candidates
            and not qualifiers
            and len(owners) == 1
            and "laptop" in kinds
        ):
            candidates = [
                row
                for row in self.devices
                if row.get("owner") in owners
                and normalized(row.get("type", "")) in {"desktop", "pc"}
            ]
        return self._unique_read_device(candidates, description)

    def resolve_connection_device(self, description: str, requester: str) -> dict:
        exact = self._index("device").exact(normalized(description))
        if exact:
            return self._unique_read_device(exact, description)
        return self.resolve_read_device(
            description, description, requester, owner_computer=True
        )

    def mentioned_read_devices(
        self, prompt: str, requester: str, *, explicit_only: bool = False
    ) -> set[str]:
        from .intent import device_read_spans

        text = f" {normalized(prompt)} "
        index = self._index("device")
        aliases = {alias for alias in index.aliases if alias and f" {alias} " in text}
        descriptions = aliases.copy()
        if not explicit_only:
            descriptions.update(device_read_spans(prompt))
        explicit: list[tuple[int, int, str | None]] = []
        described: list[tuple[int, int, str | None]] = []
        for description in descriptions:
            try:
                device_id = self.resolve_read_device(description, prompt, requester)[
                    "id"
                ]
            except AmbiguousDevice:
                device_id = None
            except Clarification:
                continue
            name = normalized(description)
            matches = explicit if name in aliases else described
            matches.extend(
                (hit.start(), hit.end(), device_id)
                for hit in re.finditer(rf"(?<= ){re.escape(name)}(?= )", text)
            )
        matches = explicit + [
            (start, end, device_id)
            for start, end, device_id in described
            if not any(
                start < exact_end and exact_start < end
                for exact_start, exact_end, _ in explicit
            )
        ]
        return {
            device_id
            for start, end, device_id in matches
            if device_id is not None
            and not any(
                outer_start <= start
                and end <= outer_end
                and (outer_start, outer_end) != (start, end)
                for outer_start, outer_end, _ in matches
            )
        }

    @staticmethod
    def _unique_read_device(candidates: list[dict], description: str) -> dict:
        if len(candidates) == 1:
            return candidates[0]
        names = ", ".join(row.get("name") or row["id"] for row in candidates[:5])
        if names:
            raise AmbiguousDevice(f"Doprecyzuj / Choose: {names}")
        raise Clarification(f"Nie znaleziono / Not found: {description}")

    def model_context(
        self, prompt: str, references: dict, *, requester: str | None = None
    ) -> dict[str, Any]:
        query = normalized(prompt)
        words = set(query.split())
        owners = {
            row["id"]
            for row in self.users
            if row["id"] == references.get("user")
            or any(
                len(word) >= 3 and SequenceMatcher(None, word, alias).ratio() >= 0.75
                for key in ("id", "name", "username")
                for alias in normalized(row.get(key, "")).split()
                for word in words
            )
        }
        if requester:
            owners.add(requester)

        def select(kind, limit):
            ranked = self._index(kind).select(
                query, owners, references.get(kind), limit
            )
            requested = (
                {
                    self.devices[number]["id"]
                    for number in self._index(kind).mentioned_identifiers(query)
                }
                if kind == "device"
                else set()
            )
            fields = {
                "device": ("id", "name", "hostname", "owner", "zone", "type"),
                "user": ("id", "name", "roles", "disabled"),
            }.get(kind)
            return [
                (
                    {
                        **{key: row[key] for key in fields if row.get(key) is not None},
                        **({"requested": True} if row["id"] in requested else {}),
                    }
                    if fields
                    else row
                )
                for row in ranked
            ]

        devices = select("device", 16)
        users = select("user", 12)
        policies = select("policy", 32)
        profiles = select("profile", 24)
        roles = select("role", 24)
        return {
            "devices": devices,
            "users": users,
            "zones": self.zones,
            "policies": policies,
            "internet_profiles": profiles,
            "roles": roles,
            "references": {
                key: value
                for key, value in references.items()
                if key not in {"previous_internet", "_device_mac"}
            },
            "counts": {
                k: len(getattr(self, k)) for k in ("devices", "users", "policies")
            },
            "inventory_is_partial": any(
                (
                    len(self.devices) > len(devices),
                    len(self.users) > len(users),
                    len(self.policies) > len(policies),
                    len(self.profiles) > len(profiles),
                    len(self.roles) > len(roles),
                    self.loaded_reads is not None
                    and "list_users" not in self.loaded_reads,
                )
            ),
        }


def _device_rows(devices: list[dict]) -> list[dict]:
    rows = []
    for row in devices:
        mac = row.get("mac_address") or row.get("mac")
        identifier = row.get("uuid") or row.get("device_uuid") or mac
        if identifier and mac:
            rows.append(
                {
                    "id": str(identifier),
                    "mac": str(mac).lower(),
                    "name": str(
                        row.get("custom_name")
                        or row.get("name")
                        or row.get("hostname")
                        or mac
                    )[:100],
                    "hostname": str(row.get("hostname") or "")[:100],
                    "ip": str(row.get("ip_address") or row.get("ip") or ""),
                    "owner": row.get("owner"),
                    "zone": row.get("zone"),
                    "type": row.get("device_type"),
                }
            )
    return rows


def _zone_rows(zones) -> list[dict]:
    return [
        {
            "id": zone.zone_id,
            "name": getattr(zone, "zone_name", None)
            or getattr(zone, "name", None)
            or zone.zone_id,
        }
        for zone in zones
    ]


def context_refresh_seconds() -> int:
    return max(
        15, _get_system_value("VOICE_ASSISTANT_CONTEXT_REFRESH_SECONDS", 60, int)
    )


async def _load_configuration(inventory: Inventory) -> None:
    from ...auth.roles.store import role_store
    from ...network.dns_filter.category_manager import category_manager
    from ...network.internet_access import service

    policies, internet, roles = await asyncio.gather(
        category_manager.list_policies(), service.load_policy(), role_store.list_roles()
    )
    inventory.policies = [{"id": row.policy_id, "name": row.name} for row in policies]
    inventory.profiles = [
        {"id": row.profile_id, "name": row.name} for row in internet.profiles
    ]
    inventory.roles = [{"id": row.slug, "name": row.name} for row in roles]


class PlanningCatalog:

    def __init__(self) -> None:
        self._lock = asyncio.Lock()
        self._watch = GenerationWatch()
        self._generation: int | None = None
        self._loaded_at = 0.0
        self._snapshot: Inventory | None = None

    def invalidate(self) -> None:
        self._snapshot = None

    async def _current(self) -> Inventory:
        async with self._lock:
            generation = await self._watch.current()
            started = time.monotonic()
            snapshot = self._snapshot
            if (
                snapshot is None
                or generation != self._generation
                or started - self._loaded_at >= context_refresh_seconds()
            ):
                snapshot = Inventory()
                await _load_configuration(snapshot)
                self._snapshot = snapshot
                self._generation = generation
                self._loaded_at = started
        return snapshot

    async def policy_count(self) -> int:
        return len((await self._current()).policies)

    async def populate(self, inventory: Inventory) -> None:
        snapshot = await self._current()
        for key in _PLANNING_CATALOG_FIELDS:
            setattr(inventory, key, [row.copy() for row in getattr(snapshot, key)])


_planning_catalog = PlanningCatalog()


def planning_catalog_is_current(planned: Inventory, current: Inventory) -> bool:
    def entries(inventory: Inventory, key: str) -> set[tuple[str, str]]:
        return {(row["id"], row["name"]) for row in getattr(inventory, key)}

    matches = all(
        entries(planned, key) == entries(current, key)
        for key in _PLANNING_CATALOG_FIELDS
    )
    if not matches:
        _planning_catalog.invalidate()
    return matches


async def _load_devices_and_zones(inventory: Inventory) -> None:
    from ...devices.manager import device_manager
    from ...network.zones.manager import zone_manager
    from ..routes.devices import _with_owners

    devices, zones = await asyncio.gather(
        device_manager.get_all_devices(), zone_manager.list_zones()
    )
    inventory.devices = _device_rows(await _with_owners(devices))
    inventory.zones = _zone_rows(zones)
    inventory.zone_records = zones


async def load_zone_inventory(*, primary_only: bool = False) -> Inventory:
    from ...network.zones.manager import zone_manager

    if primary_only:
        zones = await zone_manager.list_primary_zone_definitions()
        return Inventory(zones=_zone_rows(zones), zone_records=zones)
    zones = (
        await optional_read(zone_manager.list_zones())
        if zone_manager.is_initialized
        else None
    )
    return Inventory(zones=_zone_rows(zones or []), zone_records=zones or [])


async def _load_users(inventory: Inventory) -> None:
    inventory.users = await _current_user_rows()


async def _read_user_rows() -> list[dict]:
    from ..routes.users import _fetch_all_users_batch

    return [
        _user_row(row, row["username"])
        for row in await _fetch_all_users_batch(include_credential_counts=False)
        if isinstance(row.get("username"), str) and row["username"]
    ]


async def _current_user_rows() -> list[dict]:
    users = await optional_read(read_primary_user_rows(), timeout=1.5)
    return await _read_user_rows() if users is None else users


async def load_context_counts() -> dict[str, int]:
    from ...devices.manager import device_manager
    from ...network.zones.manager import zone_manager

    devices, users, zones, policies = await asyncio.gather(
        device_manager.get_all_devices(),
        _current_user_rows(),
        zone_manager.list_zone_definitions(),
        _planning_catalog.policy_count(),
    )
    return {
        "devices": sum(
            bool(row.get("mac_address") or row.get("mac")) for row in devices
        ),
        "users": len(users),
        "zones": len(zones),
        "policies": policies,
    }


async def _cached_user_directory() -> list[dict]:
    from ...cache.advanced_cache import CacheLevel, advanced_cache

    async def names() -> list[dict] | None:
        rows = await _current_user_rows()
        return [
            {
                "id": row["id"],
                "name": row["name"],
                "username": row["username"],
                "roles": ["admin"] if "admin" in row["roles"] else [],
            }
            for row in rows
        ] or None

    cached = await optional_read(
        advanced_cache.get_or_compute(
            _USER_DIRECTORY_CACHE_KEY,
            names,
            ttl=_USER_DIRECTORY_TTL_SECONDS,
            tags=["users"],
            cache_level=CacheLevel.MEMORY,
        ),
        timeout=_USER_DIRECTORY_TIMEOUT_SECONDS,
    )
    return cached if isinstance(cached, list) else []


def _user_row(record: dict, username: str) -> dict:
    name = record.get("full_name") or record.get("display_name")
    roles = record.get("roles") or [record.get("role")]
    return {
        "id": username,
        "username": username,
        "name": name if isinstance(name, str) else username,
        "roles": (
            [role for role in roles if isinstance(role, str)]
            if isinstance(roles, list)
            else []
        ),
        "disabled": record.get("is_active", not record.get("disabled")) is False,
    }


async def read_primary_user_rows(*, household_only: bool = False) -> list[dict]:
    from ...browser.notifications import is_admin
    from ...core.database import db
    from ...core.database_keys import DatabaseKeys

    prefix = DatabaseKeys.USERS_PREFIX
    legacy_indexes = tuple(
        prefix + index for index in ("username_index", "email_index")
    )
    seen_cursors: set[int] = set()
    seen_keys: set[str] = set()
    rows = []
    cursor = 0
    while True:
        if cursor in seen_cursors:
            raise ValueError("Account scan repeated its cursor")
        seen_cursors.add(cursor)
        cursor, keys = await db.scan_primary(cursor, f"{prefix}*", 500)
        current_keys = []
        for key in keys:
            if key not in seen_keys and not any(
                key == index or key.startswith(f"{index}:") for index in legacy_indexes
            ):
                seen_keys.add(key)
                current_keys.append(key)
        for offset in range(0, len(current_keys), 100):
            batch = current_keys[offset : offset + 100]
            records = await db.mget_primary(batch)
            for _, row in zip(batch, records, strict=True):
                username = row.get("username") if isinstance(row, dict) else None
                if not isinstance(username, str) or not username:
                    raise ValueError("Account record is unreadable")
                projected = _user_row(row, username)
                if not household_only or (
                    not is_admin(row) and "admin" not in projected["roles"]
                ):
                    rows.append(projected)
        if cursor == 0:
            return rows


async def _read_help_devices() -> list[dict]:
    from ...devices.manager import device_manager

    recent = await optional_read(
        device_manager.recent_device_labels(_HELP_RECENT_DEVICE_CANDIDATES),
        timeout=_HELP_RECENT_DEVICES_TIMEOUT_SECONDS,
    )
    return _device_rows(recent or await device_manager.get_all_devices())


async def load_help_inventory() -> tuple[Inventory, list[str]]:
    from ...network.dns_filter.category_manager import category_manager
    from ...network.internet_access import service
    from ...network.zones.manager import zone_manager

    timeout = _HELP_SOURCE_TIMEOUT_SECONDS
    devices, users, zones, policies, internet = await asyncio.gather(
        optional_read(_read_help_devices(), timeout=_HELP_DIRECTORY_TIMEOUT_SECONDS),
        optional_read(_read_user_rows(), timeout=_HELP_DIRECTORY_TIMEOUT_SECONDS),
        optional_read(zone_manager.list_zones(), timeout=timeout),
        optional_read(
            category_manager.list_policies(require_complete=True), timeout=timeout
        ),
        optional_read(service.load_policy(raise_on_invalid=True), timeout=timeout),
    )
    unavailable = [
        kind
        for kind, value in (
            ("devices", devices),
            ("users", users),
            ("zones", zones),
            ("policies", policies),
            ("profiles", internet),
        )
        if value is None
    ]
    return (
        Inventory(
            devices=devices or [],
            users=users or [],
            zones=_zone_rows(zones or []),
            policies=[
                {"id": row.policy_id, "name": row.name} for row in policies or []
            ],
            profiles=[
                {"id": row.profile_id, "name": row.name}
                for row in (internet.profiles if internet else [])
            ],
        ),
        unavailable,
    )


async def load_inventory(
    *, read_only: bool = False, planning: bool = False
) -> Inventory:
    inventory = Inventory()
    if read_only or planning:
        inventory.loaded_reads = frozenset(
            {
                *STATUS_OPERATIONS,
                "get_device",
                "list_devices",
                "list_zones",
                "list_zone_devices",
            }
        )
    if planning:
        await asyncio.gather(
            _load_devices_and_zones(inventory),
            _load_users(inventory),
            _planning_catalog.populate(inventory),
        )
        inventory.loaded_reads |= {"list_users", "list_roles"}
    elif read_only:
        await _load_devices_and_zones(inventory)
    else:
        await asyncio.gather(
            _load_devices_and_zones(inventory),
            _load_users(inventory),
            _load_configuration(inventory),
        )
    return inventory


async def complete_read_inventory(inventory: Inventory, operations: set[str]) -> None:
    if inventory.loaded_reads is None:
        return
    missing = operations - inventory.loaded_reads
    if "list_users" in missing:
        if inventory.cache_user_directory:
            inventory.users = await _cached_user_directory()
        else:
            await _load_users(inventory)
    if "list_roles" in missing:
        from ...auth.roles.store import role_store

        inventory.roles = [
            {"id": row.slug, "name": row.name} for row in await role_store.list_roles()
        ]
    inventory.loaded_reads |= operations
