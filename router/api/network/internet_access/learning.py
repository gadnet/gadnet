from __future__ import annotations

import asyncio
import ipaddress
import re
import time
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any

from ...infrastructure.logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)

LEARN_KEY_PREFIX = "internet_access:learn:"
MAX_ENTRIES_PER_RULE = 500
_FIELDS = re.compile(r"\b(SRC|DST|MAC|DPT|PROTO)=(\S*)")
_DENY_PREFIX = "INET_DENY_"


def learn_days() -> int:
    from ...core.config import _get_system_value

    try:
        return max(1, int(_get_system_value("INTERNET_ACCESS_LEARN_DAYS", 7, int)))
    except (TypeError, ValueError):
        return 7


def domains_key(rule_id: str) -> str:
    return f"{LEARN_KEY_PREFIX}{rule_id}:domains"


def refused_key(rule_id: str) -> str:
    return f"{LEARN_KEY_PREFIX}{rule_id}:refused"


class _Target:

    def __init__(self) -> None:
        self.by_ip: dict[str, str] = {}
        self.by_mac: dict[str, str] = {}
        self.ranges: list[tuple[int, int, str]] = []

    def rule_for(self, ip: str, mac: str | None = None) -> str | None:
        if mac and mac in self.by_mac:
            return self.by_mac[mac]
        if ip in self.by_ip:
            return self.by_ip[ip]
        try:
            value = int(ipaddress.IPv4Address(ip))
        except ValueError:
            return None
        for low, high, rule_id in self.ranges:
            if low <= value <= high:
                return rule_id
        return None


class InternetLearning:

    def __init__(self) -> None:
        self._targets = _Target()
        self._domains: dict[str, dict[str, int]] = {}
        self._refused: dict[str, dict[str, int]] = {}
        self._tailer: Any = None
        self._maintained_at = 0.0
        self._maintaining = False
        self._maintain_task: asyncio.Task[None] | None = None

    async def refresh_targets(
        self,
        rules: Iterable[Any],
        zones: dict[str, Any],
        *,
        user_macs: dict[str, list[str]] | None = None,
        role_members: dict[str, set[str]] | None = None,
    ) -> None:
        from ..infrastructure.lease_lookup import resolve_ips_for_mac

        target = _Target()
        zone_ranges: list[tuple[int, int, str]] = []
        user_macs = user_macs or {}
        role_members = role_members or {}
        rank = {"device": 0, "user": 1, "role": 2, "zone": 3}
        for rule in sorted(rules, key=lambda r: rank.get(r.scope, 9)):
            if not (rule.enabled and rule.learn):
                continue
            if rule.scope in ("device", "user", "role"):
                if rule.scope == "device":
                    macs = [rule.target]
                elif rule.scope == "user":
                    macs = list(user_macs.get(rule.target, []))
                else:
                    macs = [
                        mac
                        for person in sorted(role_members.get(rule.target, set()))
                        for mac in user_macs.get(person, [])
                    ]
                for mac in macs:
                    if mac in target.by_mac:
                        continue
                    target.by_mac[mac] = rule.rule_id
                    try:
                        for ip in await resolve_ips_for_mac(mac):
                            target.by_ip.setdefault(ip, rule.rule_id)
                    except Exception as exc:  # noqa: BLE001
                        _logger.debug(f"internet learning: lease lookup failed: {exc}")
                continue
            zone = zones.get(rule.target)
            if zone is None:
                continue
            start = getattr(zone, "flat_mode_ip_start", None)
            end = getattr(zone, "flat_mode_ip_end", None)
            try:
                if start and end:
                    low = int(ipaddress.IPv4Address(start))
                    high = int(ipaddress.IPv4Address(end))
                else:
                    net = ipaddress.IPv4Network(zone.subnet, strict=False)
                    low, high = int(net.network_address), int(net.broadcast_address)
            except (ValueError, TypeError):
                continue
            zone_ranges.append((low, high, rule.rule_id))
        target.ranges = zone_ranges
        self._targets = target

    def observe_query(self, source_ip: str, domain: str) -> None:
        self._maybe_maintain()
        targets = self._targets
        if not (targets.by_ip or targets.ranges):
            return
        rule_id = targets.rule_for(source_ip)
        if rule_id is None:
            return
        bucket = self._domains.setdefault(rule_id, {})
        if len(bucket) < MAX_ENTRIES_PER_RULE or domain in bucket:
            bucket[domain] = int(time.time())

    def _maybe_maintain(self) -> None:
        now = time.monotonic()
        if self._maintaining or now - self._maintained_at < 60.0:
            return
        self._maintained_at = now
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        self._maintaining = True
        self._maintain_task = loop.create_task(self._maintain())

    async def _maintain(self) -> None:
        try:
            from ..zones.manager import zone_manager
            from .service import load_policy

            policy = await load_policy()
            zones = dict(getattr(zone_manager, "zones", None) or {})
            await self.refresh_targets(policy.rules, zones)
            await self.flush()
        except Exception as exc:  # noqa: BLE001
            _logger.debug(f"internet learning: maintenance failed: {exc}")
        finally:
            self._maintaining = False

    def observe_refusal(self, line: str) -> bool:
        idx = line.find(_DENY_PREFIX)
        if idx < 0:
            return False
        fields = dict(_FIELDS.findall(line[idx:]))
        src, dst = fields.get("SRC"), fields.get("DST")
        if not src or not dst:
            return False
        try:
            ipaddress.ip_address(src)
            ipaddress.ip_address(dst)
        except ValueError:
            return False
        from ...detection.portscan_tail import _source_mac

        rule_id = self._targets.rule_for(src, _source_mac(fields.get("MAC", "")))
        if rule_id is None:
            return False
        port = fields.get("DPT", "")
        proto = (fields.get("PROTO", "") or "").lower()[:8]
        entry = f"{dst}:{port}/{proto}" if port.isdigit() else dst
        bucket = self._refused.setdefault(rule_id, {})
        if len(bucket) < MAX_ENTRIES_PER_RULE or entry in bucket:
            bucket[entry] = int(time.time())
        return True

    def _read_kernel_lines(self) -> list[str]:
        if self._tailer is None:
            from ...core.config import get_config
            from ...detection.portscan_tail import KernelLogTailer

            self._tailer = KernelLogTailer(str(get_config().monitoring.KERNEL_LOG_PATH))
        return list(self._tailer.read_new_lines())

    async def read_refusals(self) -> int:
        if not (self._targets.by_mac or self._targets.by_ip or self._targets.ranges):
            return 0
        try:
            lines = await asyncio.to_thread(self._read_kernel_lines)
        except Exception as exc:  # noqa: BLE001
            _logger.debug(f"internet learning: kernel log unreadable: {exc}")
            return 0
        return sum(1 for line in lines if self.observe_refusal(line))

    async def flush(self) -> None:
        from ...core.database import db

        ttl = learn_days() * 86400
        pending = [
            (domains_key(rid), rows) for rid, rows in self._domains.items() if rows
        ] + [(refused_key(rid), rows) for rid, rows in self._refused.items() if rows]
        self._domains, self._refused = {}, {}
        now = int(time.time())
        for key, rows in pending:
            try:
                stored = await db.get(key)
                merged = dict(stored) if isinstance(stored, dict) else {}
                merged.update(rows)
                fresh = sorted(
                    (
                        (field, int(seen))
                        for field, seen in merged.items()
                        if isinstance(seen, int | float) and now - int(seen) <= ttl
                    ),
                    key=lambda item: item[1],
                    reverse=True,
                )[:MAX_ENTRIES_PER_RULE]
                await db.set(key, dict(fresh), expire=ttl)
            except Exception as exc:  # noqa: BLE001
                _logger.debug(f"internet learning: write {key} failed: {exc}")


async def suggestions(rule_id: str) -> dict[str, list[dict[str, Any]]]:
    from ...core.database import db

    out: dict[str, list[dict[str, Any]]] = {}
    for name, key in (
        ("domains", domains_key(rule_id)),
        ("refused", refused_key(rule_id)),
    ):
        stored = await db.get(key)
        rows = stored if isinstance(stored, dict) else {}
        pairs = sorted(
            (
                (str(field), int(seen))
                for field, seen in rows.items()
                if isinstance(seen, int | float)
            ),
            key=lambda pair: pair[1],
            reverse=True,
        )
        out[name] = [{"value": value, "last_seen": seen} for value, seen in pairs]
    return out


async def device_refusal_summary(mac: str) -> dict[str, Any]:
    from ...core.database import get_db
    from ...infrastructure.validation.validators.unified import validate_mac_address
    from .models import InternetPolicy
    from .service import POLICY_KEY

    identifier = validate_mac_address(mac)
    if identifier is None:
        raise ValueError("Invalid internet access device identifier")
    read = get_db().mget_primary
    (raw_policy,) = await read([POLICY_KEY])
    policy = (
        InternetPolicy.model_validate(raw_policy)
        if raw_policy is not None
        else InternetPolicy()
    )
    rule = policy.rule_for("device", identifier)
    if rule is None:
        return {"state": "no_device_rule"}
    if not rule.enabled or not rule.learn:
        return {"state": "learning_off"}
    if "updated_at" not in rule.model_fields_set or rule.updated_at.tzinfo is None:
        raise ValueError("Internet access rule revision is unconfirmed")

    current_policy, stored = await read([POLICY_KEY, refused_key(rule.rule_id)])
    if (
        InternetPolicy.model_validate(current_policy).rule_for("device", identifier)
        != rule
    ):
        raise ValueError("Internet access rule changed during refusal read")
    if stored is None:
        stored = {}
    if not isinstance(stored, dict) or len(stored) > MAX_ENTRIES_PER_RULE:
        raise ValueError("Invalid internet refusal record")
    now = time.time()
    revised_at = rule.updated_at.timestamp()
    if revised_at > now:
        raise ValueError("Internet access rule timestamp is in the future")
    cutoff = max(revised_at, now - learn_days() * 86400)
    seen_times: list[int] = []
    for seen in stored.values():
        if type(seen) is not int or not 0 <= seen <= now:
            raise ValueError("Invalid internet refusal timestamp")
        if seen > cutoff:
            seen_times.append(seen)
    latest = max(seen_times, default=None)
    return {
        "state": "recorded",
        "distinct_destinations": len(seen_times),
        "last_observed_at": (
            datetime.fromtimestamp(latest, UTC).isoformat()
            if latest is not None
            else None
        ),
    }


async def forget(rule_id: str) -> None:
    from ...core.database import db

    await db.delete(domains_key(rule_id))
    await db.delete(refused_key(rule_id))


internet_learning = InternetLearning()

__all__ = [
    "LEARN_KEY_PREFIX",
    "InternetLearning",
    "device_refusal_summary",
    "domains_key",
    "forget",
    "internet_learning",
    "refused_key",
    "suggestions",
]
