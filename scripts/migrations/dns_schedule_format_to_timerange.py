#!/usr/bin/env python3
"""DNS filter schedule format migration (F-DNS.1.1 / D-CORE-03).

Purpose
-------
The DNS-filter `WeeklySchedule` historically stored day-of-week ranges as
``list[str]`` like ``["09:00-17:00", "20:00-22:00"]`` while the canonical
auth `WeeklySchedule` stores ``list[TimeRange]`` (``{"start": "...", "end":
"..."}``). F-DNS.1.1 unified both onto the auth class with a `mode=before`
validator that accepts either form at read time, so the runtime is
unaffected. This script rewrites stored Redis rows to the canonical
TimeRange shape so future reads no longer go through the compatibility
shim and so on-disk data is uniform.

Affected keys
-------------
- ``dns:policy:*``           — DomainFilterPolicy (each `category_rules[*].schedule`).
- ``dns:conditional:rule:*`` — ConditionalRule (`.schedule`).

Usage
-----
Dry-run (default)::

    python scripts/migrations/dns_schedule_format_to_timerange.py

Apply::

    python scripts/migrations/dns_schedule_format_to_timerange.py --apply

Verify post-migration::

    python scripts/migrations/dns_schedule_format_to_timerange.py --verify

Notes
-----
- Idempotent: rows already in TimeRange dict form are skipped.
- Reads `REDIS_URL` / `REDIS_PASSWORD` from environment via
  `api.core.database.db` so credentials match the running app.
- Conflict resolution: malformed legacy ranges (not matching ``HH:MM-HH:MM``)
  are left untouched and reported; do not silently drop them.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import re
import sys

_REPO_ROOT = __file__.rsplit("scripts", 1)[0].rstrip("/\\")
if _REPO_ROOT and _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from api.core.database import db  # noqa: E402

POLICY_PREFIX = "dns:policy:"
CONDITIONAL_RULE_PREFIX = "dns:conditional:rule:"
DAY_NAMES = (
    "monday",
    "tuesday",
    "wednesday",
    "thursday",
    "friday",
    "saturday",
    "sunday",
)
_RANGE_RE = re.compile(r"^(\d{1,2}:\d{2})-(\d{1,2}:\d{2})$")


def _convert_day_list(values: list) -> tuple[list, int, int]:
    out: list = []
    converted = 0
    malformed = 0
    for v in values:
        if isinstance(v, dict) and "start" in v and "end" in v:
            out.append(v)
            continue
        if isinstance(v, str):
            m = _RANGE_RE.match(v.strip())
            if m:
                out.append({"start": m.group(1), "end": m.group(2)})
                converted += 1
                continue
            malformed += 1
            out.append(v)
            continue
        out.append(v)
    return out, converted, malformed


def _migrate_schedule(schedule: dict) -> tuple[bool, int, int]:
    if not isinstance(schedule, dict):
        return False, 0, 0
    changed = False
    total_converted = 0
    total_malformed = 0
    for day in DAY_NAMES:
        day_list = schedule.get(day)
        if not isinstance(day_list, list) or not day_list:
            continue
        new_list, converted, malformed = _convert_day_list(day_list)
        if converted:
            schedule[day] = new_list
            changed = True
            total_converted += converted
        total_malformed += malformed
    return changed, total_converted, total_malformed


def _migrate_policy_payload(payload: dict) -> tuple[bool, int, int]:
    changed = False
    total_converted = 0
    total_malformed = 0
    rules = payload.get("category_rules")
    if not isinstance(rules, list):
        return False, 0, 0
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        sched = rule.get("schedule")
        if not isinstance(sched, dict):
            continue
        sub_changed, sub_conv, sub_mal = _migrate_schedule(sched)
        if sub_changed:
            changed = True
            total_converted += sub_conv
        total_malformed += sub_mal
    return changed, total_converted, total_malformed


def _migrate_conditional_payload(payload: dict) -> tuple[bool, int, int]:
    sched = payload.get("schedule")
    if not isinstance(sched, dict):
        return False, 0, 0
    return _migrate_schedule(sched)


async def _scan_keys(prefix: str) -> list[str]:
    keys: list[str] = []
    cursor = 0
    while True:
        cursor, batch = await db.scan(cursor, match=f"{prefix}*", count=200)
        keys.extend(batch)
        if cursor == 0:
            break
    return keys


async def _migrate(apply: bool) -> dict[str, int]:
    stats = {
        "policy_rows": 0,
        "policy_changed": 0,
        "policy_converted_ranges": 0,
        "conditional_rows": 0,
        "conditional_changed": 0,
        "conditional_converted_ranges": 0,
        "malformed_total": 0,
    }

    for prefix, kind in (
        (POLICY_PREFIX, "policy"),
        (CONDITIONAL_RULE_PREFIX, "conditional"),
    ):
        keys = await _scan_keys(prefix)
        print(f"Scanned {len(keys)} {prefix}* keys")
        for key in keys:
            stats[f"{kind}_rows"] += 1
            try:
                raw = await db.get(key)
            except Exception as exc:
                print(f"  WARN cannot read {key}: {exc}")
                continue
            if raw is None:
                continue
            if isinstance(raw, str):
                try:
                    payload = json.loads(raw)
                except json.JSONDecodeError as exc:
                    print(f"  WARN invalid JSON at {key}: {exc}")
                    continue
            else:
                payload = raw
            if not isinstance(payload, dict):
                continue

            if kind == "policy":
                changed, converted, malformed = _migrate_policy_payload(payload)
            else:
                changed, converted, malformed = _migrate_conditional_payload(payload)

            stats["malformed_total"] += malformed
            if not changed:
                continue
            stats[f"{kind}_changed"] += 1
            stats[f"{kind}_converted_ranges"] += converted

            if apply:
                ttl = None
                try:
                    ttl = await db.ttl(key)
                except Exception:
                    ttl = None
                await db.set(key, payload, ttl=ttl if ttl and ttl > 0 else None)
                print(f"  MIGRATED {key}: {converted} ranges converted")
            else:
                print(f"  WOULD MIGRATE {key}: {converted} ranges")

    return stats


async def _verify() -> int:
    bad = 0
    for prefix in (POLICY_PREFIX, CONDITIONAL_RULE_PREFIX):
        keys = await _scan_keys(prefix)
        for key in keys:
            raw = await db.get(key)
            if raw is None:
                continue
            try:
                payload = json.loads(raw) if isinstance(raw, str) else raw
            except json.JSONDecodeError:
                continue
            if not isinstance(payload, dict):
                continue
            schedules: list[dict] = []
            if prefix == POLICY_PREFIX:
                for rule in payload.get("category_rules") or []:
                    if isinstance(rule, dict) and isinstance(
                        rule.get("schedule"), dict
                    ):
                        schedules.append(rule["schedule"])
            elif isinstance(payload.get("schedule"), dict):
                schedules.append(payload["schedule"])
            for sched in schedules:
                for day in DAY_NAMES:
                    day_list = sched.get(day)
                    if not isinstance(day_list, list):
                        continue
                    if any(isinstance(v, str) and "-" in v for v in day_list):
                        bad += 1
                        print(f"  STILL LEGACY: {key} day={day}")
                        break
    if bad:
        print(f"VERIFY FAIL: {bad} rows still contain legacy string ranges")
    else:
        print("VERIFY OK: all schedule rows in canonical TimeRange form")
    return bad


async def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--apply", action="store_true", help="Perform migration")
    parser.add_argument("--verify", action="store_true", help="Verify post-state")
    args = parser.parse_args()

    if args.verify:
        return 1 if await _verify() else 0

    stats = await _migrate(apply=args.apply)
    print()
    print(f"policy: {stats['policy_changed']} / {stats['policy_rows']} rows touched")
    print(
        f"conditional: {stats['conditional_changed']} / "
        f"{stats['conditional_rows']} rows touched"
    )
    print(
        f"converted ranges: policy={stats['policy_converted_ranges']}, "
        f"conditional={stats['conditional_converted_ranges']}"
    )
    if stats["malformed_total"]:
        print(f"WARNING: {stats['malformed_total']} malformed legacy ranges left as-is")
    if not args.apply:
        print("DRY RUN — re-run with --apply to perform migration")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
