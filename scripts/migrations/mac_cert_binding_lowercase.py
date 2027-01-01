#!/usr/bin/env python3
"""MAC↔certificate binding key normalization migration (F16.C7).

Purpose
-------
Pre-fix, GADNET had two writers of `mac_cert_binding:{mac}` Redis keys:

- `api/network/infrastructure/dhcp_events.py` wrote with `mac` lowercased
  (validate_mac_address normalizes to lowercase, colon-separated).
- `api/admin/routes/devices.py` (and a few others) sometimes constructed
  the key with `mac.upper()` or raw MAC casing.

Result: two writers/readers could write or read different rows for the
same physical MAC. Cert-anchored device identity flickered between writers.

This migration normalizes any uppercase or mixed-case `mac_cert_binding:*`
keys to lowercase, merging values if both forms exist (lowercase wins,
since it matches the runtime canonical form).

Usage
-----
Dry-run (default):
    python scripts/migrations/mac_cert_binding_lowercase.py

Apply:
    python scripts/migrations/mac_cert_binding_lowercase.py --apply

Verify post-migration:
    python scripts/migrations/mac_cert_binding_lowercase.py --verify

Notes
-----
- Idempotent: re-running on already-migrated data is a no-op.
- Reads `REDIS_URL` / `REDIS_PASSWORD` from environment via the existing
  `api.core.database.db` helper so credentials match the running app.
- Conflict resolution: if both `mac_cert_binding:AA:BB:CC:DD:EE:FF` and
  `mac_cert_binding:aa:bb:cc:dd:ee:ff` exist, lowercase wins (newer write
  semantics) — uppercase row is deleted.
- Skips already-lowercase rows.
- Skips structural variants like `mac_cert_binding:cid:<client_id>` which
  use a different layout (client_id is hex, lowercased separately).
"""

from __future__ import annotations

import argparse
import asyncio
import sys

_REPO_ROOT = __file__.rsplit("scripts", 1)[0].rstrip("/\\")
if _REPO_ROOT and _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from api.core.database import db  # noqa: E402

PREFIX = "mac_cert_binding:"


async def _scan_all_keys() -> list[str]:
    keys: list[str] = []
    cursor = 0
    while True:
        cursor, batch = await db.scan(cursor, match=f"{PREFIX}*", count=200)
        keys.extend(batch)
        if cursor == 0:
            break
    return keys


def _is_canonical_lowercase(key: str) -> bool:
    if not key.startswith(PREFIX):
        return False
    suffix = key[len(PREFIX) :]
    if suffix.startswith("cid:"):
        return suffix == suffix.lower()
    return suffix == suffix.lower()


async def _migrate(apply: bool) -> tuple[int, int, int]:
    uppercase = 0
    conflicts = 0
    migrated = 0

    keys = await _scan_all_keys()
    print(f"Scanned {len(keys)} mac_cert_binding:* keys")

    for key in keys:
        if _is_canonical_lowercase(key):
            continue
        uppercase += 1
        suffix = key[len(PREFIX) :]
        canonical = f"{PREFIX}{suffix.lower()}"

        if canonical == key:
            continue

        try:
            src_value = await db.get(key)
        except Exception as e:
            print(f"  WARN: cannot read {key}: {e}")
            continue

        if src_value is None:
            continue

        try:
            existing = await db.get(canonical)
        except Exception:
            existing = None

        if existing is not None:
            conflicts += 1
            print(
                f"  CONFLICT: both {key} and {canonical} exist; "
                "lowercase wins (uppercase will be deleted)"
            )
            if apply:
                await db.delete(key)
                migrated += 1
            continue

        if apply:
            ttl = None
            try:
                ttl = await db.ttl(key)
            except Exception:
                ttl = None
            await db.set(canonical, src_value, ttl=ttl if ttl and ttl > 0 else None)
            await db.delete(key)
            migrated += 1
            print(f"  MIGRATED: {key} → {canonical}")
        else:
            print(f"  WOULD MIGRATE: {key} → {canonical}")

    return uppercase, conflicts, migrated


async def _verify() -> int:
    keys = await _scan_all_keys()
    bad = [k for k in keys if not _is_canonical_lowercase(k)]
    if bad:
        print(f"VERIFY FAIL: {len(bad)} non-canonical keys remain:")
        for k in bad[:20]:
            print(f"  {k}")
        if len(bad) > 20:
            print(f"  ... and {len(bad) - 20} more")
    else:
        print(f"VERIFY OK: all {len(keys)} keys are canonical lowercase")
    return len(bad)


async def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--apply", action="store_true", help="Perform migration")
    parser.add_argument("--verify", action="store_true", help="Verify post-state")
    args = parser.parse_args()

    if args.verify:
        bad = await _verify()
        return 1 if bad else 0

    uppercase, conflicts, migrated = await _migrate(apply=args.apply)
    print()
    print(f"Found {uppercase} non-canonical keys ({conflicts} with conflicts)")
    if args.apply:
        print(f"Migrated {migrated}")
    else:
        print("DRY RUN — re-run with --apply to perform migration")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
