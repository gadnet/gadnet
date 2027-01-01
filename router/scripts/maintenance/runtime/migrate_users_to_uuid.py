#!/usr/bin/env python3

import argparse
import asyncio
import sys
import uuid as uuid_module
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

_script = Path(__file__).resolve()
sys.path.insert(
    0,
    str(_script.parents[4] if _script.parent.name == "runtime" else _script.parents[2]),
)

from api.core.database import get_db  # noqa: E402
from api.core.database_keys import DatabaseKeys  # noqa: E402


def is_uuid(value: str) -> bool:
    try:
        uuid_module.UUID(value)
        return True
    except (ValueError, AttributeError):
        return False


class UserMigrator:

    def __init__(self, db):
        self.db = db
        self.stats = {
            "total_users": 0,
            "already_migrated": 0,
            "need_migration": 0,
            "migrated": 0,
            "errors": 0,
            "duplicate_emails": [],
        }

    async def phase1_analyze(self) -> dict[str, Any]:
        print("\n=== Phase 1: ANALYZE ===")
        print("Scanning for users...")

        user_keys = await self.db.keys("users:*")
        email_map = {}

        for key in user_keys:
            key_suffix = key.split(":", 1)[1] if ":" in key else key

            if is_uuid(key_suffix):
                self.stats["already_migrated"] += 1
                print(f"  [SKIP] {key_suffix[:8]}... (already UUID)")
                continue

            self.stats["total_users"] += 1
            user_data = await self.db.get(key)

            if not user_data:
                self.stats["errors"] += 1
                print(f"  [ERROR] Could not read user data for key: {key}")
                continue

            username = user_data.get("username", key_suffix)
            email = user_data.get("email", "").lower()
            has_uuid = bool(user_data.get("uuid"))

            if email:
                if email in email_map:
                    self.stats["duplicate_emails"].append(
                        {"email": email, "users": [email_map[email], username]}
                    )
                    print(
                        f"  [WARN] Duplicate email: {email} ({username}, {email_map[email]})"
                    )
                else:
                    email_map[email] = username

            if has_uuid:
                print(f"  [PARTIAL] {username}: Has UUID but old key format")
                self.stats["need_migration"] += 1
            else:
                print(f"  [MIGRATE] {username}: Needs UUID and key migration")
                self.stats["need_migration"] += 1

        print("\n--- Analysis Summary ---")
        print(f"Total legacy users found: {self.stats['total_users']}")
        print(f"Already migrated (UUID keys): {self.stats['already_migrated']}")
        print(f"Need migration: {self.stats['need_migration']}")
        print(f"Duplicate emails: {len(self.stats['duplicate_emails'])}")
        print(f"Errors: {self.stats['errors']}")

        if self.stats["duplicate_emails"]:
            print("\n[WARNING] Duplicate emails must be resolved before migration!")
            for dup in self.stats["duplicate_emails"]:
                print(f"  - {dup['email']}: {dup['users']}")

        return self.stats

    async def phase2_create_indexes(self, dry_run: bool = True) -> dict[str, Any]:
        print(f"\n=== Phase 2: CREATE INDEXES {'(DRY RUN)' if dry_run else ''} ===")

        stats = {
            "uuid_added": 0,
            "username_index_created": 0,
            "email_index_created": 0,
            "skipped": 0,
            "errors": 0,
        }

        user_keys = await self.db.keys("users:*")

        for key in user_keys:
            key_suffix = key.split(":", 1)[1] if ":" in key else key

            if is_uuid(key_suffix):
                stats["skipped"] += 1
                continue

            user_data = await self.db.get(key)
            if not user_data:
                stats["errors"] += 1
                continue

            username = user_data.get("username", key_suffix)
            email = user_data.get("email", "")

            user_uuid = user_data.get("uuid")
            if not user_uuid:
                user_uuid = str(uuid_module.uuid4())
                print(f"  [UUID] {username}: Generated {user_uuid[:8]}...")

                if not dry_run:
                    user_data["uuid"] = user_uuid
                    await self.db.set(key, user_data)
                stats["uuid_added"] += 1

            username_key = DatabaseKeys.username_index_key(username)
            username_exists = await self.db.get(username_key)

            if not username_exists:
                print(
                    f"  [INDEX] Creating username_index:{username.lower()} -> {user_uuid[:8]}..."
                )
                if not dry_run:
                    await self.db.set(username_key, user_uuid)
                stats["username_index_created"] += 1

            if email:
                email_key = DatabaseKeys.email_index_key(email)
                email_exists = await self.db.get(email_key)

                if not email_exists:
                    print(
                        f"  [INDEX] Creating email_index:{email.lower()} -> {user_uuid[:8]}..."
                    )
                    if not dry_run:
                        await self.db.set(email_key, user_uuid)
                    stats["email_index_created"] += 1

        print("\n--- Index Creation Summary ---")
        print(f"UUIDs added: {stats['uuid_added']}")
        print(f"Username indexes created: {stats['username_index_created']}")
        print(f"Email indexes created: {stats['email_index_created']}")
        print(f"Skipped (already migrated): {stats['skipped']}")
        print(f"Errors: {stats['errors']}")

        return stats

    async def phase3_migrate_keys(self, dry_run: bool = True) -> dict[str, Any]:
        print(f"\n=== Phase 3: MIGRATE KEYS {'(DRY RUN)' if dry_run else ''} ===")

        stats = {"migrated": 0, "skipped": 0, "errors": 0}

        user_keys = await self.db.keys("users:*")

        for key in user_keys:
            key_suffix = key.split(":", 1)[1] if ":" in key else key

            if is_uuid(key_suffix):
                stats["skipped"] += 1
                continue

            user_data = await self.db.get(key)
            if not user_data:
                stats["errors"] += 1
                continue

            user_uuid = user_data.get("uuid")
            username = user_data.get("username", key_suffix)

            if not user_uuid:
                print(f"  [ERROR] {username}: No UUID - run phase 2 first")
                stats["errors"] += 1
                continue

            new_key = DatabaseKeys.user_key_by_uuid(user_uuid)
            print(f"  [MIGRATE] {username}: {key} -> {new_key}")

            if not dry_run:
                await self.db.set(new_key, user_data)

                user_data["_migrated_to"] = new_key
                user_data["_migrated_at"] = datetime.now(UTC).isoformat()
                await self.db.set(key, user_data)

            stats["migrated"] += 1

        print("\n--- Migration Summary ---")
        print(f"Migrated: {stats['migrated']}")
        print(f"Skipped (already UUID): {stats['skipped']}")
        print(f"Errors: {stats['errors']}")

        return stats

    async def phase4_cleanup(self, dry_run: bool = True) -> dict[str, Any]:
        print(f"\n=== Phase 4: CLEANUP {'(DRY RUN)' if dry_run else ''} ===")
        print("[WARNING] This will DELETE old user records!")

        stats = {"deleted": 0, "skipped": 0, "errors": 0}

        user_keys = await self.db.keys("users:*")

        for key in user_keys:
            key_suffix = key.split(":", 1)[1] if ":" in key else key

            if is_uuid(key_suffix):
                stats["skipped"] += 1
                continue

            user_data = await self.db.get(key)
            if not user_data:
                stats["errors"] += 1
                continue

            if not user_data.get("_migrated_to"):
                print(f"  [SKIP] {key}: Not marked as migrated")
                stats["skipped"] += 1
                continue

            new_key = user_data.get("_migrated_to")
            new_data = await self.db.get(new_key)

            if not new_data:
                print(f"  [ERROR] {key}: Migration target {new_key} not found!")
                stats["errors"] += 1
                continue

            print(f"  [DELETE] {key}")
            if not dry_run:
                await self.db.delete(key)
            stats["deleted"] += 1

        print("\n--- Cleanup Summary ---")
        print(f"Deleted: {stats['deleted']}")
        print(f"Skipped: {stats['skipped']}")
        print(f"Errors: {stats['errors']}")

        return stats


async def main():
    parser = argparse.ArgumentParser(description="Migrate users to UUID-based storage")
    parser.add_argument(
        "--phase",
        required=True,
        choices=["analyze", "create_indexes", "migrate_keys", "cleanup"],
        help="Migration phase to run",
    )
    parser.add_argument(
        "--execute",
        action="store_true",
        help="Actually execute changes (default is dry run)",
    )

    args = parser.parse_args()
    dry_run = not args.execute

    print("=" * 60)
    print("User UUID Migration Tool")
    print("=" * 60)
    print(f"Phase: {args.phase}")
    print(f"Mode: {'EXECUTE' if args.execute else 'DRY RUN'}")
    print("=" * 60)

    db = get_db()
    migrator = UserMigrator(db)

    if args.phase == "analyze":
        await migrator.phase1_analyze()
    elif args.phase == "create_indexes":
        await migrator.phase2_create_indexes(dry_run=dry_run)
    elif args.phase == "migrate_keys":
        await migrator.phase3_migrate_keys(dry_run=dry_run)
    elif args.phase == "cleanup":
        if not args.execute:
            print("\n[SAFETY] Cleanup requires --execute flag")
        await migrator.phase4_cleanup(dry_run=dry_run)

    print("\n" + "=" * 60)
    print("Migration phase completed")
    print("=" * 60)


if __name__ == "__main__":
    asyncio.run(main())
