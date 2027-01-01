#!/usr/bin/env python3

import argparse
import asyncio
import sys
import uuid
from datetime import UTC, datetime
from logging import Logger
from typing import Any

sys.path.insert(0, str(__file__).replace("\\", "/").rsplit("/api/", 1)[0])


async def migrate_existing_sessions(
    dry_run: bool = False, verbose: bool = False
) -> dict[str, Any]:
    from api.core.database import db
    from api.core.database_keys import DatabaseKeys
    from api.infrastructure.logging.logger_factory import get_module_logger

    logger = get_module_logger(__name__)
    stats = {
        "total_sessions": 0,
        "already_migrated": 0,
        "migrated": 0,
        "errors": 0,
        "skipped": 0,
        "details": [],
    }

    try:
        session_keys = await db.keys("device_session:*", user_context=None)
        stats["total_sessions"] = len(session_keys)

        if verbose:
            logger.info(f"Found {len(session_keys)} session keys to check")

        for key in session_keys:
            try:
                if key.startswith("device_session:device:"):
                    stats["already_migrated"] += 1
                    continue

                session_data = await db.get(key)
                if not session_data:
                    stats["skipped"] += 1
                    continue

                if session_data.get("device_uuid"):
                    stats["already_migrated"] += 1
                    if verbose:
                        logger.debug(f"Session {key} already has device_uuid, skipping")
                    continue

                device_uuid = str(uuid.uuid4())
                cert_serial = session_data.get("certificate_serial")
                username = session_data.get("username", "unknown")
                mac_address = session_data.get("mac_address")

                if verbose:
                    logger.info(
                        f"Migrating session {key} -> device:{device_uuid[:8]}..."
                    )

                if not dry_run:
                    device_uuid_key = DatabaseKeys.device_uuid_key(device_uuid)
                    await db.set(
                        device_uuid_key,
                        {
                            "device_uuid": device_uuid,
                            "username": username,
                            "certificate_serial": cert_serial,
                            "mac_address": mac_address,
                            "created_at": datetime.now(UTC).isoformat(),
                            "migrated_from": key,
                            "migration_date": datetime.now(UTC).isoformat(),
                        },
                    )

                    session_data["device_uuid"] = device_uuid

                    new_session_key = DatabaseKeys.device_session_by_uuid_key(
                        device_uuid
                    )
                    await db.set(new_session_key, session_data)

                    await db.set(key, session_data)

                    if cert_serial:
                        cert_pin_key = f"cert_pin:{cert_serial}"
                        cert_pin_data = await db.get(cert_pin_key)
                        if cert_pin_data and not cert_pin_data.get("device_uuid"):
                            cert_pin_data["device_uuid"] = device_uuid
                            await db.set(cert_pin_key, cert_pin_data)

                stats["migrated"] += 1
                stats["details"].append(
                    {
                        "old_key": key,
                        "device_uuid": device_uuid,
                        "username": username,
                        "cert_serial": (
                            cert_serial[:16] + "..." if cert_serial else None
                        ),
                        "mac_address": mac_address,
                    }
                )

            except Exception as e:
                stats["errors"] += 1
                logger.error(f"Error migrating session {key}: {e}")
                stats["details"].append({"old_key": key, "error": str(e)})

        return stats

    except Exception as e:
        logger.error(f"Migration failed: {e}")
        raise


async def migrate_cert_ip_bindings(
    dry_run: bool = False, verbose: bool = False
) -> dict[str, Any]:
    from api.core.database import db
    from api.infrastructure.logging.logger_factory import get_module_logger

    logger = get_module_logger(__name__)
    stats = {
        "total_bindings": 0,
        "already_migrated": 0,
        "migrated": 0,
        "errors": 0,
        "details": [],
    }

    try:
        binding_keys = await db.keys("cert_ip_binding:*", user_context=None)
        cert_binding_keys = [
            k for k in binding_keys if not k.startswith("cert_ip_binding:device:")
        ]
        stats["total_bindings"] = len(cert_binding_keys)

        if verbose:
            logger.info(f"Found {len(cert_binding_keys)} cert_ip_binding keys to check")

        for key in cert_binding_keys:
            try:
                binding_data = await db.get(key)
                if not binding_data:
                    continue

                if (
                    "device_uuid" in binding_data
                    and "certificate_serial" not in binding_data
                ):
                    stats["already_migrated"] += 1
                    continue

                if binding_data.get("device_uuid"):
                    stats["already_migrated"] += 1
                    continue

                cert_serial = binding_data.get("certificate_serial")
                if not cert_serial:
                    continue

                device_uuid = str(uuid.uuid4())
                ip_address = binding_data.get("ip_address")

                if verbose:
                    logger.info(
                        f"Migrating binding {key} -> device:{device_uuid[:8]}..."
                    )

                if not dry_run:
                    binding_data["device_uuid"] = device_uuid

                    device_binding_key = f"cert_ip_binding:device:{device_uuid}"
                    await db.set(device_binding_key, binding_data)

                    await db.set(key, {"device_uuid": device_uuid})

                    if ip_address:
                        reverse_key = f"ip_cert_binding:{ip_address}"
                        await db.set(
                            reverse_key,
                            {
                                "device_uuid": device_uuid,
                                "certificate_serial": cert_serial,
                            },
                        )

                    await db.set(
                        f"cert_device_uuid:{cert_serial}", {"device_uuid": device_uuid}
                    )
                    await db.set(
                        f"device_uuid_cert:{device_uuid}",
                        {"certificate_serial": cert_serial},
                    )

                stats["migrated"] += 1
                stats["details"].append(
                    {
                        "old_key": key,
                        "device_uuid": device_uuid,
                        "cert_serial": (
                            cert_serial[:16] + "..." if cert_serial else None
                        ),
                        "ip_address": ip_address,
                    }
                )

            except Exception as e:
                stats["errors"] += 1
                logger.error(f"Error migrating binding {key}: {e}")

        return stats

    except Exception as e:
        logger.error(f"Cert IP binding migration failed: {e}")
        raise


async def migrate_2fa_config(
    dry_run: bool = False, verbose: bool = False
) -> dict[str, Any]:
    from api.core.database import db
    from api.infrastructure.logging.logger_factory import get_module_logger

    logger = get_module_logger(__name__)
    stats = {
        "total_2fa_configs": 0,
        "total_pins": 0,
        "migrated_configs": 0,
        "migrated_pins": 0,
        "already_migrated": 0,
        "errors": 0,
    }

    try:
        config_keys = await db.keys("cert_2fa_config:*", user_context=None)
        config_keys = [
            k for k in config_keys if not k.startswith("cert_2fa_config:device:")
        ]
        stats["total_2fa_configs"] = len(config_keys)

        for key in config_keys:
            try:
                config_data = await db.get(key)
                if not config_data:
                    continue

                if config_data.get("device_uuid"):
                    stats["already_migrated"] += 1
                    continue

                cert_serial = key.replace("cert_2fa_config:", "")
                uuid_data = await db.get(f"cert_device_uuid:{cert_serial}")
                device_uuid = (
                    uuid_data.get("device_uuid") if uuid_data else str(uuid.uuid4())
                )

                if verbose:
                    logger.info(
                        f"Migrating 2FA config {key} -> device:{device_uuid[:8]}..."
                    )

                if not dry_run:
                    config_data["device_uuid"] = device_uuid
                    config_data["certificate_serial"] = cert_serial
                    await db.set(f"cert_2fa_config:device:{device_uuid}", config_data)
                    await db.set(key, config_data)

                stats["migrated_configs"] += 1

            except Exception as e:
                stats["errors"] += 1
                logger.error(f"Error migrating 2FA config {key}: {e}")

        pin_keys = await db.keys("cert_pin:*", user_context=None)
        pin_keys = [k for k in pin_keys if not k.startswith("cert_pin:device:")]
        stats["total_pins"] = len(pin_keys)

        for key in pin_keys:
            try:
                pin_data = await db.get(key)
                if not pin_data:
                    continue

                if pin_data.get("device_uuid"):
                    stats["already_migrated"] += 1
                    continue

                cert_serial = key.replace("cert_pin:", "")
                uuid_data = await db.get(f"cert_device_uuid:{cert_serial}")
                device_uuid = (
                    uuid_data.get("device_uuid") if uuid_data else str(uuid.uuid4())
                )

                if verbose:
                    logger.info(f"Migrating PIN {key} -> device:{device_uuid[:8]}...")

                if not dry_run:
                    pin_data["device_uuid"] = device_uuid
                    pin_data["certificate_serial"] = cert_serial
                    await db.set(f"cert_pin:device:{device_uuid}", pin_data)
                    await db.set(key, pin_data)

                stats["migrated_pins"] += 1

            except Exception as e:
                stats["errors"] += 1
                logger.error(f"Error migrating PIN {key}: {e}")

        return stats

    except Exception as e:
        logger.error(f"2FA config migration failed: {e}")
        raise


async def migrate_zone_assignments(
    dry_run: bool = False, verbose: bool = False
) -> dict[str, Any]:
    from api.core.database import db
    from api.infrastructure.logging.logger_factory import get_module_logger

    logger = get_module_logger(__name__)
    stats = {"total_assignments": 0, "migrated": 0, "already_migrated": 0, "errors": 0}

    try:
        assignment_keys = await db.keys("zone_assignment:cert:*", user_context=None)
        stats["total_assignments"] = len(assignment_keys)

        for key in assignment_keys:
            try:
                assignment_data = await db.get(key)
                if not assignment_data:
                    continue

                if assignment_data.get("device_uuid"):
                    stats["already_migrated"] += 1
                    continue

                cert_serial = key.replace("zone_assignment:cert:", "")
                uuid_data = await db.get(f"cert_device_uuid:{cert_serial}")
                device_uuid = (
                    uuid_data.get("device_uuid") if uuid_data else str(uuid.uuid4())
                )

                if verbose:
                    logger.info(
                        f"Migrating zone assignment {key} -> device:{device_uuid[:8]}..."
                    )

                if not dry_run:
                    assignment_data["device_uuid"] = device_uuid
                    assignment_data["certificate_serial"] = cert_serial
                    uuid_key = f"zone_assignment:device:{device_uuid}"
                    await db.set(uuid_key, assignment_data)
                    await db.set(key, assignment_data)
                    await db.sadd("index:zone_assignment", uuid_key, key)

                stats["migrated"] += 1

            except Exception as e:
                stats["errors"] += 1
                logger.error(f"Error migrating zone assignment {key}: {e}")

        return stats

    except Exception as e:
        logger.error(f"Zone assignment migration failed: {e}")
        raise


async def migrate_device_fingerprints(
    dry_run: bool = False, verbose: bool = False
) -> dict[str, Any]:
    from api.core.database import db
    from api.infrastructure.logging.logger_factory import get_module_logger

    logger = get_module_logger(__name__)
    stats = {"total_fingerprints": 0, "migrated": 0, "already_migrated": 0, "errors": 0}

    try:
        fp_keys = await db.keys("device_fp:*", user_context=None)
        fp_keys = [k for k in fp_keys if not k.startswith("device_fp:device:")]
        stats["total_fingerprints"] = len(fp_keys)

        for key in fp_keys:
            try:
                fp_data = await db.get(key)
                if not fp_data:
                    continue

                cert_serial = key.replace("device_fp:", "")
                uuid_data = await db.get(f"cert_device_uuid:{cert_serial}")

                if not uuid_data:
                    continue

                device_uuid = uuid_data.get("device_uuid")

                if verbose:
                    logger.info(
                        f"Migrating fingerprint {key} -> device:{device_uuid[:8]}..."
                    )

                if not dry_run:
                    await db.set(f"device_fp:device:{device_uuid}", fp_data)

                stats["migrated"] += 1

            except Exception as e:
                stats["errors"] += 1
                logger.error(f"Error migrating fingerprint {key}: {e}")

        return stats

    except Exception as e:
        logger.error(f"Device fingerprint migration failed: {e}")
        raise


async def create_cross_references(
    dry_run: bool = False, verbose: bool = False
) -> dict[str, Any]:
    from api.core.database import db
    from api.infrastructure.logging.logger_factory import get_module_logger

    logger = get_module_logger(__name__)
    stats = {"total_bindings": 0, "created": 0, "already_exists": 0, "errors": 0}

    try:
        binding_keys = await db.keys("cert_ip_binding:device:*", user_context=None)
        stats["total_bindings"] = len(binding_keys)

        for key in binding_keys:
            try:
                binding_data = await db.get(key)
                if not binding_data:
                    continue

                device_uuid = binding_data.get("device_uuid")
                cert_serial = binding_data.get("certificate_serial")

                if not device_uuid or not cert_serial:
                    continue

                existing_uuid = await db.get(f"cert_device_uuid:{cert_serial}")
                existing_cert = await db.get(f"device_uuid_cert:{device_uuid}")

                if existing_uuid and existing_cert:
                    stats["already_exists"] += 1
                    continue

                if verbose:
                    logger.info(
                        f"Creating cross-reference for device:{device_uuid[:8]}... <-> cert:{cert_serial[:16]}..."
                    )

                if not dry_run:
                    if not existing_uuid:
                        await db.set(
                            f"cert_device_uuid:{cert_serial}",
                            {"device_uuid": device_uuid},
                        )
                    if not existing_cert:
                        await db.set(
                            f"device_uuid_cert:{device_uuid}",
                            {"certificate_serial": cert_serial},
                        )

                stats["created"] += 1

            except Exception as e:
                stats["errors"] += 1
                logger.error(f"Error creating cross-reference for {key}: {e}")

        return stats

    except Exception as e:
        logger.error(f"Cross-reference creation failed: {e}")
        raise


async def verify_migration(verbose: bool = False) -> dict[str, Any]:
    from api.core.database import db
    from api.infrastructure.logging.logger_factory import get_module_logger

    logger = get_module_logger(__name__)
    results = {
        "device_uuid_sessions": 0,
        "cert_sessions_with_uuid": 0,
        "cert_sessions_without_uuid": 0,
        "mac_sessions_with_uuid": 0,
        "mac_sessions_without_uuid": 0,
        "device_uuid_mappings": 0,
        "orphaned_mappings": 0,
        "issues": [],
    }

    try:
        uuid_session_keys = await db.keys("device_session:device:*", user_context=None)
        results["device_uuid_sessions"] = len(uuid_session_keys)

        cert_session_keys = await db.keys("device_session:cert:*", user_context=None)
        for key in cert_session_keys:
            session_data = await db.get(key)
            if session_data:
                if session_data.get("device_uuid"):
                    results["cert_sessions_with_uuid"] += 1
                else:
                    results["cert_sessions_without_uuid"] += 1
                    results["issues"].append(f"Cert session {key} missing device_uuid")

        all_session_keys = await db.keys("device_session:*", user_context=None)
        mac_session_keys = [
            k
            for k in all_session_keys
            if not k.startswith("device_session:cert:")
            and not k.startswith("device_session:device:")
        ]
        for key in mac_session_keys:
            session_data = await db.get(key)
            if session_data:
                if session_data.get("device_uuid"):
                    results["mac_sessions_with_uuid"] += 1
                else:
                    results["mac_sessions_without_uuid"] += 1
                    if verbose:
                        results["issues"].append(
                            f"MAC session {key} missing device_uuid"
                        )

        uuid_mapping_keys = await db.keys("device_uuid:*", user_context=None)
        results["device_uuid_mappings"] = len(uuid_mapping_keys)

        for key in uuid_mapping_keys:
            mapping_data = await db.get(key)
            if mapping_data:
                device_uuid = mapping_data.get("device_uuid")
                if device_uuid:
                    session_key = f"device_session:device:{device_uuid}"
                    session_data = await db.get(session_key)
                    if not session_data:
                        results["orphaned_mappings"] += 1
                        results["issues"].append(f"Orphaned device_uuid mapping: {key}")

        return results

    except Exception as e:
        logger.error(f"Verification failed: {e}")
        raise


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Migrate device sessions to include device_uuid"
    )
    parser.add_argument(
        "--dry-run", action="store_true", help="Preview changes without applying"
    )
    parser.add_argument(
        "--verbose", "-v", action="store_true", help="Show detailed progress"
    )
    parser.add_argument(
        "--verify-only", action="store_true", help="Only verify migration status"
    )
    return parser.parse_args()


async def _verify_only(verbose: bool, logger: Logger) -> None:
    logger.info("=" * 60)
    logger.info("DEVICE UUID MIGRATION - VERIFICATION")
    logger.info("=" * 60)

    results = await verify_migration(verbose=verbose)

    logger.info("\nVerification Results:")
    logger.info(f"  Device UUID sessions: {results['device_uuid_sessions']}")
    logger.info(f"  Cert sessions with UUID: {results['cert_sessions_with_uuid']}")
    logger.info(
        f"  Cert sessions without UUID: {results['cert_sessions_without_uuid']}"
    )
    logger.info(f"  MAC sessions with UUID: {results['mac_sessions_with_uuid']}")
    logger.info(f"  MAC sessions without UUID: {results['mac_sessions_without_uuid']}")
    logger.info(f"  Device UUID mappings: {results['device_uuid_mappings']}")
    logger.info(f"  Orphaned mappings: {results['orphaned_mappings']}")

    if results["issues"]:
        logger.warning(f"\nIssues found ({len(results['issues'])}):")
        for issue in results["issues"][:10]:
            logger.warning(f"  - {issue}")
        if len(results["issues"]) > 10:
            logger.warning(f"  ... and {len(results['issues']) - 10} more")


def _log_session_migration_details(
    details: list[dict[str, Any]], logger: Logger
) -> None:
    logger.info("\nSession Migration Details:")
    for detail in details[:20]:
        if "error" in detail:
            logger.error(f"  ERROR: {detail['old_key']} - {detail['error']}")
        else:
            logger.info(
                f"  MIGRATED: {detail['old_key']} -> device:{detail['device_uuid'][:8]}..."
            )
    if len(details) > 20:
        logger.info(f"  ... and {len(details) - 20} more")


async def main() -> None:
    args = _parse_args()
    from api.infrastructure.logging.logger_factory import get_module_logger

    logger = get_module_logger(__name__)

    if args.verify_only:
        await _verify_only(args.verbose, logger)
        return

    logger.info("=" * 60)
    logger.info("DEVICE UUID MIGRATION - FULL")
    logger.info("=" * 60)

    if args.dry_run:
        logger.info("DRY RUN MODE - No changes will be made")

    total_migrated = 0
    total_errors = 0

    logger.info("\n--- Step 1: Migrate Device Sessions ---")
    stats = await migrate_existing_sessions(dry_run=args.dry_run, verbose=args.verbose)
    logger.info(
        f"  Sessions: {stats['migrated']} migrated, {stats['already_migrated']} already done, {stats['errors']} errors"
    )
    total_migrated += stats["migrated"]
    total_errors += stats["errors"]

    logger.info("\n--- Step 2: Migrate Certificate-IP Bindings ---")
    binding_stats = await migrate_cert_ip_bindings(
        dry_run=args.dry_run, verbose=args.verbose
    )
    logger.info(
        f"  Bindings: {binding_stats['migrated']} migrated, {binding_stats['already_migrated']} already done, {binding_stats['errors']} errors"
    )
    total_migrated += binding_stats["migrated"]
    total_errors += binding_stats["errors"]

    logger.info("\n--- Step 3: Migrate 2FA Configuration ---")
    twofa_stats = await migrate_2fa_config(dry_run=args.dry_run, verbose=args.verbose)
    logger.info(f"  2FA Configs: {twofa_stats['migrated_configs']} migrated")
    logger.info(
        f"  PINs: {twofa_stats['migrated_pins']} migrated, {twofa_stats['errors']} errors"
    )
    total_migrated += twofa_stats["migrated_configs"] + twofa_stats["migrated_pins"]
    total_errors += twofa_stats["errors"]

    logger.info("\n--- Step 4: Migrate Zone Assignments ---")
    zone_stats = await migrate_zone_assignments(
        dry_run=args.dry_run, verbose=args.verbose
    )
    logger.info(
        f"  Assignments: {zone_stats['migrated']} migrated, {zone_stats['already_migrated']} already done, {zone_stats['errors']} errors"
    )
    total_migrated += zone_stats["migrated"]
    total_errors += zone_stats["errors"]

    logger.info("\n--- Step 5: Migrate Device Fingerprints ---")
    fp_stats = await migrate_device_fingerprints(
        dry_run=args.dry_run, verbose=args.verbose
    )
    logger.info(
        f"  Fingerprints: {fp_stats['migrated']} migrated, {fp_stats['errors']} errors"
    )
    total_migrated += fp_stats["migrated"]
    total_errors += fp_stats["errors"]

    logger.info("\n--- Step 6: Create Cross-References ---")
    xref_stats = await create_cross_references(
        dry_run=args.dry_run, verbose=args.verbose
    )
    logger.info(
        f"  Cross-refs: {xref_stats['created']} created, {xref_stats['already_exists']} already exist, {xref_stats['errors']} errors"
    )
    total_migrated += xref_stats["created"]
    total_errors += xref_stats["errors"]

    logger.info("\n" + "=" * 60)
    logger.info("MIGRATION SUMMARY")
    logger.info("=" * 60)
    logger.info(f"  Total migrated: {total_migrated}")
    logger.info(f"  Total errors: {total_errors}")

    if args.verbose and stats["details"]:
        _log_session_migration_details(stats["details"], logger)

    if not args.dry_run and total_migrated > 0:
        logger.info("\nRunning post-migration verification...")
        verify_results = await verify_migration(verbose=args.verbose)
        if verify_results["issues"]:
            logger.warning(f"Verification found {len(verify_results['issues'])} issues")
        else:
            logger.info("Verification passed - no issues found")


if __name__ == "__main__":
    asyncio.run(main())
