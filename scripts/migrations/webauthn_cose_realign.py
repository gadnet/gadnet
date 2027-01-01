#!/usr/bin/env python3
"""WebAuthn COSE algorithm realignment migration (AP-P0-005).

Purpose
-------
Pre-fix, the codebase treated COSE algorithm identifiers as:
    -7  ES256
    -8  ES384  ← WRONG (per RFC 9053 -8 is EdDSA)
    -9  ES512  ← WRONG (per RFC 9053 -9 is unassigned)

Per IANA COSE Algorithms registry / RFC 9053 §2.1/§2.2 the correct
identifiers are:
    -7   ES256
    -8   EdDSA
   -35   ES384
   -36   ES512
  -257   RS256

Any `webauthn_credential:*` row written before AP-P0-005 that has
`curve == "secp384r1" and algorithm == -8` actually means ES384 and
must be re-labeled as `-35`. Likewise `secp521r1` + `-9` → `-36`.
EdDSA (Ed25519) credentials were never created pre-fix because
`utils.detect_credential_algorithm` did not recognise the OKP key
type, so there is nothing to rewrite for `-8` legitimate EdDSA rows.

Usage
-----
Dry-run (default):
    python scripts/migrations/webauthn_cose_realign.py

Apply:
    python scripts/migrations/webauthn_cose_realign.py --apply

Verify post-migration:
    python scripts/migrations/webauthn_cose_realign.py --verify

Notes
-----
- Idempotent: re-running on already-migrated data is a no-op.
- Reads `REDIS_URL` / `REDIS_PASSWORD` from environment via the
  existing `api.core.database.db` helper so credentials match what
  the running app uses.
- Writes are individual SET calls (not a batch); on partial failure,
  re-running picks up where it left off.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
from typing import Any

logger = logging.getLogger("webauthn_cose_realign")
logger.setLevel(logging.INFO)
_handler = logging.StreamHandler()
_handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
logger.addHandler(_handler)


REALIGNMENT: dict[tuple[str, int], int] = {
    ("secp384r1", -8): -35,
    ("secp521r1", -9): -36,
}


async def _scan_credential_keys(db_handle: Any) -> list[str]:
    return await db_handle.keys("webauthn_credential:*")


def _classify(record: dict) -> tuple[int | None, int | None]:
    algorithm = record.get("algorithm")
    curve = record.get("curve")
    if algorithm is None or curve is None:
        return algorithm, None
    target = REALIGNMENT.get((str(curve), int(algorithm)))
    return algorithm, target


async def _run(apply_changes: bool, verify_only: bool) -> int:
    from api.core.database import db

    keys = await _scan_credential_keys(db)
    if not keys:
        logger.info("No webauthn_credential:* keys found — nothing to do.")
        return 0

    needs_change: list[tuple[str, dict, int, int]] = []
    already_correct = 0
    skipped_unparseable = 0
    other = 0

    for key in keys:
        try:
            raw = await db.get(key)
            if raw is None:
                skipped_unparseable += 1
                continue
            record = raw if isinstance(raw, dict) else json.loads(raw)
        except Exception as e:
            logger.warning(f"Skipping {key}: cannot parse ({e})")
            skipped_unparseable += 1
            continue

        current, target = _classify(record)
        if target is None:
            if current in {-7, -8, -35, -36, -257}:
                already_correct += 1
            else:
                other += 1
            continue
        needs_change.append((key, record, int(current or 0), target))

    logger.info("Scan complete: %d keys total", len(keys))
    logger.info("  Already correct: %d", already_correct)
    logger.info("  Needs realignment: %d", len(needs_change))
    logger.info("  Other / unknown algorithm: %d", other)
    logger.info("  Skipped / unparseable: %d", skipped_unparseable)

    if verify_only:
        return 0 if not needs_change else 1

    if not needs_change:
        logger.info("Nothing to migrate.")
        return 0

    for key, record, old_alg, new_alg in needs_change:
        curve = record.get("curve")
        username = record.get("user_id") or record.get("username") or "<unknown>"
        if not apply_changes:
            logger.info(
                "[DRY-RUN] %s curve=%s algorithm: %d → %d (user=%s)",
                key,
                curve,
                old_alg,
                new_alg,
                username,
            )
            continue
        record["algorithm"] = new_alg
        try:
            await db.set(key, record)
            logger.info(
                "[APPLIED] %s curve=%s algorithm: %d → %d (user=%s)",
                key,
                curve,
                old_alg,
                new_alg,
                username,
            )
        except Exception as e:
            logger.error("[FAIL] %s: %s", key, e)
            return 2

    if not apply_changes:
        logger.info(
            "Dry-run complete. Re-run with --apply to write %d corrections.",
            len(needs_change),
        )
    else:
        logger.info("Migration applied: %d rows updated.", len(needs_change))

    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Write changes to Redis (default is dry-run).",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Exit non-zero if any rows still need realignment.",
    )
    args = parser.parse_args()
    return asyncio.run(_run(apply_changes=args.apply, verify_only=args.verify))


if __name__ == "__main__":
    sys.exit(main())
