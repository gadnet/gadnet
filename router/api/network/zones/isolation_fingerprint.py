from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from ...auth.security_lock import IPS_MUTATION_LOCK_KEY, security_lock
from ...core.exceptions import NetworkError
from ...infrastructure.validation.validators.unified import validate_mac_address


@dataclass(frozen=True)
class FingerprintSnapshot:
    flag: dict[str, Any] | None
    pointer: dict[str, Any] | None


def _mac(value: Any) -> str:
    normalized = validate_mac_address(value, allow_multicast=True)
    if not normalized:
        raise NetworkError("Invalid isolation fingerprint owner")
    return normalized


def _record(value: Any) -> dict[str, Any] | None:
    if value is None:
        return None
    if not isinstance(value, dict) or any(
        not isinstance(key, str) or isinstance(item, (dict, list))
        for key, item in value.items()
    ):
        raise NetworkError("Invalid isolation fingerprint record")
    _mac(value.get("mac"))
    return dict(value)


def _keys(fp: str) -> tuple[str, str]:
    if not isinstance(fp, str) or not fp or len(fp) > 128:
        raise NetworkError("Invalid isolation fingerprint")
    return f"device_isolation_fp:{fp}", f"device_isolation_fp_mac:{fp}"


async def read_snapshot(database: Any, fp: str) -> FingerprintSnapshot:
    flag_key, pointer_key = _keys(fp)
    return FingerprintSnapshot(
        _record(await database.get(flag_key)),
        _record(await database.get(pointer_key)),
    )


async def _write(database: Any, key: str, value: dict[str, Any]) -> None:
    if (
        await database.set_durable(key, value) is not True
        or await database.get(key) != value
    ):
        raise NetworkError("Isolation fingerprint write unconfirmed")


async def _delete(database: Any, key: str) -> None:
    if (
        await database.delete_durable(key) is not True
        or await database.get(key) is not None
    ):
        raise NetworkError("Isolation fingerprint deletion unconfirmed")


async def _confirm_snapshot(
    database: Any, fp: str, snapshot: FingerprintSnapshot
) -> None:
    flag_key, pointer_key = _keys(fp)
    if (
        await database.confirm_durable_value(flag_key, snapshot.flag) is not True
        or await database.confirm_durable_value(pointer_key, snapshot.pointer)
        is not True
    ):
        raise NetworkError("Isolation fingerprint copies are unconfirmed")


async def sync_fingerprint(database: Any, fp: str, mac: str, *, isolated: bool) -> bool:
    owner = _mac(mac)
    async with security_lock(IPS_MUTATION_LOCK_KEY):
        snapshot = await read_snapshot(database, fp)
        current = snapshot.pointer or snapshot.flag
        if current and _mac(current["mac"]) != owner:
            await _confirm_snapshot(database, fp, snapshot)
            return False
        flag_key, pointer_key = _keys(fp)
        if isolated:
            stamp = datetime.now(UTC).isoformat()
            await _write(
                database,
                flag_key,
                {
                    "mac": mac,
                    "flagged_at": stamp,
                    "revision": uuid4().hex,
                },
            )
            await _write(database, pointer_key, {"mac": mac, "updated_at": stamp})
        else:
            await _delete(database, flag_key)
            await _delete(database, pointer_key)
        return True


async def refresh_pointer(
    database: Any, fp: str, snapshot: FingerprintSnapshot, mac: str
) -> bool:
    _mac(mac)
    async with security_lock(IPS_MUTATION_LOCK_KEY):
        current = await read_snapshot(database, fp)
        if snapshot.flag is None or current != snapshot:
            return False
        await _confirm_snapshot(database, fp, snapshot)
        _, pointer_key = _keys(fp)
        await _write(
            database,
            pointer_key,
            {
                "mac": mac,
                "updated_at": datetime.now(UTC).isoformat(),
            },
        )
        return True
