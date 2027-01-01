from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import logging
import os
import re
from collections.abc import Awaitable, Callable, Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path
from uuid import uuid4

from pydantic import ValidationError

from .models import KeyEntry, KeySet, is_release_key_usable_at, key_fingerprint

logger = logging.getLogger(__name__)

KEYSET_FILE = "keyset.json"
KEYSET_SIG_FILE = "keyset.json.slhdsa.sig"
_KEYSET_SIGNATURE_GLOB = "keyset-*.slhdsa.sig"
_KEYSET_SIGNATURE_NAME = re.compile(r"keyset-[0-9a-f]{64}\.slhdsa\.sig")
_STORE_WRITE_LOCK = asyncio.Lock()
PENDING_FILE = "pending-keyset.json"

_CLOCK_SANITY_FLOOR = datetime(2020, 1, 1, tzinfo=UTC)

VerifierFn = Callable[[bytes, bytes, Path], Awaitable[bool]]


class Outcome(str, Enum):

    NO_KEYSET = "no_keyset"
    UNCHANGED = "unchanged"
    ACCEPTED = "accepted"
    ROLLBACK_REFUSED = "rollback_refused"
    UNTRUSTED_OFFER = "untrusted_offer"
    SELF_REVOKING_REFUSED = "self_revoking_refused"
    MALFORMED = "malformed"


@dataclass(frozen=True)
class TrustedKey:

    id: str
    algorithm: str
    path: Path
    status: str
    not_before: datetime | None = None
    not_after: datetime | None = None
    is_anchor: bool = False

    @property
    def short_id(self) -> str:
        return self.id.split(":", 1)[-1]

    def is_usable_at(self, when: datetime | None) -> bool:
        return is_release_key_usable_at(
            self.status, self.not_before, self.not_after, when
        )


@dataclass(frozen=True)
class TrustStore:

    keys: tuple[TrustedKey, ...] = ()
    sequence: int = 0
    generated: str | None = None

    def candidates(self, when: datetime | None) -> tuple[TrustedKey, ...]:
        rank = {"current": 0, "next": 1}

        def sort_key(k: TrustedKey) -> tuple[int, int, str]:
            return (rank.get(k.status, 8) if not k.is_anchor else 2, 0, k.id)

        return tuple(
            sorted((k for k in self.keys if k.is_usable_at(when)), key=sort_key)
        )

    def has(self, key_id: str) -> bool:
        return any(k.id == key_id for k in self.keys)


@dataclass(frozen=True)
class Decision:

    outcome: Outcome
    keyset: KeySet | None = None
    verified_by: str | None = None
    reason: str = ""
    added: tuple[str, ...] = ()
    removed: tuple[str, ...] = ()

    @property
    def changes_trust(self) -> bool:
        return self.outcome is Outcome.ACCEPTED


@dataclass(frozen=True)
class PendingOffer:

    payload: bytes
    signature: bytes
    source_url: str
    fetched_at: str
    sequence: int
    fingerprints: tuple[str, ...]
    generated: str | None = None


def pem_from_der(der: bytes) -> bytes:
    body = base64.b64encode(der).decode("ascii")
    lines = [body[i : i + 64] for i in range(0, len(body), 64)]
    return (
        "-----BEGIN PUBLIC KEY-----\n"
        + "\n".join(lines)
        + "\n-----END PUBLIC KEY-----\n"
    ).encode("ascii")


def der_from_pem(pem: bytes) -> bytes:
    text = pem.decode("ascii", errors="strict")
    body = "".join(
        line.strip()
        for line in text.splitlines()
        if line.strip() and not line.startswith("-----")
    )
    if not body:
        raise ValueError("PEM contains no base64 body")
    return base64.b64decode(body, validate=True)


def trustworthy_now(now: datetime, anchor_path: Path) -> datetime | None:
    from ..core.clock_floor import clock_floor

    floor = clock_floor(anchor_path)
    if now < floor:
        logger.warning(
            "Device clock reads %s, before the floor of %s - ignoring key "
            "validity windows until the clock is set",
            now.isoformat(),
            floor.isoformat(),
        )
        return None
    return now


def _anchor_key(anchor_path: Path) -> TrustedKey | None:
    try:
        der = der_from_pem(anchor_path.read_bytes())
    except (OSError, ValueError, Exception) as exc:  # noqa: BLE001
        logger.warning("Baked-in release key at %s unusable: %s", anchor_path, exc)
        return None
    return TrustedKey(
        id=key_fingerprint(der),
        algorithm="SLH-DSA-SHA2-128s",
        path=anchor_path,
        status="current",
        is_anchor=True,
    )


def parse_keyset(payload: bytes) -> tuple[KeySet | None, str]:
    try:
        return KeySet.model_validate_json(payload), ""
    except ValidationError as exc:
        errors = exc.errors()
        if not errors:
            return None, str(exc)
        first = errors[0]
        where = ".".join(str(p) for p in first.get("loc", ()))
        return None, f"{where}: {first.get('msg', 'invalid')}" if where else str(exc)
    except ValueError as exc:
        return None, str(exc)


def load_store(
    keyset_dir: Path,
    anchor_path: Path,
    *,
    now: datetime | None = None,
) -> TrustStore:
    anchor = _anchor_key(anchor_path)
    keys: list[TrustedKey] = []
    sequence = 0
    generated: str | None = None

    doc_path = keyset_dir / KEYSET_FILE
    stored: KeySet | None = None
    try:
        stored, error = parse_keyset(doc_path.read_bytes())
        if error:
            logger.warning("Stored key set at %s is unusable: %s", doc_path, error)
    except OSError:
        stored = None

    if stored is not None:
        sequence = stored.sequence
        generated = stored.generated.isoformat()
        for entry in stored.keys:
            pem_path = keyset_dir / f"{entry.id.split(':', 1)[-1][:16]}.pem"
            if not pem_path.is_file():
                if entry.status in {"retired", "revoked"}:
                    continue
                logger.warning(
                    "Key %s listed in the stored set has no PEM at %s - skipped",
                    entry.id,
                    pem_path,
                )
                continue
            try:
                stored_der = der_from_pem(pem_path.read_bytes())
            except (OSError, ValueError):
                logger.warning("Stored release key %s could not be read", entry.id)
                continue
            if stored_der != entry.spki_der:
                logger.warning(
                    "Stored release key %s differs from the accepted key set", entry.id
                )
                continue
            keys.append(
                TrustedKey(
                    id=entry.id,
                    algorithm=entry.algorithm,
                    path=pem_path,
                    status=entry.status,
                    not_before=entry.not_before,
                    not_after=entry.not_after,
                )
            )

    if anchor is not None and not any(k.id == anchor.id for k in keys):
        anchor_retired = stored is not None and any(
            e.id == anchor.id and e.status in {"retired", "revoked"}
            for e in stored.keys
        )
        if not anchor_retired:
            keys.append(anchor)

    return TrustStore(keys=tuple(keys), sequence=sequence, generated=generated)


def reconcile(
    stored: TrustStore,
    offered: KeySet | None,
    verified_by: TrustedKey | None,
    when: datetime | None,
    *,
    parse_error: str = "",
    fetched: bool = True,
) -> Decision:
    if parse_error:
        return Decision(Outcome.MALFORMED, reason=parse_error)
    if offered is None or not fetched:
        return Decision(Outcome.NO_KEYSET, reason="no key set published")

    if offered.sequence == stored.sequence:
        return Decision(Outcome.UNCHANGED, keyset=offered)
    if offered.sequence < stored.sequence:
        return Decision(
            Outcome.ROLLBACK_REFUSED,
            keyset=offered,
            reason=(
                f"offered sequence {offered.sequence} is older than the stored "
                f"{stored.sequence}"
            ),
        )

    if verified_by is None:
        return Decision(
            Outcome.UNTRUSTED_OFFER,
            keyset=offered,
            reason=(
                f"sequence {offered.sequence} did not verify against any of "
                f"{len(stored.candidates(when))} trusted key(s)"
            ),
        )

    resulting = _resulting_keys(stored, offered, when)
    if not resulting:
        return Decision(
            Outcome.SELF_REVOKING_REFUSED,
            keyset=offered,
            verified_by=verified_by.id,
            reason=(
                "applying this key set would leave no usable key; refusing so "
                "the device keeps something to verify a correction with"
            ),
        )

    before = {k.id for k in stored.keys}
    after = set(resulting)
    return Decision(
        Outcome.ACCEPTED,
        keyset=offered,
        verified_by=verified_by.id,
        added=tuple(sorted(after - before)),
        removed=tuple(sorted(before - after)),
    )


def _resulting_keys(
    stored: TrustStore, offered: KeySet, when: datetime | None
) -> set[str]:
    ids = {k.id for k in offered.usable(when)}
    anchor = next((k for k in stored.keys if k.is_anchor), None)
    if anchor is not None:
        retired = any(
            e.id == anchor.id and e.status in {"retired", "revoked"}
            for e in offered.keys
        )
        if not retired and anchor.is_usable_at(when):
            ids.add(anchor.id)
    return ids


async def verify_with_any(
    payload: bytes,
    signature: bytes,
    candidates: Sequence[TrustedKey],
    *,
    verifier: VerifierFn | None = None,
    max_keys: int = 4,
) -> TrustedKey | None:
    if not payload or not signature:
        return None
    verify = verifier
    if verify is None:
        from api.certificates.openssl_cli import verify_slhdsa

        verify = verify_slhdsa
    for key in list(candidates)[:max_keys]:
        try:
            if await verify(payload, signature, key.path):
                return key
        except Exception:  # noqa: BLE001
            logger.warning(
                "Verification against %s raised; trying the next key",
                key.id,
                exc_info=True,
            )
    return None


def _pem_name(key_id: str) -> str:
    return f"{key_id.split(':', 1)[-1][:16]}.pem"


def keyset_signature_path(keyset_dir: Path, payload: bytes) -> Path:
    digest = hashlib.sha256(payload).hexdigest()
    return keyset_dir / f"keyset-{digest}.slhdsa.sig"


def _active_signature_path(keyset_dir: Path) -> Path | None:
    try:
        payload = (keyset_dir / KEYSET_FILE).read_bytes()
    except OSError:
        return None
    return keyset_signature_path(keyset_dir, payload)


class KeysetPersistError(RuntimeError):
    pass


WriterFn = Callable[[Path, bytes], Awaitable[None]]


async def _write(path: Path, data: bytes) -> None:
    from api.infrastructure.system.privileged import (
        priv_remove_async,
        priv_replace_async,
        priv_write_async,
    )

    staged = path.with_name(f".{path.name}.{uuid4().hex}.tmp")
    try:
        await priv_write_async(
            staged, data, mode="644", owner="root:gadnet", wait_for_exit_on_timeout=True
        )
        await priv_replace_async(staged, path)
    except BaseException:
        try:
            await priv_remove_async(staged, force=True)
        except OSError:
            logger.warning("Could not remove staged keyset file %s", staged)
        raise


def _ensure_dir(keyset_dir: Path) -> None:
    try:
        keyset_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        logger.debug("Could not create %s (expected on-device): %s", keyset_dir, exc)


def pending_offer_dir(keyset_dir: Path, staging_dir: Path | None = None) -> Path:
    if staging_dir is not None:
        return staging_dir
    if keyset_dir.as_posix().startswith("/etc/gadnet-release-keys"):
        from api.core.config import get_config

        return Path(get_config().updates.STAGING_DIR)
    return keyset_dir


async def _install_via_root_verifier(
    staging_dir: Path, raw_payload: bytes, raw_signature: bytes
) -> None:
    from api.infrastructure.system.privileged import (
        PrivilegedOperationError,
        _doas_argv,
    )

    staging_dir.mkdir(parents=True, exist_ok=True)
    token = uuid4().hex
    payload_path = staging_dir / f".keyset-offer-{token}.json"
    sig_path = staging_dir / f".keyset-offer-{token}.slhdsa.sig"
    try:
        payload_path.write_bytes(raw_payload)
        sig_path.write_bytes(raw_signature)
        os.chmod(payload_path, 0o644)
        os.chmod(sig_path, 0o644)
        argv = _doas_argv("release_keyset_install", str(payload_path), str(sig_path))
        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        _out, err = await asyncio.wait_for(proc.communicate(), timeout=30.0)
        if proc.returncode != 0:
            raise PrivilegedOperationError(
                "release_keyset_install",
                proc.returncode or 1,
                err.decode("utf-8", errors="replace"),
            )
    finally:
        for tmp in (payload_path, sig_path):
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass


async def apply_decision(
    keyset_dir: Path,
    decision: Decision,
    raw_payload: bytes,
    raw_signature: bytes,
    anchor_path: Path,
    *,
    now: datetime | None = None,
    writer: WriterFn | None = None,
    expected_sequence: int | None = None,
    pending_dir: Path | None = None,
) -> TrustStore:
    if decision.outcome is not Outcome.ACCEPTED or decision.keyset is None:
        return load_store(keyset_dir, anchor_path, now=now)

    async with _STORE_WRITE_LOCK:
        keyset = decision.keyset
        when = trustworthy_now(now or datetime.now(UTC), anchor_path)
        store = load_store(keyset_dir, anchor_path, now=now)
        if keyset.sequence <= store.sequence or (
            expected_sequence is not None and expected_sequence != store.sequence
        ):
            raise KeysetPersistError(
                f"the trusted key set changed to sequence {store.sequence}; retry the rotation"
            )
        keep = _resulting_keys(store, keyset, when)

        from api.certificates.owned_operation import drain_owned

        use_root_verifier = writer is None and keyset_dir.as_posix().startswith(
            "/etc/gadnet-release-keys"
        )
        if use_root_verifier:
            stage = pending_offer_dir(keyset_dir, pending_dir)
            try:
                await drain_owned(
                    _install_via_root_verifier(stage, raw_payload, raw_signature),
                    context="release key rotation",
                )
            except Exception as exc:  # noqa: BLE001
                raise KeysetPersistError(
                    f"could not persist key set sequence {keyset.sequence} to "
                    f"{keyset_dir}: {exc}"
                ) from exc
            await clear_pending_offer(stage)
        else:
            await drain_owned(
                _persist_rotation(
                    keyset_dir,
                    keyset,
                    keep,
                    raw_payload,
                    raw_signature,
                    writer or _write,
                    anchor_path,
                    pending_dir=pending_dir,
                ),
                context="release key rotation",
            )
        return load_store(keyset_dir, anchor_path, now=now)


async def _persist_rotation(
    keyset_dir: Path,
    keyset: KeySet,
    keep: Iterable[str],
    raw_payload: bytes,
    raw_signature: bytes,
    write: WriterFn,
    anchor_path: Path,
    *,
    pending_dir: Path | None = None,
) -> None:
    _ensure_dir(keyset_dir)
    previous_signature = _active_signature_path(keyset_dir)
    signature = keyset_signature_path(keyset_dir, raw_payload)
    try:
        for entry in keyset.keys:
            if entry.id not in keep:
                continue
            await write(keyset_dir / _pem_name(entry.id), pem_from_der(entry.spki_der))

        await write(signature, raw_signature)
        await write(keyset_dir / KEYSET_FILE, raw_payload)
    except Exception as exc:  # noqa: BLE001
        raise KeysetPersistError(
            f"could not persist key set sequence {keyset.sequence} to "
            f"{keyset_dir}: {exc}"
        ) from exc
    try:
        await write(keyset_dir / KEYSET_SIG_FILE, raw_signature)
    except Exception as exc:  # noqa: BLE001
        logger.warning(
            "Could not refresh the keyset signature compatibility copy: %s", exc
        )
    await _prune_keyset_signatures(keyset_dir, signature, previous_signature)
    _prune_pems(keyset_dir, keep, anchor_path)
    await clear_pending_offer(pending_dir or keyset_dir)


async def _prune_keyset_signatures(
    keyset_dir: Path, current: Path, previous: Path | None
) -> None:
    from api.infrastructure.system.privileged import priv_remove_async

    try:
        for signature in keyset_dir.glob(_KEYSET_SIGNATURE_GLOB):
            if signature in (current, previous) or not _KEYSET_SIGNATURE_NAME.fullmatch(
                signature.name
            ):
                continue
            try:
                await priv_remove_async(signature, force=True)
            except OSError:
                logger.debug(
                    "Could not prune keyset signature %s", signature, exc_info=True
                )
    except OSError:
        logger.debug(
            "Could not list keyset signatures under %s", keyset_dir, exc_info=True
        )


def _prune_pems(keyset_dir: Path, keep: Iterable[str], anchor_path: Path) -> None:
    wanted = {_pem_name(key_id) for key_id in keep}
    try:
        anchor = anchor_path.resolve()
    except OSError:
        anchor = anchor_path
    try:
        for path in keyset_dir.glob("*.pem"):
            if path.name in wanted:
                continue
            try:
                if path.resolve() == anchor:
                    continue
                path.unlink()
            except OSError as exc:
                logger.debug("Could not prune %s: %s", path, exc)
    except OSError as exc:
        logger.debug("Could not list %s for pruning: %s", keyset_dir, exc)


async def save_pending_offer(
    keyset_dir: Path,
    payload: bytes,
    signature: bytes,
    source_url: str,
    keyset: KeySet,
) -> None:
    record = {
        "payload_b64": base64.b64encode(payload).decode("ascii"),
        "signature_b64": base64.b64encode(signature).decode("ascii"),
        "source_url": source_url,
        "fetched_at": datetime.now(UTC).isoformat(),
        "sequence": keyset.sequence,
        "generated": keyset.generated.isoformat(),
        "fingerprints": [k.id for k in keyset.keys],
    }
    from api.certificates.owned_operation import drain_owned

    _ensure_dir(keyset_dir)
    await drain_owned(
        _write(keyset_dir / PENDING_FILE, json.dumps(record, indent=2).encode("utf-8")),
        context="pending release key offer",
    )


def load_pending_offer(
    keyset_dir: Path, *, require_valid: bool = False
) -> PendingOffer | None:
    path = keyset_dir / PENDING_FILE
    try:
        record = json.loads(path.read_bytes())
        if not isinstance(record, dict):
            raise ValueError("Pending key offer must be a JSON object")
        fingerprints = record.get("fingerprints", ())
        if not isinstance(fingerprints, (list, tuple)) or not all(
            isinstance(value, str) for value in fingerprints
        ):
            raise ValueError("Invalid pending key fingerprints")
        if require_valid and (
            not fingerprints
            or any(
                not re.fullmatch(r"sha256:[0-9a-f]{64}", value)
                for value in fingerprints
            )
        ):
            raise ValueError("Pending key fingerprints could not be verified")
        return PendingOffer(
            payload=base64.b64decode(record["payload_b64"], validate=True),
            signature=base64.b64decode(record["signature_b64"], validate=True),
            source_url=str(record.get("source_url", "")),
            fetched_at=str(record.get("fetched_at", "")),
            sequence=int(record.get("sequence", 0)),
            fingerprints=tuple(fingerprints),
            generated=record.get("generated"),
        )
    except FileNotFoundError:
        return None
    except (OSError, ValueError, KeyError, TypeError) as exc:
        if require_valid:
            raise
        logger.warning("Pending key offer at %s is unreadable: %s", path, exc)
        return None


async def clear_pending_offer(keyset_dir: Path) -> None:
    path = keyset_dir / PENDING_FILE
    try:
        if not path.exists():
            return
        from api.infrastructure.system.privileged import priv_remove_async

        await priv_remove_async(path)
    except Exception as exc:  # noqa: BLE001
        logger.warning("Could not clear the pending key offer at %s: %s", path, exc)


def format_fingerprint(key_id: str) -> str:
    digest = key_id.split(":", 1)[-1]
    return " ".join(digest[i : i + 4] for i in range(0, len(digest), 4))


def parse_fingerprint(value: str) -> str:
    cleaned = "".join(ch for ch in (value or "").lower() if ch in "0123456789abcdef")
    return f"sha256:{cleaned}"


def entry_by_fingerprint(keyset: KeySet, key_id: str) -> KeyEntry | None:
    return next((k for k in keyset.keys if k.id == key_id), None)
