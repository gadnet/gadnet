from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
from datetime import UTC, datetime
from pathlib import Path

import pytest
from tests.unit.updates.test_keyset_models import slhdsa_spki

from api.updates import keyset
from api.updates.models import KeySet


def _der(seed: bytes) -> bytes:
    return slhdsa_spki(seed)


def _kid(seed: bytes) -> str:
    return "sha256:" + hashlib.sha256(_der(seed)).hexdigest()


def _doc(sequence: int, *entries: tuple[bytes, str]) -> bytes:
    return json.dumps(
        {
            "schema": 1,
            "generated": datetime(2026, 9, 1, tzinfo=UTC).isoformat(),
            "sequence": sequence,
            "keys": [
                {
                    "id": _kid(seed),
                    "algorithm": "SLH-DSA-SHA2-128s",
                    "spki": base64.b64encode(_der(seed)).decode("ascii"),
                    "status": status,
                }
                for seed, status in entries
            ],
        }
    ).encode("utf-8")


async def _plain_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def _anchor(tmp_path: Path, seed: bytes = b"anchor") -> Path:
    path = tmp_path / "release-public-key-slhdsa.pem"
    path.write_bytes(keyset.pem_from_der(_der(seed)))
    return path


def _apply(store_dir: Path, anchor: Path, payload: bytes):
    parsed = KeySet.model_validate_json(payload)
    store = keyset.load_store(store_dir, anchor)
    decision = keyset.Decision(
        outcome=keyset.Outcome.ACCEPTED,
        keyset=parsed,
        verified_by="test",
    )
    return asyncio.run(
        keyset.apply_decision(
            store_dir, decision, payload, b"sig", anchor, writer=_plain_write
        )
    )


def test_an_empty_store_is_the_anchor_alone(tmp_path: Path) -> None:
    anchor = _anchor(tmp_path)
    store = keyset.load_store(tmp_path / "release-keys", anchor)

    assert [k.id for k in store.keys] == [_kid(b"anchor")]
    assert store.keys[0].is_anchor
    assert store.sequence == 0


def test_a_missing_anchor_yields_an_empty_store_rather_than_raising(
    tmp_path: Path,
) -> None:
    store = keyset.load_store(tmp_path / "keys", tmp_path / "absent.pem")
    assert store.keys == ()


def test_a_corrupt_stored_document_degrades_to_the_anchor(tmp_path: Path) -> None:
    anchor = _anchor(tmp_path)
    store_dir = tmp_path / "release-keys"
    store_dir.mkdir()
    (store_dir / keyset.KEYSET_FILE).write_bytes(b"{ this is not json")

    store = keyset.load_store(store_dir, anchor)

    assert [k.id for k in store.keys] == [_kid(b"anchor")]
    assert store.sequence == 0


def test_applying_writes_the_keys_the_document_names(tmp_path: Path) -> None:
    anchor = _anchor(tmp_path)
    store_dir = tmp_path / "release-keys"
    payload = _doc(2, (b"anchor", "current"), (b"k2", "next"))

    store = _apply(store_dir, anchor, payload)

    assert store.sequence == 2
    assert (store_dir / keyset.KEYSET_FILE).exists()
    assert (store_dir / keyset.KEYSET_SIG_FILE).exists()
    assert {k.id for k in store.keys} == {_kid(b"anchor"), _kid(b"k2")}


@pytest.mark.asyncio
@pytest.mark.parametrize("fail_write", [False, True])
async def test_keyset_writer_replaces_document_only_after_complete_staging(
    tmp_path: Path, monkeypatch, fail_write: bool
):
    from api.infrastructure.system import privileged

    target = tmp_path / keyset.KEYSET_FILE
    target.write_bytes(b"old document")
    monkeypatch.setattr(privileged, "_is_dev_host", lambda: True)
    write = privileged.priv_write_async

    async def stage(path, data, **kwargs):
        assert path.parent == target.parent
        assert path != target
        if fail_write:
            path.write_bytes(data[:3])
            raise OSError("incomplete write")
        await write(path, data, **kwargs)
        assert target.read_bytes() == b"old document"

    monkeypatch.setattr(privileged, "priv_write_async", stage)
    if fail_write:
        with pytest.raises(OSError, match="incomplete write"):
            await keyset._write(target, b"new document")
        assert target.read_bytes() == b"old document"
    else:
        await keyset._write(target, b"new document")
        assert target.read_bytes() == b"new document"
    assert list(tmp_path.iterdir()) == [target]


@pytest.mark.asyncio
@pytest.mark.skipif(os.name == "nt", reason="Requires directory fsync")
@pytest.mark.parametrize("fail_at", [None, "file", "directory"])
async def test_keyset_writer_confirms_file_and_directory_in_order(
    tmp_path: Path, monkeypatch, fail_at: str | None
):
    from api.infrastructure.system import privileged

    target = tmp_path / keyset.KEYSET_FILE
    target.write_bytes(b"old document")
    monkeypatch.setattr(privileged, "_is_dev_host", lambda: True)
    sync_path = privileged._sync_replacement_path
    calls = []

    def sync(path: Path):
        kind = "directory" if path == tmp_path else "file"
        calls.append(kind)
        if kind == "file":
            assert path != target
            assert path.read_bytes() == b"new document"
            assert target.read_bytes() == b"old document"
        else:
            assert target.read_bytes() == b"new document"
        if kind == fail_at:
            raise OSError(5, "injected fsync failure")
        sync_path(path)

    monkeypatch.setattr(privileged, "_sync_replacement_path", sync)
    if fail_at is None:
        await keyset._write(target, b"new document")
    else:
        message = (
            "injected fsync failure"
            if fail_at == "file"
            else "Could not confirm durability after replacement"
        )
        with pytest.raises(OSError, match=message):
            await keyset._write(target, b"new document")

    assert calls == (["file"] if fail_at == "file" else ["file", "directory"])
    assert target.read_bytes() == (
        b"old document" if fail_at == "file" else b"new document"
    )
    assert list(tmp_path.iterdir()) == [target]


@pytest.mark.asyncio
async def test_failed_signature_write_leaves_the_current_keyset_active(tmp_path: Path):
    anchor = _anchor(tmp_path)
    payload = _doc(2, (b"k2", "current"))
    decision = keyset.Decision(
        keyset.Outcome.ACCEPTED, KeySet.model_validate_json(payload)
    )
    store_dir = tmp_path / "release-keys"

    async def write(path: Path, data: bytes) -> None:
        if path == keyset.keyset_signature_path(store_dir, payload):
            raise OSError("signature write failed")
        await _plain_write(path, data)

    with pytest.raises(keyset.KeysetPersistError, match="signature write failed"):
        await keyset.apply_decision(
            store_dir, decision, payload, b"sig", anchor, writer=write
        )

    assert keyset.load_store(store_dir, anchor).sequence == 0
    assert not (store_dir / keyset.KEYSET_FILE).exists()
    accepted = await keyset.apply_decision(
        store_dir, decision, payload, b"sig", anchor, writer=_plain_write
    )
    assert accepted.sequence == 2


@pytest.mark.asyncio
@pytest.mark.parametrize("mirror_writable", [True, False])
async def test_document_and_signature_stay_paired_across_interrupted_rotation(
    tmp_path: Path, monkeypatch, mirror_writable: bool
) -> None:
    from api.infrastructure.system import privileged

    anchor = _anchor(tmp_path)
    store_dir = tmp_path / "release-keys"
    document = store_dir / keyset.KEYSET_FILE
    compatibility_copy = store_dir / keyset.KEYSET_SIG_FILE
    unrelated = store_dir / "keyset-custom.slhdsa.sig"
    monkeypatch.setattr(privileged, "_is_dev_host", lambda: True)

    async def rotate(sequence: int, *, fail_document: bool = False) -> bytes:
        payload = _doc(sequence, (b"active", "current"))
        decision = keyset.Decision(
            keyset.Outcome.ACCEPTED, KeySet.model_validate_json(payload)
        )

        async def write(path: Path, data: bytes) -> None:
            if path == document and fail_document:
                raise OSError("document write failed")
            if path == compatibility_copy and sequence == 4 and not mirror_writable:
                raise OSError("compatibility copy write failed")
            await _plain_write(path, data)

        await keyset.apply_decision(
            store_dir,
            decision,
            payload,
            f"sig-{sequence}".encode(),
            anchor,
            writer=write,
        )
        return payload

    previous = await rotate(2)
    unrelated.write_bytes(b"unrelated")
    with pytest.raises(keyset.KeysetPersistError, match="document write failed"):
        await rotate(3, fail_document=True)

    assert document.read_bytes() == previous
    assert keyset.keyset_signature_path(store_dir, previous).read_bytes() == b"sig-2"
    assert compatibility_copy.read_bytes() == b"sig-2"

    current = await rotate(4)
    assert document.read_bytes() == current
    assert keyset.keyset_signature_path(store_dir, current).read_bytes() == b"sig-4"
    assert keyset.keyset_signature_path(store_dir, previous).read_bytes() == b"sig-2"
    assert compatibility_copy.read_bytes() == (
        b"sig-4" if mirror_writable else b"sig-2"
    )
    assert unrelated.read_bytes() == b"unrelated"
    aborted = _doc(3, (b"active", "current"))
    assert not keyset.keyset_signature_path(store_dir, aborted).exists()


@pytest.mark.asyncio
@pytest.mark.parametrize("cancel", [False, True])
async def test_rotation_rechecks_the_verified_base_before_writing(
    tmp_path: Path, monkeypatch, cancel: bool
):
    monkeypatch.setattr(keyset, "_STORE_WRITE_LOCK", asyncio.Lock())
    anchor = _anchor(tmp_path)
    store_dir = tmp_path / "release-keys"
    first = _doc(2, (b"k2", "current"))
    next_payload = _doc(3, (b"k3", "current"))
    writing = asyncio.Event()
    resume = asyncio.Event()

    async def paused_write(path: Path, data: bytes) -> None:
        writing.set()
        await resume.wait()
        await _plain_write(path, data)

    async def apply(payload, writer):
        decision = keyset.Decision(
            keyset.Outcome.ACCEPTED, KeySet.model_validate_json(payload)
        )
        return await keyset.apply_decision(
            store_dir,
            decision,
            payload,
            b"sig",
            anchor,
            writer=writer,
            expected_sequence=0,
        )

    publishing = asyncio.create_task(apply(first, paused_write))
    queued = None
    try:
        await asyncio.wait_for(writing.wait(), 2)
        queued = asyncio.create_task(apply(next_payload, _plain_write))
        if cancel:
            publishing.cancel()
            await asyncio.sleep(0)
            publishing.cancel()
        await asyncio.sleep(0)
        assert not publishing.done()
        assert not queued.done()
        resume.set()
        if cancel:
            with pytest.raises(asyncio.CancelledError):
                await publishing
        else:
            assert (await publishing).sequence == 2
        with pytest.raises(keyset.KeysetPersistError, match="changed to sequence 2"):
            await queued
        assert keyset.load_store(store_dir, anchor).sequence == 2
    finally:
        resume.set()
        await asyncio.gather(
            publishing, *([queued] if queued else []), return_exceptions=True
        )


def test_a_written_pem_round_trips_to_the_der_it_came_from(tmp_path: Path) -> None:
    anchor = _anchor(tmp_path)
    store_dir = tmp_path / "release-keys"
    _apply(store_dir, anchor, _doc(2, (b"k2", "current")))

    written = next(
        p for p in store_dir.glob("*.pem") if p.name.startswith(_kid(b"k2")[7:23])
    )
    assert keyset.der_from_pem(written.read_bytes()) == _der(b"k2")


def test_pruning_never_deletes_the_anchor_even_in_the_same_directory(
    tmp_path: Path,
) -> None:
    store_dir = tmp_path / "gadnet"
    store_dir.mkdir()
    anchor = store_dir / "release-public-key-slhdsa.pem"
    anchor.write_bytes(keyset.pem_from_der(_der(b"anchor")))

    _apply(store_dir, anchor, _doc(2, (b"k2", "current")))

    assert anchor.exists(), "the baked-in anchor must survive pruning"
    assert keyset.der_from_pem(anchor.read_bytes()) == _der(b"anchor")


def test_a_pending_offer_round_trips_and_is_single_use(tmp_path: Path) -> None:
    store_dir = tmp_path / "release-keys"
    store_dir.mkdir()
    payload = _doc(7, (b"stranger", "current"))
    parsed = KeySet.model_validate_json(payload)

    asyncio.run(
        keyset.save_pending_offer(
            store_dir,
            payload,
            b"sig-bytes",
            "https://example.invalid/keyset.json",
            parsed,
        )
    )

    offer = keyset.load_pending_offer(store_dir)
    assert offer is not None
    assert offer.payload == payload
    assert offer.signature == b"sig-bytes"
    assert offer.sequence == 7
    assert offer.fingerprints == (_kid(b"stranger"),)

    asyncio.run(keyset.clear_pending_offer(store_dir))
    assert keyset.load_pending_offer(store_dir) is None


def test_an_unreadable_pending_offer_is_not_an_offer(tmp_path: Path) -> None:
    store_dir = tmp_path / "release-keys"
    store_dir.mkdir()
    (store_dir / keyset.PENDING_FILE).write_bytes(b"not json")

    assert keyset.load_pending_offer(store_dir) is None


def test_pending_offer_permission_failure_does_not_probe_same_path_again(
    tmp_path: Path, monkeypatch
) -> None:
    offer = tmp_path / keyset.PENDING_FILE
    read = Path.read_bytes
    exists = Path.exists

    def read_bytes(path):
        if path == offer:
            raise PermissionError("offer directory unreadable")
        return read(path)

    def path_exists(path, **kwargs):
        if path == offer:
            raise PermissionError("offer directory unreadable")
        return exists(path, **kwargs)

    monkeypatch.setattr(Path, "read_bytes", read_bytes)
    monkeypatch.setattr(Path, "exists", path_exists)
    assert keyset.load_pending_offer(tmp_path) is None


def test_fingerprint_rendering_and_parsing_are_inverse(tmp_path: Path) -> None:
    key_id = _kid(b"k2")
    rendered = keyset.format_fingerprint(key_id)

    assert rendered.count(" ") == 15
    assert keyset.parse_fingerprint(rendered) == key_id
    assert keyset.parse_fingerprint(rendered.upper()) == key_id
    assert keyset.parse_fingerprint(key_id[7:]) == key_id


def test_stored_key_must_match_the_accepted_spki(tmp_path: Path):
    anchor = _anchor(tmp_path)
    store_dir = tmp_path / "release-keys"
    payload = _doc(2, (b"anchor", "current"), (b"k2", "next"))
    store = _apply(store_dir, anchor, payload)
    successor = next(key for key in store.keys if key.id == _kid(b"k2"))
    successor.path.write_bytes(keyset.pem_from_der(_der(b"different")))
    reloaded = keyset.load_store(store_dir, anchor)
    assert {key.id for key in reloaded.keys} == {_kid(b"anchor")}
    assert reloaded.sequence == 2
