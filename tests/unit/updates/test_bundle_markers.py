from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from api.updates import applier, state
from api.updates.state import UpdateState

PAYLOAD = b"tarball-bytes"
DIGEST = hashlib.sha256(PAYLOAD).hexdigest()


def _stage(staging: Path, version: str, payload: bytes = PAYLOAD) -> Path:
    bundle = applier.bundle_path(staging, version)
    bundle.parent.mkdir(parents=True, exist_ok=True)
    bundle.write_bytes(payload)
    return bundle


def test_the_marker_is_per_artifact_and_carries_the_digest(tmp_path: Path) -> None:
    _stage(tmp_path, "2.0.1")
    applier.mark_verified(tmp_path, "2.0.1", DIGEST)

    marker = applier.verified_marker_path(tmp_path, "2.0.1")
    assert marker.name == "api-2.0.1.tar.gz.verified"
    assert marker.read_text(encoding="utf-8").strip() == DIGEST
    assert applier.is_verified(tmp_path, "2.0.1") is True


def test_a_marker_for_another_version_does_not_vouch_for_this_one(
    tmp_path: Path,
) -> None:
    _stage(tmp_path, "2.0.1")
    _stage(tmp_path, "2.0.2", b"different-bytes")
    applier.mark_verified(tmp_path, "2.0.1", DIGEST)

    assert applier.is_verified(tmp_path, "2.0.1") is True
    assert applier.is_verified(tmp_path, "2.0.2") is False


def test_the_legacy_directory_wide_flag_no_longer_verifies_anything(
    tmp_path: Path,
) -> None:
    _stage(tmp_path, "2.0.1")
    (applier.bundle_dir(tmp_path) / applier.LEGACY_VERIFIED_MARKER).write_text(
        "verified\n", encoding="utf-8"
    )

    assert applier.is_verified(tmp_path, "2.0.1") is False


def test_swapped_bytes_under_a_valid_marker_are_detected(tmp_path: Path) -> None:
    _stage(tmp_path, "2.0.1")
    applier.mark_verified(tmp_path, "2.0.1", DIGEST)
    applier.bundle_path(tmp_path, "2.0.1").write_bytes(b"substituted")

    assert applier.is_verified(tmp_path, "2.0.1") is False


def test_a_marker_that_is_not_a_digest_is_refused(tmp_path: Path) -> None:
    _stage(tmp_path, "2.0.1")
    applier.verified_marker_path(tmp_path, "2.0.1").write_text(
        "verified\n", encoding="utf-8"
    )

    assert applier.is_verified(tmp_path, "2.0.1") is False


def test_preflight_gates_on_the_current_targets_marker(tmp_path: Path) -> None:
    state.save(tmp_path, UpdateState(target_version="2.0.2"))
    _stage(tmp_path, "2.0.1")
    _stage(tmp_path, "2.0.2", b"other")
    applier.mark_verified(tmp_path, "2.0.1", DIGEST)

    with pytest.raises(applier.ApplyRefused, match="not been verified"):
        applier.preflight(tmp_path)

    applier.mark_verified(tmp_path, "2.0.2", hashlib.sha256(b"other").hexdigest())
    assert applier.preflight(tmp_path) == "2.0.2"


def test_prune_keeps_only_the_current_bundle_and_its_marker(
    tmp_path: Path,
) -> None:
    _stage(tmp_path, "2.0.1")
    _stage(tmp_path, "2.0.2", b"older")
    applier.mark_verified(tmp_path, "2.0.1", DIGEST)
    applier.mark_verified(tmp_path, "2.0.2", hashlib.sha256(b"older").hexdigest())
    sidecar = applier.bundle_dir(tmp_path) / "api-2.0.2.tar.gz.slhdsa.sig"
    sidecar.write_bytes(b"sig")
    kept_sidecar = applier.bundle_dir(tmp_path) / "api-2.0.1.tar.gz.slhdsa.sig"
    kept_sidecar.write_bytes(b"sig")
    legacy = applier.bundle_dir(tmp_path) / applier.LEGACY_VERIFIED_MARKER
    legacy.write_text("verified\n", encoding="utf-8")

    removed = applier.prune_bundles(tmp_path, "2.0.1")

    assert sorted(removed) == [
        ".verified",
        "api-2.0.2.tar.gz",
        "api-2.0.2.tar.gz.slhdsa.sig",
        "api-2.0.2.tar.gz.verified",
    ]
    assert applier.is_verified(tmp_path, "2.0.1") is True
    assert kept_sidecar.read_bytes() == b"sig"
    assert not legacy.exists()
    assert not applier.bundle_path(tmp_path, "2.0.2").exists()


def test_prune_on_an_empty_staging_directory_is_a_no_op(tmp_path: Path) -> None:
    assert applier.prune_bundles(tmp_path, "2.0.1") == []


def test_clear_verified_only_touches_the_named_version(tmp_path: Path) -> None:
    _stage(tmp_path, "2.0.1")
    _stage(tmp_path, "2.0.2", b"other")
    applier.mark_verified(tmp_path, "2.0.1", DIGEST)
    applier.mark_verified(tmp_path, "2.0.2", hashlib.sha256(b"other").hexdigest())

    applier.clear_verified(tmp_path, "2.0.2")

    assert applier.is_verified(tmp_path, "2.0.1") is True
    assert applier.is_verified(tmp_path, "2.0.2") is False


def test_is_verified_is_false_when_the_bundle_is_gone(tmp_path: Path) -> None:
    _stage(tmp_path, "2.0.1")
    applier.mark_verified(tmp_path, "2.0.1", DIGEST)
    applier.bundle_path(tmp_path, "2.0.1").unlink()

    assert applier.is_verified(tmp_path, "2.0.1") is False
