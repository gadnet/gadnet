from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[1]
_TOOL = _ROOT / "scripts" / "lib" / "backup_manifest.py"

_spec = importlib.util.spec_from_file_location("backup_manifest", _TOOL)
assert _spec and _spec.loader
bm = importlib.util.module_from_spec(_spec)
sys.modules["backup_manifest"] = bm
_spec.loader.exec_module(bm)


def _openssl_has_slhdsa() -> bool:
    exe = os.environ.get("BACKUP_MANIFEST_OPENSSL", "openssl")
    if shutil.which(exe) is None:
        return False
    try:
        out = subprocess.run(
            [exe, "list", "-signature-algorithms"],
            capture_output=True,
            text=True,
            check=False,
            timeout=20,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return False
    return "SLH-DSA-SHA2-128s" in out or "slh-dsa-sha2-128s" in out.lower()


needs_slhdsa = pytest.mark.skipif(
    not _openssl_has_slhdsa(), reason="OpenSSL >= 3.5 with SLH-DSA not available"
)


@pytest.fixture
def snapshot(tmp_path: Path) -> Path:
    snap = tmp_path / "snap"
    (snap / "appendonlydir").mkdir(parents=True)
    (snap / "gadnet.rdb").write_bytes(b"REDIS0011" + b"\x00" * 64)
    (snap / "appendonlydir" / "gadnet.aof.manifest").write_text("file gadnet.aof.1\n")
    (snap / "appendonlydir" / "gadnet.aof.1.incr.aof").write_bytes(
        b"*1\r\n$4\r\nPING\r\n"
    )
    bm.build_manifest(snap, "ssh", {"redis_dbfilename": "gadnet.rdb"})
    return snap


def test_build_lists_every_file_with_hash_and_size(snapshot: Path) -> None:
    data = json.loads((snapshot / "MANIFEST.json").read_text(encoding="utf-8"))
    paths = [f["path"] for f in data["files"]]
    assert paths == sorted(paths)
    assert set(paths) == {
        "gadnet.rdb",
        "appendonlydir/gadnet.aof.manifest",
        "appendonlydir/gadnet.aof.1.incr.aof",
    }
    rdb = next(f for f in data["files"] if f["path"] == "gadnet.rdb")
    assert rdb["bytes"] == 73 and len(rdb["sha256"]) == 64
    assert data["tier"] == "ssh" and data["redis_dbfilename"] == "gadnet.rdb"


def test_unsigned_snapshot_is_refused_by_default(
    snapshot: Path, tmp_path: Path
) -> None:
    pub = tmp_path / "pub.pem"
    pub.write_text("not used - the signature is absent\n")
    with pytest.raises(bm.ManifestError) as exc:
        bm.verify_snapshot(snapshot, pub)
    assert exc.value.code == bm.EXIT_AUTHENTICITY


def test_no_public_key_is_refused_by_default(snapshot: Path) -> None:
    with pytest.raises(bm.ManifestError) as exc:
        bm.verify_snapshot(snapshot, None)
    assert exc.value.code == bm.EXIT_AUTHENTICITY


def test_allow_unsigned_still_checks_every_file(snapshot: Path) -> None:
    result = bm.verify_snapshot(snapshot, None, allow_unsigned=True)
    assert result["_signature"].startswith("not-checked")
    (snapshot / "gadnet.rdb").write_bytes(b"REDIS0011" + b"\x01" * 64)
    with pytest.raises(bm.ManifestError) as exc:
        bm.verify_snapshot(snapshot, None, allow_unsigned=True)
    assert exc.value.code == bm.EXIT_INTEGRITY


def test_planted_file_is_refused(snapshot: Path) -> None:
    (snapshot / "appendonlydir" / "gadnet.aof.2.incr.aof").write_bytes(b"evil")
    with pytest.raises(bm.ManifestError) as exc:
        bm.verify_snapshot(snapshot, None, allow_unsigned=True)
    assert exc.value.code == bm.EXIT_INTEGRITY
    assert "not covered" in str(exc.value)


def test_missing_listed_file_is_refused(snapshot: Path) -> None:
    (snapshot / "gadnet.rdb").unlink()
    with pytest.raises(bm.ManifestError) as exc:
        bm.verify_snapshot(snapshot, None, allow_unsigned=True)
    assert exc.value.code == bm.EXIT_INTEGRITY


@pytest.mark.parametrize("bad", ["../etc/shadow", "/etc/shadow", "a/../../x"])
def test_path_escape_in_manifest_is_refused(snapshot: Path, bad: str) -> None:
    manifest = json.loads((snapshot / "MANIFEST.json").read_text(encoding="utf-8"))
    manifest["files"].append({"path": bad, "sha256": "0" * 64, "bytes": 0})
    (snapshot / "MANIFEST.json").write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(bm.ManifestError) as exc:
        bm.verify_snapshot(snapshot, None, allow_unsigned=True)
    assert exc.value.code == bm.EXIT_INTEGRITY


def test_rebuild_drops_a_stale_signature(snapshot: Path) -> None:
    sig = snapshot / "MANIFEST.json.slhdsa.sig"
    sig.write_bytes(b"old signature over an old manifest")
    bm.build_manifest(snapshot, "local")
    assert not sig.exists()


def test_cli_exit_codes(snapshot: Path) -> None:
    assert bm.main(["verify", str(snapshot), "--allow-unsigned"]) == bm.EXIT_OK
    assert bm.main(["verify", str(snapshot)]) == bm.EXIT_AUTHENTICITY
    assert bm.main(["get", str(snapshot), "redis_dbfilename"]) == bm.EXIT_OK
    assert bm.main(["get", str(snapshot), "absent_key"]) == bm.EXIT_INTEGRITY


@pytest.fixture
def keypair(tmp_path: Path) -> tuple[Path, Path]:
    exe = os.environ.get("BACKUP_MANIFEST_OPENSSL", "openssl")
    priv, pub = tmp_path / "priv.pem", tmp_path / "pub.pem"
    subprocess.run(
        [exe, "genpkey", "-algorithm", "SLH-DSA-SHA2-128s", "-out", str(priv)],
        check=True,
    )
    subprocess.run(
        [exe, "pkey", "-in", str(priv), "-pubout", "-out", str(pub)], check=True
    )
    return priv, pub


@needs_slhdsa
def test_signed_snapshot_verifies(snapshot: Path, keypair: tuple[Path, Path]) -> None:
    priv, pub = keypair
    bm.sign_manifest(snapshot, priv)
    assert bm.verify_snapshot(snapshot, pub)["_signature"] == "valid"


@needs_slhdsa
def test_edited_manifest_fails_even_with_allow_unsigned(
    snapshot: Path, keypair: tuple[Path, Path]
) -> None:
    priv, pub = keypair
    bm.sign_manifest(snapshot, priv)
    path = snapshot / "MANIFEST.json"
    path.write_text(
        path.read_text(encoding="utf-8").replace('"ssh"', '"s3"'), encoding="utf-8"
    )
    with pytest.raises(bm.ManifestError) as exc:
        bm.verify_snapshot(snapshot, pub, allow_unsigned=True)
    assert exc.value.code == bm.EXIT_AUTHENTICITY


@needs_slhdsa
def test_foreign_key_does_not_verify(
    snapshot: Path, keypair: tuple[Path, Path], tmp_path: Path
) -> None:
    priv, _ = keypair
    bm.sign_manifest(snapshot, priv)
    exe = os.environ.get("BACKUP_MANIFEST_OPENSSL", "openssl")
    other_priv, other_pub = tmp_path / "o.pem", tmp_path / "o.pub"
    subprocess.run(
        [exe, "genpkey", "-algorithm", "SLH-DSA-SHA2-128s", "-out", str(other_priv)],
        check=True,
    )
    subprocess.run(
        [exe, "pkey", "-in", str(other_priv), "-pubout", "-out", str(other_pub)],
        check=True,
    )
    with pytest.raises(bm.ManifestError) as exc:
        bm.verify_snapshot(snapshot, other_pub)
    assert exc.value.code == bm.EXIT_AUTHENTICITY
