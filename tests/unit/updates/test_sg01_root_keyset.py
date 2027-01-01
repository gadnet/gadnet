from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
from pathlib import Path
from types import ModuleType

import pytest
from tests.unit.updates.test_keyset_models import slhdsa_spki

REPO = Path(__file__).resolve().parents[3]
VERIFIER = REPO / "scripts" / "security" / "release-keyset-verify.py"
RR_LIB = REPO / "scripts" / "lib" / "release-requirements.sh"


def _load_verifier() -> ModuleType:
    spec = importlib.util.spec_from_file_location("release_keyset_verify", VERIFIER)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _pem(der: bytes) -> bytes:
    b64 = base64.encodebytes(der).decode("ascii")
    return f"-----BEGIN PUBLIC KEY-----\n{b64}-----END PUBLIC KEY-----\n".encode(
        "ascii"
    )


def _kid(der: bytes) -> str:
    return "sha256:" + hashlib.sha256(der).hexdigest()


def _keyset_doc(seq: int, entries: list[tuple[bytes, str]]) -> bytes:
    return json.dumps(
        {
            "schema": 1,
            "generated": "2026-12-26T00:00:00Z",
            "sequence": seq,
            "keys": [
                {
                    "id": _kid(der),
                    "algorithm": "SLH-DSA-SHA2-128s",
                    "spki": base64.b64encode(der).decode("ascii"),
                    "status": status,
                }
                for der, status in entries
            ],
        }
    ).encode("utf-8")


def _write_trusted(path: Path, data: bytes, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o755)
    path.write_bytes(data)
    os.chmod(path, mode)


def _openssl_stub(tmp_path: Path, accept_pairs: list[tuple[Path, str]]) -> str:
    stub = tmp_path / "openssl-stub"
    lines = ["#!/bin/sh", 'sig=""', 'key=""']
    lines.extend(
        [
            'while [ "$#" -gt 0 ]; do',
            '  case "$1" in',
            '    -inkey) key="$2"; shift 2 ;;',
            '    -sigfile) sig="$2"; shift 2 ;;',
            "    *) shift ;;",
            "  esac",
            "done",
            'sigtxt=$(cat "$sig" 2>/dev/null || true)',
        ]
    )
    for key_path, expected_sig in accept_pairs:
        lines.append(
            f'if [ "$key" = "{key_path.as_posix()}" ] && [ "$sigtxt" = "{expected_sig}" ]; then exit 0; fi'
        )
    lines.append("exit 1")
    stub.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    stub.chmod(0o755)
    return str(stub)


def test_sg01_install_chained_rotation_and_refuse_unchained_or_rollback(
    tmp_path: Path, capsys
) -> None:
    mod = _load_verifier()
    root = tmp_path / "etc-gadnet-release-keys"
    root.mkdir(mode=0o755)
    os.chmod(root, 0o755)
    anchor_der = slhdsa_spki(b"anchor-1")
    next_der = slhdsa_spki(b"next-2")
    rogue_der = slhdsa_spki(b"rogue-3")
    anchor = root / "release-public-key-slhdsa.pem"
    _write_trusted(anchor, _pem(anchor_der))
    store = root / "keys"
    store.mkdir(mode=0o755)
    os.chmod(store, 0o755)

    stage = tmp_path / "stage"
    stage.mkdir()
    ks2 = stage / "ks2.json"
    ks2_sig = stage / "ks2.sig"
    ks2.write_bytes(_keyset_doc(2, [(next_der, "current"), (anchor_der, "retired")]))
    ks2_sig.write_bytes(b"signed-by-anchor")

    stub = _openssl_stub(tmp_path, [(anchor, "signed-by-anchor")])
    assert (
        mod.main(
            [
                "prog",
                "install",
                str(store),
                str(anchor),
                str(ks2),
                str(ks2_sig),
                "4",
                stub,
            ]
        )
        == 0
    )
    capsys.readouterr()

    assert mod.main(["prog", "list", str(store), str(anchor), "4", stub]) == 0
    listed = capsys.readouterr().out.strip().splitlines()
    assert len(listed) == 1
    assert _kid(next_der).split(":", 1)[1][:16] in listed[0]

    ks3_rogue = stage / "ks3-rogue.json"
    ks3_rogue_sig = stage / "ks3-rogue.sig"
    ks3_rogue.write_bytes(_keyset_doc(3, [(rogue_der, "current")]))
    ks3_rogue_sig.write_bytes(b"signed-by-rogue")
    assert (
        mod.main(
            [
                "prog",
                "install",
                str(store),
                str(anchor),
                str(ks3_rogue),
                str(ks3_rogue_sig),
                "4",
                stub,
            ]
        )
        == 1
    )

    ks1 = stage / "ks1.json"
    ks1_sig = stage / "ks1.sig"
    ks1.write_bytes(_keyset_doc(1, [(anchor_der, "current")]))
    ks1_sig.write_bytes(b"signed-by-anchor")
    assert (
        mod.main(
            [
                "prog",
                "install",
                str(store),
                str(anchor),
                str(ks1),
                str(ks1_sig),
                "4",
                stub,
            ]
        )
        == 1
    )


def test_sg01_anchor_symlink_or_group_writable_refused(tmp_path: Path) -> None:
    mod = _load_verifier()
    root = tmp_path / "trust"
    root.mkdir(mode=0o755)
    os.chmod(root, 0o755)
    real = tmp_path / "real.pem"
    _write_trusted(real, _pem(slhdsa_spki(b"anchor")), mode=0o664)
    assert (
        mod.main(["prog", "list", str(root / "keys"), str(real), "4", "openssl"]) == 1
    )

    sym = root / "anchor.pem"
    sym.symlink_to(real)
    assert mod.main(["prog", "list", str(root / "keys"), str(sym), "4", "openssl"]) == 1


def test_sg01_rescue_matches_fingerprint_only(tmp_path: Path) -> None:
    mod = _load_verifier()
    root = tmp_path / "trust"
    root.mkdir(mode=0o755)
    os.chmod(root, 0o755)
    anchor = root / "release-public-key-slhdsa.pem"
    _write_trusted(anchor, _pem(slhdsa_spki(b"old-anchor")))
    new_der = slhdsa_spki(b"new-rescue")
    payload = tmp_path / "rescue.json"
    sig = tmp_path / "rescue.sig"
    payload.write_bytes(_keyset_doc(5, [(new_der, "current")]))
    sig.write_bytes(b"self-sig")

    stub = tmp_path / "openssl-any"
    stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8", newline="\n")
    stub.chmod(0o755)

    wrong_fp = "0000 " * 16
    assert (
        mod.main(
            [
                "prog",
                "rescue",
                str(root / "keys"),
                str(anchor),
                str(payload),
                str(sig),
                wrong_fp,
                str(stub),
            ]
        )
        == 1
    )
    good_fp = _kid(new_der).split(":", 1)[1]
    assert (
        mod.main(
            [
                "prog",
                "rescue",
                str(root / "keys"),
                str(anchor),
                str(payload),
                str(sig),
                good_fp,
                str(stub),
            ]
        )
        == 0
    )
    assert (root / "rescue-anchor.pem").exists()


@pytest.mark.skipif(shutil.which("sh") is None, reason="POSIX sh unavailable")
def test_sg01_migrate_release_key_store_seeds_from_release_tree(tmp_path: Path) -> None:
    trust = tmp_path / "etc-gadnet-release-keys"
    seed = tmp_path / "seed"
    seed.mkdir()
    anchor_pem = _pem(slhdsa_spki(b"shipped-anchor"))
    (seed / "release-public-key-slhdsa.pem").write_bytes(anchor_pem)
    (seed / "keyset.json").write_bytes(
        _keyset_doc(2, [(slhdsa_spki(b"shipped-anchor"), "current")])
    )
    (seed / "keyset.json.slhdsa.sig").write_bytes(b"ok")

    etc_gadnet = tmp_path / "etc-gadnet"
    etc_gadnet.mkdir()
    (etc_gadnet / "release-public-key-slhdsa.pem").write_bytes(b"EVIL")
    sysconf = etc_gadnet / "system.conf"
    sysconf.write_text(
        'export UPDATE_PUBKEY_PATH="/etc/gadnet/release-public-key-slhdsa.pem"\n'
        'export UPDATE_KEYSET_DIR="/etc/gadnet/release-keys"\n',
        encoding="utf-8",
    )
    lbu = tmp_path / "lbu.list"
    lbu.write_text("+etc/gadnet\n", encoding="utf-8")
    stub = tmp_path / "openssl-ok"
    stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8", newline="\n")
    stub.chmod(0o755)

    cmd = (
        f'. "{RR_LIB.as_posix()}"\n'
        f'RELEASE_KEY_TRUST_ROOT="{trust.as_posix()}"\n'
        f'RELEASE_KEY_SEED_DIR="{seed.as_posix()}"\n'
        f'RELEASE_KEY_LBU_LIST="{lbu.as_posix()}"\n'
        f'RR_SYSTEM_CONF="{sysconf.as_posix()}"\n'
        f'OPENSSL_BIN="{stub.as_posix()}"\n'
        "migrate_release_key_store\n"
    )
    res = subprocess.run(["sh", "-c", cmd], capture_output=True, text=True, check=False)
    assert res.returncode == 0, res.stderr
    assert (trust / "release-public-key-slhdsa.pem").read_bytes() == anchor_pem
    assert (trust / "keys" / "keyset.json").exists()
    assert "+etc/gadnet-release-keys" in lbu.read_text(encoding="utf-8").splitlines()
    conf_text = sysconf.read_text(encoding="utf-8")
    assert (
        f'UPDATE_PUBKEY_PATH="{trust.as_posix()}/release-public-key-slhdsa.pem"'
        in conf_text
    )
    assert f'UPDATE_KEYSET_DIR="{trust.as_posix()}/keys"' in conf_text
