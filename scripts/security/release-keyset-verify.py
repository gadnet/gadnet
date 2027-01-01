#!/usr/bin/env python3

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from datetime import UTC, datetime, timezone
from pathlib import Path
from typing import Any

SPKI_HEADER = bytes.fromhex("3030300b0609608648016503040314032100")
KEY_ID_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
CHAIN_FILE_RE = re.compile(r"^seq-([0-9]+)\.json$")
SIG_SUFFIX = ".slhdsa.sig"
KEYSET_FILE = "keyset.json"
KEYSET_SIG_FILE = "keyset.json.slhdsa.sig"
CHAIN_DIR_NAME = "chain"
RESCUE_ANCHOR_NAME = "rescue-anchor.pem"
DEAD_STATUSES = frozenset({"retired", "revoked"})
ACTIVE_STATUSES = frozenset({"current", "next"})
RANK = {"current": 0, "next": 1}

MAX_PAYLOAD_BYTES = 65536
MAX_SIG_BYTES = 16384


class KeysetVerifyError(RuntimeError):
    pass


def _is_trusted_path(path: Path, *, allow_missing: bool = False) -> bool:
    euid = os.geteuid()
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return allow_missing
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return False
    if st.st_uid != euid or (st.st_mode & 0o022):
        return False
    parent = path.parent
    try:
        pst = os.lstat(parent)
    except OSError:
        return False
    if stat.S_ISLNK(pst.st_mode):
        return False
    if pst.st_uid != euid or (pst.st_mode & 0o022):
        return False
    return True


def _is_trusted_dir(path: Path) -> bool:
    if not _is_trusted_path(path):
        return False
    try:
        return path.is_dir()
    except OSError:
        return False


def _is_trusted_file(path: Path) -> bool:
    if not _is_trusted_path(path):
        return False
    try:
        st = os.lstat(path)
        return stat.S_ISREG(st.st_mode)
    except OSError:
        return False


def _read_regular_bounded(path: Path, max_bytes: int) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise KeysetVerifyError(f"not a regular file: {path}")
        if st.st_size > max_bytes:
            raise KeysetVerifyError(f"file exceeds {max_bytes} bytes: {path}")
        chunks: list[bytes] = []
        total = 0
        while True:
            block = os.read(fd, 8192)
            if not block:
                break
            total += len(block)
            if total > max_bytes:
                raise KeysetVerifyError(f"file exceeds {max_bytes} bytes: {path}")
            chunks.append(block)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _pem_to_der(pem_bytes: bytes) -> bytes | None:
    try:
        text = pem_bytes.decode("ascii")
    except UnicodeDecodeError:
        return None
    body = "".join(
        line.strip()
        for line in text.splitlines()
        if line.strip() and not line.strip().startswith("-----")
    )
    if not body:
        return None
    try:
        der = base64.b64decode(body, validate=True)
    except Exception:
        return None
    if len(der) != len(SPKI_HEADER) + 32 or not der.startswith(SPKI_HEADER):
        return None
    return der


def _der_to_pem(der: bytes) -> bytes:
    b64 = base64.encodebytes(der).decode("ascii")
    return f"-----BEGIN PUBLIC KEY-----\n{b64}-----END PUBLIC KEY-----\n".encode(
        "ascii"
    )


def _key_id_from_der(der: bytes) -> str:
    return "sha256:" + hashlib.sha256(der).hexdigest()


def _key_id_from_pem_file(path: Path) -> tuple[str, bytes] | None:
    if not _is_trusted_file(path):
        return None
    try:
        raw = _read_regular_bounded(path, MAX_PAYLOAD_BYTES)
    except (OSError, KeysetVerifyError):
        return None
    der = _pem_to_der(raw)
    if der is None:
        return None
    return _key_id_from_der(der), der


def _parse_stamp(value: Any) -> datetime | None:
    if not value:
        return None
    if not isinstance(value, str):
        raise KeysetVerifyError("invalid timestamp")
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _short_name(key_id: str) -> str:
    return key_id.split(":", 1)[-1][:16] + ".pem"


def _parse_keyset_bytes(payload: bytes) -> tuple[int, list[dict[str, Any]]]:
    data = json.loads(payload.decode("utf-8"))
    if not isinstance(data, dict):
        raise KeysetVerifyError("keyset document must be a JSON object")
    seq = data.get("sequence")
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
        raise KeysetVerifyError("invalid keyset sequence")
    raw_keys = data.get("keys")
    if not isinstance(raw_keys, list) or not raw_keys:
        raise KeysetVerifyError("keyset keys must be a non-empty list")
    parsed: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for entry in raw_keys:
        if not isinstance(entry, dict):
            raise KeysetVerifyError("keyset entry must be an object")
        kid = entry.get("id")
        status = entry.get("status")
        alg = entry.get("algorithm")
        spki_b64 = (
            entry.get("spki")
            or entry.get("spki_b64")
            or entry.get("public_key_b64")
            or ""
        )
        if not isinstance(kid, str) or not KEY_ID_RE.match(kid):
            raise KeysetVerifyError(f"invalid key id: {kid!r}")
        if kid in seen_ids:
            raise KeysetVerifyError(f"duplicate key id: {kid}")
        seen_ids.add(kid)
        if alg != "SLH-DSA-SHA2-128s":
            raise KeysetVerifyError(f"unsupported algorithm: {alg!r}")
        if status not in ACTIVE_STATUSES and status not in DEAD_STATUSES:
            raise KeysetVerifyError(f"invalid key status: {status!r}")
        if not isinstance(spki_b64, str) or not spki_b64:
            pem_text = entry.get("public_key_pem")
            if isinstance(pem_text, str):
                der = _pem_to_der(pem_text.encode("ascii"))
            else:
                der = None
        else:
            try:
                der = base64.b64decode(spki_b64, validate=True)
            except Exception:
                der = None
        if (
            der is None
            or len(der) != len(SPKI_HEADER) + 32
            or not der.startswith(SPKI_HEADER)
        ):
            raise KeysetVerifyError(f"invalid SLH-DSA SPKI for {kid}")
        if _key_id_from_der(der) != kid:
            raise KeysetVerifyError(f"key id mismatch for {kid}")
        not_before = _parse_stamp(entry.get("not_before"))
        not_after = _parse_stamp(entry.get("not_after"))
        parsed.append(
            {
                "id": kid,
                "algorithm": alg,
                "status": status,
                "der": der,
                "not_before": not_before,
                "not_after": not_after,
            }
        )
    return seq, parsed


def _verify_sig(
    openssl_bin: str,
    payload: bytes,
    signature: bytes,
    pubkey_pem: bytes,
    *,
    pubkey_path: Path | None = None,
) -> bool:
    with tempfile.TemporaryDirectory(prefix="gadnet-rk-") as tmp:
        tmp_path = Path(tmp)
        p_file = tmp_path / "payload"
        s_file = tmp_path / "sig"
        p_file.write_bytes(payload)
        s_file.write_bytes(signature)
        if pubkey_path is not None and _is_trusted_file(pubkey_path):
            key_arg = str(pubkey_path)
        else:
            k_file = tmp_path / "key.pem"
            k_file.write_bytes(pubkey_pem)
            key_arg = str(k_file)
        proc = subprocess.run(
            [
                openssl_bin,
                "pkeyutl",
                "-verify",
                "-pubin",
                "-inkey",
                key_arg,
                "-rawin",
                "-in",
                str(p_file),
                "-sigfile",
                str(s_file),
            ],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return proc.returncode == 0


def _trustworthy_now(anchor_path: Path) -> datetime | None:
    now = datetime.now(UTC)
    try:
        floor = datetime.fromtimestamp(os.stat(anchor_path).st_mtime, UTC)
    except OSError:
        return now
    return now if now >= floor else None


def _is_usable_at(entry: dict[str, Any], when: datetime | None) -> bool:
    if entry["status"] not in ACTIVE_STATUSES:
        return False
    if when is None:
        return True
    nb = entry["not_before"]
    na = entry["not_after"]
    if nb is not None and when < nb:
        return False
    if na is not None and when > na:
        return False
    return True


def _apply_step(
    state: dict[str, dict[str, Any]],
    anchor_id: str,
    entries: list[dict[str, Any]],
) -> tuple[dict[str, dict[str, Any]], bool]:
    next_state: dict[str, dict[str, Any]] = {}
    anchor_dead = False
    for entry in entries:
        kid = entry["id"]
        if entry["status"] in DEAD_STATUSES:
            if kid == anchor_id:
                anchor_dead = True
            continue
        next_state[kid] = entry
    if anchor_id in state and not anchor_dead and anchor_id not in next_state:
        next_state[anchor_id] = state[anchor_id]
    return next_state, anchor_dead


def _verify_chain_state(
    keyset_dir: Path,
    anchor_path: Path,
    openssl_bin: str,
) -> tuple[int, dict[str, dict[str, Any]], bool, bool]:
    anchor_info = _key_id_from_pem_file(anchor_path)
    if anchor_info is None:
        raise KeysetVerifyError(f"image anchor missing or untrusted: {anchor_path}")
    anchor_id, anchor_der = anchor_info
    when = _trustworthy_now(anchor_path)

    state: dict[str, dict[str, Any]] = {
        anchor_id: {
            "id": anchor_id,
            "algorithm": "SLH-DSA-SHA2-128s",
            "status": "current",
            "der": anchor_der,
            "not_before": None,
            "not_after": None,
            "is_anchor": True,
        }
    }
    root_anchor_id = anchor_id
    anchor_dead = False
    current_seq = 0

    rescue_path = anchor_path.parent / RESCUE_ANCHOR_NAME
    if rescue_path.exists():
        rescue_info = _key_id_from_pem_file(rescue_path)
        if rescue_info is not None:
            r_id, r_der = rescue_info
            state[r_id] = {
                "id": r_id,
                "algorithm": "SLH-DSA-SHA2-128s",
                "status": "current",
                "der": r_der,
                "not_before": None,
                "not_after": None,
                "is_anchor": True,
            }
            root_anchor_id = r_id
            anchor_dead = False

    if not keyset_dir.exists():
        return current_seq, state, anchor_dead, True
    if not _is_trusted_dir(keyset_dir):
        print(
            f"release-keyset-verify: untrusted keyset dir {keyset_dir}; using anchor only",
            file=sys.stderr,
        )
        return current_seq, state, anchor_dead, False

    def _try_advance(payload_path: Path, sig_path: Path) -> bool:
        nonlocal current_seq, state, anchor_dead
        if not (_is_trusted_file(payload_path) and _is_trusted_file(sig_path)):
            return False
        try:
            payload = _read_regular_bounded(payload_path, MAX_PAYLOAD_BYTES)
            sig = _read_regular_bounded(sig_path, MAX_SIG_BYTES)
            seq, entries = _parse_keyset_bytes(payload)
        except (OSError, ValueError, KeysetVerifyError):
            return False
        if seq <= current_seq:
            return False
        candidates = [entry for entry in state.values() if _is_usable_at(entry, when)]
        candidates.sort(key=lambda e: (RANK.get(e["status"], 2), e["id"]))
        signer_id: str | None = None
        for cand in candidates:
            cand_path: Path | None = None
            if cand.get("is_anchor"):
                cand_path = (
                    anchor_path
                    if cand["id"] == anchor_id
                    else anchor_path.parent / RESCUE_ANCHOR_NAME
                )
            else:
                maybe = keyset_dir / _short_name(cand["id"])
                if _is_trusted_file(maybe):
                    cand_path = maybe
            if _verify_sig(
                openssl_bin,
                payload,
                sig,
                _der_to_pem(cand["der"]),
                pubkey_path=cand_path,
            ):
                signer_id = cand["id"]
                break
        if signer_id is None:
            return False
        new_state, step_anchor_dead = _apply_step(state, root_anchor_id, entries)
        state = new_state
        anchor_dead = anchor_dead or step_anchor_dead
        current_seq = seq
        return True

    chain_dir = keyset_dir / CHAIN_DIR_NAME
    if chain_dir.exists():
        if not _is_trusted_dir(chain_dir):
            print(
                f"release-keyset-verify: untrusted chain dir {chain_dir}; using anchor only",
                file=sys.stderr,
            )
            return current_seq, state, anchor_dead, False
        steps: list[tuple[int, Path]] = []
        for child in chain_dir.iterdir():
            match = CHAIN_FILE_RE.match(child.name)
            if match:
                steps.append((int(match.group(1)), child))
        for _step_num, step_path in sorted(steps):
            sig_path = step_path.with_name(step_path.name + SIG_SUFFIX)
            if not _try_advance(step_path, sig_path):
                print(
                    f"release-keyset-verify: chain step {step_path.name} failed verification",
                    file=sys.stderr,
                )
                return current_seq, state, anchor_dead, False

    ks_path = keyset_dir / KEYSET_FILE
    ks_sig_path = keyset_dir / KEYSET_SIG_FILE
    if ks_path.exists():
        if _is_trusted_file(ks_path):
            try:
                ks_payload = _read_regular_bounded(ks_path, MAX_PAYLOAD_BYTES)
                ks_seq, _ks_entries = _parse_keyset_bytes(ks_payload)
            except (OSError, ValueError, KeysetVerifyError):
                ks_seq = -1
            if ks_seq > current_seq:
                if ks_sig_path.exists():
                    if not _try_advance(ks_path, ks_sig_path):
                        print(
                            "release-keyset-verify: keyset.json failed signature verification against anchor chain",
                            file=sys.stderr,
                        )
                        return current_seq, state, anchor_dead, False
                else:
                    digest = hashlib.sha256(ks_payload).hexdigest()
                    alt_sig = keyset_dir / f"keyset-{digest}{SIG_SUFFIX}"
                    if not (alt_sig.exists() and _try_advance(ks_path, alt_sig)):
                        print(
                            "release-keyset-verify: keyset.json missing valid signature",
                            file=sys.stderr,
                        )
                        return current_seq, state, anchor_dead, False
        else:
            print(
                f"release-keyset-verify: untrusted {ks_path}; ignoring keyset",
                file=sys.stderr,
            )
            return current_seq, state, anchor_dead, False

    return current_seq, state, anchor_dead, True


def _atomic_write(path: Path, data: bytes, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp"
    )
    try:
        os.write(fd, data)
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.chmod(tmp_name, mode)
        os.replace(tmp_name, path)
    except BaseException:
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _cmd_list(
    keyset_dir: Path, anchor_path: Path, max_keys: int, openssl_bin: str
) -> int:
    _seq, state, anchor_dead, _trusted = _verify_chain_state(
        keyset_dir, anchor_path, openssl_bin
    )
    anchor_info = _key_id_from_pem_file(anchor_path)
    anchor_id = anchor_info[0] if anchor_info else None
    when = _trustworthy_now(anchor_path)

    ranked: list[tuple[int, str, Path]] = []
    for kid, entry in state.items():
        if not _is_usable_at(entry, when):
            continue
        if kid == anchor_id:
            if anchor_dead:
                continue
            ranked.append((2, kid, anchor_path))
            continue
        rescue_path = anchor_path.parent / RESCUE_ANCHOR_NAME
        if entry.get("is_anchor") and _is_trusted_file(rescue_path):
            ranked.append((2, kid, rescue_path))
            continue
        pem_path = keyset_dir / _short_name(kid)
        pem_info = _key_id_from_pem_file(pem_path)
        if pem_info is not None and pem_info[0] == kid:
            ranked.append((RANK.get(entry["status"], 1), kid, pem_path))

    for _rank, _kid, path in sorted(ranked)[: max(1, max_keys)]:
        print(path.as_posix())
    return 0


def _cmd_install(
    keyset_dir: Path,
    anchor_path: Path,
    payload_file: Path,
    sig_file: Path,
    max_keys: int,
    openssl_bin: str,
) -> int:
    current_seq, state, _anchor_dead, store_trusted = _verify_chain_state(
        keyset_dir, anchor_path, openssl_bin
    )
    if not store_trusted:
        raise KeysetVerifyError("existing keyset store is untrusted")
    payload = _read_regular_bounded(payload_file, MAX_PAYLOAD_BYTES)
    signature = _read_regular_bounded(sig_file, MAX_SIG_BYTES)
    seq, entries = _parse_keyset_bytes(payload)
    if seq <= current_seq:
        raise KeysetVerifyError(
            f"offered sequence {seq} does not advance past {current_seq}"
        )

    anchor_info = _key_id_from_pem_file(anchor_path)
    if anchor_info is None:
        raise KeysetVerifyError("image anchor missing or untrusted")
    anchor_id = anchor_info[0]
    when = _trustworthy_now(anchor_path)
    candidates = [e for e in state.values() if _is_usable_at(e, when)]
    candidates.sort(key=lambda e: (RANK.get(e["status"], 2), e["id"]))
    signer_id: str | None = None
    for cand in candidates[: max(1, max_keys)]:
        cand_path: Path | None = None
        if cand.get("is_anchor"):
            cand_path = (
                anchor_path
                if cand["id"] == anchor_id
                else anchor_path.parent / RESCUE_ANCHOR_NAME
            )
        else:
            maybe = keyset_dir / _short_name(cand["id"])
            if _is_trusted_file(maybe):
                cand_path = maybe
        if _verify_sig(
            openssl_bin,
            payload,
            signature,
            _der_to_pem(cand["der"]),
            pubkey_path=cand_path,
        ):
            signer_id = cand["id"]
            break
    if signer_id is None:
        raise KeysetVerifyError(
            "offered keyset signature does not verify against any trusted key"
        )
    new_state, _ = _apply_step(state, anchor_id, entries)
    if not any(_is_usable_at(e, when) for e in new_state.values()):
        raise KeysetVerifyError("offered keyset leaves no usable keys")

    keyset_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(keyset_dir, 0o755)
    chain_dir = keyset_dir / CHAIN_DIR_NAME
    chain_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(chain_dir, 0o755)

    keep_pems: set[str] = set()
    for kid, entry in new_state.items():
        if kid == anchor_id:
            continue
        pem_name = _short_name(kid)
        keep_pems.add(pem_name)
        _atomic_write(keyset_dir / pem_name, _der_to_pem(entry["der"]))

    step_name = f"seq-{seq}.json"
    _atomic_write(chain_dir / step_name, payload)
    _atomic_write(chain_dir / (step_name + SIG_SUFFIX), signature)
    _atomic_write(keyset_dir / KEYSET_FILE, payload)
    _atomic_write(keyset_dir / KEYSET_SIG_FILE, signature)

    anchor_resolved = anchor_path.resolve()
    for pem in keyset_dir.glob("*.pem"):
        if pem.name in keep_pems:
            continue
        try:
            if pem.resolve() != anchor_resolved:
                pem.unlink()
        except OSError:
            pass
    print(f"installed sequence {seq} verified by {signer_id}")
    return 0


def _cmd_rescue(
    keyset_dir: Path,
    anchor_path: Path,
    payload_file: Path,
    sig_file: Path,
    fingerprint: str,
    openssl_bin: str,
) -> int:
    clean_fp = "".join(fingerprint.lower().split())
    if clean_fp.startswith("sha256:"):
        clean_fp = clean_fp.split(":", 1)[1]
    if not re.fullmatch(r"[0-9a-f]{64}", clean_fp):
        raise KeysetVerifyError("invalid SHA-256 fingerprint")
    wanted_id = f"sha256:{clean_fp}"

    payload = _read_regular_bounded(payload_file, MAX_PAYLOAD_BYTES)
    signature = _read_regular_bounded(sig_file, MAX_SIG_BYTES)
    seq, entries = _parse_keyset_bytes(payload)
    target = next((e for e in entries if e["id"] == wanted_id), None)
    if target is None:
        raise KeysetVerifyError("fingerprint not present in offered keyset")
    if target["status"] not in ACTIVE_STATUSES:
        raise KeysetVerifyError("matched key is not active in offered keyset")
    target_pem = _der_to_pem(target["der"])
    if not _verify_sig(openssl_bin, payload, signature, target_pem):
        raise KeysetVerifyError("offered keyset does not verify under confirmed key")

    anchor_path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(anchor_path.parent, 0o755)
    _atomic_write(anchor_path.parent / RESCUE_ANCHOR_NAME, target_pem)

    keyset_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(keyset_dir, 0o755)
    chain_dir = keyset_dir / CHAIN_DIR_NAME
    if chain_dir.exists():
        for old in chain_dir.iterdir():
            if old.is_file() or old.is_symlink():
                old.unlink()
    chain_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(chain_dir, 0o755)

    for entry in entries:
        if entry["status"] in ACTIVE_STATUSES:
            _atomic_write(
                keyset_dir / _short_name(entry["id"]), _der_to_pem(entry["der"])
            )
    step_name = f"seq-{seq}.json"
    _atomic_write(chain_dir / step_name, payload)
    _atomic_write(chain_dir / (step_name + SIG_SUFFIX), signature)
    _atomic_write(keyset_dir / KEYSET_FILE, payload)
    _atomic_write(keyset_dir / KEYSET_SIG_FILE, signature)
    print(f"rescued keyset sequence {seq} with anchor {wanted_id}")
    return 0


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(
            "usage: release-keyset-verify.py <list|install|rescue> ...", file=sys.stderr
        )
        return 2
    cmd = argv[1]
    try:
        if cmd == "list":
            if len(argv) not in (5, 6):
                raise KeysetVerifyError(
                    "usage: list <keyset_dir> <anchor_path> <max_keys> [openssl_bin]"
                )
            openssl_bin = argv[5] if len(argv) == 6 else "openssl"
            return _cmd_list(Path(argv[2]), Path(argv[3]), int(argv[4]), openssl_bin)
        if cmd == "install":
            if len(argv) not in (7, 8):
                raise KeysetVerifyError(
                    "usage: install <keyset_dir> <anchor_path> <payload> <sig> <max_keys> [openssl_bin]"
                )
            openssl_bin = argv[7] if len(argv) == 8 else "openssl"
            return _cmd_install(
                Path(argv[2]),
                Path(argv[3]),
                Path(argv[4]),
                Path(argv[5]),
                int(argv[6]),
                openssl_bin,
            )
        if cmd == "rescue":
            if len(argv) not in (7, 8):
                raise KeysetVerifyError(
                    "usage: rescue <keyset_dir> <anchor_path> <payload> <sig> <fingerprint> [openssl_bin]"
                )
            openssl_bin = argv[7] if len(argv) == 8 else "openssl"
            return _cmd_rescue(
                Path(argv[2]),
                Path(argv[3]),
                Path(argv[4]),
                Path(argv[5]),
                argv[6],
                openssl_bin,
            )
        raise KeysetVerifyError(f"unknown subcommand: {cmd}")
    except KeysetVerifyError as exc:
        print(f"release-keyset-verify: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
