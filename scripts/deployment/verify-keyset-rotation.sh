#!/bin/sh

set -eu

echo "== environment =="
apk add --no-cache openssl python3 py3-pydantic >/dev/null 2>&1
openssl version
python3 --version
openssl list -signature-algorithms | grep -qi 'SLH-DSA-SHA2-128s' \
    || { echo "FAIL: this openssl has no SLH-DSA-SHA2-128s"; exit 1; }
echo "openssl offers SLH-DSA-SHA2-128s"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/keys" "$WORK/store"

echo
echo "== generating two real release keys =="
for name in k1 k2 k3; do
    openssl genpkey -algorithm SLH-DSA-SHA2-128s -out "$WORK/keys/$name-priv.pem"
    openssl pkey -in "$WORK/keys/$name-priv.pem" -pubout \
        -out "$WORK/keys/$name-pub.pem"
    echo "  $name generated"
done
cp "$WORK/keys/k1-pub.pem" "$WORK/anchor.pem"

PYTHONPATH=/repo python3 - "$WORK" <<'PY'
import asyncio
import base64
import json
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

from api.updates import keyset
from api.updates.models import KeySet, key_fingerprint

work = Path(sys.argv[1])
keys, store_dir, anchor = work / "keys", work / "store", work / "anchor.pem"

failures = []


def check(condition, label):
    print(("  ok   " if condition else "  FAIL ") + label)
    if not condition:
        failures.append(label)


async def openssl_verify(payload: bytes, signature: bytes, public_key: Path) -> bool:
    doc, sig = work / "v.bin", work / "v.sig"
    doc.write_bytes(payload)
    sig.write_bytes(signature)
    result = subprocess.run(
        ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(public_key),
         "-rawin", "-in", str(doc), "-sigfile", str(sig)],
        capture_output=True, check=False,
    )
    return result.returncode == 0


def der(name: str) -> bytes:
    return subprocess.run(
        ["openssl", "pkey", "-pubin", "-in", str(keys / f"{name}-pub.pem"),
         "-outform", "DER"],
        capture_output=True, check=True,
    ).stdout


def sign(payload: bytes, name: str) -> bytes:
    doc, sig = work / "s.bin", work / "s.sig"
    doc.write_bytes(payload)
    subprocess.run(
        ["openssl", "pkeyutl", "-sign", "-inkey", str(keys / f"{name}-priv.pem"),
         "-rawin", "-in", str(doc), "-out", str(sig)],
        capture_output=True, check=True,
    )
    return sig.read_bytes()


def doc(sequence: int, *entries) -> bytes:
    return json.dumps({
        "schema": 1,
        "generated": datetime.now(UTC).isoformat(),
        "sequence": sequence,
        "keys": [
            {"id": key_fingerprint(d), "algorithm": "SLH-DSA-SHA2-128s",
             "spki": base64.b64encode(d).decode("ascii"), "status": s}
            for d, s in entries
        ],
    }).encode("utf-8")


async def verify(payload, signature, candidates):
    return await keyset.verify_with_any(
        payload, signature, candidates, verifier=openssl_verify
    )


async def plain_write(path: Path, data: bytes) -> None:
    """Stand in for the privileged writer.

    On the device the store is written through doas so root owns the files;
    that path needs the application config chain and a real doas, and is
    device-only by nature. What this container is here to prove is the crypto
    and the state machine, not the file ownership.
    """
    path.write_bytes(data)


def apply(decision, payload, signature):
    return asyncio.run(
        keyset.apply_decision(
            store_dir, decision, payload, signature, anchor, writer=plain_write
        )
    )


k1, k2, k3 = der("k1"), der("k2"), der("k3")
manifest = b'{"schema":1,"channel":"stable","releases":[]}'
manifest_k2 = sign(manifest, "k2")

print("\n-- the device starts with the baked-in anchor --")
store = keyset.load_store(store_dir, anchor)
check(len(store.keys) == 1 and store.keys[0].id == key_fingerprint(k1),
      "anchor alone is trusted, and it is K1")
check(store.sequence == 0, "no key set consumed yet")

print("\n-- a K2-signed manifest is refused before the rotation --")
check(asyncio.run(verify(manifest, manifest_k2, store.candidates(None))) is None,
      "K2 is not trusted yet")

print("\n-- key set 2: K1 current, K2 next, signed by K1 --")
d2 = doc(2, (k1, "current"), (k2, "next"))
s2 = sign(d2, "k1")
verified = asyncio.run(verify(d2, s2, store.candidates(None)))
check(verified is not None, "the key set verifies under the anchor")
decision = keyset.reconcile(store, KeySet.model_validate_json(d2), verified, None)
check(decision.outcome is keyset.Outcome.ACCEPTED, "accepted")
store = apply(decision, d2, s2)
check(store.sequence == 2, "store advanced to sequence 2")

print("\n-- the SAME manifest now verifies: this is the whole feature --")
check(asyncio.run(verify(manifest, manifest_k2, store.candidates(None))) is not None,
      "K2 is trusted after the key set that introduced it")

print("\n-- key set 3: K2 current, K1 retired, signed by K2 --")
d3 = doc(3, (k2, "current"), (k1, "retired"))
s3 = sign(d3, "k2")
verified = asyncio.run(verify(d3, s3, store.candidates(None)))
check(verified is not None, "verifies under K2, which we now trust")
decision = keyset.reconcile(store, KeySet.model_validate_json(d3), verified, None)
check(decision.outcome is keyset.Outcome.ACCEPTED, "accepted")
check(key_fingerprint(k1) in decision.removed, "K1 explicitly retired")
store = apply(decision, d3, s3)
check(all(k.id != key_fingerprint(k1) for k in store.candidates(None)),
      "K1 is no longer a candidate")

print("\n-- replaying key set 2 is refused as a rollback --")
decision = keyset.reconcile(store, KeySet.model_validate_json(d2), None, None)
check(decision.outcome is keyset.Outcome.ROLLBACK_REFUSED, "rollback refused")

print("\n-- a key set signed by a key nobody knows becomes an offer --")
d4 = doc(9, (k3, "current"))
s4 = sign(d4, "k3")
verified = asyncio.run(verify(d4, s4, store.candidates(None)))
check(verified is None, "K3 does not verify against the trust store")
decision = keyset.reconcile(store, KeySet.model_validate_json(d4), verified, None)
check(decision.outcome is keyset.Outcome.UNTRUSTED_OFFER, "held as an offer")
check(not decision.changes_trust, "and trust is unchanged")

print("\n-- one flipped byte and the signature stops holding --")
tampered = d3.replace(b'"sequence": 3', b'"sequence": 4')
check(not asyncio.run(openssl_verify(tampered, s3, keys / "k2-pub.pem")),
      "tampered document refused")

print("\n-- a key set that would leave nothing usable is refused --")
d5 = doc(20, (k2, "revoked"))
s5 = sign(d5, "k2")
verified = asyncio.run(verify(d5, s5, store.candidates(None)))
decision = keyset.reconcile(store, KeySet.model_validate_json(d5), verified, None)
check(decision.outcome is keyset.Outcome.SELF_REVOKING_REFUSED,
      "self-revoking key set refused")

print()
if failures:
    print(f"FAILED: {len(failures)} assertion(s)")
    for item in failures:
        print(f"  - {item}")
    sys.exit(1)
print("ALL ASSERTIONS PASSED with real SLH-DSA signatures")
PY

echo
echo "== rotation verified =="
