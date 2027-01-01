#!/usr/bin/env python3

from __future__ import annotations

import base64
import binascii
import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, "/opt/gadnet")

from api.federation.crypto import FederationCryptoUnavailable  # noqa: E402
from api.federation.keystore import KeyStore, KeyStoreError  # noqa: E402

KEY_DIR = Path("/etc/gadnet-fedkey")
LEGACY_KEY = Path("/etc/gadnet/certs/federation-identity.key")
MAX_LINE = 8 * 1024 * 1024


def _b64(value: object) -> bytes:
    try:
        return base64.b64decode(str(value).encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError, ValueError) as exc:
        raise KeyStoreError("request") from exc


def handle(store: KeyStore, request: dict, legacy: Path | None) -> dict:
    op = request.get("op")
    now = datetime.now(UTC)
    if op == "state":
        if legacy is not None and legacy.is_file() and store.load() is None:
            store.ensure(now, legacy)
        return {"ok": True, **store.state()}
    if op == "ensure":
        store.ensure(now, legacy)
        return {"ok": True, **store.state()}
    if op == "sign":
        expect = request.get("expect")
        signature = store.sign(
            _b64(request.get("label")),
            _b64(request.get("message")),
            str(expect) if expect else None,
        )
        return {"ok": True, "signature": signature}
    if op == "rotate":
        link = store.rotate(str(request.get("reason") or ""), now)
        return {"ok": True, "link": link, **store.state()}
    return {"ok": False, "error": "request"}


def main(argv: list[str]) -> int:
    key_dir, legacy = KEY_DIR, LEGACY_KEY
    if len(argv) == 2 and argv[0] == "--key-dir":
        key_dir, legacy = Path(argv[1]), None
    elif argv:
        print("usage: federation-signer.py [--key-dir DIR]", file=sys.stderr)
        return 2
    os.umask(0o077)
    store = KeyStore(
        key_dir, strict=os.geteuid() == 0 if hasattr(os, "geteuid") else False
    )
    for line in sys.stdin.buffer:
        if len(line) > MAX_LINE:
            answer: dict = {"ok": False, "error": "request"}
        else:
            try:
                request = json.loads(line)
                if not isinstance(request, dict):
                    raise ValueError("request")
                answer = handle(store, request, legacy)
            except KeyStoreError as exc:
                answer = {"ok": False, "error": exc.code}
            except FederationCryptoUnavailable:
                answer = {"ok": False, "error": "pq_unavailable"}
            except (ValueError, OSError) as exc:
                answer = {"ok": False, "error": type(exc).__name__}
        sys.stdout.write(json.dumps(answer, separators=(",", ":")) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
