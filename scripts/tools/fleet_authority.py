#!/usr/bin/env python3
"""Run a GADNET fleet: create its key, issue router passports, revoke them.

Keep the fleet directory on an offline machine. The fleet private key is the
whole trust of the fleet: whoever holds it can admit any router. It is written
encrypted with a passphrase (``FLEET_PASSPHRASE`` or a prompt) and mode 600.

    fleet_authority.py init    --dir D --fleet-id my-family --name "Family"
    fleet_authority.py issue   --dir D --request request.json --role guest --days 180
    fleet_authority.py revoke  --dir D --serial <hex>
    fleet_authority.py refresh --dir D           # re-sign the revocation list

Give routers ``anchor.json`` (and its fingerprint by another channel), the
passport you issue them, and ``revocations.json`` whenever it changes.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "router"))

from api.federation import protocol as P  # noqa: E402
from api.federation.crypto import HybridPrivateKey  # noqa: E402

KEY = "fleet-key.pem"
ANCHOR = "anchor.json"
REVOCATIONS = "revocations.json"
ISSUED = "issued.jsonl"
MAX_PASSPORT_DAYS = 730
MAX_LIST_DAYS = 90


def _passphrase(confirm: bool = False) -> bytes:
    value = os.environ.get("FLEET_PASSPHRASE")
    if value is None:
        value = getpass.getpass("Fleet key passphrase: ")
        if confirm and value != getpass.getpass("Repeat passphrase: "):
            sys.exit("Passphrases differ")
    if len(value) < 12:
        sys.exit("Use a passphrase of at least 12 characters")
    return value.encode("utf-8")


def _write(path: Path, data: bytes, mode: int = 0o644) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)
    os.replace(tmp, path)


def _dump(doc: object) -> bytes:
    return json.dumps(doc, indent=2, sort_keys=True).encode("utf-8") + b"\n"


def _load(directory: Path) -> tuple[HybridPrivateKey, P.FleetAnchor]:
    key = HybridPrivateKey.from_pem((directory / KEY).read_bytes(), _passphrase())
    anchor: P.FleetAnchor = P.load(P.FleetAnchor, (directory / ANCHOR).read_bytes())
    if anchor.fingerprint != key.public.fingerprint:
        sys.exit("anchor.json does not belong to fleet-key.pem")
    return key, anchor


def _group(fingerprint: str) -> str:
    return " ".join(fingerprint[i : i + 4] for i in range(0, len(fingerprint), 4))


def cmd_init(args: argparse.Namespace) -> None:
    directory = Path(args.dir)
    directory.mkdir(parents=True, exist_ok=True)
    if (directory / KEY).exists():
        sys.exit(f"{directory / KEY} exists; refusing to replace a fleet key")
    key = HybridPrivateKey.generate()
    anchor = P.sign_document(
        P.FleetAnchor,
        key,
        P.LABEL_ANCHOR,
        fleet_id=args.fleet_id,
        name=args.name,
        fleet_key=key.public.to_json(),
    )
    _write(directory / KEY, key.to_pem(_passphrase(confirm=True)), 0o600)
    _write(directory / ANCHOR, _dump(anchor.model_dump(mode="json")))
    _sign_list(directory, key, anchor, [], 1, args.list_days)
    print(f"Fleet {args.fleet_id} created. Fingerprint (read it to every admin):")
    print(_group(anchor.fingerprint))


def _sign_list(
    directory: Path,
    key: HybridPrivateKey,
    anchor: P.FleetAnchor,
    revoked: list[dict],
    number: int,
    days: int,
) -> None:
    days = min(max(days, 1), MAX_LIST_DAYS)
    now = datetime.now(UTC)
    crl = P.sign_document(
        P.RevocationList,
        key,
        P.LABEL_REVOCATIONS,
        fleet_id=anchor.fleet_id,
        fleet_fingerprint=anchor.fingerprint,
        number=number,
        issued_at=P.iso(now),
        next_update=P.iso(now + timedelta(days=days)),
        revoked=revoked,
    )
    _write(directory / REVOCATIONS, _dump(crl.model_dump(mode="json")))


def _current_list(directory: Path) -> P.RevocationList:
    crl: P.RevocationList = P.load(
        P.RevocationList, (directory / REVOCATIONS).read_bytes()
    )
    return crl


def cmd_issue(args: argparse.Namespace) -> None:
    directory = Path(args.dir)
    key, anchor = _load(directory)
    request: P.MembershipRequest = P.load(
        P.MembershipRequest, Path(args.request).read_bytes()
    )
    request.verify_self()
    days = args.days
    if not 1 <= days <= MAX_PASSPORT_DAYS:
        sys.exit(f"--days must be 1..{MAX_PASSPORT_DAYS}")
    router_key = request.router_key.key()
    now = datetime.now(UTC)
    passport = P.sign_document(
        P.Passport,
        key,
        P.LABEL_PASSPORT,
        fleet_id=anchor.fleet_id,
        fleet_fingerprint=anchor.fingerprint,
        serial=P.new_serial(),
        role=args.role,
        router_key=router_key.to_json(),
        router_fingerprint=router_key.fingerprint,
        router_name=request.router_name,
        not_before=P.iso(now - timedelta(minutes=5)),
        not_after=P.iso(now + timedelta(days=days)),
    )
    out = Path(args.out or f"passport-{passport.serial}.json")
    _write(out, _dump(passport.model_dump(mode="json")))
    with (directory / ISSUED).open("a", encoding="utf-8") as log:
        log.write(
            json.dumps(
                {
                    "serial": passport.serial,
                    "role": passport.role,
                    "router_name": passport.router_name,
                    "router_fingerprint": passport.router_fingerprint,
                    "not_after": passport.not_after,
                    "issued_at": P.iso(now),
                }
            )
            + "\n"
        )
    print(f"Issued {args.role} passport {passport.serial} for {request.router_name}")
    print(f"Router fingerprint: {_group(router_key.fingerprint)}")
    print(f"Written to {out}")


def cmd_revoke(args: argparse.Namespace) -> None:
    directory = Path(args.dir)
    key, anchor = _load(directory)
    crl = _current_list(directory)
    serial = args.serial.strip().lower()
    entries = [e.model_dump() for e in crl.revoked]
    if any(e["serial"] == serial for e in entries):
        sys.exit("serial already revoked")
    entries.append({"serial": serial, "revoked_at": P.iso(datetime.now(UTC))})
    _sign_list(directory, key, anchor, entries, crl.number + 1, args.list_days)
    print(f"Revoked {serial}. Load {directory / REVOCATIONS} on every router.")


def cmd_refresh(args: argparse.Namespace) -> None:
    directory = Path(args.dir)
    key, anchor = _load(directory)
    crl = _current_list(directory)
    entries = [e.model_dump() for e in crl.revoked]
    _sign_list(directory, key, anchor, entries, crl.number + 1, args.list_days)
    print(f"Revocation list #{crl.number + 1} signed; load it on every router.")


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    init = sub.add_parser("init", help="create a fleet key and its anchor")
    init.add_argument("--dir", required=True)
    init.add_argument("--fleet-id", required=True)
    init.add_argument("--name", required=True)
    init.add_argument("--list-days", type=int, default=30)
    init.set_defaults(func=cmd_init)
    issue = sub.add_parser("issue", help="issue a passport from a router's request")
    issue.add_argument("--dir", required=True)
    issue.add_argument("--request", required=True)
    issue.add_argument("--role", choices=["member", "guest"], required=True)
    issue.add_argument("--days", type=int, default=365)
    issue.add_argument("--out")
    issue.set_defaults(func=cmd_issue)
    revoke = sub.add_parser("revoke", help="revoke a passport serial")
    revoke.add_argument("--dir", required=True)
    revoke.add_argument("--serial", required=True)
    revoke.add_argument("--list-days", type=int, default=30)
    revoke.set_defaults(func=cmd_revoke)
    refresh = sub.add_parser("refresh", help="re-sign the revocation list")
    refresh.add_argument("--dir", required=True)
    refresh.add_argument("--list-days", type=int, default=30)
    refresh.set_defaults(func=cmd_refresh)
    args = parser.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
