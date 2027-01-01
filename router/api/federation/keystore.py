from __future__ import annotations

import contextlib
import json
import os
import re
import tempfile
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .crypto import (
    FederationSignatureError,
    HybridPrivateKey,
    HybridPublicKey,
)

LABEL_RETIREMENT = b"gadnet-federation/key-retirement/v1"
FORBIDDEN_LABELS = frozenset({LABEL_RETIREMENT})
REASONS = ("routine", "compromised")
MAX_HISTORY_LINKS = 6
KEY_FILE = "federation-identity.key"
NEXT_KEY_FILE = "federation-identity.key.next"
HISTORY_FILE = "federation-key-history.json"
LOCK_FILE = ".lock"
HISTORY_FORMAT = 1
_FP = re.compile(r"^[0-9a-f]{64}$")


class KeyStoreError(RuntimeError):

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class SuccessionError(ValueError):

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def canonical(body: dict[str, Any]) -> bytes:
    return json.dumps(
        {k: v for k, v in body.items() if k != "signature"},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")


def iso(moment: datetime) -> str:
    return moment.astimezone(UTC).replace(microsecond=0).isoformat()


@dataclass(frozen=True)
class Link:

    old: str
    new: str
    reason: str
    seq: int
    retired_at: str
    old_key: HybridPublicKey


def make_link(
    old: HybridPrivateKey, new_fingerprint: str, reason: str, seq: int, now: datetime
) -> dict[str, Any]:
    if reason not in REASONS:
        raise KeyStoreError("reason")
    body: dict[str, Any] = {
        "v": 1,
        "type": "key-retirement",
        "old_key": old.public.to_json(),
        "new": new_fingerprint,
        "reason": reason,
        "seq": seq,
        "retired_at": iso(now),
    }
    body["signature"] = old.sign(LABEL_RETIREMENT, canonical(body))
    return body


_LINK_FIELDS = frozenset(
    {"v", "type", "old_key", "new", "reason", "seq", "retired_at", "signature"}
)


def verify_link(raw: Any) -> Link:
    if not isinstance(raw, dict) or set(raw) != _LINK_FIELDS:
        raise SuccessionError("invalid")
    if raw.get("v") != 1 or raw.get("type") != "key-retirement":
        raise SuccessionError("invalid")
    new = raw.get("new")
    reason = raw.get("reason")
    seq = raw.get("seq")
    retired_at = raw.get("retired_at")
    if not isinstance(new, str) or not _FP.match(new):
        raise SuccessionError("invalid")
    if reason not in REASONS:
        raise SuccessionError("invalid")
    if not isinstance(seq, int) or isinstance(seq, bool) or not 0 < seq < 2**31:
        raise SuccessionError("invalid")
    try:
        datetime.fromisoformat(str(retired_at))
    except ValueError as exc:
        raise SuccessionError("invalid") from exc
    try:
        old_key = HybridPublicKey.from_json(raw.get("old_key"))
        old_key.verify(LABEL_RETIREMENT, canonical(raw), raw.get("signature"))
    except FederationSignatureError as exc:
        raise SuccessionError("signature") from exc
    if old_key.fingerprint == new:
        raise SuccessionError("invalid")
    return Link(
        old=old_key.fingerprint,
        new=new,
        reason=str(reason),
        seq=seq,
        retired_at=str(retired_at),
        old_key=old_key,
    )


def follow(chain: Any, known: str, target: str) -> list[Link]:
    if not isinstance(chain, list) or not chain:
        raise SuccessionError("no_path")
    if len(chain) > MAX_HISTORY_LINKS:
        raise SuccessionError("too_long")
    start = next(
        (
            i
            for i, raw in enumerate(chain)
            if isinstance(raw, dict) and _link_old(raw) == known
        ),
        None,
    )
    if start is None:
        raise SuccessionError("no_path")
    path: list[Link] = []
    current = known
    for raw in chain[start:]:
        link = verify_link(raw)
        if link.old != current:
            raise SuccessionError("broken")
        if path and link.seq <= path[-1].seq:
            raise SuccessionError("broken")
        path.append(link)
        current = link.new
        if current == target:
            return path
    raise SuccessionError("no_path")


def _link_old(raw: dict[str, Any]) -> str | None:
    try:
        return HybridPublicKey.from_json(raw.get("old_key")).fingerprint
    except FederationSignatureError:
        return None


def chain_from(history: dict[str, Any], start: str) -> list[dict[str, Any]]:
    links = [x for x in history.get("links") or [] if isinstance(x, dict)]
    for i, raw in enumerate(links):
        if _link_old(raw) == start:
            return links[i:]
    return []


def retired_fingerprints(history: dict[str, Any]) -> list[str]:
    return [
        fp
        for fp in (
            _link_old(x) for x in history.get("links") or [] if isinstance(x, dict)
        )
        if fp
    ]


def _atomic_write(path: Path, data: bytes, mode: int) -> None:
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.")
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


class KeyStore:

    def __init__(self, directory: Path, *, strict: bool = False) -> None:
        self.dir = directory
        self.strict = strict

    @contextlib.contextmanager
    def _locked(self) -> Iterator[None]:
        self._prepare_dir()
        try:
            import fcntl
        except ImportError:
            yield
            return
        fd = os.open(self.dir / LOCK_FILE, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)

    def _prepare_dir(self) -> None:
        if not self.dir.exists():
            self.dir.mkdir(mode=0o700, parents=True)
        if self.strict:
            self._check_owner(self.dir, 0o700)

    def _check_owner(self, path: Path, mode: int) -> None:
        info = path.lstat()
        if path.is_symlink() or info.st_uid != 0 or info.st_mode & 0o077:
            raise KeyStoreError("key_permissions")
        if info.st_mode & 0o777 != mode:
            raise KeyStoreError("key_permissions")

    def _read_key(self, name: str) -> HybridPrivateKey | None:
        path = self.dir / name
        if not path.exists():
            return None
        if self.strict:
            self._check_owner(path, 0o600)
        try:
            return HybridPrivateKey.from_pem(path.read_bytes())
        except (OSError, ValueError, FederationSignatureError) as exc:
            raise KeyStoreError("key_unreadable") from exc

    def history(self) -> dict[str, Any]:
        try:
            raw = json.loads((self.dir / HISTORY_FILE).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return raw if isinstance(raw, dict) else {}

    def _write_history(self, history: dict[str, Any]) -> None:
        data = json.dumps(history, indent=2, sort_keys=True).encode("utf-8") + b"\n"
        _atomic_write(self.dir / HISTORY_FILE, data, 0o644)

    def _finish_rotation(self) -> None:
        nxt = self.dir / NEXT_KEY_FILE
        if not nxt.exists():
            return
        pending = self._read_key(NEXT_KEY_FILE)
        links = self.history().get("links") or []
        last = links[-1] if links and isinstance(links[-1], dict) else {}
        if pending is not None and last.get("new") == pending.public.fingerprint:
            os.replace(nxt, self.dir / KEY_FILE)
        else:
            nxt.unlink()

    def load(self) -> HybridPrivateKey | None:
        if not self.dir.exists():
            return None
        if self.strict:
            self._check_owner(self.dir, 0o700)
        if (self.dir / NEXT_KEY_FILE).exists():
            with self._locked():
                self._finish_rotation()
        return self._read_key(KEY_FILE)

    def ensure(self, now: datetime, legacy: Path | None = None) -> HybridPrivateKey:
        with self._locked():
            self._finish_rotation()
            key = self._read_key(KEY_FILE)
            if key is not None:
                return key
            exposed = False
            if legacy is not None and legacy.is_file() and not legacy.is_symlink():
                try:
                    key = HybridPrivateKey.from_pem(legacy.read_bytes())
                    exposed = True
                except (OSError, ValueError, FederationSignatureError):
                    key = None
            if key is None:
                key = HybridPrivateKey.generate()
            _atomic_write(self.dir / KEY_FILE, key.to_pem(), 0o600)
            self._write_history(
                {
                    "v": HISTORY_FORMAT,
                    "origin": key.public.fingerprint,
                    "created_at": iso(now),
                    "rotated_at": None,
                    "legacy_exposed": exposed,
                    "links": [],
                }
            )
            if exposed and legacy is not None:
                with contextlib.suppress(OSError):
                    legacy.unlink()
            return key

    def sign(
        self, label: bytes, message: bytes, expect: str | None = None
    ) -> dict[str, str]:
        if label in FORBIDDEN_LABELS:
            raise KeyStoreError("label_forbidden")
        key = self.load()
        if key is None:
            raise KeyStoreError("no_key")
        if expect is not None and key.public.fingerprint != expect:
            raise KeyStoreError("key_changed")
        return key.sign(label, message)

    def rotate(self, reason: str, now: datetime) -> dict[str, Any]:
        if reason not in REASONS:
            raise KeyStoreError("reason")
        with self._locked():
            self._finish_rotation()
            old = self._read_key(KEY_FILE)
            if old is None:
                raise KeyStoreError("no_key")
            history = self.history() or {
                "v": HISTORY_FORMAT,
                "origin": old.public.fingerprint,
                "created_at": iso(now),
                "links": [],
            }
            links = [x for x in history.get("links") or [] if isinstance(x, dict)]
            seq = max((int(x.get("seq") or 0) for x in links), default=0) + 1
            new = HybridPrivateKey.generate()
            link = make_link(old, new.public.fingerprint, reason, seq, now)
            _atomic_write(self.dir / NEXT_KEY_FILE, new.to_pem(), 0o600)
            history["links"] = (links + [link])[-MAX_HISTORY_LINKS:]
            history["rotated_at"] = iso(now)
            history["legacy_exposed"] = False
            history["last_reason"] = reason
            self._write_history(history)
            os.replace(self.dir / NEXT_KEY_FILE, self.dir / KEY_FILE)
            return link

    def state(self) -> dict[str, Any]:
        key = self.load()
        if key is None:
            return {"fingerprint": None, "public": None, "history": {}}
        return {
            "fingerprint": key.public.fingerprint,
            "public": key.public.to_json(),
            "history": self.history(),
        }
