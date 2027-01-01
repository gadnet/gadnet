from __future__ import annotations

import base64
import json
import select
import subprocess
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ..infrastructure.logging.logger_factory import get_module_logger
from . import keystore as K
from .crypto import FederationSignatureError, HybridPublicKey

logger = get_module_logger(__name__)

_PRIV_WRAPPER = "/opt/gadnet/scripts/security/gadnet-priv.sh"
_TIMEOUT = 20.0


class SignerUnavailable(RuntimeError):

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class RouterKey:

    def __init__(self, public: HybridPublicKey, backend: _Backend) -> None:
        self._public = public
        self._backend = backend

    @property
    def public(self) -> HybridPublicKey:
        return self._public

    def sign(self, label: bytes, message: bytes) -> dict[str, str]:
        try:
            answer = self._backend.request(
                {
                    "op": "sign",
                    "label": base64.b64encode(label).decode("ascii"),
                    "message": base64.b64encode(message).decode("ascii"),
                    "expect": self._public.fingerprint,
                }
            )
        except SignerUnavailable as exc:
            if exc.code == "key_changed":
                forget()
            raise
        signature = answer.get("signature")
        if not isinstance(signature, dict):
            raise SignerUnavailable("answer")
        return {str(k): str(v) for k, v in signature.items()}


class _Backend:
    def request(self, message: dict[str, Any]) -> dict[str, Any]:
        raise NotImplementedError


class LocalBackend(_Backend):

    def __init__(self, directory: Path) -> None:
        self.store = K.KeyStore(directory)

    def request(self, message: dict[str, Any]) -> dict[str, Any]:
        op = message.get("op")
        now = datetime.now(UTC)
        try:
            if op == "state":
                return {"ok": True, **self.store.state()}
            if op == "ensure":
                self.store.ensure(now)
                return {"ok": True, **self.store.state()}
            if op == "sign":
                return {
                    "ok": True,
                    "signature": self.store.sign(
                        base64.b64decode(message["label"]),
                        base64.b64decode(message["message"]),
                        message.get("expect"),
                    ),
                }
            if op == "rotate":
                link = self.store.rotate(str(message.get("reason") or ""), now)
                return {"ok": True, "link": link, **self.store.state()}
        except K.KeyStoreError as exc:
            raise SignerUnavailable(exc.code) from exc
        raise SignerUnavailable("request")


class HelperBackend(_Backend):

    def __init__(self, argv: list[str]) -> None:
        self._argv = argv
        self._proc: subprocess.Popen[bytes] | None = None
        self._lock = threading.Lock()

    def _spawn(self) -> subprocess.Popen[bytes]:
        if self._proc is not None and self._proc.poll() is None:
            return self._proc
        self._proc = subprocess.Popen(  # noqa: S603
            self._argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        return self._proc

    def _kill(self) -> None:
        proc, self._proc = self._proc, None
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)

    def _exchange(self, line: bytes) -> bytes:
        proc = self._spawn()
        assert proc.stdin is not None and proc.stdout is not None
        proc.stdin.write(line)
        proc.stdin.flush()
        ready, _, _ = select.select([proc.stdout], [], [], _TIMEOUT)
        if not ready:
            raise TimeoutError("federation signer did not answer")
        answer = proc.stdout.readline()
        if not answer:
            raise BrokenPipeError("federation signer closed")
        return answer

    def request(self, message: dict[str, Any]) -> dict[str, Any]:
        line = json.dumps(message, separators=(",", ":")).encode("ascii") + b"\n"
        with self._lock:
            try:
                raw = self._exchange(line)
            except (OSError, TimeoutError, ValueError):
                self._kill()
                try:
                    raw = self._exchange(line)
                except (OSError, TimeoutError, ValueError) as exc:
                    self._kill()
                    logger.error("Federation signer unavailable: %s", exc)
                    raise SignerUnavailable("signer_down") from exc
        try:
            answer = json.loads(raw)
        except ValueError as exc:
            raise SignerUnavailable("answer") from exc
        if not isinstance(answer, dict):
            raise SignerUnavailable("answer")
        if not answer.get("ok"):
            raise SignerUnavailable(str(answer.get("error") or "refused"))
        return answer


_helper: HelperBackend | None = None
_helper_lock = threading.Lock()


def _backend() -> _Backend:
    global _helper
    from ..infrastructure.system.privileged import _is_dev_host
    from . import service as S

    if _is_dev_host():
        return LocalBackend(S.state_dir())
    with _helper_lock:
        if _helper is None:
            _helper = HelperBackend(["doas", _PRIV_WRAPPER, "fed_signer"])
        return _helper


_override: _Backend | None = None
_cached: dict[str, Any] | None = None


def set_backend_for_tests(backend: _Backend | None) -> None:
    global _override, _cached
    _override = backend
    _cached = None


def _resolve() -> _Backend:
    return _override if _override is not None else _backend()


def _cacheable(backend: _Backend) -> bool:
    return isinstance(backend, HelperBackend)


def forget() -> None:
    global _cached
    _cached = None


def _key_of(answer: dict[str, Any], backend: _Backend) -> RouterKey | None:
    public = answer.get("public")
    if not public:
        return None
    try:
        return RouterKey(HybridPublicKey.from_json(public), backend)
    except FederationSignatureError as exc:
        raise SignerUnavailable("answer") from exc


def _state(backend: _Backend, op: str = "state") -> dict[str, Any]:
    global _cached
    if op == "state" and _cached is not None and _cacheable(backend):
        return _cached
    answer = backend.request({"op": op})
    if _cacheable(backend) and answer.get("public"):
        _cached = answer
    return answer


def state() -> dict[str, Any]:
    return _state(_resolve())


def current() -> RouterKey | None:
    backend = _resolve()
    return _key_of(_state(backend), backend)


def ensure() -> RouterKey:
    backend = _resolve()
    answer = _state(backend)
    if not answer.get("public"):
        answer = _state(backend, "ensure")
    key = _key_of(answer, backend)
    if key is None:
        raise SignerUnavailable("no_key")
    return key


def rotate(reason: str) -> dict[str, Any]:
    forget()
    try:
        return _resolve().request({"op": "rotate", "reason": reason})
    finally:
        forget()


def custody() -> str:
    return "root_signer" if isinstance(_resolve(), HelperBackend) else "process"
