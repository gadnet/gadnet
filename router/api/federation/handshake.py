from __future__ import annotations

import hashlib
import json
import secrets
import ssl
from dataclasses import dataclass
from typing import Any

from .crypto import (
    FederationSignatureError,
    HybridPublicKey,
    Signer,
    b64d,
    b64e,
)
from .keystore import MAX_HISTORY_LINKS

LABEL_STREAM = b"gadnet-federation/stream/v1"
NONCE_BYTES = 32
MAX_MESSAGE_BYTES = 16384
MAX_SUCCESSION_BYTES = 98304
REFUSAL_CODES = frozenset(
    {
        "untrusted",
        "suspended",
        "passport_revoked",
        "revocation_stale",
        "passport_expired",
        "clock_untrusted",
        "not_offered",
        "target_unavailable",
        "busy",
        "protocol",
        "signature",
        "proxy_tls_required",
    }
)


class HandshakeError(ValueError):

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def certificate_sha256(der: bytes) -> str:
    return hashlib.sha256(der).hexdigest()


def pem_certificate_sha256(pem: bytes) -> str:
    text = pem.decode("ascii")
    start = text.find("-----BEGIN CERTIFICATE-----")
    end = text.find("-----END CERTIFICATE-----", start) if start != -1 else -1
    if start != -1 and end != -1:
        text = text[start : end + len("-----END CERTIFICATE-----")]
    der = ssl.PEM_cert_to_DER_cert(text)
    return certificate_sha256(der)


def new_nonce() -> str:
    return b64e(secrets.token_bytes(NONCE_BYTES))


def encode(message: dict[str, Any]) -> bytes:
    return json.dumps(message, sort_keys=True, separators=(",", ":")).encode("ascii")


def decode(
    data: bytes | str, expected: str, limit: int = MAX_MESSAGE_BYTES
) -> dict[str, Any]:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    if len(raw) > limit:
        raise HandshakeError("protocol")
    try:
        message = json.loads(raw)
    except ValueError as exc:
        raise HandshakeError("protocol") from exc
    if not isinstance(message, dict) or message.get("type") != expected:
        if isinstance(message, dict) and message.get("type") == "refused":
            code = str(message.get("reason", "refused"))
            raise HandshakeError(code if code in REFUSAL_CODES else "refused")
        raise HandshakeError("protocol")
    return message


def _nonce(value: Any) -> str:
    try:
        b64d(str(value), expected_len=NONCE_BYTES, field="nonce")
    except FederationSignatureError as exc:
        raise HandshakeError("protocol") from exc
    return str(value)


def _key(value: Any) -> HybridPublicKey:
    try:
        return HybridPublicKey.from_json(value)
    except FederationSignatureError as exc:
        raise HandshakeError("protocol") from exc


@dataclass(frozen=True)
class Transcript:
    server_cert: str
    client: str
    server: str
    client_nonce: str
    server_nonce: str
    service: str

    def bytes_for(self, role: str) -> bytes:
        return encode(
            {
                "role": role,
                "server_cert": self.server_cert,
                "client": self.client,
                "server": self.server,
                "client_nonce": self.client_nonce,
                "server_nonce": self.server_nonce,
                "service": self.service,
            }
        )


def _chain(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list) or len(value) > MAX_HISTORY_LINKS:
        raise HandshakeError("protocol")
    if not all(isinstance(item, dict) for item in value):
        raise HandshakeError("protocol")
    return value


def client_hello(
    key: Signer,
    service: str,
    expect: str | None = None,
    *,
    proxy_tls: bool = False,
) -> tuple[bytes, str]:
    nonce = new_nonce()
    message: dict[str, Any] = {
        "type": "hello",
        "v": 1,
        "router_key": key.public.to_json(),
        "nonce": nonce,
        "service": service,
    }
    if expect:
        message["expect"] = expect
    if proxy_tls:
        message["proxy_tls"] = True
    return encode(message), nonce


def message_type(raw: bytes | str) -> str:
    data = raw.encode("utf-8") if isinstance(raw, str) else raw
    if len(data) > MAX_SUCCESSION_BYTES:
        raise HandshakeError("protocol")
    try:
        message = json.loads(data)
    except ValueError as exc:
        raise HandshakeError("protocol") from exc
    if not isinstance(message, dict):
        raise HandshakeError("protocol")
    return str(message.get("type", ""))


def client_succession(links: list[dict[str, Any]]) -> bytes:
    return encode({"type": "succession", "chain": links[-MAX_HISTORY_LINKS:]})


def challenge_key(challenge_raw: bytes | str) -> tuple[str, list[dict[str, Any]]]:
    message = decode(challenge_raw, "challenge", MAX_SUCCESSION_BYTES)
    links = message.get("succession")
    return (
        _key(message.get("router_key")).fingerprint,
        _chain(links) if links is not None else [],
    )


def client_proof(
    key: Signer,
    challenge_raw: bytes | str,
    *,
    expected_server: str,
    observed_cert: str,
    client_nonce: str,
    service: str,
) -> bytes:
    message = decode(challenge_raw, "challenge", MAX_SUCCESSION_BYTES)
    server_key = _key(message.get("router_key"))
    if server_key.fingerprint != expected_server:
        raise HandshakeError("wrong_router")
    transcript = Transcript(
        server_cert=observed_cert,
        client=key.public.fingerprint,
        server=server_key.fingerprint,
        client_nonce=client_nonce,
        server_nonce=_nonce(message.get("nonce")),
        service=service,
    )
    try:
        server_key.verify(
            LABEL_STREAM, transcript.bytes_for("server"), message.get("signature")
        )
    except FederationSignatureError as exc:
        raise HandshakeError("signature") from exc
    signature = key.sign(LABEL_STREAM, transcript.bytes_for("client"))
    return encode({"type": "proof", "signature": signature})


@dataclass(frozen=True)
class ServerState:
    transcript: Transcript
    client_key: HybridPublicKey


def hello_client(hello_raw: bytes | str) -> str:
    message = decode(hello_raw, "hello")
    return _key(message.get("router_key")).fingerprint


def hello_expect(hello_raw: bytes | str) -> str | None:
    value = decode(hello_raw, "hello").get("expect")
    if isinstance(value, str) and len(value) == 64:
        return value
    return None


def hello_proxy_tls(hello_raw: bytes | str) -> bool:
    return decode(hello_raw, "hello").get("proxy_tls") is True


def key_unknown() -> bytes:
    return encode({"type": "key_unknown"})


def server_succession(raw: bytes | str) -> list[dict[str, Any]]:
    return _chain(decode(raw, "succession", MAX_SUCCESSION_BYTES).get("chain"))


def server_challenge(
    key: Signer,
    hello_raw: bytes | str,
    *,
    own_cert: str,
    succession: list[dict[str, Any]] | None = None,
) -> tuple[bytes, ServerState]:
    message = decode(hello_raw, "hello")
    if message.get("v") != 1:
        raise HandshakeError("protocol")
    client_key = _key(message.get("router_key"))
    service = str(message.get("service", ""))
    if not (len(service) == 8 and all(c in "0123456789abcdef" for c in service)):
        raise HandshakeError("protocol")
    nonce = new_nonce()
    transcript = Transcript(
        server_cert=own_cert,
        client=client_key.fingerprint,
        server=key.public.fingerprint,
        client_nonce=_nonce(message.get("nonce")),
        server_nonce=nonce,
        service=service,
    )
    signature = key.sign(LABEL_STREAM, transcript.bytes_for("server"))
    reply: dict[str, Any] = {
        "type": "challenge",
        "router_key": key.public.to_json(),
        "nonce": nonce,
        "signature": signature,
    }
    if succession:
        reply["succession"] = succession[-MAX_HISTORY_LINKS:]
    return encode(reply), ServerState(transcript=transcript, client_key=client_key)


def server_verify(state: ServerState, proof_raw: bytes | str) -> None:
    message = decode(proof_raw, "proof")
    try:
        state.client_key.verify(
            LABEL_STREAM,
            state.transcript.bytes_for("client"),
            message.get("signature"),
        )
    except FederationSignatureError as exc:
        raise HandshakeError("signature") from exc


def ready(mode: str | None = None) -> bytes:
    message: dict[str, Any] = {"type": "ready"}
    if mode:
        message["mode"] = mode
    return encode(message)


def ready_mode(raw: bytes | str) -> str | None:
    message = decode(raw, "ready")
    mode = message.get("mode")
    return "http_proxy" if mode == "http_proxy" else None


def refused(code: str) -> bytes:
    return encode(
        {"type": "refused", "reason": code if code in REFUSAL_CODES else "protocol"}
    )
