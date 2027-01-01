from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from api.updates.keyset import TrustedKey, TrustStore, verify_with_any

NOW = datetime(2026, 9, 1, tzinfo=UTC)
PAYLOAD = b"{}"
SIGNATURE = b"sig"


def _key(name: str, status: str = "current", anchor: bool = False) -> TrustedKey:
    return TrustedKey(
        id=f"sha256:{name * 8:0<64}"[:71],
        algorithm="SLH-DSA-SHA2-128s",
        path=Path(f"/etc/gadnet/release-keys/{name}.pem"),
        status=status,
        is_anchor=anchor,
    )


class _Verifier:

    def __init__(self, accepts: Path | None):
        self.accepts = accepts
        self.tried: list[Path] = []

    async def __call__(self, payload: bytes, signature: bytes, path: Path) -> bool:
        self.tried.append(path)
        return path == self.accepts


@pytest.mark.asyncio
async def test_returns_the_key_that_verified():
    good = _key("b")
    verifier = _Verifier(good.path)
    result = await verify_with_any(
        PAYLOAD, SIGNATURE, [_key("a"), good], verifier=verifier
    )
    assert result is good


@pytest.mark.asyncio
async def test_none_when_no_candidate_verifies():
    verifier = _Verifier(Path("/nowhere.pem"))
    result = await verify_with_any(
        PAYLOAD, SIGNATURE, [_key("a"), _key("b")], verifier=verifier
    )
    assert result is None
    assert len(verifier.tried) == 2


@pytest.mark.asyncio
async def test_stops_at_the_first_success():
    first = _key("a")
    verifier = _Verifier(first.path)
    await verify_with_any(PAYLOAD, SIGNATURE, [first, _key("b")], verifier=verifier)
    assert verifier.tried == [first.path]


@pytest.mark.asyncio
async def test_a_raising_verifier_does_not_hide_the_next_key():
    good = _key("b")

    class Flaky(_Verifier):
        async def __call__(self, payload, signature, path):
            self.tried.append(path)
            if path != good.path:
                raise OSError("openssl exploded")
            return True

    verifier = Flaky(good.path)
    result = await verify_with_any(
        PAYLOAD, SIGNATURE, [_key("a"), good], verifier=verifier
    )
    assert result is good


@pytest.mark.asyncio
async def test_max_keys_bounds_the_subprocesses_a_document_can_trigger():
    candidates = [_key(chr(ord("a") + i)) for i in range(8)]
    verifier = _Verifier(Path("/nowhere.pem"))
    await verify_with_any(PAYLOAD, SIGNATURE, candidates, verifier=verifier, max_keys=3)
    assert len(verifier.tried) == 3


@pytest.mark.asyncio
async def test_empty_payload_or_signature_never_reaches_the_verifier():
    verifier = _Verifier(Path("/anything.pem"))
    assert await verify_with_any(b"", SIGNATURE, [_key("a")], verifier=verifier) is None
    assert await verify_with_any(PAYLOAD, b"", [_key("a")], verifier=verifier) is None
    assert verifier.tried == []


def test_candidate_order_puts_current_first_then_next_then_the_anchor():
    store = TrustStore(
        keys=(
            _key("z", status="next"),
            _key("y", anchor=True),
            _key("x", status="current"),
        ),
        sequence=2,
    )
    order = [k.path.stem for k in store.candidates(NOW)]
    assert order == ["x", "z", "y"]


def test_retired_and_revoked_keys_are_never_offered_as_candidates():
    store = TrustStore(
        keys=(
            _key("a", status="retired"),
            _key("b", status="revoked"),
            _key("c", status="current"),
        ),
        sequence=2,
    )
    assert [k.path.stem for k in store.candidates(NOW)] == ["c"]
