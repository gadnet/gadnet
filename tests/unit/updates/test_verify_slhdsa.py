from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest

from api.certificates.openssl_cli import (
    OpenSSLCliError,
    verify_slhdsa,
    verify_slhdsa_file,
)


@pytest.fixture
def pubkey(tmp_path: Path) -> Path:
    key = tmp_path / "release-public-key-slhdsa.pem"
    key.write_text("-----BEGIN PUBLIC KEY-----\nstub\n-----END PUBLIC KEY-----\n")
    return key


@pytest.mark.asyncio
async def test_missing_public_key_fails_closed(tmp_path: Path) -> None:
    absent = tmp_path / "not-there.pem"
    assert await verify_slhdsa(b"payload", b"sig", absent) is False


@pytest.mark.asyncio
async def test_empty_payload_or_signature_is_rejected(pubkey: Path) -> None:
    assert await verify_slhdsa(b"", b"sig", pubkey) is False
    assert await verify_slhdsa(b"payload", b"", pubkey) is False


@pytest.mark.asyncio
async def test_openssl_failure_returns_false(pubkey: Path) -> None:
    failing = AsyncMock(side_effect=OpenSSLCliError(["openssl"], 1, "bad signature"))
    with patch("api.certificates.openssl_cli._run_openssl_async", failing):
        assert await verify_slhdsa(b"payload", b"sig", pubkey) is False


@pytest.mark.asyncio
async def test_success_returns_true(pubkey: Path) -> None:
    with patch("api.certificates.openssl_cli._run_openssl_async", AsyncMock()):
        assert await verify_slhdsa(b"payload", b"sig", pubkey) is True


@pytest.mark.asyncio
async def test_argv_matches_the_documented_verify_command(pubkey: Path) -> None:
    runner = AsyncMock()
    with patch("api.certificates.openssl_cli._run_openssl_async", runner):
        await verify_slhdsa(b"payload", b"sig", pubkey)

    argv = runner.await_args.args[0]

    assert argv[0] == "pkeyutl"
    assert "-verify" in argv
    assert "-pubin" in argv
    assert "-rawin" in argv, (
        "-rawin is mandatory: SLH-DSA signs the whole message. Without it "
        "openssl verifies a digest instead and would still exit 0."
    )
    assert argv[argv.index("-inkey") + 1] == str(pubkey)
    assert "-in" in argv and "-sigfile" in argv


@pytest.mark.asyncio
async def test_payload_and_signature_files_are_cleaned_up(pubkey: Path) -> None:
    captured: dict[str, str] = {}

    async def _capture(args, **_kwargs):
        captured["payload"] = args[args.index("-in") + 1]
        captured["sig"] = args[args.index("-sigfile") + 1]

    with patch("api.certificates.openssl_cli._run_openssl_async", _capture):
        assert await verify_slhdsa(b"payload", b"sig", pubkey) is True

    assert not Path(captured["payload"]).exists()
    assert not Path(captured["sig"]).exists()


@pytest.fixture
def signed_pair(tmp_path: Path) -> tuple[Path, Path]:
    payload = tmp_path / "api-2.0.1.tar.gz"
    signature = tmp_path / "api-2.0.1.tar.gz.slhdsa.sig"
    payload.write_bytes(b"bundle-bytes")
    signature.write_bytes(b"signature-bytes")
    return payload, signature


@pytest.mark.asyncio
async def test_file_variant_verifies_the_file_in_place(
    pubkey: Path, signed_pair: tuple[Path, Path]
) -> None:
    payload, signature = signed_pair
    runner = AsyncMock()
    with patch("api.certificates.openssl_cli._run_openssl_async", runner):
        assert await verify_slhdsa_file(payload, signature, pubkey) is True

    argv = runner.await_args.args[0]
    assert argv[argv.index("-in") + 1] == str(payload)
    assert argv[argv.index("-sigfile") + 1] == str(signature)
    assert "-rawin" in argv, "SLH-DSA signs the whole message"
    assert payload.exists() and signature.exists(), "the caller owns both paths"


@pytest.mark.asyncio
async def test_file_variant_fails_closed_without_the_trust_anchor(
    tmp_path: Path, signed_pair: tuple[Path, Path]
) -> None:
    payload, signature = signed_pair
    assert (
        await verify_slhdsa_file(payload, signature, tmp_path / "absent.pem") is False
    )


@pytest.mark.asyncio
async def test_file_variant_refuses_a_missing_or_empty_payload(
    pubkey: Path, tmp_path: Path, signed_pair: tuple[Path, Path]
) -> None:
    payload, signature = signed_pair

    empty = tmp_path / "empty.tar.gz"
    empty.write_bytes(b"")
    assert await verify_slhdsa_file(empty, signature, pubkey) is False
    assert (
        await verify_slhdsa_file(tmp_path / "gone.tar.gz", signature, pubkey) is False
    )

    empty_sig = tmp_path / "empty.sig"
    empty_sig.write_bytes(b"")
    assert await verify_slhdsa_file(payload, empty_sig, pubkey) is False


@pytest.mark.asyncio
async def test_file_variant_returns_false_when_openssl_rejects(
    pubkey: Path, signed_pair: tuple[Path, Path]
) -> None:
    payload, signature = signed_pair
    failing = AsyncMock(side_effect=OpenSSLCliError(["openssl"], 1, "bad signature"))
    with patch("api.certificates.openssl_cli._run_openssl_async", failing):
        assert await verify_slhdsa_file(payload, signature, pubkey) is False


@pytest.mark.asyncio
async def test_both_entry_points_run_the_same_command(
    pubkey: Path, signed_pair: tuple[Path, Path]
) -> None:
    payload, signature = signed_pair
    seen: list[list[str]] = []

    async def _capture(args, **_kwargs):
        seen.append(list(args))

    with patch("api.certificates.openssl_cli._run_openssl_async", _capture):
        await verify_slhdsa(payload.read_bytes(), signature.read_bytes(), pubkey)
        await verify_slhdsa_file(payload, signature, pubkey)

    def _shape(argv: list[str]) -> list[str]:
        return [
            a for a in argv if not (a.startswith(("/", "\\")) or Path(a).is_absolute())
        ]

    assert _shape(seen[0]) == _shape(seen[1])
