from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest

from api.certificates import openssl_cli


@pytest.fixture
def captured_mode(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    seen: dict[str, Any] = {}

    def _capture(path: str, data: bytes, mode: str = "644") -> None:
        seen["path"] = path
        seen["data_len"] = len(data)
        seen["mode"] = mode

    monkeypatch.setattr(openssl_cli, "_write_file_privileged", _capture)
    return seen


async def _stub_run_openssl(args: list[str], **_kwargs: Any) -> Any:
    out_idx = args.index("-out")
    Path(args[out_idx + 1]).write_bytes(
        b"-----BEGIN STUB-----\nstub\n-----END STUB-----\n"
    )
    return None


def test_genpkey_mldsa65_writes_mode_640(
    tmp_path: Path,
    captured_mode: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(openssl_cli, "_run_openssl_async", _stub_run_openssl)

    out = tmp_path / "root_ca_pq.key"
    asyncio.run(openssl_cli.genpkey_mldsa65(out, b"passphrase"))

    assert captured_mode["mode"] == "640", (
        f"PQ ML-DSA-65 key must land at mode 640, got {captured_mode['mode']!r} "
        "— see regression context at top of this file"
    )
    assert captured_mode["path"] == str(out)


def test_genpkey_mlkem768_writes_mode_640(
    tmp_path: Path,
    captured_mode: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(openssl_cli, "_run_openssl_async", _stub_run_openssl)

    out = tmp_path / "kem.key"
    asyncio.run(openssl_cli.genpkey_mlkem768(out, b"passphrase"))

    assert captured_mode["mode"] == "640"
    assert captured_mode["path"] == str(out)
