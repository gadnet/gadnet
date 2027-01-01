from __future__ import annotations

import re
from pathlib import Path

import pytest

from api.certificates import openssl_cli
from api.certificates.internal_ca import InternalCAManager


async def _capture_crlnumber(monkeypatch, crl_number):
    seen: dict[str, str] = {}

    async def _fake_run(args, **_kw):
        cfg = Path(args[args.index("-config") + 1]).read_text()
        crlnumber_path = re.search(r"crlnumber = (.+)", cfg).group(1).strip()
        seen["crlnumber"] = Path(crlnumber_path).read_text().strip()
        Path(args[args.index("-out") + 1]).write_text("-----BEGIN X509 CRL-----\n")

    monkeypatch.setattr(openssl_cli, "_run_openssl_async", _fake_run)
    await openssl_cli.gen_empty_crl(
        ca_cert=Path("ca.crt"),
        ca_key=Path("ca.key"),
        out_crl=Path("out.crl"),
        passphrase=b"x",
        validity_days=1,
        crl_number=crl_number,
    )
    return seen["crlnumber"]


async def test_pq_crl_number_is_seeded_from_the_caller_in_even_length_hex(
    monkeypatch, tmp_path
):
    monkeypatch.chdir(tmp_path)
    n = 1_758_300_000_123_457
    expected = f"{n:X}"
    expected = ("0" + expected) if len(expected) % 2 else expected
    assert await _capture_crlnumber(monkeypatch, n) == expected
    assert await _capture_crlnumber(monkeypatch, 0xABC) == "0ABC"
    assert await _capture_crlnumber(monkeypatch, None) == "1000"


def test_allocate_crl_number_is_strictly_increasing_and_persisted(
    tmp_path, monkeypatch
):
    monkeypatch.chdir(tmp_path)
    manager = InternalCAManager()
    manager.crlnumber_file = tmp_path / "crlnumber.txt"
    written: list[int] = []
    monkeypatch.setattr(
        manager, "_persist_crlnumber", lambda v: written.append(v) or None
    )
    monkeypatch.setattr(
        manager, "_read_persisted_crlnumber", lambda: written[-1] if written else 0
    )
    first = manager._allocate_crl_number()
    written.append(first + 10**9)
    second = manager._allocate_crl_number()
    assert second > first + 10**9
    assert written[-1] == second


def test_pq_intermediate_carries_critical_name_constraints(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    manager = InternalCAManager()
    spec = manager._name_constraints_openssl_spec()
    assert spec, "derived NameConstraints came back empty"
    assert all(part.startswith("permitted;") for part in spec.split(","))
    assert any(part.startswith("permitted;DNS:") for part in spec.split(","))
    assert any(part.startswith("permitted;IP:") for part in spec.split(","))
    for part in spec.split(","):
        if part.startswith("permitted;IP:"):
            addr, mask = part[len("permitted;IP:") :].split("/")
            assert addr and mask

    block = manager._pq_intermediate_ext_conf(
        "http://gadnet/crl/root-pq.crl", "http://gadnet/pki/pq/root_ca.crt", spec
    )
    assert f"nameConstraints = critical, {spec}\n" in block
    assert "basicConstraints = critical, CA:TRUE, pathlen:0" in block


def test_pq_leaf_default_validity_matches_the_classical_clamp():
    from api.core.config import get_config

    assert get_config().security.CA_PQ_SERVER_VALIDITY_DAYS <= 100
