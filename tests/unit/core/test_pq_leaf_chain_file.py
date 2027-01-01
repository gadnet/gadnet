from __future__ import annotations

from unittest.mock import AsyncMock

from api.certificates import internal_ca as ica_mod
from api.certificates import openssl_cli
from api.certificates.internal_ca import InternalCAManager

LEAF = b"-----BEGIN CERTIFICATE-----\nLEAF\n-----END CERTIFICATE-----\n"
INTER = b"-----BEGIN CERTIFICATE-----\nINTER\n-----END CERTIFICATE-----\n"


async def test_pq_leaf_file_is_leaf_plus_intermediate_bytes(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    manager = InternalCAManager()
    manager.pq_server_key = tmp_path / "server_leaf_pq.key"
    manager.pq_server_cert = tmp_path / "server_leaf_pq.crt"
    manager.pq_intermediate_ca_cert = tmp_path / "intermediate_ca_pq.crt"
    manager.pq_intermediate_ca_key = tmp_path / "intermediate_ca_pq.key"
    manager.pq_intermediate_ca_cert.write_bytes(INTER)

    monkeypatch.setattr(manager, "_get_or_create_key_passphrase", lambda: b"pw")
    monkeypatch.setattr(openssl_cli, "genpkey_mldsa65", AsyncMock())
    monkeypatch.setattr(openssl_cli, "gen_csr_mldsa65", AsyncMock(return_value=b"CSR"))
    monkeypatch.setattr(
        openssl_cli, "sign_csr_with_pq_intermediate", AsyncMock(return_value=LEAF)
    )
    written: dict[str, bytes] = {}
    monkeypatch.setattr(
        ica_mod,
        "_write_file_privileged",
        lambda path, data, mode="644", **_: written.__setitem__(path, data),
    )

    await manager._create_pq_leaf_cert(force=True)

    assert written[str(manager.pq_server_cert)] == LEAF + INTER
