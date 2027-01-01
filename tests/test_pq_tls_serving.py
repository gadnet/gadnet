from __future__ import annotations

import ssl
import subprocess
import sys
import types
from pathlib import Path

import pytest


def _openssl_pqc_available() -> bool:
    try:
        result = subprocess.run(
            ["openssl", "list", "-signature-algorithms"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        return result.returncode == 0 and "ML-DSA-65" in result.stdout
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return False


requires_openssl_pqc = pytest.mark.skipif(
    not _openssl_pqc_available(),
    reason="openssl CLI lacks ML-DSA-65 (need OpenSSL >=3.5 from @edge-main)",
)


def _new_server_ctx() -> ssl.SSLContext:
    return ssl.create_default_context(purpose=ssl.Purpose.CLIENT_AUTH)


def _make_stub_sslobj(ctx: ssl.SSLContext | None = None) -> types.SimpleNamespace:
    return types.SimpleNamespace(context=ctx if ctx is not None else _new_server_ctx())


def test_sni_callback_swaps_to_pq_context_for_pq_hostname() -> None:
    from api.certificates.ssl_manager import install_pq_sni_callback

    classical_ctx = _new_server_ctx()
    pq_ctx = _new_server_ctx()
    install_pq_sni_callback(classical_ctx, pq_ctx, frozenset({"admin-pq.gadnet"}))

    sslobj = _make_stub_sslobj(classical_ctx)
    original_context = sslobj.context
    rc = classical_ctx.sni_callback(sslobj, "admin-pq.gadnet", classical_ctx)

    assert rc is None
    assert sslobj.context is pq_ctx
    assert sslobj.context is not original_context


def test_sni_callback_leaves_classical_context_for_other_hostnames() -> None:
    from api.certificates.ssl_manager import install_pq_sni_callback

    classical_ctx = _new_server_ctx()
    pq_ctx = _new_server_ctx()
    install_pq_sni_callback(classical_ctx, pq_ctx, frozenset({"admin-pq.gadnet"}))

    sslobj = _make_stub_sslobj(classical_ctx)
    original_context = sslobj.context
    classical_ctx.sni_callback(sslobj, "admin.gadnet", classical_ctx)
    assert sslobj.context is original_context


def test_sni_callback_does_not_raise_on_none_hostname() -> None:
    from api.certificates.ssl_manager import install_pq_sni_callback

    classical_ctx = _new_server_ctx()
    pq_ctx = _new_server_ctx()
    install_pq_sni_callback(classical_ctx, pq_ctx, frozenset({"admin-pq.gadnet"}))

    sslobj = _make_stub_sslobj(classical_ctx)
    rc = classical_ctx.sni_callback(sslobj, None, classical_ctx)
    assert rc is None


def test_sni_callback_returns_none_when_attribute_setter_raises() -> None:
    from api.certificates.ssl_manager import install_pq_sni_callback

    classical_ctx = _new_server_ctx()
    pq_ctx = _new_server_ctx()
    install_pq_sni_callback(classical_ctx, pq_ctx, frozenset({"admin-pq.gadnet"}))

    class BrokenSSLObj:
        @property
        def context(self) -> ssl.SSLContext:
            return classical_ctx

        @context.setter
        def context(self, _value: ssl.SSLContext) -> None:
            raise RuntimeError("simulated context-swap failure")

    rc = classical_ctx.sni_callback(BrokenSSLObj(), "admin-pq.gadnet", classical_ctx)
    assert rc is None


def test_build_pq_ssl_context_returns_none_when_files_missing(tmp_path: Path) -> None:
    from api.certificates.ssl_manager import build_pq_ssl_context, get_pq_ssl_context

    ctx = build_pq_ssl_context(
        cert_path=str(tmp_path / "missing.crt"),
        key_path=str(tmp_path / "missing.key"),
        passphrase=b"x" * 32,
    )
    assert ctx is None
    assert get_pq_ssl_context() is None


@requires_openssl_pqc
def test_build_pq_ssl_context_loads_real_mldsa65_leaf(tmp_path: Path) -> None:
    import asyncio

    from api.certificates.openssl_cli import genpkey_mldsa65, req_selfsign_root
    from api.certificates.ssl_manager import build_pq_ssl_context, get_pq_ssl_context

    key_path = tmp_path / "leaf.key"
    cert_path = tmp_path / "leaf.crt"
    passphrase = b"P" * 32

    async def _do() -> None:
        await genpkey_mldsa65(key_path, passphrase)
        await req_selfsign_root(
            key_path,
            cert_path,
            subject="/C=PL/O=test/CN=admin-pq.gadnet",
            passphrase=passphrase,
            validity_days=7,
            ext_conf=(
                "[ req ]\n"
                "distinguished_name = req_distinguished_name\n"
                "prompt = no\n\n"
                "[ req_distinguished_name ]\n"
                "[ v3_ca ]\n"
                "basicConstraints = critical, CA:FALSE\n"
                "keyUsage = critical, digitalSignature\n"
                "extendedKeyUsage = serverAuth\n"
            ),
        )

    asyncio.run(_do())
    ctx = build_pq_ssl_context(
        cert_path=str(cert_path),
        key_path=str(key_path),
        passphrase=passphrase,
    )
    assert ctx is not None
    assert get_pq_ssl_context() is ctx


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))
