from __future__ import annotations

import datetime as dt
import os
import subprocess
from pathlib import Path

import pytest
from _cov_certificates_helpers import (
    cov_audit,  # noqa: F401
    csr_pem,
)
from cryptography import x509
from cryptography.x509.oid import NameOID

from api.certificates import openssl_cli as oc


class FakeOpenSSL:
    def __init__(self):
        self.calls: list[dict] = []
        self.fail = None
        self.list_stdout = "ML-DSA-65 ML-KEM-768 SLH-DSA-SHA2-128s"
        self.serial = "0A1B"
        self.subject = "/CN=leaf"
        self.ct_len = oc.ML_KEM_768_CIPHERTEXT_LEN
        self.ss_len = oc.ML_KEM_768_SHARED_SECRET_LEN
        self.raise_exc = None

    def __call__(
        self,
        argv,
        input=None,
        capture_output=True,
        timeout=None,
        check=False,
        pass_fds=(),
        text=False,
    ):
        if self.raise_exc is not None:
            raise self.raise_exc
        passphrase = None
        for fd in pass_fds or ():
            passphrase = os.read(fd, 4096)
        call = {"argv": list(argv), "pass": passphrase, "input": input}
        self.calls.append(call)
        if argv[1] == "list":
            return subprocess.CompletedProcess(argv, 0, self.list_stdout, "")
        if self.fail is not None:
            rc = self.fail(argv, passphrase)
            if rc:
                return subprocess.CompletedProcess(argv, rc, b"", b"boom error")
        stdout = b""
        if "-serial" in argv:
            stdout = f"serial={self.serial}\n".encode()
        elif "-subject" in argv:
            stdout = f"subject={self.subject}\n".encode()
        for flag in ("-out", "-respout"):
            if flag in argv:
                target = Path(argv[argv.index(flag) + 1])
                body = b"OUT-" + argv[1].encode()
                if "-encap" in argv:
                    body = b"c" * self.ct_len
                if "-decap" in argv:
                    body = b"s" * self.ss_len
                target.write_bytes(body)
        if "-secret" in argv:
            Path(argv[argv.index("-secret") + 1]).write_bytes(b"s" * self.ss_len)
        return subprocess.CompletedProcess(argv, 0, stdout, b"")


@pytest.fixture
def cli(monkeypatch, cov_audit):
    fake = FakeOpenSSL()
    monkeypatch.setattr(oc.subprocess, "run", fake)
    monkeypatch.setattr(oc, "_CLI_PROBE_CACHE", None)
    monkeypatch.setattr(oc, "_PQ_KEM_PROBE_CACHE", None)
    monkeypatch.setattr(oc, "_PQ_SLHDSA_PROBE_CACHE", None)
    monkeypatch.setattr(oc, "_PQ_KEYS_KNOWN_CURRENT", set())
    fake.audit = cov_audit
    return fake


PW = b"ab\ncd" + b"\x00" * 3 + b"z" * 24


def test_probes_cache_and_failures(cli, monkeypatch):
    assert oc.is_openssl_cli_pqc_available() is True
    assert oc.is_openssl_cli_mlkem_available() is True
    assert oc.is_openssl_cli_slhdsa_available() is True
    n = len(cli.calls)
    assert oc.is_openssl_cli_pqc_available() is True
    assert len(cli.calls) == n
    monkeypatch.setattr(oc, "_CLI_PROBE_CACHE", None)
    monkeypatch.setattr(oc, "_PQ_KEM_PROBE_CACHE", None)
    monkeypatch.setattr(oc, "_PQ_SLHDSA_PROBE_CACHE", None)
    cli.raise_exc = FileNotFoundError("openssl")
    assert oc.is_openssl_cli_pqc_available() is False
    assert oc.is_openssl_cli_mlkem_available() is False
    assert oc.is_openssl_cli_slhdsa_available() is False


def test_passphrase_forms():
    assert oc.cli_passphrase(b"\x01\xff") == b"01ff"
    assert oc.legacy_cli_effective_passphrase(b"ab\ncd") == b"ab"
    assert oc.legacy_cli_effective_passphrase(b"ab\x00cd\n") == b"ab"
    assert oc.legacy_cli_effective_passphrase(b"abcd") == b"abcd"
    assert oc.pq_key_password_candidates(PW) == [oc.cli_passphrase(PW), b"ab"]
    assert oc._is_read_only_pass_use(["pkey", "-passin", "fd:1"]) is True
    assert oc._is_read_only_pass_use(["genpkey", "-pass", "fd:1"]) is False


def test_effective_validity_days(monkeypatch):
    from api.core import clock_floor

    monkeypatch.setattr(
        clock_floor, "clock_floor", lambda: dt.datetime(2000, 1, 1, tzinfo=dt.UTC)
    )
    assert oc._effective_validity_days(10) == 10
    monkeypatch.setattr(
        clock_floor,
        "clock_floor",
        lambda: dt.datetime.now(dt.UTC) + dt.timedelta(days=5, hours=1),
    )
    assert oc._effective_validity_days(10) == 16


def test_error_message_shape():
    err = oc.OpenSSLCliError(["openssl", "req"], 2, "  bad thing \n")
    assert str(err) == "openssl req failed (rc=2): bad thing"
    assert "?" in str(oc.OpenSSLCliError([], 1, ""))


def test_run_openssl_pipes_hex_passphrase(cli):
    res = oc._run_openssl(["pkey", "-passin", "fd:{PASS_FD}"], passphrase=PW)
    assert res.returncode == 0
    call = cli.calls[-1]
    assert call["pass"] == oc.cli_passphrase(PW)
    assert "{PASS_FD}" not in " ".join(call["argv"])
    oc._run_openssl(["version"], stdin_bytes=b"in")
    assert cli.calls[-1]["pass"] is None and cli.calls[-1]["input"] == b"in"
    oc._run_openssl(["pkey"], raw_pass_pipe=b"raw\n")
    assert cli.calls[-1]["pass"] == b"raw\n"


def test_run_openssl_legacy_fallback_only_for_reads(cli):
    cli.fail = lambda argv, pw: 1 if pw == oc.cli_passphrase(PW) else 0
    oc._run_openssl(["pkey", "-passin", "fd:{PASS_FD}"], passphrase=PW)
    assert cli.calls[-1]["pass"] == b"ab\n"
    with pytest.raises(oc.OpenSSLCliError):
        oc._run_openssl(["genpkey", "-pass", "fd:{PASS_FD}"], passphrase=PW)
    cli.fail = lambda argv, pw: 1
    with pytest.raises(oc.OpenSSLCliError):
        oc._run_openssl(["pkey", "-passin", "fd:{PASS_FD}"], passphrase=b"plain")


def test_spawn_timeout(cli):
    cli.raise_exc = subprocess.TimeoutExpired(["openssl"], 1)
    with pytest.raises(oc.OpenSSLCliError) as ei:
        oc._spawn_openssl(["x"], pass_pipe=b"p", stdin_bytes=None, timeout=1)
    assert ei.value.returncode == -1 and "timeout" in ei.value.stderr


async def test_run_async_audits_failure(cli):
    cli.fail = lambda argv, pw: 3
    with pytest.raises(oc.OpenSSLCliError):
        await oc._run_openssl_async(["req", "-new"])
    kw = cli.audit.await_args.kwargs
    assert kw["event_type"] == "openssl_cli_failed"
    assert kw["details"]["subcommand"] == "req" and kw["details"]["returncode"] == 3
    cli.audit.side_effect = RuntimeError("audit down")
    with pytest.raises(oc.OpenSSLCliError):
        await oc._run_openssl_async(["req"])


def test_migrate_pq_key_passphrase_states(cli, tmp_path):
    key = tmp_path / "k.pem"
    assert oc.migrate_pq_key_passphrase(key, PW) == oc.PQ_KEY_PASSPHRASE_ABSENT
    key.write_text("KEY")
    assert oc.migrate_pq_key_passphrase(key, PW) == oc.PQ_KEY_PASSPHRASE_CURRENT
    n = len(cli.calls)
    assert oc.migrate_pq_key_passphrase(key, PW) == oc.PQ_KEY_PASSPHRASE_CURRENT
    assert len(cli.calls) == n

    key2 = tmp_path / "k2.pem"
    key2.write_text("KEY2")
    cli.fail = lambda argv, pw: 1
    assert oc.migrate_pq_key_passphrase(key2, PW) == oc.PQ_KEY_PASSPHRASE_UNREADABLE


def test_migrate_pq_key_passphrase_reencrypts(cli, tmp_path):
    key = tmp_path / "legacy.pem"
    key.write_text("LEGACY")
    current = oc.cli_passphrase(PW)

    def fail(argv, pw):
        if "-noout" in argv and pw == current and str(key) in argv:
            return 1
        return 0

    cli.fail = fail
    assert oc.migrate_pq_key_passphrase(key, PW) == oc.PQ_KEY_PASSPHRASE_MIGRATED
    assert key.read_bytes() == b"OUT-pkey"
    reencrypt = [c for c in cli.calls if "-aes-256-cbc" in c["argv"]][0]
    assert reencrypt["pass"] == b"ab\n" + current + b"\n"


def test_migrate_refuses_bad_copy(cli, tmp_path):
    key = tmp_path / "legacy.pem"
    key.write_text("LEGACY")
    current = oc.cli_passphrase(PW)
    cli.fail = lambda argv, pw: 1 if ("-noout" in argv and pw == current) else 0
    with pytest.raises(oc.OpenSSLCliError) as caught:
        oc.migrate_pq_key_passphrase(key, PW)
    assert "original left in place" in caught.value.stderr
    assert key.read_text() == "LEGACY"


async def test_migrate_async_audits(cli, tmp_path):
    key = tmp_path / "k.pem"
    key.write_text("KEY")
    cli.fail = lambda argv, pw: 1
    out = await oc.migrate_pq_key_passphrase_async(key, PW)
    assert out == oc.PQ_KEY_PASSPHRASE_UNREADABLE
    kw = cli.audit.await_args.kwargs
    assert kw["event_type"] == "pq_key_passphrase_unreadable"
    assert kw["details"]["legacy_passphrase_bytes"] == 2
    cli.audit.side_effect = RuntimeError("x")
    assert await oc.migrate_pq_key_passphrase_async(key, PW) == out


async def test_keygen_root_intermediate(cli, tmp_path):
    key = tmp_path / "root.key"
    await oc.genpkey_mldsa65(key, PW)
    assert key.read_bytes() == b"OUT-genpkey"
    assert cli.calls[-1]["argv"][3] == oc._PQ_KEY_ALGO

    root = tmp_path / "root.crt"
    await oc.req_selfsign_root(
        key, root, subject="/CN=R", passphrase=PW, validity_days=10, ext_conf="[v3_ca]"
    )
    argv = cli.calls[-1]["argv"]
    assert root.read_bytes() == b"OUT-req" and "-extensions" in argv
    await oc.req_selfsign_root(
        key, root, subject="/CN=R", passphrase=PW, validity_days=1
    )
    assert "-config" not in cli.calls[-1]["argv"]

    inter = tmp_path / "int.crt"
    await oc.req_sign_intermediate(
        int_key_path=key,
        int_csr_subject="/CN=I",
        int_passphrase=PW,
        ca_cert=root,
        ca_key=key,
        ca_passphrase=PW,
        out_cert=inter,
        validity_days=5,
        ext_conf="[v3_intermediate_ca]",
    )
    assert inter.read_bytes() == b"OUT-x509"
    sign = cli.calls[-1]["argv"]
    assert sign[sign.index("-extensions") + 1] == "v3_intermediate_ca"
    assert sign[sign.index("-set_serial") + 1].startswith("0x")
    await oc.req_sign_intermediate(
        int_key_path=key,
        int_csr_subject="/CN=I",
        int_passphrase=PW,
        ca_cert=root,
        ca_key=key,
        ca_passphrase=PW,
        out_cert=inter,
        validity_days=5,
    )
    assert "-extfile" not in cli.calls[-1]["argv"]


def test_crl_index_line():
    line = oc._build_pq_crl_index_line(255, "2026-01-02T03:04:05Z")
    assert line.startswith("R\t991231000000Z\t260102030405Z\tFF\t")
    naive = oc._build_pq_crl_index_line(1, "2026-01-02T03:04:05")
    assert "260102030405Z" in naive
    assert oc._build_pq_crl_index_line(1, "bad").count("\t") == 5
    assert oc._build_pq_crl_index_line(1, None).startswith("R\t")


async def test_crl_generation(cli, tmp_path, monkeypatch):
    seen = {}
    real_write = Path.write_text

    def spy(self, data, *a, **k):
        seen[self.name] = data
        return real_write(self, data, *a, **k)

    monkeypatch.setattr(Path, "write_text", spy)
    out = tmp_path / "x.crl"
    await oc.gen_empty_crl(
        ca_cert=tmp_path / "c",
        ca_key=tmp_path / "k",
        out_crl=out,
        passphrase=PW,
        validity_days=1,
        crl_number=0xABC,
    )
    assert out.read_bytes() == b"OUT-ca"
    assert seen["crlnumber"] == "0ABC\n" and seen["index.txt"] == ""
    await oc.gen_crl_with_revocations(
        ca_cert=tmp_path / "c",
        ca_key=tmp_path / "k",
        out_crl=out,
        passphrase=PW,
        validity_days=1,
        revocations=[{"serial": 16, "revoked_at": None}, {"no": "serial"}],
    )
    assert seen["crlnumber"] == "1000\n"
    assert "\t10\t" in seen["index.txt"] and seen["index.txt"].count("\n") == 1


async def test_csr_and_leaf_signing(cli, tmp_path):
    csr = await oc.gen_csr_mldsa65(
        key_path=tmp_path / "k",
        subject="/CN=l",
        sans=["DNS:a", "IP:1.2.3.4"],
        passphrase=PW,
    )
    assert csr == b"OUT-req"
    assert "subjectAltName = DNS:a,IP:1.2.3.4" in cli.calls[-1]["argv"]
    await oc.gen_csr_mldsa65(
        key_path=tmp_path / "k", subject="/CN=l", sans=[], passphrase=PW
    )
    assert "-addext" not in cli.calls[-1]["argv"]
    cert = await oc.sign_csr_with_pq_intermediate(
        csr_pem=csr_pem("original.lan").encode(),
        ca_cert=tmp_path / "c",
        ca_key=tmp_path / "k",
        passphrase=PW,
        validity_days=3,
        ext_conf="[v3_leaf]",
        subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "override.lan")]),
    )
    assert cert == b"OUT-x509" and "v3_leaf" in cli.calls[-1]["argv"]
    argv = cli.calls[-1]["argv"]
    assert "-force_pubkey" in argv and "-subj" not in argv
    await oc.sign_csr_with_pq_intermediate(
        csr_pem=b"CSR",
        ca_cert=tmp_path / "c",
        ca_key=tmp_path / "k",
        passphrase=PW,
        validity_days=3,
    )
    assert "-extfile" not in cli.calls[-1]["argv"]
    assert "-subj" not in cli.calls[-1]["argv"]
    assert "-force_pubkey" not in cli.calls[-1]["argv"]


def test_index_time_format():
    assert oc._to_openssl_index_time(None) == "200001010000Z"
    assert oc._to_openssl_index_time("junk") == "200001010000Z"
    assert oc._to_openssl_index_time("2026-03-04T05:06:07Z") == "260304050607Z"


async def test_ocsp_respond_index_rows(cli, tmp_path, monkeypatch):
    captured = {}
    real_write = Path.write_text

    def spy(self, data, *a, **k):
        captured[self.name] = data
        return real_write(self, data, *a, **k)

    monkeypatch.setattr(Path, "write_text", spy)
    resp = await oc.ocsp_respond_with_pq_intermediate(
        req_der=b"REQ",
        ca_cert=tmp_path / "c",
        ca_key=tmp_path / "k",
        passphrase=PW,
        leaf_cert=tmp_path / "leaf",
        validity_days=1,
        revoked=[
            {"serial": 0x0A1B, "revoked_at": "2026-01-01T00:00:00"},
            {"serial": 5},
            {"bad": 1},
        ],
    )
    assert resp == b"OUT-ocsp"
    rows = captured["index.txt"].splitlines()
    assert rows[0].startswith("R\t") and "\t0A1B\t" in rows[0]
    assert rows[0].endswith("/CN=leaf")
    assert rows[1].endswith("/CN=revoked-pq-leaf") and "\t5\t" in rows[1]

    cli.serial = "ZZ"
    cli.subject = ""
    await oc.ocsp_respond_with_pq_intermediate(
        req_der=b"REQ",
        ca_cert=tmp_path / "c",
        ca_key=tmp_path / "k",
        passphrase=PW,
        leaf_cert=tmp_path / "leaf",
        validity_days=1,
    )
    assert (
        captured["index.txt"].startswith("V\t")
        and "/CN=unknown" in captured["index.txt"]
    )

    cli.fail = lambda argv, pw: 1 if "-subject" in argv else 0
    await oc.ocsp_respond_with_pq_intermediate(
        req_der=b"REQ",
        ca_cert=tmp_path / "c",
        ca_key=tmp_path / "k",
        passphrase=PW,
        leaf_cert=tmp_path / "leaf",
        validity_days=1,
    )
    assert "/CN=unknown" in captured["index.txt"]


async def test_mlkem_operations(cli, tmp_path):
    key = tmp_path / "kem.key"
    await oc.genpkey_mlkem768(key, PW)
    assert key.read_bytes() == b"OUT-genpkey"
    pub = await oc.export_mlkem768_public(priv_path=key, passphrase=PW)
    assert pub == b"OUT-pkey"
    ct, ss = await oc.encap_mlkem768(b"PUB")
    assert len(ct) == 1088 and len(ss) == 32
    assert await oc.decap_mlkem768(priv_path=key, ciphertext=ct, passphrase=PW) == ss

    cli.ct_len = 10
    with pytest.raises(oc.OpenSSLCliError, match="ciphertext length"):
        await oc.encap_mlkem768(b"PUB")
    cli.ct_len, cli.ss_len = 1088, 5
    with pytest.raises(oc.OpenSSLCliError, match="shared-secret length"):
        await oc.encap_mlkem768(b"PUB")
    with pytest.raises(oc.OpenSSLCliError, match="shared-secret length"):
        await oc.decap_mlkem768(priv_path=key, ciphertext=b"c", passphrase=PW)


async def test_slhdsa_verify(cli, tmp_path):
    pub = tmp_path / "pub.pem"
    assert await oc.verify_slhdsa(b"", b"s", pub) is False
    assert await oc.verify_slhdsa(b"p", b"s", pub) is False
    pub.write_text("PUB")
    assert await oc.verify_slhdsa(b"payload", b"sig", pub) is True
    assert "-rawin" in cli.calls[-1]["argv"]
    cli.fail = lambda argv, pw: 1
    assert await oc.verify_slhdsa(b"payload", b"sig", pub) is False

    payload, sig = tmp_path / "p.bin", tmp_path / "p.sig"
    assert await oc.verify_slhdsa_file(payload, sig, tmp_path / "nokey") is False
    assert await oc.verify_slhdsa_file(payload, sig, pub) is False
    payload.write_bytes(b"data")
    assert await oc.verify_slhdsa_file(payload, sig, pub) is False
    sig.write_bytes(b"sig")
    cli.fail = None
    assert await oc.verify_slhdsa_file(payload, sig, pub) is True


@pytest.mark.parametrize("malformed", [False, True])
async def test_subject_override_requires_original_csr_proof(cli, tmp_path, malformed):
    import base64

    from cryptography.hazmat.primitives import serialization

    csr = x509.load_pem_x509_csr(csr_pem("original.lan").encode())
    der = bytearray(csr.public_bytes(serialization.Encoding.DER))
    der[-1] ^= 1
    bad = (
        b"-----BEGIN CERTIFICATE REQUEST-----\n"
        + base64.encodebytes(bytes(der))
        + b"-----END CERTIFICATE REQUEST-----\n"
    )
    with pytest.raises(ValueError):
        await oc.sign_csr_with_pq_intermediate(
            csr_pem=b"junk" if malformed else bad,
            ca_cert=tmp_path / "c",
            ca_key=tmp_path / "k",
            passphrase=PW,
            validity_days=3,
            subject=x509.Name(
                [x509.NameAttribute(NameOID.COMMON_NAME, "override.lan")]
            ),
        )
    assert cli.calls == []


def _install_distinct_retry_failures(monkeypatch, reverse=False):
    calls = []

    def run(argv, **kwargs):
        pipe = os.read(kwargs["pass_fds"][0], 4096)
        calls.append(pipe)
        errors = [b"entry 1: bad serial number length (3)", b"bad decrypt"]
        if reverse:
            errors.reverse()
        index = len(calls) - 1
        return subprocess.CompletedProcess(
            argv, 7 if index == 0 else 9, b"", errors[index]
        )

    monkeypatch.setattr(oc.subprocess, "run", run)
    return calls


@pytest.mark.parametrize("reverse", [False, True])
def test_failed_legacy_retry_preserves_primary_diagnostic(cli, monkeypatch, reverse):
    calls = _install_distinct_retry_failures(monkeypatch, reverse)
    with pytest.raises(oc.OpenSSLCliError) as caught:
        oc._run_openssl(["ca", "-gencrl", "-passin", "fd:{PASS_FD}"], passphrase=PW)
    assert caught.value.returncode == 7
    expected = "bad decrypt" if reverse else "entry 1: bad serial number length (3)"
    assert caught.value.stderr == expected
    assert "bad decrypt" in str(caught.value)
    assert "bad serial number length" in str(caught.value)
    assert isinstance(caught.value.__cause__, oc.OpenSSLCliError)
    assert caught.value.__cause__.returncode == 9
    assert calls == [
        oc.cli_passphrase(PW),
        oc.legacy_cli_effective_passphrase(PW) + b"\n",
    ]


@pytest.mark.parametrize("reverse", [False, True])
async def test_failed_legacy_retry_audits_primary_diagnostic(cli, monkeypatch, reverse):
    calls = _install_distinct_retry_failures(monkeypatch, reverse)
    with pytest.raises(oc.OpenSSLCliError) as caught:
        await oc._run_openssl_async(
            ["ca", "-gencrl", "-passin", "fd:{PASS_FD}"], passphrase=PW
        )
    assert caught.value.returncode == 7
    details = cli.audit.await_args.kwargs["details"]
    assert details["returncode"] == 7
    expected = "bad decrypt" if reverse else "entry 1: bad serial number length (3)"
    retry_expected = (
        "entry 1: bad serial number length (3)" if reverse else "bad decrypt"
    )
    assert details["stderr_head"] == expected
    assert details["legacy_retry_returncode"] == 9
    assert details["legacy_retry_stderr_head"] == retry_expected
    assert cli.audit.await_count == 1 and len(calls) == 2
