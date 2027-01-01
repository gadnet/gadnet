from __future__ import annotations

import asyncio
import logging
import os
import secrets
import subprocess
import tempfile
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from ..core.config import _get_system_value
from .utils import _write_file_privileged


def _effective_validity_days(validity_days: int) -> int:
    from datetime import UTC, datetime

    from ..core.clock_floor import clock_floor

    now = datetime.now(UTC)
    floor = clock_floor()
    if now >= floor:
        return validity_days
    drift_days = (floor - now).days + 1
    return validity_days + drift_days


_logger = logging.getLogger(__name__)

_CLI_PROBE_CACHE: bool | None = None
_PQ_KEM_PROBE_CACHE: bool | None = None
_PQ_SLHDSA_PROBE_CACHE: bool | None = None
_DEFAULT_TIMEOUT_S = 30
_PQ_KEY_ALGO = str(_get_system_value("CA_PQ_KEY_ALGO", "ML-DSA-65"))
_PQ_KEM_ALGO = "ML-KEM-768"
_SLHDSA_ALGO = "SLH-DSA-SHA2-128s"
_OPENSSL_BIN = "openssl"

ML_KEM_768_PUBLIC_KEY_LEN = 1184
ML_KEM_768_CIPHERTEXT_LEN = 1088
ML_KEM_768_SHARED_SECRET_LEN = 32


class OpenSSLCliError(RuntimeError):

    def __init__(self, argv: list[str], returncode: int, stderr: str) -> None:
        self.argv = argv
        self.returncode = returncode
        self.stderr = stderr
        super().__init__(
            f"openssl {argv[1] if len(argv) > 1 else '?'} failed "
            f"(rc={returncode}): {stderr.strip()[:200]}"
        )

    def __str__(self) -> str:
        message = super().__str__()
        retry = self.__cause__
        if isinstance(retry, OpenSSLCliError):
            return (
                f"{message}; legacy retry failed (rc={retry.returncode}): "
                f"{retry.stderr.strip()[:200]}"
            )
        return message


def is_openssl_cli_pqc_available() -> bool:
    global _CLI_PROBE_CACHE
    if _CLI_PROBE_CACHE is not None:
        return _CLI_PROBE_CACHE

    try:
        result = subprocess.run(
            [_OPENSSL_BIN, "list", "-signature-algorithms"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        _CLI_PROBE_CACHE = result.returncode == 0 and _PQ_KEY_ALGO in result.stdout
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        _CLI_PROBE_CACHE = False

    if _CLI_PROBE_CACHE:
        _logger.info("openssl CLI supports %s — PQ CA path enabled", _PQ_KEY_ALGO)
    else:
        _logger.info(
            "openssl CLI does not support %s — PQ CA path will be skipped",
            _PQ_KEY_ALGO,
        )
    return _CLI_PROBE_CACHE


def is_openssl_cli_mlkem_available() -> bool:
    global _PQ_KEM_PROBE_CACHE
    if _PQ_KEM_PROBE_CACHE is not None:
        return _PQ_KEM_PROBE_CACHE

    try:
        result = subprocess.run(
            [_OPENSSL_BIN, "list", "-kem-algorithms"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        _PQ_KEM_PROBE_CACHE = result.returncode == 0 and _PQ_KEM_ALGO in result.stdout
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        _PQ_KEM_PROBE_CACHE = False

    if _PQ_KEM_PROBE_CACHE:
        _logger.info("openssl CLI supports %s — PQ KEM substrate enabled", _PQ_KEM_ALGO)
    else:
        _logger.info(
            "openssl CLI does not support %s — PQ KEM substrate will be skipped",
            _PQ_KEM_ALGO,
        )
    return _PQ_KEM_PROBE_CACHE


def is_openssl_cli_slhdsa_available() -> bool:
    global _PQ_SLHDSA_PROBE_CACHE
    if _PQ_SLHDSA_PROBE_CACHE is not None:
        return _PQ_SLHDSA_PROBE_CACHE

    try:
        result = subprocess.run(
            [_OPENSSL_BIN, "list", "-signature-algorithms"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        _PQ_SLHDSA_PROBE_CACHE = (
            result.returncode == 0 and _SLHDSA_ALGO in result.stdout
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        _PQ_SLHDSA_PROBE_CACHE = False

    _logger.info(
        "openssl CLI %s %s",
        "supports" if _PQ_SLHDSA_PROBE_CACHE else "does not support",
        _SLHDSA_ALGO,
    )
    return _PQ_SLHDSA_PROBE_CACHE


async def _emit_failure_audit(
    argv: list[str], stderr: str, rc: int, *, retry_error: OpenSSLCliError | None = None
) -> None:
    try:
        from api.infrastructure.logging.audit_logger import audit_logger

        details: dict[str, str | int] = {
            "subcommand": argv[1] if len(argv) > 1 else "?",
            "returncode": rc,
            "stderr_head": stderr[:500],
            "finding": "PQC-A-ext-T1-2",
        }
        if retry_error is not None:
            details["legacy_retry_returncode"] = retry_error.returncode
            details["legacy_retry_stderr_head"] = retry_error.stderr[:500]
        await audit_logger.log_security_event(
            event_type="openssl_cli_failed",
            details=details,
            severity="high",
        )
    except Exception as exc:
        _logger.warning("openssl_cli failure audit emission failed: %s", exc)


def cli_passphrase(passphrase: bytes) -> bytes:
    return passphrase.hex().encode("ascii")


def legacy_cli_effective_passphrase(passphrase: bytes) -> bytes:
    cut = len(passphrase)
    for separator in (b"\n", b"\0"):
        index = passphrase.find(separator)
        if index != -1:
            cut = min(cut, index)
    return passphrase[:cut]


def pq_key_password_candidates(passphrase: bytes) -> list[bytes]:
    current = cli_passphrase(passphrase)
    legacy = legacy_cli_effective_passphrase(passphrase)
    return [current] if legacy == current else [current, legacy]


def _is_read_only_pass_use(args: list[str]) -> bool:
    return "-passin" in args and "-passout" not in args and "-pass" not in args


def _spawn_openssl(
    args: list[str],
    *,
    pass_pipe: bytes | None,
    stdin_bytes: bytes | None,
    timeout: int,
) -> subprocess.CompletedProcess[bytes]:
    argv = [_OPENSSL_BIN, *args]
    pass_fd_args: list[int] = []
    pass_read_fd: int | None = None

    if pass_pipe is not None:
        pass_read_fd, pass_write_fd = os.pipe()
        pass_fd_args.append(pass_read_fd)
        os.write(pass_write_fd, pass_pipe)
        os.close(pass_write_fd)
        argv = [
            arg.replace("{PASS_FD}", str(pass_read_fd)) if isinstance(arg, str) else arg
            for arg in argv
        ]

    try:
        result = subprocess.run(
            argv,
            input=stdin_bytes,
            capture_output=True,
            timeout=timeout,
            check=False,
            pass_fds=pass_fd_args,
        )
    except subprocess.TimeoutExpired as exc:
        raise OpenSSLCliError(argv, -1, f"timeout after {timeout}s: {exc}") from exc
    finally:
        if pass_read_fd is not None:
            try:
                os.close(pass_read_fd)
            except OSError:
                pass

    if result.returncode != 0:
        stderr_text = (result.stderr or b"").decode("utf-8", errors="replace")
        raise OpenSSLCliError(argv, result.returncode, stderr_text)

    return result


def _run_openssl(
    args: list[str],
    *,
    passphrase: bytes | None = None,
    stdin_bytes: bytes | None = None,
    timeout: int = _DEFAULT_TIMEOUT_S,
    raw_pass_pipe: bytes | None = None,
) -> subprocess.CompletedProcess[bytes]:
    if raw_pass_pipe is not None:
        return _spawn_openssl(
            args, pass_pipe=raw_pass_pipe, stdin_bytes=stdin_bytes, timeout=timeout
        )
    if passphrase is None:
        return _spawn_openssl(
            args, pass_pipe=None, stdin_bytes=stdin_bytes, timeout=timeout
        )

    try:
        return _spawn_openssl(
            args,
            pass_pipe=cli_passphrase(passphrase),
            stdin_bytes=stdin_bytes,
            timeout=timeout,
        )
    except OpenSSLCliError as primary_error:
        legacy = legacy_cli_effective_passphrase(passphrase)
        if not _is_read_only_pass_use(args) or legacy == cli_passphrase(passphrase):
            raise
        try:
            result = _spawn_openssl(
                args,
                pass_pipe=legacy + b"\n",
                stdin_bytes=stdin_bytes,
                timeout=timeout,
            )
        except OpenSSLCliError as retry_error:
            raise primary_error from retry_error
        _logger.warning(
            "openssl %s read a key still encrypted under the legacy truncated "
            "passphrase; it is re-encrypted on the next PQ CA bring-up",
            args[0] if args else "?",
        )
        return result


async def _run_openssl_async(
    args: list[str],
    *,
    passphrase: bytes | None = None,
    stdin_bytes: bytes | None = None,
    timeout: int = _DEFAULT_TIMEOUT_S,
) -> subprocess.CompletedProcess[bytes]:
    try:
        return await asyncio.to_thread(
            _run_openssl,
            args,
            passphrase=passphrase,
            stdin_bytes=stdin_bytes,
            timeout=timeout,
        )
    except OpenSSLCliError as exc:
        retry = exc.__cause__
        await _emit_failure_audit(
            exc.argv,
            exc.stderr,
            exc.returncode,
            retry_error=retry if isinstance(retry, OpenSSLCliError) else None,
        )
        raise


PQ_KEY_PASSPHRASE_ABSENT = "absent"
PQ_KEY_PASSPHRASE_CURRENT = "current"
PQ_KEY_PASSPHRASE_MIGRATED = "migrated"
PQ_KEY_PASSPHRASE_UNREADABLE = "unreadable"

_PQ_KEYS_KNOWN_CURRENT: set[tuple[str, int, int]] = set()


def _key_fingerprint(key_path: Path) -> tuple[str, int, int]:
    stat = key_path.stat()
    return (str(key_path), stat.st_mtime_ns, stat.st_size)


def _pq_key_decrypts(key_path: Path, pass_pipe: bytes) -> bool:
    try:
        _spawn_openssl(
            ["pkey", "-in", str(key_path), "-passin", "fd:{PASS_FD}", "-noout"],
            pass_pipe=pass_pipe,
            stdin_bytes=None,
            timeout=_DEFAULT_TIMEOUT_S,
        )
    except OpenSSLCliError:
        return False
    return True


def migrate_pq_key_passphrase(key_path: Path, passphrase: bytes) -> str:
    key_path = Path(key_path)
    if not key_path.exists():
        return PQ_KEY_PASSPHRASE_ABSENT
    if _key_fingerprint(key_path) in _PQ_KEYS_KNOWN_CURRENT:
        return PQ_KEY_PASSPHRASE_CURRENT

    current = cli_passphrase(passphrase)
    if _pq_key_decrypts(key_path, current):
        _PQ_KEYS_KNOWN_CURRENT.add(_key_fingerprint(key_path))
        return PQ_KEY_PASSPHRASE_CURRENT

    legacy = legacy_cli_effective_passphrase(passphrase)
    if not _pq_key_decrypts(key_path, legacy + b"\n"):
        return PQ_KEY_PASSPHRASE_UNREADABLE

    with tempfile.TemporaryDirectory() as tmp:
        os.chmod(tmp, 0o700)
        tmp_key = Path(tmp) / "key.pem"
        _spawn_openssl(
            [
                "pkey",
                "-in",
                str(key_path),
                "-passin",
                "fd:{PASS_FD}",
                "-aes-256-cbc",
                "-passout",
                "fd:{PASS_FD}",
                "-out",
                str(tmp_key),
            ],
            pass_pipe=legacy + b"\n" + current + b"\n",
            stdin_bytes=None,
            timeout=_DEFAULT_TIMEOUT_S,
        )
        if not _pq_key_decrypts(tmp_key, current):
            raise OpenSSLCliError(
                [_OPENSSL_BIN, "pkey"],
                -1,
                f"re-encrypted copy of {key_path} does not decrypt under the "
                "current passphrase form; original left in place",
            )
        data = tmp_key.read_bytes()

    _write_file_privileged(str(key_path), data, mode="640")
    _PQ_KEYS_KNOWN_CURRENT.add(_key_fingerprint(key_path))
    _logger.warning(
        "PQ key %s re-encrypted from the legacy truncated passphrase "
        "(%d of %d bytes) to the full one",
        key_path,
        len(legacy),
        len(passphrase),
    )
    return PQ_KEY_PASSPHRASE_MIGRATED


async def migrate_pq_key_passphrase_async(key_path: Path, passphrase: bytes) -> str:
    outcome = await asyncio.to_thread(migrate_pq_key_passphrase, key_path, passphrase)
    if outcome in (PQ_KEY_PASSPHRASE_MIGRATED, PQ_KEY_PASSPHRASE_UNREADABLE):
        try:
            from api.infrastructure.logging.audit_logger import audit_logger

            await audit_logger.log_security_event(
                event_type=(
                    "pq_key_passphrase_migrated"
                    if outcome == PQ_KEY_PASSPHRASE_MIGRATED
                    else "pq_key_passphrase_unreadable"
                ),
                details={
                    "key_path": str(key_path),
                    "legacy_passphrase_bytes": len(
                        legacy_cli_effective_passphrase(passphrase)
                    ),
                },
                severity=(
                    "medium" if outcome == PQ_KEY_PASSPHRASE_MIGRATED else "high"
                ),
            )
        except Exception as exc:
            _logger.warning("PQ key migration audit emission failed: %s", exc)
    return outcome


async def generate_temporary_mldsa65_key(key_path: Path, passphrase: bytes) -> None:
    await _run_openssl_async(
        [
            "genpkey",
            "-algorithm",
            _PQ_KEY_ALGO,
            "-aes-256-cbc",
            "-pass",
            "fd:{PASS_FD}",
            "-out",
            str(key_path),
        ],
        passphrase=passphrase,
    )


async def genpkey_mldsa65(out_path: Path, passphrase: bytes) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        os.chmod(tmp, 0o700)
        tmp_key = Path(tmp) / "key.pem"
        await generate_temporary_mldsa65_key(tmp_key, passphrase)
        data = tmp_key.read_bytes()
    _write_file_privileged(str(out_path), data, mode="640")
    _logger.info("Generated %s key: %s", _PQ_KEY_ALGO, out_path)


async def req_selfsign_root(
    key_path: Path,
    out_cert: Path,
    *,
    subject: str,
    passphrase: bytes,
    validity_days: int,
    ext_conf: str | None = None,
) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        os.chmod(tmp, 0o700)
        tmp_dir = Path(tmp)
        tmp_cert = tmp_dir / "root.crt"
        cfg_path = tmp_dir / "root.cnf"
        if ext_conf:
            cfg_path.write_text(ext_conf)

        args = [
            "req",
            "-x509",
            "-new",
            "-key",
            str(key_path),
            "-passin",
            "fd:{PASS_FD}",
            "-subj",
            subject,
            "-days",
            str(_effective_validity_days(validity_days)),
            "-out",
            str(tmp_cert),
            "-outform",
            "PEM",
        ]
        if ext_conf:
            args.extend(["-config", str(cfg_path), "-extensions", "v3_ca"])

        await _run_openssl_async(args, passphrase=passphrase)
        data = tmp_cert.read_bytes()
    _write_file_privileged(str(out_cert), data, mode="644")
    _logger.info("Self-signed %s Root CA: %s", _PQ_KEY_ALGO, out_cert)


async def req_sign_intermediate(
    *,
    int_key_path: Path,
    int_csr_subject: str,
    int_passphrase: bytes,
    ca_cert: Path,
    ca_key: Path,
    ca_passphrase: bytes,
    out_cert: Path,
    validity_days: int,
    ext_conf: str | None = None,
) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        os.chmod(tmp, 0o700)
        tmp_dir = Path(tmp)
        tmp_csr = tmp_dir / "intermediate.csr"
        tmp_cert = tmp_dir / "intermediate.crt"
        cfg_path = tmp_dir / "intermediate.cnf"
        if ext_conf:
            cfg_path.write_text(ext_conf)

        await _run_openssl_async(
            [
                "req",
                "-new",
                "-key",
                str(int_key_path),
                "-passin",
                "fd:{PASS_FD}",
                "-subj",
                int_csr_subject,
                "-out",
                str(tmp_csr),
            ],
            passphrase=int_passphrase,
        )

        sign_args = [
            "x509",
            "-req",
            "-in",
            str(tmp_csr),
            "-CA",
            str(ca_cert),
            "-CAkey",
            str(ca_key),
            "-passin",
            "fd:{PASS_FD}",
            "-set_serial",
            f"0x{secrets.randbits(159):x}",
            "-days",
            str(_effective_validity_days(validity_days)),
            "-out",
            str(tmp_cert),
            "-outform",
            "PEM",
        ]
        if ext_conf:
            sign_args.extend(
                ["-extfile", str(cfg_path), "-extensions", "v3_intermediate_ca"]
            )

        await _run_openssl_async(sign_args, passphrase=ca_passphrase)
        data = tmp_cert.read_bytes()
    _write_file_privileged(str(out_cert), data, mode="644")
    _logger.info("Signed %s Intermediate CA: %s", _PQ_KEY_ALGO, out_cert)


def _build_pq_crl_index_line(serial: int, revoked_at: str | None) -> str:
    from datetime import UTC, datetime, timedelta

    far_future = datetime(2099, 12, 31, tzinfo=UTC).strftime("%y%m%d%H%M%SZ")
    if revoked_at:
        try:
            rev_dt = datetime.fromisoformat(revoked_at.replace("Z", "+00:00"))
            if rev_dt.tzinfo is None:
                rev_dt = rev_dt.replace(tzinfo=UTC)
        except ValueError:
            rev_dt = datetime.now(UTC) - timedelta(seconds=1)
    else:
        rev_dt = datetime.now(UTC) - timedelta(seconds=1)
    rev_str = rev_dt.strftime("%y%m%d%H%M%SZ")
    serial_hex = f"{serial:X}"
    if len(serial_hex) % 2:
        serial_hex = "0" + serial_hex
    return (
        f"R\t{far_future}\t{rev_str}\t{serial_hex}\tunknown\t"
        f"/CN=revoked-pq-cert-{serial:X}\n"
    )


async def _run_pq_crl_gen(
    *,
    ca_cert: Path,
    ca_key: Path,
    out_crl: Path,
    passphrase: bytes,
    validity_days: int,
    index_lines: str,
    crl_number: int | None = None,
) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        os.chmod(tmp, 0o700)
        tmp_dir = Path(tmp)
        index_file = tmp_dir / "index.txt"
        index_file.write_text(index_lines)
        crlnumber_file = tmp_dir / "crlnumber"
        number = 0x1000 if crl_number is None else int(crl_number)
        digits = f"{number:X}"
        if len(digits) % 2:
            digits = "0" + digits
        crlnumber_file.write_text(digits + "\n")
        cfg_path = tmp_dir / "openssl-crl.cnf"
        cfg_path.write_text(
            "[ ca ]\n"
            "default_ca = CA_default\n\n"
            "[ CA_default ]\n"
            f"database = {index_file}\n"
            f"crlnumber = {crlnumber_file}\n"
            f"certificate = {ca_cert}\n"
            f"private_key = {ca_key}\n"
            f"default_crl_days = {validity_days}\n"
            "default_md = sha256\n"
            "policy = policy_any\n\n"
            "[ policy_any ]\n"
            "commonName = optional\n"
            "organizationName = optional\n"
            "countryName = optional\n"
        )
        tmp_crl = tmp_dir / "crl.pem"

        await _run_openssl_async(
            [
                "ca",
                "-config",
                str(cfg_path),
                "-gencrl",
                "-passin",
                "fd:{PASS_FD}",
                "-out",
                str(tmp_crl),
            ],
            passphrase=passphrase,
        )
        data = tmp_crl.read_bytes()
    _write_file_privileged(str(out_crl), data, mode="644")


async def gen_empty_crl(
    *,
    ca_cert: Path,
    ca_key: Path,
    out_crl: Path,
    passphrase: bytes,
    validity_days: int,
    crl_number: int | None = None,
) -> None:
    await _run_pq_crl_gen(
        ca_cert=ca_cert,
        ca_key=ca_key,
        out_crl=out_crl,
        passphrase=passphrase,
        validity_days=validity_days,
        index_lines="",
        crl_number=crl_number,
    )
    _logger.info("Generated empty %s CRL: %s", _PQ_KEY_ALGO, out_crl)


async def gen_crl_with_revocations(
    *,
    ca_cert: Path,
    ca_key: Path,
    out_crl: Path,
    passphrase: bytes,
    validity_days: int,
    revocations: list[dict],
    crl_number: int | None = None,
) -> None:
    index_lines = "".join(
        _build_pq_crl_index_line(int(r["serial"]), r.get("revoked_at"))
        for r in revocations
        if "serial" in r
    )
    await _run_pq_crl_gen(
        ca_cert=ca_cert,
        ca_key=ca_key,
        out_crl=out_crl,
        passphrase=passphrase,
        validity_days=validity_days,
        index_lines=index_lines,
        crl_number=crl_number,
    )
    _logger.info(
        "Generated %s CRL with %d revocations: %s",
        _PQ_KEY_ALGO,
        len(revocations),
        out_crl,
    )


async def gen_csr_mldsa65(
    *,
    key_path: Path,
    subject: str,
    sans: list[str],
    passphrase: bytes,
) -> bytes:
    with tempfile.TemporaryDirectory() as tmp:
        os.chmod(tmp, 0o700)
        tmp_csr = Path(tmp) / "leaf.csr"
        args = [
            "req",
            "-new",
            "-key",
            str(key_path),
            "-passin",
            "fd:{PASS_FD}",
            "-subj",
            subject,
            "-out",
            str(tmp_csr),
            "-outform",
            "PEM",
        ]
        if sans:
            args.extend(["-addext", f"subjectAltName = {','.join(sans)}"])
        await _run_openssl_async(args, passphrase=passphrase)
        return tmp_csr.read_bytes()


def _csr_for_subject_override(
    csr_pem: bytes, subject: x509.Name
) -> tuple[bytes, bytes]:
    csr = x509.load_pem_x509_csr(csr_pem)
    if not csr.is_signature_valid:
        raise ValueError("CSR signature verification failed")
    public_key = csr.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    template = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(subject)
        .sign(ec.generate_private_key(ec.SECP256R1()), hashes.SHA256())
    )
    return template.public_bytes(serialization.Encoding.PEM), public_key


async def sign_csr_with_pq_intermediate(
    *,
    csr_pem: bytes,
    ca_cert: Path,
    ca_key: Path,
    passphrase: bytes,
    validity_days: int,
    ext_conf: str | None = None,
    subject: x509.Name | None = None,
) -> bytes:
    with tempfile.TemporaryDirectory() as tmp:
        os.chmod(tmp, 0o700)
        tmp_dir = Path(tmp)
        tmp_csr = tmp_dir / "leaf.csr"
        tmp_cert = tmp_dir / "leaf.crt"
        public_key_path = None
        if subject is not None:
            csr_pem, public_key_pem = await asyncio.to_thread(
                _csr_for_subject_override, csr_pem, subject
            )
            public_key_path = tmp_dir / "subscriber.pub"
            public_key_path.write_bytes(public_key_pem)
        tmp_csr.write_bytes(csr_pem)
        cfg_path = tmp_dir / "leaf.cnf"
        if ext_conf:
            cfg_path.write_text(ext_conf)

        args = [
            "x509",
            "-req",
            "-in",
            str(tmp_csr),
            "-CA",
            str(ca_cert),
            "-CAkey",
            str(ca_key),
            "-passin",
            "fd:{PASS_FD}",
            "-set_serial",
            f"0x{secrets.randbits(159):x}",
            "-days",
            str(_effective_validity_days(validity_days)),
            "-out",
            str(tmp_cert),
            "-outform",
            "PEM",
        ]
        if public_key_path is not None:
            args.extend(["-force_pubkey", str(public_key_path)])
        if ext_conf:
            args.extend(["-extfile", str(cfg_path), "-extensions", "v3_leaf"])

        await _run_openssl_async(args, passphrase=passphrase)
        return tmp_cert.read_bytes()


def _to_openssl_index_time(value: object) -> str:
    if not value:
        return "200001010000Z"
    try:
        from datetime import datetime

        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return dt.strftime("%y%m%d%H%M%SZ")
    except (ValueError, TypeError):
        return "200001010000Z"


def _render_pq_ocsp_index(
    serial_hex: str, subject_dn: str, revoked: list[dict] | None
) -> str:
    revoked_by_serial: dict[int, str] = {}
    for entry in revoked or []:
        try:
            revoked_by_serial[int(entry["serial"])] = _to_openssl_index_time(
                entry.get("revoked_at")
            )
        except (KeyError, TypeError, ValueError):
            continue

    rows: list[str] = []
    try:
        leaf_serial_int = int(serial_hex, 16)
    except ValueError:
        leaf_serial_int = -1
    if leaf_serial_int in revoked_by_serial:
        rows.append(
            f"R\t270101000000Z\t{revoked_by_serial[leaf_serial_int]}\t"
            f"{serial_hex}\tunknown\t{subject_dn}\n"
        )
    else:
        rows.append(f"V\t270101000000Z\t\t{serial_hex}\tunknown\t{subject_dn}\n")
    for serial_int, revoked_at in revoked_by_serial.items():
        if serial_int == leaf_serial_int:
            continue
        rows.append(
            f"R\t270101000000Z\t{revoked_at}\t{serial_int:X}\tunknown\t/CN=revoked-pq-leaf\n"
        )
    return "".join(rows)


async def ocsp_respond_with_pq_intermediate(
    *,
    req_der: bytes,
    ca_cert: Path,
    ca_key: Path,
    passphrase: bytes,
    leaf_cert: Path,
    validity_days: int,
    revoked: list[dict] | None = None,
) -> bytes:
    serial_res = await _run_openssl_async(
        ["x509", "-in", str(leaf_cert), "-noout", "-serial"],
    )
    serial_hex = (
        serial_res.stdout.decode("ascii", errors="replace")
        .split("=", 1)[1]
        .strip()
        .upper()
    )

    subject_dn = "/CN=unknown"
    try:
        subject_res = await _run_openssl_async(
            [
                "x509",
                "-in",
                str(leaf_cert),
                "-noout",
                "-subject",
                "-nameopt",
                "compat",
            ],
        )
        parsed = (
            subject_res.stdout.decode("ascii", errors="replace")
            .split("=", 1)[1]
            .strip()
        )
        if parsed:
            subject_dn = parsed
    except (OpenSSLCliError, IndexError, UnicodeDecodeError) as exc:
        _logger.warning(
            "PQ OCSP: subject DN extraction from %s failed (%s); using %s",
            leaf_cert,
            exc,
            subject_dn,
        )

    with tempfile.TemporaryDirectory() as tmp:
        os.chmod(tmp, 0o700)
        tmp_dir = Path(tmp)
        index_file = tmp_dir / "index.txt"
        index_file.write_text(_render_pq_ocsp_index(serial_hex, subject_dn, revoked))
        req_file = tmp_dir / "req.der"
        req_file.write_bytes(req_der)
        resp_file = tmp_dir / "resp.der"

        await _run_openssl_async(
            [
                "ocsp",
                "-index",
                str(index_file),
                "-CA",
                str(ca_cert),
                "-rsigner",
                str(ca_cert),
                "-rkey",
                str(ca_key),
                "-passin",
                "fd:{PASS_FD}",
                "-reqin",
                str(req_file),
                "-respout",
                str(resp_file),
                "-ndays",
                str(_effective_validity_days(validity_days)),
            ],
            passphrase=passphrase,
        )
        return resp_file.read_bytes()


async def genpkey_mlkem768(out_path: Path, passphrase: bytes) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        os.chmod(tmp, 0o700)
        tmp_key = Path(tmp) / "kem.pem"
        await _run_openssl_async(
            [
                "genpkey",
                "-algorithm",
                _PQ_KEM_ALGO,
                "-aes-256-cbc",
                "-pass",
                "fd:{PASS_FD}",
                "-out",
                str(tmp_key),
            ],
            passphrase=passphrase,
        )
        data = tmp_key.read_bytes()
    _write_file_privileged(str(out_path), data, mode="640")
    _logger.info("Generated %s key: %s", _PQ_KEM_ALGO, out_path)


async def export_mlkem768_public(
    *,
    priv_path: Path,
    passphrase: bytes,
) -> bytes:
    with tempfile.TemporaryDirectory() as tmp:
        os.chmod(tmp, 0o700)
        tmp_pub = Path(tmp) / "pub.pem"
        await _run_openssl_async(
            [
                "pkey",
                "-in",
                str(priv_path),
                "-passin",
                "fd:{PASS_FD}",
                "-pubout",
                "-out",
                str(tmp_pub),
            ],
            passphrase=passphrase,
        )
        return tmp_pub.read_bytes()


async def encap_mlkem768(public_pem: bytes) -> tuple[bytes, bytes]:
    with tempfile.TemporaryDirectory() as tmp:
        os.chmod(tmp, 0o700)
        tmp_dir = Path(tmp)
        pub_file = tmp_dir / "peer-pub.pem"
        pub_file.write_bytes(public_pem)
        ct_file = tmp_dir / "ct.bin"
        ss_file = tmp_dir / "ss.bin"

        await _run_openssl_async(
            [
                "pkeyutl",
                "-encap",
                "-inkey",
                str(pub_file),
                "-pubin",
                "-out",
                str(ct_file),
                "-secret",
                str(ss_file),
            ],
        )
        ct = ct_file.read_bytes()
        ss = ss_file.read_bytes()

    if len(ct) != ML_KEM_768_CIPHERTEXT_LEN:
        raise OpenSSLCliError(
            ["pkeyutl", "-encap"],
            -1,
            f"ML-KEM-768 ciphertext length mismatch: expected "
            f"{ML_KEM_768_CIPHERTEXT_LEN}, got {len(ct)}",
        )
    if len(ss) != ML_KEM_768_SHARED_SECRET_LEN:
        raise OpenSSLCliError(
            ["pkeyutl", "-encap"],
            -1,
            f"ML-KEM-768 shared-secret length mismatch: expected "
            f"{ML_KEM_768_SHARED_SECRET_LEN}, got {len(ss)}",
        )
    return ct, ss


async def decap_mlkem768(
    *,
    priv_path: Path,
    ciphertext: bytes,
    passphrase: bytes,
) -> bytes:
    with tempfile.TemporaryDirectory() as tmp:
        os.chmod(tmp, 0o700)
        tmp_dir = Path(tmp)
        ct_file = tmp_dir / "ct.bin"
        ct_file.write_bytes(ciphertext)
        ss_file = tmp_dir / "ss.bin"

        await _run_openssl_async(
            [
                "pkeyutl",
                "-decap",
                "-inkey",
                str(priv_path),
                "-passin",
                "fd:{PASS_FD}",
                "-in",
                str(ct_file),
                "-out",
                str(ss_file),
            ],
            passphrase=passphrase,
        )
        ss = ss_file.read_bytes()

    if len(ss) != ML_KEM_768_SHARED_SECRET_LEN:
        raise OpenSSLCliError(
            ["pkeyutl", "-decap"],
            -1,
            f"ML-KEM-768 shared-secret length mismatch: expected "
            f"{ML_KEM_768_SHARED_SECRET_LEN}, got {len(ss)}",
        )
    return ss


async def verify_slhdsa(
    payload: bytes,
    signature: bytes,
    public_key_path: Path,
) -> bool:
    if not payload or not signature:
        return False
    if not public_key_path.exists():
        _logger.error(
            "SLH-DSA public key missing at %s - refusing to verify update artifact",
            public_key_path,
        )
        return False

    with tempfile.TemporaryDirectory() as tmp:
        os.chmod(tmp, 0o700)
        tmp_dir = Path(tmp)
        payload_file = tmp_dir / "payload.bin"
        sig_file = tmp_dir / "payload.sig"
        payload_file.write_bytes(payload)
        sig_file.write_bytes(signature)

        return await _verify_slhdsa_paths(payload_file, sig_file, public_key_path)


async def verify_slhdsa_file(
    payload_path: Path,
    sig_path: Path,
    public_key_path: Path,
) -> bool:
    if not public_key_path.exists():
        _logger.error(
            "SLH-DSA public key missing at %s - refusing to verify update artifact",
            public_key_path,
        )
        return False
    try:
        if not payload_path.is_file() or payload_path.stat().st_size == 0:
            _logger.error("SLH-DSA payload %s is missing or empty", payload_path)
            return False
        if not sig_path.is_file() or sig_path.stat().st_size == 0:
            _logger.error("SLH-DSA signature %s is missing or empty", sig_path)
            return False
    except OSError:
        _logger.exception("SLH-DSA payload or signature could not be stat'ed")
        return False

    return await _verify_slhdsa_paths(payload_path, sig_path, public_key_path)


async def _verify_slhdsa_paths(
    payload_file: Path,
    sig_file: Path,
    public_key_path: Path,
) -> bool:
    try:
        await _run_openssl_async(
            [
                "pkeyutl",
                "-verify",
                "-pubin",
                "-inkey",
                str(public_key_path),
                "-rawin",
                "-in",
                str(payload_file),
                "-sigfile",
                str(sig_file),
            ]
        )
    except OpenSSLCliError:
        return False
    except Exception:  # pragma: no cover
        _logger.exception("Unexpected error verifying SLH-DSA signature")
        return False

    return True
