#!/usr/bin/env python3

import os
import stat
from pathlib import Path

from cryptography import x509
from cryptography.x509.oid import ExtensionOID

from ..core.config import IS_DEVELOPMENT, IS_WINDOWS
from ..infrastructure.logging.logger_factory import get_module_logger
from ..infrastructure.system.privileged import (
    PrivilegedOperationError,
    priv_chmod,
    priv_chown,
    priv_read,
    priv_write,
)

def _validate_key_permissions(key_path: str) -> bool:
    try:
        st = os.stat(key_path)
        mode = st.st_mode

        if mode & stat.S_IROTH:
            error_msg = f"SECURITY VIOLATION: Private key {key_path} is world-readable! Mode: {oct(mode)}"
            get_module_logger(__name__).error(error_msg)
            raise ValueError(error_msg)

        if mode & stat.S_IWOTH:
            error_msg = f"SECURITY VIOLATION: Private key {key_path} is world-writable! Mode: {oct(mode)}"
            get_module_logger(__name__).error(error_msg)
            raise ValueError(error_msg)

        if st.st_uid != 0:
            get_module_logger(__name__).warning(
                f"Private key {key_path} not owned by root (uid={st.st_uid}). "
                "This may be acceptable in development but not in production."
            )

        get_module_logger(__name__).debug(
            f"Private key {key_path} permissions validated: {oct(mode)}"
        )
        return True

    except FileNotFoundError:
        get_module_logger(__name__).warning(
            f"Cannot validate permissions - file not found: {key_path}"
        )
        return False
    except ValueError:
        raise
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error validating key permissions for {key_path}: {e}"
        )
        return False


def _fix_cert_permissions(key_path: str, cert_path: str):
    if IS_WINDOWS or IS_DEVELOPMENT:
        get_module_logger(__name__).debug(
            "Skipping privileged permission fix for certs (dev mode)"
        )
        return

    try:
        priv_chown("root:gadnet", key_path)
        priv_chown("root:gadnet", cert_path)

        priv_chmod("640", key_path)

        priv_chmod("644", cert_path)

        _validate_key_permissions(key_path)

        get_module_logger(__name__).info(
            f"Certificate permissions secured: {key_path} (640), {cert_path} (644)"
        )

    except ValueError as e:
        get_module_logger(__name__).error(
            f"SECURITY: Certificate permission validation failed: {e}"
        )
        raise
    except PrivilegedOperationError as e:
        get_module_logger(__name__).warning(
            f"Could not fix cert permissions via gadnet-priv: {e}"
        )


def _fix_cert_dir_permissions(cert_dir: str):
    if IS_WINDOWS or IS_DEVELOPMENT:
        get_module_logger(__name__).debug(
            f"Skipping privileged permission fix for {cert_dir} (dev mode)"
        )
        return

    try:
        priv_chown("root:gadnet", cert_dir)
        priv_chmod("750", cert_dir)
        get_module_logger(__name__).debug(f"Fixed directory permissions for {cert_dir}")
    except PrivilegedOperationError as e:
        get_module_logger(__name__).warning(
            f"Could not fix dir permissions via gadnet-priv, using fallback: {e}"
        )
        os.chmod(cert_dir, 0o750)


_ALLOWED_DIRS = ["/etc/gadnet/certs", "/etc/gadnet/ca", "/etc/gadnet/ssl"]

from api.core.config import _get_system_value

MAX_CERT_FILE_SIZE = _get_system_value("MAX_CERT_FILE_SIZE_KB", 64, int) * 1024

MAX_CERT_LEDGER_SIZE = _get_system_value("MAX_CERT_LEDGER_SIZE_KB", 1024, int) * 1024


def _validate_privileged_path(file_path: str) -> None:
    if IS_WINDOWS or IS_DEVELOPMENT:
        return

    resolved = Path(file_path).resolve()
    for allowed in _ALLOWED_DIRS:
        if str(resolved).startswith(str(Path(allowed).resolve())):
            return
    raise ValueError(
        f"SECURITY: Path traversal blocked - {file_path} is outside allowed directories"
    )


def _write_file_privileged(
    file_path: str, data: bytes, mode: str = "644", *, max_size: int | None = None
):
    _validate_privileged_path(file_path)
    limit = MAX_CERT_FILE_SIZE if max_size is None else max_size
    if len(data) > limit:
        raise ValueError(
            f"SECURITY: File size {len(data)} exceeds maximum allowed "
            f"{limit} bytes for {file_path}"
        )
    try:
        if IS_WINDOWS or IS_DEVELOPMENT:
            path = Path(file_path)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            get_module_logger(__name__).debug(f"Wrote file directly: {file_path}")
        else:
            priv_write(file_path, data, mode=mode, owner="root:gadnet")
            get_module_logger(__name__).debug(
                f"Wrote file via gadnet-priv: {file_path} (mode={mode})"
            )
    except Exception as e:
        get_module_logger(__name__).error(f"Failed to write file {file_path}: {e}")
        raise


def _read_file_privileged(file_path: str) -> bytes:
    _validate_privileged_path(file_path)
    try:
        if IS_WINDOWS or IS_DEVELOPMENT:
            path = Path(file_path)
            data = path.read_bytes()
            get_module_logger(__name__).debug(f"Read file directly: {file_path}")
            return data
        data = priv_read(file_path)
        get_module_logger(__name__).debug(f"Read file via gadnet-priv: {file_path}")
        return data

    except Exception as e:
        get_module_logger(__name__).error(f"Failed to read file {file_path}: {e}")
        raise


class CertificateValidator:

    @staticmethod
    def is_ca_certificate(cert: x509.Certificate) -> bool:
        try:
            basic_constraints = cert.extensions.get_extension_for_oid(
                ExtensionOID.BASIC_CONSTRAINTS
            )
            return basic_constraints.value.ca
        except x509.ExtensionNotFound:
            return False

    @staticmethod
    def validate_key_usage(cert: x509.Certificate) -> bool:
        try:
            key_usage = cert.extensions.get_extension_for_oid(
                ExtensionOID.KEY_USAGE
            ).value
        except x509.ExtensionNotFound:
            return False

        if key_usage.key_cert_sign or key_usage.crl_sign:
            return False

        return key_usage.digital_signature

    @staticmethod
    def validate_extended_key_usage(cert: x509.Certificate) -> bool:
        try:
            eku = cert.extensions.get_extension_for_oid(ExtensionOID.EXTENDED_KEY_USAGE)
            return x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH in eku.value
        except x509.ExtensionNotFound:
            return True

    @staticmethod
    def validate_certificate_policies(cert: x509.Certificate) -> bool:
        return True


__all__ = [
    "CertificateValidator",
    "_fix_cert_dir_permissions",
    "_fix_cert_permissions",
    "_read_file_privileged",
    "_validate_key_permissions",
    "_write_file_privileged",
]
