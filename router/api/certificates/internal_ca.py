#!/usr/bin/env python3

import asyncio
import ipaddress
import json
import os
import re
import subprocess
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import aiofiles
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from ..core.clock_floor import certificate_validity_window
from ..core.config import IS_DEVELOPMENT, IS_WINDOWS, _get_system_value, get_config
from ..core.database import db
from ..infrastructure.logging.logger_factory import get_module_logger
from .owned_operation import OwnedOperationCancelled, drain_owned
from .utils import (
    MAX_CERT_LEDGER_SIZE,
    _read_file_privileged,
    _write_file_privileged,
)

_audit_silent_logger = get_module_logger(__name__)
_CERT_LEDGER_LOCK = threading.RLock()

_DNS_LABEL_RE = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)$")


def load_client_signing_material(ca_manager) -> tuple[x509.Certificate, Any, str]:
    cert_path = ca_manager.intermediate_ca_cert
    key_path = ca_manager.intermediate_ca_key
    if not cert_path.exists() or not key_path.exists():
        raise ValueError("Intermediate CA not found")

    ca_dir = ca_manager.ca_dir.resolve()
    cert_path = cert_path.resolve()
    key_path = key_path.resolve()
    if not cert_path.is_relative_to(ca_dir):
        raise ValueError("Invalid certificate path")
    if not key_path.is_relative_to(ca_dir):
        raise ValueError("Invalid key path")

    ca_cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    root_path = ca_manager.root_ca_cert
    chain = [ca_cert]
    if root_path.exists():
        resolved_root = root_path.resolve()
        if resolved_root.is_relative_to(ca_dir):
            root = x509.load_pem_x509_certificate(resolved_root.read_bytes())
            try:
                ca_cert.verify_directly_issued_by(root)
            except (ValueError, InvalidSignature) as exc:
                raise ValueError("Intermediate CA does not match root CA") from exc
            chain.append(root)
        else:
            get_module_logger(__name__).warning("Skipping root CA outside CA directory")

    ca_key = ca_manager._load_private_key_with_migration(key_path)
    key_format = (
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    if ca_cert.public_key().public_bytes(
        *key_format
    ) != ca_key.public_key().public_bytes(*key_format):
        raise ValueError("Intermediate CA certificate and key do not match")

    ca_chain = b"".join(cert.public_bytes(serialization.Encoding.PEM) for cert in chain)
    return ca_cert, ca_key, ca_chain.decode("ascii")


def _is_dns_hostname(name: str) -> bool:
    if not name or len(name) > 253:
        return False
    return all(_DNS_LABEL_RE.match(label) for label in name.rstrip(".").split("."))


def _leaf_key_usage(public_key: Any) -> x509.KeyUsage:
    is_rsa = isinstance(public_key, rsa.RSAPublicKey)
    return x509.KeyUsage(
        digital_signature=True,
        key_encipherment=is_rsa,
        key_agreement=not is_rsa,
        key_cert_sign=False,
        crl_sign=False,
        content_commitment=False,
        data_encipherment=False,
        encipher_only=False,
        decipher_only=False,
    )


SETUP_AP_CERT_TYPE = "setup_ap"


class CertificateLedgerError(OSError):
    pass


def _parse_certificate_ledger(payload: str | bytes) -> dict[str, Any]:
    try:
        if isinstance(payload, bytes):
            payload = payload.decode("utf-8")
        data = json.loads(payload)
    except (TypeError, ValueError):
        raise CertificateLedgerError("Invalid certificate ledger encoding") from None
    if (
        not isinstance(data, dict)
        or not isinstance(data.get("certificates"), dict)
        or any(not isinstance(row, dict) for row in data["certificates"].values())
    ):
        raise CertificateLedgerError("Invalid certificate ledger structure")
    return data


REVOCATION_REASON_MAP: dict[str, x509.ReasonFlags] = {
    "key_compromise": x509.ReasonFlags.key_compromise,
    "ca_compromise": x509.ReasonFlags.ca_compromise,
    "affiliation_changed": x509.ReasonFlags.affiliation_changed,
    "superseded": x509.ReasonFlags.superseded,
    "cessation_of_operation": x509.ReasonFlags.cessation_of_operation,
    "certificate_hold": x509.ReasonFlags.certificate_hold,
    "privilege_withdrawn": x509.ReasonFlags.privilege_withdrawn,
    "aa_compromise": x509.ReasonFlags.aa_compromise,
    "unspecified": x509.ReasonFlags.unspecified,
}


def map_revocation_reason(reason: str | None) -> x509.ReasonFlags:
    if not reason:
        return x509.ReasonFlags.unspecified
    return REVOCATION_REASON_MAP.get(reason, x509.ReasonFlags.unspecified)


GADNET_CERT_POLICY_OID = x509.ObjectIdentifier(
    "1.3.6.1.4.1.57264.1.1"
)


def _build_internal_cert_policies() -> x509.CertificatePolicies:
    return x509.CertificatePolicies(
        [
            x509.PolicyInformation(
                policy_identifier=GADNET_CERT_POLICY_OID,
                policy_qualifiers=[
                    x509.UserNotice(
                        notice_reference=None,
                        explicit_text="GADNET Internal CA — internal use only",
                    ),
                ],
            ),
        ],
    )


def _build_subject_dn_base() -> list[x509.NameAttribute]:
    return [
        x509.NameAttribute(
            NameOID.COUNTRY_NAME,
            _get_system_value("CERT_SUBJECT_COUNTRY", "PL"),
        ),
        x509.NameAttribute(
            NameOID.STATE_OR_PROVINCE_NAME,
            _get_system_value("CERT_SUBJECT_STATE", "Poland"),
        ),
        x509.NameAttribute(
            NameOID.LOCALITY_NAME,
            _get_system_value("CERT_SUBJECT_LOCALITY", "Local"),
        ),
        x509.NameAttribute(
            NameOID.ORGANIZATION_NAME,
            _get_system_value(
                "CERT_SUBJECT_ORGANIZATION", "gadnet.pl Zero Trust Network"
            ),
        ),
    ]


def _ca_generation_tag(public_key) -> str:
    return x509.SubjectKeyIdentifier.from_public_key(public_key).digest.hex()[:8]


def _derive_permitted_dns_suffixes() -> tuple[str, ...]:
    from ..network.dns_filter.local_records_models import (  # noqa: PLC0415
        ALLOWED_LOCAL_TLDS,
    )

    hostname = _get_system_value("GADNET_HOSTNAME", "gadnet.lan")
    short = hostname.split(".")[0] if "." in hostname else hostname
    ordered = [hostname, short, "local", *sorted(ALLOWED_LOCAL_TLDS)]
    return tuple(dict.fromkeys(ordered))


def _derive_permitted_ip_networks() -> tuple[str, ...]:
    cfg = get_config()
    networks: list[str] = []
    for attr in (
        "ROUTER_SUBNET",
        "ISOLATION_SUBNET",
        "TRUSTED_SUBNET",
        "IOT_SUBNET",
        "GUEST_SUBNET",
        "ADMIN_SUBNET",
        "SETUP_AP_SUBNET",
    ):
        value = getattr(cfg.network, attr, None)
        if value:
            networks.append(str(value))
    networks.append("127.0.0.0/8")
    ula = _get_system_value("IPV6_ULA_PREFIX", "").strip()
    if ula:
        networks.append(ula)
    networks.append("::1/128")
    return tuple(networks)


def _ca_key_usage() -> x509.KeyUsage:
    return x509.KeyUsage(
        key_cert_sign=True,
        crl_sign=True,
        digital_signature=False,
        key_encipherment=False,
        key_agreement=False,
        content_commitment=False,
        data_encipherment=False,
        encipher_only=False,
        decipher_only=False,
    )


def _generate_ca_private_key(algo: str):
    algo_normalized = (algo or "EC-P384").strip().upper()
    if algo_normalized == "RSA-4096":
        return rsa.generate_private_key(public_exponent=65537, key_size=4096)
    return ec.generate_private_key(ec.SECP384R1())


def _generate_classical_leaf_key(algo):
    from .algorithms import ClassicalKeyAlgo, parse_classical_key_algo

    if algo is None:
        resolved = parse_classical_key_algo(None)
    elif isinstance(algo, ClassicalKeyAlgo):
        resolved = algo
    else:
        resolved = parse_classical_key_algo(str(algo))

    if resolved is ClassicalKeyAlgo.EC_P256:
        return ec.generate_private_key(ec.SECP256R1())
    if resolved is ClassicalKeyAlgo.EC_P384:
        return ec.generate_private_key(ec.SECP384R1())
    if resolved is ClassicalKeyAlgo.RSA_2048:
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)
    if resolved is ClassicalKeyAlgo.RSA_4096:
        return rsa.generate_private_key(public_exponent=65537, key_size=4096)
    return ec.generate_private_key(ec.SECP384R1())


class CAPassphraseMissingError(RuntimeError):
    pass


class InternalCAManager:

    def __init__(self):
        sec = get_config().security
        local_paths = IS_WINDOWS or IS_DEVELOPMENT
        if local_paths:
            self.ca_dir = Path("./config/ca")
            ssl_dir = Path("./config/ssl")
            self.ca_dir.mkdir(parents=True, exist_ok=True)
            ssl_dir.mkdir(parents=True, exist_ok=True)
        else:
            self.ca_dir = Path(getattr(sec, "CA_DIR", "/etc/gadnet/ca"))
            ssl_dir = Path(getattr(sec, "SSL_DIR", "/etc/gadnet/ssl"))

            if not self.ca_dir.exists():
                get_module_logger(__name__).error(
                    f"CA directory does not exist: {self.ca_dir}. "
                    f"It should be created during first-boot. "
                    f"Run: sudo mkdir -p {self.ca_dir} && sudo chown root:gadnet {self.ca_dir} && sudo chmod 750 {self.ca_dir}"
                )
                raise RuntimeError(f"CA directory missing: {self.ca_dir}")

            if not ssl_dir.exists():
                get_module_logger(__name__).error(
                    f"SSL directory does not exist: {ssl_dir}. "
                    f"It should be created during first-boot. "
                    f"Run: sudo mkdir -p {ssl_dir} && sudo chown root:gadnet {ssl_dir} && sudo chmod 750 {ssl_dir}"
                )
                raise RuntimeError(f"SSL directory missing: {ssl_dir}")

        self.root_ca_cert = self.ca_dir / "root_ca.crt"
        self.root_ca_key = self.ca_dir / "root_ca.key"
        self.intermediate_ca_cert = self.ca_dir / "intermediate_ca.crt"
        self.intermediate_ca_key = self.ca_dir / "intermediate_ca.key"

        if local_paths:
            self.pq_dir = self.ca_dir / "pq"
            self.pq_dir.mkdir(parents=True, exist_ok=True)
            self.pq_root_ca_cert = self.pq_dir / "root_ca_pq.crt"
            self.pq_root_ca_key = self.pq_dir / "root_ca_pq.key"
            self.pq_root_crl = self.pq_dir / "root_ca_pq.crl"
            self.pq_intermediate_ca_cert = self.pq_dir / "intermediate_ca_pq.crt"
            self.pq_intermediate_ca_key = self.pq_dir / "intermediate_ca_pq.key"
            self.pq_intermediate_crl = self.pq_dir / "intermediate_ca_pq.crl"
            self.pq_server_cert = self.pq_dir / "server_leaf_pq.crt"
            self.pq_server_key = self.pq_dir / "server_leaf_pq.key"
        else:
            self.pq_dir = Path(sec.CA_PQ_DIR)
            self.pq_root_ca_cert = Path(sec.CA_PQ_ROOT_CERT_PATH)
            self.pq_root_ca_key = Path(sec.CA_PQ_ROOT_KEY_PATH)
            self.pq_root_crl = Path(
                getattr(
                    sec,
                    "CA_PQ_ROOT_CRL_PATH",
                    str(self.pq_dir / "root_ca_pq.crl"),
                )
            )
            self.pq_intermediate_ca_cert = Path(sec.CA_PQ_INTERMEDIATE_CERT_PATH)
            self.pq_intermediate_ca_key = Path(sec.CA_PQ_INTERMEDIATE_KEY_PATH)
            self.pq_intermediate_crl = Path(sec.CA_PQ_INTERMEDIATE_CRL_PATH)
            self.pq_server_cert = Path(sec.CA_PQ_SERVER_CERT_PATH)
            self.pq_server_key = Path(sec.CA_PQ_SERVER_KEY_PATH)

        self.cert_db = self.ca_dir / "certificates.json"
        self.serial_number_file = self.ca_dir / "serial.txt"
        self.crlnumber_file = self.ca_dir / "crlnumber.txt"

        self.letsencrypt_enabled = getattr(sec, "LETSENCRYPT_ENABLED", False)
        self.letsencrypt_email = getattr(sec, "LETSENCRYPT_EMAIL", None)
        self.letsencrypt_domain = getattr(sec, "LETSENCRYPT_DOMAIN", None)
        self.letsencrypt_staging = getattr(sec, "LETSENCRYPT_STAGING", True)

        self.cert_path = ssl_dir / "server.crt"
        self.key_path = ssl_dir / "server.key"

        self._serial_lock = asyncio.Lock()

        get_module_logger(__name__).info(
            f"Internal CA Manager initialized - Let's Encrypt: {'enabled' if self.letsencrypt_enabled else 'disabled'}"
        )

    def _encrypted_ca_key_exists(self) -> bool:
        for key_path in (self.root_ca_key, self.intermediate_ca_key):
            try:
                if not key_path.exists():
                    continue
                with open(key_path, "rb") as handle:
                    if b"ENCRYPTED PRIVATE KEY" in handle.read(256):
                        return True
            except OSError:
                continue
        return False

    def _get_or_create_key_passphrase(self) -> bytes:
        passphrase_file = self.ca_dir / ".keypass"
        if passphrase_file.exists():
            with open(passphrase_file, "rb") as f:
                return f.read()

        if self._encrypted_ca_key_exists():
            raise CAPassphraseMissingError(
                f"CA private keys exist but {passphrase_file} is missing. "
                "The passphrase is intentionally kept out of the apkovl overlay "
                "and out of CA backups (PKI-MED-11), so it must be restored from "
                "the operator's escrow before the CA can sign anything. Write the "
                f"32-byte passphrase to {passphrase_file} (mode 640, root:gadnet) "
                "and restart. Generating a new one here would permanently orphan "
                "the existing CA keys."
            )

        passphrase = os.urandom(32)
        _write_file_privileged(
            str(passphrase_file),
            passphrase,
            mode="640",
        )
        get_module_logger(__name__).info("CA key passphrase generated and stored")
        return passphrase

    def _load_private_key_with_migration(self, key_path: Path):
        passphrase = self._get_or_create_key_passphrase()
        with open(key_path, "rb") as f:
            key_data = f.read()

        try:
            return serialization.load_pem_private_key(key_data, password=passphrase)
        except (ValueError, TypeError):
            key = serialization.load_pem_private_key(key_data, password=None)
            get_module_logger(__name__).warning(
                f"Migrating unencrypted key {key_path.name} to encrypted format"
            )
            _write_file_privileged(
                str(key_path),
                key.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.PKCS8,
                    encryption_algorithm=serialization.BestAvailableEncryption(
                        passphrase
                    ),
                ),
                mode="640",
            )
            return key

    def _get_cdp_extension(self, crl_filename: str) -> x509.CRLDistributionPoints:
        config = get_config()
        crl_url = f"{config.security.PKI_BASE_URL}/{crl_filename}"

        return x509.CRLDistributionPoints(
            [
                x509.DistributionPoint(
                    full_name=[x509.UniformResourceIdentifier(crl_url)],
                    relative_name=None,
                    reasons=None,
                    crl_issuer=None,
                )
            ]
        )

    def _get_aia_extension(
        self, ca_cert_filename: str, include_ocsp: bool = True
    ) -> x509.AuthorityInformationAccess:
        from cryptography.x509.oid import AuthorityInformationAccessOID

        config = get_config()
        access_descriptions = [
            x509.AccessDescription(
                AuthorityInformationAccessOID.CA_ISSUERS,
                x509.UniformResourceIdentifier(
                    f"{config.security.PKI_BASE_URL}/{ca_cert_filename}"
                ),
            )
        ]

        if include_ocsp and getattr(config.security, "OCSP_ENABLED", True):
            access_descriptions.append(
                x509.AccessDescription(
                    AuthorityInformationAccessOID.OCSP,
                    x509.UniformResourceIdentifier(
                        f"{config.security.PKI_BASE_URL}/ocsp"
                    ),
                )
            )

        return x509.AuthorityInformationAccess(access_descriptions)

    def _build_intermediate_name_constraints(self) -> x509.NameConstraints:
        config = get_config()
        configured_dns = getattr(
            config.security, "INTERMEDIATE_CA_PERMITTED_DNS_SUFFIXES", None
        )
        dns_suffixes = (
            tuple(configured_dns)
            if isinstance(configured_dns, list | tuple) and configured_dns
            else _derive_permitted_dns_suffixes()
        )
        configured_ip = getattr(
            config.security, "INTERMEDIATE_CA_PERMITTED_IP_NETWORKS", None
        )
        ip_networks = (
            tuple(configured_ip)
            if isinstance(configured_ip, list | tuple) and configured_ip
            else _derive_permitted_ip_networks()
        )
        cleaned_dns = [str(s).lstrip(".") for s in dns_suffixes if str(s).strip()]
        permitted: list = [x509.DNSName(s) for s in cleaned_dns]
        for cidr in ip_networks:
            try:
                permitted.append(
                    x509.IPAddress(ipaddress.ip_network(str(cidr), strict=False))
                )
            except (ValueError, TypeError) as e:
                get_module_logger(__name__).warning(
                    f"Skipping invalid NameConstraints IP network {cidr!r}: {e}"
                )
        return x509.NameConstraints(
            permitted_subtrees=permitted or None,
            excluded_subtrees=None,
        )

    def _name_constraints_openssl_spec(self) -> str:
        nc = self._build_intermediate_name_constraints()
        parts: list[str] = []
        for name in nc.permitted_subtrees or []:
            if isinstance(name, x509.DNSName):
                parts.append(f"permitted;DNS:{name.value}")
            elif isinstance(name, x509.IPAddress):
                net = name.value
                parts.append(f"permitted;IP:{net.network_address}/{net.netmask}")
        return ",".join(parts)

    async def ensure_ca_infrastructure(self) -> dict[str, Any]:
        result = {
            "success": False,
            "root_ca_exists": False,
            "intermediate_ca_exists": False,
            "certificates_issued": 0,
            "actions_taken": [],
            "warnings": [],
            "errors": [],
        }

        try:
            if not await self._root_ca_exists():
                get_module_logger(__name__).info(
                    "Creating Root CA for internal certificate management"
                )
                root_ca_result = await self._create_root_ca()
                if root_ca_result["success"]:
                    result["actions_taken"].append("Created Root CA")
                else:
                    result["errors"].extend(root_ca_result.get("errors", []))
                    return result

            result["root_ca_exists"] = True

            if not await self._intermediate_ca_exists():
                get_module_logger(__name__).info(
                    "Creating Intermediate CA for certificate signing"
                )
                intermediate_result = await self._create_intermediate_ca()
                if intermediate_result["success"]:
                    result["actions_taken"].append("Created Intermediate CA")
                else:
                    result["errors"].extend(intermediate_result.get("errors", []))
                    return result

            result["intermediate_ca_exists"] = True

            await self._ensure_pq_ca_chain(result)

            try:
                from .device_identity import ensure_device_identity

                identity = await ensure_device_identity(self)
                if identity["action"] == "issued":
                    result["actions_taken"].append("Issued device identity certificate")
                result["warnings"].extend(identity.get("warnings", []))
            except (ValueError, TypeError, OSError, RuntimeError) as exc:
                get_module_logger(__name__).warning(
                    "Device identity certificate could not be issued: %s", exc
                )
                result["warnings"].append(f"device identity unavailable: {exc}")

            self._initialize_cert_database()

            self._cleanup_legacy_serial_file()

            cert_count = await self._get_issued_certificates_count()
            result["certificates_issued"] = cert_count

            result["success"] = True
            get_module_logger(__name__).info(
                f"CA infrastructure ready - {cert_count} certificates issued"
            )

            return result

        except (ValueError, TypeError, OSError, RuntimeError) as e:
            error_msg = f"Failed to ensure CA infrastructure: {e}"
            get_module_logger(__name__).error(error_msg)
            result["errors"].append(error_msg)
            return result

    async def ensure_ca_bundle(self) -> bool:
        try:
            bundle_path = self.ca_dir / "ca-bundle.crt"

            try:
                resolved_bundle = bundle_path.resolve()
                resolved_ca_dir = self.ca_dir.resolve()
                if not str(resolved_bundle).startswith(str(resolved_ca_dir)):
                    get_module_logger(__name__).error(
                        f"SECURITY: Path traversal attempt detected in CA bundle path: {bundle_path}"
                    )
                    return False
            except (OSError, ValueError) as e:
                get_module_logger(__name__).error(
                    f"SECURITY: Invalid CA bundle path: {e}"
                )
                return False

            if not self.root_ca_cert.exists():
                get_module_logger(__name__).error(
                    "Root CA not found - cannot create CA bundle"
                )
                return False

            if not self.intermediate_ca_cert.exists():
                get_module_logger(__name__).error(
                    "Intermediate CA not found - cannot create CA bundle"
                )
                return False

            root_content = self.root_ca_cert.read_text()
            intermediate_content = self.intermediate_ca_cert.read_text()

            bundle_content = f"{root_content}\n{intermediate_content}"

            try:
                _write_file_privileged(
                    str(resolved_bundle),
                    bundle_content.encode(),
                    mode="644",
                )
            except Exception as write_error:
                get_module_logger(__name__).warning(
                    f"Failed to write CA bundle via privileged helper: {write_error}"
                )
                bundle_path.write_text(bundle_content)

            get_module_logger(__name__).info(f"CA bundle created: {bundle_path}")
            return True

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to create CA bundle: {e}")
            return False

    async def _root_ca_exists(self) -> bool:
        return self.root_ca_cert.exists() and self.root_ca_key.exists()

    async def _intermediate_ca_exists(self) -> bool:
        return self.intermediate_ca_cert.exists() and self.intermediate_ca_key.exists()

    async def _ensure_pq_key_permissions(self) -> None:
        from ..infrastructure.system.privileged import (
            priv_chmod_async,
            priv_chown_async,
        )

        for key_path in (
            self.pq_root_ca_key,
            self.pq_intermediate_ca_key,
            self.pq_server_key,
        ):
            if not key_path.exists():
                continue
            try:
                await priv_chmod_async("640", str(key_path), timeout=5.0)
                await priv_chown_async("root:gadnet", str(key_path), timeout=5.0)
                get_module_logger(__name__).info(
                    "PQ key permissions normalised: %s -> 640 root:gadnet",
                    key_path,
                )
            except Exception as exc:
                get_module_logger(__name__).warning(
                    "PQ key permission normalisation failed for %s: %s "
                    "(bring-up will retry; classical chain unaffected)",
                    key_path,
                    exc,
                )

    async def _migrate_pq_key_passphrases(self, result: dict[str, Any]) -> None:
        from .openssl_cli import (
            PQ_KEY_PASSPHRASE_UNREADABLE,
            migrate_pq_key_passphrase_async,
        )

        passphrase = self._get_or_create_key_passphrase()
        for key_path in (
            self.pq_root_ca_key,
            self.pq_intermediate_ca_key,
            self.pq_server_key,
        ):
            try:
                outcome = await migrate_pq_key_passphrase_async(key_path, passphrase)
            except Exception as exc:
                result["warnings"].append(
                    f"PQ key passphrase migration failed for {key_path}: {exc}"
                )
                continue
            if outcome == PQ_KEY_PASSPHRASE_UNREADABLE:
                result["warnings"].append(
                    f"PQ key {key_path} decrypts under neither passphrase form"
                )

    async def _pq_root_exists(self) -> bool:
        return self.pq_root_ca_cert.exists() and self.pq_root_ca_key.exists()

    async def _pq_intermediate_exists(self) -> bool:
        return (
            self.pq_intermediate_ca_cert.exists()
            and self.pq_intermediate_ca_key.exists()
        )

    @staticmethod
    def _pq_root_ext_conf() -> str:
        return (
            "[ req ]\n"
            "distinguished_name = req_distinguished_name\n"
            "prompt = no\n\n"
            "[ req_distinguished_name ]\n"
            "[ v3_ca ]\n"
            "basicConstraints = critical, CA:TRUE, pathlen:1\n"
            "keyUsage = critical, keyCertSign, cRLSign\n"
            "subjectKeyIdentifier = hash\n"
            "authorityKeyIdentifier = keyid:always\n"
        )

    @staticmethod
    def _pq_intermediate_ext_conf(
        crl_url: str | None = None,
        ca_issuers_url: str | None = None,
        name_constraints: str | None = None,
    ) -> str:
        block = (
            "[ v3_intermediate_ca ]\n"
            "basicConstraints = critical, CA:TRUE, pathlen:0\n"
            "keyUsage = critical, keyCertSign, cRLSign\n"
            "subjectKeyIdentifier = hash\n"
            "authorityKeyIdentifier = keyid,issuer\n"
        )
        if name_constraints:
            block += f"nameConstraints = critical, {name_constraints}\n"
        if crl_url:
            block += f"crlDistributionPoints = URI:{crl_url}\n"
        if ca_issuers_url:
            block += f"authorityInfoAccess = caIssuers;URI:{ca_issuers_url}\n"
        return block

    async def _create_pq_root_ca(self) -> None:
        from .openssl_cli import genpkey_mldsa65, req_selfsign_root

        passphrase = self._get_or_create_key_passphrase()
        await genpkey_mldsa65(self.pq_root_ca_key, passphrase)
        await req_selfsign_root(
            self.pq_root_ca_key,
            self.pq_root_ca_cert,
            subject="/C=PL/O=gadnet.pl/OU=Root Certificate Authority/CN=gadnet.pl PQ Root CA",
            passphrase=passphrase,
            validity_days=3650,
            ext_conf=self._pq_root_ext_conf(),
        )
        get_module_logger(__name__).info(
            "PQ Root CA created (ML-DSA-65): %s", self.pq_root_ca_cert
        )

    async def _create_pq_intermediate_ca(self) -> None:
        from .openssl_cli import genpkey_mldsa65, req_sign_intermediate

        passphrase = self._get_or_create_key_passphrase()
        gadnet_host = _get_system_value("GADNET_HOSTNAME", "gadnet.lan")
        captive_port = _get_system_value("CAPTIVE_PORTAL_PORT", "8080")
        crl_url = f"http://{gadnet_host}:{captive_port}/crl/root-pq.crl"
        ca_issuers_url = f"http://{gadnet_host}:{captive_port}/pki/pq/root_ca.crt"
        await genpkey_mldsa65(self.pq_intermediate_ca_key, passphrase)
        await req_sign_intermediate(
            int_key_path=self.pq_intermediate_ca_key,
            int_csr_subject="/C=PL/O=gadnet.pl/OU=Intermediate Certificate Authority/CN=gadnet.pl PQ Intermediate CA",
            int_passphrase=passphrase,
            ca_cert=self.pq_root_ca_cert,
            ca_key=self.pq_root_ca_key,
            ca_passphrase=passphrase,
            out_cert=self.pq_intermediate_ca_cert,
            validity_days=1825,
            ext_conf=self._pq_root_ext_conf()
            + self._pq_intermediate_ext_conf(
                crl_url, ca_issuers_url, self._name_constraints_openssl_spec()
            ),
        )
        get_module_logger(__name__).info(
            "PQ Intermediate CA created (ML-DSA-65): %s",
            self.pq_intermediate_ca_cert,
        )

    async def _pq_leaf_exists(self) -> bool:
        return self.pq_server_cert.exists() and self.pq_server_key.exists()

    async def _pq_leaf_near_expiry(self, *, grace_days: int = 30) -> bool:
        if not self.pq_server_cert.exists():
            return True
        try:
            from .openssl_cli import _run_openssl_async  # noqa: PLC0415

            res = await _run_openssl_async(
                ["x509", "-in", str(self.pq_server_cert), "-noout", "-enddate"],
            )
            line = res.stdout.decode("ascii", errors="replace").strip()
            value = line.split("=", 1)[1].strip()
            not_after = datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(
                tzinfo=UTC
            )
            return (not_after - datetime.now(UTC)) < timedelta(days=grace_days)
        except Exception as exc:
            get_module_logger(__name__).warning(
                "PQ leaf expiry probe failed (will re-issue): %s", exc
            )
            return True

    @staticmethod
    def _pq_leaf_ext_conf(
        crl_url: str, ocsp_url: str, ca_issuers_url: str, sans: list[str]
    ) -> str:
        san_line = f"subjectAltName = {', '.join(sans)}\n" if sans else ""
        return (
            "[ v3_leaf ]\n"
            "basicConstraints = critical, CA:FALSE\n"
            "keyUsage = critical, digitalSignature\n"
            "extendedKeyUsage = serverAuth, clientAuth\n"
            "subjectKeyIdentifier = hash\n"
            "authorityKeyIdentifier = keyid,issuer\n"
            + san_line
            + f"crlDistributionPoints = URI:{crl_url}\n"
            f"authorityInfoAccess = OCSP;URI:{ocsp_url}, caIssuers;URI:{ca_issuers_url}\n"
        )

    async def _create_pq_leaf_cert(self, *, force: bool = False) -> None:
        from .openssl_cli import (  # noqa: PLC0415
            gen_csr_mldsa65,
            genpkey_mldsa65,
            sign_csr_with_pq_intermediate,
        )

        if (
            not force
            and await self._pq_leaf_exists()
            and not await self._pq_leaf_near_expiry()
        ):
            return

        sec = get_config().security
        net = get_config().network
        passphrase = self._get_or_create_key_passphrase()

        await genpkey_mldsa65(self.pq_server_key, passphrase)

        primary_host = sec.CA_PQ_SERVER_HOSTNAME
        gadnet_host = _get_system_value("GADNET_HOSTNAME", "gadnet.lan")
        subject = f"/C=PL/O=gadnet.pl/CN={primary_host}"
        sans = [
            f"DNS:{primary_host}",
            f"DNS:{gadnet_host}",
            f"DNS:admin.{gadnet_host}",
        ]
        lan_ip = getattr(net, "LAN_IP_ADDRESS", None)
        if lan_ip:
            sans.append(f"IP:{lan_ip}")

        csr_pem = await gen_csr_mldsa65(
            key_path=self.pq_server_key,
            subject=subject,
            sans=sans,
            passphrase=passphrase,
        )

        distribution_urls = self._pq_leaf_distribution_urls(gadnet_host)

        async with self._serial_lock:
            cert_pem = await sign_csr_with_pq_intermediate(
                csr_pem=csr_pem,
                ca_cert=self.pq_intermediate_ca_cert,
                ca_key=self.pq_intermediate_ca_key,
                passphrase=passphrase,
                validity_days=int(sec.CA_PQ_SERVER_VALIDITY_DAYS),
                ext_conf=self._pq_leaf_ext_conf(*distribution_urls, sans),
            )

        try:
            pq_intermediate_pem = self.pq_intermediate_ca_cert.read_bytes()
        except OSError as exc:
            pq_intermediate_pem = b""
            get_module_logger(__name__).error(
                "PQ Intermediate unreadable (%s): the PQ leaf ships without "
                "its issuer and strict clients cannot build the chain: %s",
                self.pq_intermediate_ca_cert,
                exc,
            )
        _write_file_privileged(
            str(self.pq_server_cert), cert_pem + pq_intermediate_pem, mode="644"
        )
        get_module_logger(__name__).info(
            "PQ server leaf issued (ML-DSA-65, CN=%s): %s",
            primary_host,
            self.pq_server_cert,
        )

    async def issue_pq_leaf_for_domain(
        self,
        *,
        common_name: str,
        san_domains: list[str] | None = None,
        san_ips: list[str] | None = None,
        validity_days: int = 100,
    ) -> dict[str, Any]:
        from .openssl_cli import is_openssl_cli_pqc_available

        if not is_openssl_cli_pqc_available():
            return {
                "success": False,
                "errors": [
                    "openssl CLI lacks ML-DSA-65 support — PQ chain unavailable"
                ],
            }

        if not await self._pq_intermediate_exists():
            return {
                "success": False,
                "errors": [
                    "PQ Intermediate CA not provisioned — enable CA_PQ_ENABLED and restart"
                ],
            }

        if len(common_name) > 64:
            return {
                "success": False,
                "errors": ["Common Name exceeds 64 characters"],
            }
        if not re.match(r"^[a-zA-Z0-9.*-]+$", common_name):
            return {
                "success": False,
                "errors": [
                    "common_name contains invalid characters (allowed: a-z, 0-9, ., *, -)"
                ],
            }

        validity_days = max(1, min(int(validity_days), 100))
        san_domains = list(san_domains or [])
        san_ips = list(san_ips or [])
        sans = self._pq_domain_leaf_sans(common_name, san_domains, san_ips)
        passphrase = self._get_or_create_key_passphrase()
        gadnet_host = _get_system_value("GADNET_HOSTNAME", "gadnet.lan")
        distribution_urls = self._pq_leaf_distribution_urls(gadnet_host)

        try:
            cert_pem_bytes, key_pem_bytes = await self._sign_pq_domain_leaf(
                common_name, sans, validity_days, passphrase, distribution_urls
            )
            cert_pem = cert_pem_bytes.decode("ascii", errors="replace")
            key_pem = key_pem_bytes.decode("ascii", errors="replace")
            serial_number, not_valid_after = self._record_pq_domain_leaf(
                common_name, cert_pem_bytes, san_domains, san_ips, validity_days
            )

            try:
                pq_intermediate_pem = self.pq_intermediate_ca_cert.read_text()
            except OSError:
                pq_intermediate_pem = ""
            full_chain = cert_pem + pq_intermediate_pem

            get_module_logger(__name__).info(
                "PQ leaf issued for %s (ML-DSA-65, serial=%s, valid %d days)",
                common_name,
                serial_number,
                validity_days,
            )

            return {
                "success": True,
                "certificate": full_chain,
                "private_key": key_pem,
                "serial_number": serial_number,
                "common_name": common_name,
                "expiry_date": not_valid_after.isoformat(),
                "signature_algorithm": "ml-dsa-65",
            }
        except Exception as exc:
            get_module_logger(__name__).error(
                "PQ leaf issuance failed for %s: %s", common_name, exc
            )
            return {
                "success": False,
                "errors": [f"PQ leaf issuance failed: {exc}"],
            }

    @staticmethod
    def _pq_leaf_distribution_urls(gadnet_host: str) -> tuple[str, str, str]:
        portal_port = _get_system_value("CAPTIVE_PORTAL_PORT", "8080")
        portal_url = f"http://{gadnet_host}:{portal_port}"
        return (
            f"{portal_url}/crl/intermediate-pq.crl",
            f"{portal_url}/pq-ocsp",
            f"{portal_url}/pki/pq/intermediate_ca.crt",
        )

    @staticmethod
    def _pq_domain_leaf_sans(
        common_name: str, san_domains: list[str], san_ips: list[str]
    ) -> list[str]:
        sans = [
            f"DNS:{name}" for name in dict.fromkeys((common_name, *san_domains)) if name
        ]
        for address in dict.fromkeys(san_ips):
            if not address:
                continue
            try:
                ipaddress.ip_address(address)
            except ValueError:
                continue
            sans.append(f"IP:{address}")
        return sans

    async def _sign_pq_domain_leaf(
        self,
        common_name: str,
        sans: list[str],
        validity_days: int,
        passphrase: bytes,
        distribution_urls: tuple[str, str, str],
    ) -> tuple[bytes, bytes]:
        import tempfile

        from .openssl_cli import (
            gen_csr_mldsa65,
            generate_temporary_mldsa65_key,
            sign_csr_with_pq_intermediate,
        )

        with tempfile.TemporaryDirectory() as tmp:
            os.chmod(tmp, 0o700)
            key_path = Path(tmp) / "leaf.key"
            await generate_temporary_mldsa65_key(key_path, passphrase)

            subject = f"/C=PL/O=gadnet.pl/CN={common_name}"
            csr_pem = await gen_csr_mldsa65(
                key_path=key_path,
                subject=subject,
                sans=sans,
                passphrase=passphrase,
            )

            async with self._serial_lock:
                cert_pem_bytes = await sign_csr_with_pq_intermediate(
                    csr_pem=csr_pem,
                    ca_cert=self.pq_intermediate_ca_cert,
                    ca_key=self.pq_intermediate_ca_key,
                    passphrase=passphrase,
                    validity_days=validity_days,
                    ext_conf=self._pq_leaf_ext_conf(*distribution_urls, sans),
                )

            from .openssl_cli import _run_openssl_async  # noqa: PLC0415

            unenc_key_path = Path(tmp) / "leaf.unenc.key"
            await _run_openssl_async(
                [
                    "pkey",
                    "-in",
                    str(key_path),
                    "-passin",
                    "fd:{PASS_FD}",
                    "-out",
                    str(unenc_key_path),
                ],
                passphrase=passphrase,
            )
            key_pem_bytes = unenc_key_path.read_bytes()
        return cert_pem_bytes, key_pem_bytes

    def _record_pq_domain_leaf(
        self,
        common_name: str,
        cert_pem_bytes: bytes,
        san_domains: list[str],
        san_ips: list[str],
        validity_days: int,
    ) -> tuple[int | None, datetime]:
        serial_number: int | None = None
        try:
            signed_cert = x509.load_pem_x509_certificate(cert_pem_bytes)
            serial_number = signed_cert.serial_number
            not_valid_before = signed_cert.not_valid_before_utc
            not_valid_after = signed_cert.not_valid_after_utc
        except (ValueError, TypeError) as exc:
            get_module_logger(__name__).warning(
                "PQ leaf PEM unparseable for ledger write (CN=%s): %s",
                common_name,
                exc,
            )
            not_valid_before, not_valid_after = certificate_validity_window(
                validity_days
            )

        if serial_number is not None:
            self._record_issued_certificate(
                serial_number,
                {
                    "common_name": common_name,
                    "san_domains": san_domains,
                    "san_ips": san_ips,
                    "issued_date": not_valid_before.isoformat(),
                    "expiry_date": not_valid_after.isoformat(),
                    "certificate_type": "local_server",
                    "status": "active",
                    "issuer": "pq_intermediate",
                },
            )
        return serial_number, not_valid_after

    async def _ensure_pq_leaf_cert(self, result: dict[str, Any]) -> None:
        if not await self._pq_intermediate_exists():
            return
        try:
            await self._create_pq_leaf_cert()
            if (
                "Issued PQ server leaf (ML-DSA-65)"
                not in result.get("actions_taken", [])
                and self.pq_server_cert.exists()
            ):
                result.setdefault("actions_taken", []).append(
                    "Issued PQ server leaf (ML-DSA-65)"
                )
        except Exception as exc:
            warning = f"PQ leaf issuance failed (classical chain unaffected): {exc}"
            result.setdefault("warnings", []).append(warning)
            get_module_logger(__name__).warning(warning)
            try:
                from api.infrastructure.logging.audit_logger import (  # noqa: PLC0415
                    audit_logger,
                )

                await audit_logger.log_security_event(
                    event_type="pqc_leaf_init_failed",
                    details={
                        "error": str(exc)[:500],
                        "impact": (
                            "PQ server leaf not issued; classical TLS leaf "
                            "continues to serve. No client can validate "
                            "admin-pq.gadnet handshake until this resolves."
                        ),
                        "finding": "PQC-A-ext-T1-2-Phase2",
                    },
                    severity="high",
                )
            except Exception as audit_exc:
                get_module_logger(__name__).warning(
                    "pqc_leaf_init_failed audit emission failed: %s", audit_exc
                )

    def _collect_pq_revocations(self) -> list[dict[str, Any]]:
        revocations: list[dict[str, Any]] = []
        try:
            if not self.cert_db.exists():
                return revocations
            with open(self.cert_db, "rb") as f:
                data = _parse_certificate_ledger(f.read())
        except (OSError, ValueError):
            raise CertificateLedgerError(
                "Certificate ledger unavailable for PQ CRL build"
            ) from None
        for serial_str, entry in (data.get("certificates") or {}).items():
            if not isinstance(entry, dict):
                continue
            if entry.get("issuer") != "pq_intermediate":
                continue
            if (entry.get("status") or "").strip().lower() != "revoked":
                continue
            try:
                serial_int = int(serial_str)
            except (TypeError, ValueError):
                continue
            revocations.append(
                {
                    "serial": serial_int,
                    "revoked_at": entry.get("revoked_at")
                    or entry.get("revocation_date"),
                    "reason": entry.get("revocation_reason"),
                }
            )
        return revocations

    async def generate_pq_crl(self) -> bool:
        if not await self._pq_intermediate_exists():
            return False
        try:
            from .openssl_cli import gen_crl_with_revocations, gen_empty_crl

            revocations = self._collect_pq_revocations()
            passphrase = self._get_or_create_key_passphrase()
            crl_number = self._allocate_crl_number()
            if revocations:
                await gen_crl_with_revocations(
                    ca_cert=self.pq_intermediate_ca_cert,
                    ca_key=self.pq_intermediate_ca_key,
                    out_crl=self.pq_intermediate_crl,
                    passphrase=passphrase,
                    validity_days=1,
                    revocations=revocations,
                    crl_number=crl_number,
                )
            else:
                await gen_empty_crl(
                    ca_cert=self.pq_intermediate_ca_cert,
                    ca_key=self.pq_intermediate_ca_key,
                    out_crl=self.pq_intermediate_crl,
                    passphrase=passphrase,
                    validity_days=1,
                    crl_number=crl_number,
                )
            get_module_logger(__name__).info(
                "PQ CRL regenerated (%d revocations): %s",
                len(revocations),
                self.pq_intermediate_crl,
            )
            return True
        except Exception as exc:
            get_module_logger(__name__).warning("PQ CRL regeneration failed: %s", exc)
            return False

    async def generate_pq_root_crl(self) -> bool:
        if not await self._pq_root_exists():
            return False
        try:
            from .openssl_cli import gen_empty_crl

            passphrase = self._get_or_create_key_passphrase()
            await gen_empty_crl(
                ca_cert=self.pq_root_ca_cert,
                ca_key=self.pq_root_ca_key,
                out_crl=self.pq_root_crl,
                passphrase=passphrase,
                validity_days=1,
                crl_number=self._allocate_crl_number(),
            )
            get_module_logger(__name__).info(
                "PQ Root CRL regenerated: %s", self.pq_root_crl
            )
            return True
        except Exception as exc:
            get_module_logger(__name__).warning(
                "PQ Root CRL regeneration failed: %s", exc
            )
            return False

    async def _ensure_pq_ca_chain(self, result: dict[str, Any]) -> None:
        sec = get_config().security
        if not getattr(sec, "CA_PQ_ENABLED", True):
            return

        try:
            from .openssl_cli import is_openssl_cli_pqc_available
        except ImportError as exc:
            result["warnings"].append(f"PQ CA module unavailable: {exc}")
            return

        if not is_openssl_cli_pqc_available():
            get_module_logger(__name__).info(
                "PQ CA skipped — openssl CLI lacks ML-DSA-65 support"
            )
            return

        warnings_before = len(result.get("warnings", []))

        try:
            await self._ensure_pq_key_permissions()
            await self._migrate_pq_key_passphrases(result)

            if not await self._pq_root_exists():
                get_module_logger(__name__).info("Creating parallel ML-DSA-65 Root CA")
                await self._create_pq_root_ca()
                result["actions_taken"].append("Created PQ Root CA (ML-DSA-65)")

            if not await self._pq_intermediate_exists():
                get_module_logger(__name__).info(
                    "Creating parallel ML-DSA-65 Intermediate CA"
                )
                await self._create_pq_intermediate_ca()
                result["actions_taken"].append("Created PQ Intermediate CA (ML-DSA-65)")

            await self.generate_pq_crl()
            await self.generate_pq_root_crl()

            await self._ensure_pq_leaf_cert(result)

            if len(result.get("warnings", [])) == warnings_before:
                try:
                    from api.infrastructure.logging.audit_logger import audit_logger

                    await audit_logger.log_security_event(
                        event_type="pqc_ca_init_ok",
                        details={
                            "actions_taken": list(result.get("actions_taken", [])),
                            "finding": "PQC-A-ext-T1-2",
                        },
                        severity="low",
                    )
                except Exception as audit_exc:
                    get_module_logger(__name__).warning(
                        "pqc_ca_init_ok audit emission failed: %s", audit_exc
                    )

        except Exception as exc:
            warning = f"PQ CA bring-up failed (classical chain unaffected): {exc}"
            result["warnings"].append(warning)
            get_module_logger(__name__).warning(warning)
            try:
                from api.infrastructure.logging.audit_logger import audit_logger

                await audit_logger.log_security_event(
                    event_type="pqc_ca_init_failed",
                    details={
                        "error": str(exc)[:500],
                        "impact": (
                            "PQ trust anchor not created; classical chain "
                            "continues to operate normally. No PQ leaf can "
                            "be issued until this is resolved."
                        ),
                        "finding": "PQC-A-ext-T1-2",
                    },
                    severity="high",
                )
            except Exception as audit_exc:
                get_module_logger(__name__).warning(
                    "pqc_ca_init_failed audit emission failed: %s", audit_exc
                )

    async def _create_root_ca(self) -> dict[str, Any]:
        try:
            get_module_logger(__name__).info("Generating Root CA certificate and key")

            ca_key_algo = get_config().security.CA_KEY_ALGO
            root_key = await asyncio.to_thread(_generate_ca_private_key, ca_key_algo)

            root_cert = await asyncio.to_thread(self._sign_root_certificate, root_key)
            await self._write_ca_material(
                self.root_ca_key, self.root_ca_cert, root_key, root_cert
            )

            get_module_logger(__name__).info("Root CA created successfully")
            return {"success": True, "serial_number": 1}

        except (ValueError, TypeError, OSError, subprocess.SubprocessError) as e:
            error_msg = f"Failed to create Root CA: {e}"
            get_module_logger(__name__).error(error_msg)
            return {"success": False, "errors": [error_msg]}

    def _sign_root_certificate(
        self, root_key: ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey
    ) -> x509.Certificate:
        root_public_key = root_key.public_key()
        generation = _ca_generation_tag(root_public_key)
        subject = x509.Name(
            _build_subject_dn_base()
            + [
                x509.NameAttribute(
                    NameOID.ORGANIZATIONAL_UNIT_NAME, "Root Certificate Authority"
                ),
                x509.NameAttribute(
                    NameOID.COMMON_NAME, f"gadnet.pl Root CA ({generation})"
                ),
            ]
        )

        not_valid_before, not_valid_after = certificate_validity_window(3650)

        root_cert_builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(root_public_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(not_valid_before)
            .not_valid_after(not_valid_after)
            .add_extension(
                x509.BasicConstraints(ca=True, path_length=1),
                critical=True,
            )
            .add_extension(
                _ca_key_usage(),
                critical=True,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(root_public_key),
                critical=False,
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(root_public_key),
                critical=False,
            )
            .add_extension(
                self._get_cdp_extension("root_ca.crl"),
                critical=False,
            )
        )
        return root_cert_builder.sign(root_key, hashes.SHA256())

    async def _create_intermediate_ca(self) -> dict[str, Any]:
        try:
            get_module_logger(__name__).info("Generating Intermediate CA certificate")

            root_cert, root_key = await asyncio.to_thread(
                self._load_ca_signing_material, self.root_ca_cert, self.root_ca_key
            )
            intermediate_key = await asyncio.to_thread(
                _generate_ca_private_key, get_config().security.CA_KEY_ALGO
            )
            serial_number = await self._get_next_serial_number()
            intermediate_cert = await asyncio.to_thread(
                self._sign_intermediate_certificate,
                root_cert,
                root_key,
                intermediate_key,
                serial_number,
            )
            await self._write_ca_material(
                self.intermediate_ca_key,
                self.intermediate_ca_cert,
                intermediate_key,
                intermediate_cert,
            )

            get_module_logger(__name__).info(
                f"Intermediate CA created successfully with serial number {serial_number}"
            )
            return {"success": True, "serial_number": serial_number}

        except (ValueError, TypeError, OSError, subprocess.SubprocessError) as e:
            error_msg = f"Failed to create Intermediate CA: {e}"
            get_module_logger(__name__).error(error_msg)
            return {"success": False, "errors": [error_msg]}

    def _sign_intermediate_certificate(
        self,
        root_cert: x509.Certificate,
        root_key: Any,
        intermediate_key: ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey,
        serial_number: int,
    ) -> x509.Certificate:
        generation = _ca_generation_tag(root_cert.public_key())
        subject = x509.Name(
            _build_subject_dn_base()
            + [
                x509.NameAttribute(
                    NameOID.ORGANIZATIONAL_UNIT_NAME,
                    "Intermediate Certificate Authority",
                ),
                x509.NameAttribute(
                    NameOID.COMMON_NAME,
                    f"gadnet.pl Intermediate CA ({generation})",
                ),
            ]
        )

        not_valid_before, not_valid_after = certificate_validity_window(1825)
        intermediate_public_key = intermediate_key.public_key()

        intermediate_cert_builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(root_cert.subject)
            .public_key(intermediate_public_key)
            .serial_number(serial_number)
            .not_valid_before(not_valid_before)
            .not_valid_after(not_valid_after)
            .add_extension(
                x509.BasicConstraints(ca=True, path_length=0),
                critical=True,
            )
            .add_extension(
                _ca_key_usage(),
                critical=True,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(intermediate_public_key),
                critical=False,
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(
                    root_key.public_key()
                ),
                critical=False,
            )
            .add_extension(
                self._get_cdp_extension("intermediate_ca.crl"),
                critical=False,
            )
            .add_extension(
                self._get_aia_extension("root_ca.crt", include_ocsp=False),
                critical=False,
            )
            .add_extension(
                self._build_intermediate_name_constraints(),
                critical=True,
            )
        )
        return intermediate_cert_builder.sign(root_key, hashes.SHA256())

    async def _write_ca_material(
        self,
        key_path: Path,
        cert_path: Path,
        key: ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey,
        cert: x509.Certificate,
    ) -> None:
        await asyncio.to_thread(self._write_encrypted_ca_key, key_path, key)
        await asyncio.to_thread(
            _write_file_privileged,
            str(cert_path),
            cert.public_bytes(serialization.Encoding.PEM),
            mode="644",
        )

    def _write_encrypted_ca_key(
        self, key_path: Path, key: ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey
    ) -> None:
        passphrase = self._get_or_create_key_passphrase()
        _write_file_privileged(
            str(key_path),
            key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.BestAvailableEncryption(passphrase),
            ),
            mode="640",
        )

    async def generate_server_certificate(
        self,
        common_name: str = "gadnet.lan",
        san_domains: list[str] | None = None,
        san_ips: list[str] | None = None,
        validity_days: int = 100,
        include_default_sans: bool = True,
        certificate_type: str = "server",
        classical_key_algo=None,
    ) -> dict[str, Any]:
        try:
            name_error = self._server_common_name_error(common_name)
            if name_error is not None:
                return name_error
            ca_result = await self.ensure_ca_infrastructure()
            if not ca_result["success"]:
                return {"success": False, "errors": ca_result["errors"]}
            get_module_logger(__name__).info(
                f"Generating server certificate for {common_name}"
            )
            intermediate_cert, intermediate_key = await self._load_server_intermediate()
            server_key = await asyncio.to_thread(
                _generate_classical_leaf_key, classical_key_algo
            )
            subject = x509.Name(
                _build_subject_dn_base()
                + [
                    x509.NameAttribute(
                        NameOID.ORGANIZATIONAL_UNIT_NAME, "Network Router"
                    ),
                    x509.NameAttribute(NameOID.COMMON_NAME, common_name),
                ]
            )
            not_valid_before, not_valid_after = certificate_validity_window(
                validity_days
            )
            serial_number = await self._get_next_serial_number()
            san_list = self._server_subject_alternative_names(
                common_name, san_domains, san_ips, include_default_sans
            )
            san_list, constraint_error = self._constrain_server_sans(
                intermediate_cert, san_list, include_default_sans
            )
            if constraint_error is not None:
                return constraint_error
            server_cert_builder = (
                x509.CertificateBuilder()
                .subject_name(subject)
                .issuer_name(intermediate_cert.subject)
                .public_key(server_key.public_key())
                .serial_number(serial_number)
                .not_valid_before(not_valid_before)
                .not_valid_after(not_valid_after)
            )
            server_cert_builder = self._server_leaf_extensions(
                server_cert_builder, server_key, intermediate_key, san_list
            )
            server_cert = await asyncio.to_thread(
                server_cert_builder.sign, intermediate_key, hashes.SHA256()
            )
            self._record_issued_certificate(
                serial_number,
                {
                    "common_name": common_name,
                    **self._certificate_san_metadata(server_cert, require_san=True),
                    "issued_date": not_valid_before.isoformat(),
                    "expiry_date": not_valid_after.isoformat(),
                    "certificate_type": certificate_type,
                    "status": "active",
                    "issuer": "intermediate",
                },
            )
            get_module_logger(__name__).info(
                f"Server certificate generated successfully - Serial: {serial_number}"
            )
            full_chain, private_key = self._server_pem_material(
                server_cert, intermediate_cert, server_key
            )
            return {
                "success": True,
                "certificate": full_chain,
                "private_key": private_key,
                "serial_number": serial_number,
                "common_name": common_name,
                "expiry_date": not_valid_after.isoformat(),
            }
        except (ValueError, TypeError, OSError, subprocess.SubprocessError) as e:
            error_msg = f"Failed to generate server certificate: {e}"
            get_module_logger(__name__).error(error_msg)
            return {"success": False, "errors": [error_msg]}

    @staticmethod
    def _server_common_name_error(common_name: str) -> dict[str, Any] | None:
        if not common_name or len(common_name) > 64:
            return {"success": False, "errors": ["common_name must be 1-64 characters"]}
        if not re.match("^[a-zA-Z0-9.*-]+$", common_name):
            return {
                "success": False,
                "errors": [
                    "common_name contains invalid characters (allowed: a-z, 0-9, ., *, -)"
                ],
            }
        if "*" in common_name:
            if not re.match("^\\*\\.[a-zA-Z0-9_-]+\\.[a-zA-Z0-9._-]+$", common_name):
                return {
                    "success": False,
                    "errors": [
                        "Wildcard must be *.domain.tld with at least 2 domain levels"
                    ],
                }
        return None

    async def _load_server_intermediate(self) -> tuple[x509.Certificate, Any]:

        def _load_intermediate_ca():
            with open(self.intermediate_ca_cert, "rb") as f:
                return x509.load_pem_x509_certificate(f.read())

        intermediate_cert = await asyncio.to_thread(_load_intermediate_ca)
        intermediate_key = await asyncio.to_thread(
            self._load_private_key_with_migration, self.intermediate_ca_key
        )
        return (intermediate_cert, intermediate_key)

    def _server_subject_alternative_names(
        self,
        common_name: str,
        san_domains: list[str] | None,
        san_ips: list[str] | None,
        include_default_sans: bool,
    ) -> list[x509.GeneralName]:
        seen_domains: set[str] = set()
        seen_ips: set[str] = set()
        san_list: list = []

        def add_domain(domain: str):
            if domain not in seen_domains:
                seen_domains.add(domain)
                san_list.append(x509.DNSName(domain))

        def add_ip(ip_str: str):
            if ip_str not in seen_ips:
                seen_ips.add(ip_str)
                try:
                    san_list.append(x509.IPAddress(ipaddress.IPv4Address(ip_str)))
                except Exception as e:
                    get_module_logger(__name__).warning(
                        f"Invalid IP address {ip_str}: {e}"
                    )

        add_domain(common_name)
        if include_default_sans:
            from api.certificates.manager import router_server_san_domains

            default_sans = router_server_san_domains()
            for domain in default_sans:
                add_domain(domain)
        if san_domains:
            for domain in san_domains:
                add_domain(domain)
        if include_default_sans:
            _config = get_config()
            default_ips = [
                _config.network.ROUTER_IP,
                "127.0.0.1",
                _config.network.SETUP_AP_IP,
            ]
            for ip in default_ips:
                add_ip(ip)
        if san_ips:
            for ip in san_ips:
                add_ip(ip)
        return san_list

    def _constrain_server_sans(
        self,
        intermediate_cert: x509.Certificate,
        san_list: list[x509.GeneralName],
        include_default_sans: bool,
    ) -> tuple[list[x509.GeneralName], dict[str, Any] | None]:
        violations = self._name_constraint_violations(intermediate_cert, san_list)
        if violations:
            if not include_default_sans:
                return (
                    san_list,
                    {
                        "success": False,
                        "errors": violations,
                        "error_kind": "name_constraints",
                    },
                )
            san_list = self._san_entries_within_constraints(intermediate_cert, san_list)
            get_module_logger(__name__).error(
                "Router certificate: dropped %d SAN(s) outside the Intermediate CA NameConstraints so the served chain stays valid: %s",
                len(violations),
                "; ".join(violations),
            )
            if not san_list:
                return (
                    san_list,
                    {
                        "success": False,
                        "errors": violations,
                        "error_kind": "name_constraints",
                    },
                )
        return (san_list, None)

    def _server_leaf_extensions(
        self,
        server_cert_builder: x509.CertificateBuilder,
        server_key: Any,
        intermediate_key: Any,
        san_list: list[x509.GeneralName],
    ) -> x509.CertificateBuilder:
        return (
            server_cert_builder.add_extension(
                x509.BasicConstraints(ca=False, path_length=None), critical=True
            )
            .add_extension(x509.SubjectAlternativeName(san_list), critical=True)
            .add_extension(_leaf_key_usage(server_key.public_key()), critical=True)
            .add_extension(
                x509.ExtendedKeyUsage(
                    [
                        x509.oid.ExtendedKeyUsageOID.SERVER_AUTH,
                        x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH,
                    ]
                ),
                critical=True,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(server_key.public_key()),
                critical=False,
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(
                    intermediate_key.public_key()
                ),
                critical=False,
            )
            .add_extension(
                self._get_cdp_extension("intermediate_ca.crl"), critical=False
            )
            .add_extension(
                self._get_aia_extension("intermediate_ca.crt", include_ocsp=True),
                critical=False,
            )
            .add_extension(_build_internal_cert_policies(), critical=False)
        )

    @staticmethod
    def _certificate_san_metadata(
        certificate: x509.Certificate | x509.CertificateSigningRequest,
        *,
        require_san: bool = False,
    ) -> dict[str, list[str]]:
        try:
            names = certificate.extensions.get_extension_for_class(
                x509.SubjectAlternativeName
            ).value
        except x509.ExtensionNotFound as exc:
            if require_san:
                raise ValueError(
                    "Signed server certificate has no SubjectAlternativeName extension"
                ) from exc
            return {"san_domains": [], "san_ips": []}
        if require_san and len(names) == 0:
            raise ValueError(
                "Signed server certificate has an empty SubjectAlternativeName extension"
            )
        return {
            "san_domains": names.get_values_for_type(x509.DNSName),
            "san_ips": [str(ip) for ip in names.get_values_for_type(x509.IPAddress)],
        }

    @staticmethod
    def _server_pem_material(
        server_cert: x509.Certificate,
        intermediate_cert: x509.Certificate,
        server_key: Any,
    ) -> tuple[str, str]:
        server_cert_pem = server_cert.public_bytes(serialization.Encoding.PEM).decode()
        intermediate_cert_pem = intermediate_cert.public_bytes(
            serialization.Encoding.PEM
        ).decode()
        full_chain = server_cert_pem + intermediate_cert_pem
        return (
            full_chain,
            server_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            ).decode(),
        )

    @staticmethod
    def _reserved_hostnames_in(*name_lists: list) -> set[str]:
        from ..network.dns_filter.local_records_models import (  # noqa: PLC0415
            is_reserved_router_hostname,
        )

        hits: set[str] = set()
        for names in name_lists:
            for raw in names or []:
                if isinstance(raw, str) and is_reserved_router_hostname(raw):
                    hits.add(raw.strip().lower().strip("."))
        return hits

    @staticmethod
    def _name_constraint_violations(
        issuer_cert: x509.Certificate, san_list: list
    ) -> list[str]:
        try:
            nc = issuer_cert.extensions.get_extension_for_class(
                x509.NameConstraints
            ).value
        except x509.ExtensionNotFound:
            return []

        permitted = list(nc.permitted_subtrees or [])
        excluded = list(nc.excluded_subtrees or [])
        permitted_dns = [
            g.value.lstrip(".").lower()
            for g in permitted
            if isinstance(g, x509.DNSName)
        ]
        excluded_dns = [
            g.value.lstrip(".").lower() for g in excluded if isinstance(g, x509.DNSName)
        ]
        permitted_ip = [g.value for g in permitted if isinstance(g, x509.IPAddress)]
        excluded_ip = [g.value for g in excluded if isinstance(g, x509.IPAddress)]

        def _dns_within(name: str, subtree: str) -> bool:
            host = name.lower()
            host = host.removeprefix("*.")
            return subtree == "" or host == subtree or host.endswith("." + subtree)

        def _ip_within(address, network) -> bool:
            try:
                return address in network
            except TypeError:
                return False

        hint = (
            "Use a permitted suffix or re-issue the Intermediate CA with a "
            "wider NameConstraints set (docs/runbooks/ca-rotation.md)."
        )
        violations: list[str] = []
        for entry in san_list:
            if isinstance(entry, x509.DNSName):
                name = entry.value
                if any(_dns_within(name, s) for s in excluded_dns):
                    violations.append(
                        f"SAN '{name}' is excluded by the Intermediate CA "
                        f"NameConstraints. {hint}"
                    )
                elif permitted_dns and not any(
                    _dns_within(name, s) for s in permitted_dns
                ):
                    violations.append(
                        f"SAN '{name}' is outside the Intermediate CA "
                        f"NameConstraints (permitted DNS suffixes: "
                        f"{', '.join(permitted_dns)}). {hint}"
                    )
            elif isinstance(entry, x509.IPAddress):
                address = entry.value
                if any(_ip_within(address, n) for n in excluded_ip):
                    violations.append(
                        f"SAN IP {address} is excluded by the Intermediate CA "
                        f"NameConstraints. {hint}"
                    )
                elif permitted_ip and not any(
                    _ip_within(address, n) for n in permitted_ip
                ):
                    violations.append(
                        f"SAN IP {address} is outside the Intermediate CA "
                        f"NameConstraints (permitted networks: "
                        f"{', '.join(str(n) for n in permitted_ip)}). {hint}"
                    )
        return violations

    @staticmethod
    def _san_entries_within_constraints(
        issuer_cert: x509.Certificate, san_list: list
    ) -> list:
        return [
            entry
            for entry in san_list
            if not InternalCAManager._name_constraint_violations(issuer_cert, [entry])
        ]

    @staticmethod
    def _validate_subscriber_key_strength(public_key) -> list[str] | None:
        if isinstance(public_key, rsa.RSAPublicKey):
            if public_key.key_size < 2048:
                return [
                    f"Public key too weak: RSA-{public_key.key_size} "
                    "(minimum RSA-2048)"
                ]
            return None
        if isinstance(public_key, ec.EllipticCurvePublicKey):
            if public_key.curve.key_size < 256:
                return [
                    f"Public key too weak: EC-{public_key.curve.key_size} "
                    "(minimum 256-bit curve)"
                ]
            return None
        return [f"Unsupported public key type: {type(public_key).__name__}"]

    async def _sign_external_public_key(
        self,
        *,
        public_key,
        common_name: str,
        san_domains: list[str],
        san_ips: list[str],
        validity_days: int,
        certificate_type: str,
        extended_key_usages: list[x509.ObjectIdentifier] | None = None,
        eku_critical: bool = True,
        san_critical: bool = True,
        ledger_extra: dict[str, Any] | None = None,
        cn_in_san: bool = True,
    ) -> dict[str, Any]:
        eku_oids = extended_key_usages or [
            x509.oid.ExtendedKeyUsageOID.SERVER_AUTH,
            x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH,
        ]
        validity_days = max(validity_days, 1)
        validity_days = min(validity_days, 100)

        key_error = self._external_key_error(public_key, common_name)
        if key_error is not None:
            return key_error

        ca_result = await self.ensure_ca_infrastructure()
        if not ca_result["success"]:
            return {"success": False, "errors": ca_result["errors"]}

        get_module_logger(__name__).info(
            f"Signing external key for CN={common_name} "
            f"(SANs: {len(san_domains)} dNSName, {len(san_ips)} IP, "
            f"type={certificate_type})"
        )

        intermediate_cert, intermediate_key = await self._load_server_intermediate()

        subject = x509.Name(
            _build_subject_dn_base()
            + [
                x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Network Router"),
                x509.NameAttribute(NameOID.COMMON_NAME, common_name),
            ]
        )

        not_valid_before, not_valid_after = certificate_validity_window(validity_days)
        serial_number = await self._get_next_serial_number()

        san_list = self._external_subject_alternative_names(
            common_name, san_domains, san_ips, cn_in_san
        )

        violations = self._name_constraint_violations(intermediate_cert, san_list)
        if violations:
            return {
                "success": False,
                "errors": violations,
                "error_kind": "name_constraints",
            }

        signed_cert_builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(intermediate_cert.subject)
            .public_key(public_key)
            .serial_number(serial_number)
            .not_valid_before(not_valid_before)
            .not_valid_after(not_valid_after)
        )
        signed_cert_builder = self._external_leaf_extensions(
            signed_cert_builder,
            public_key,
            intermediate_key,
            eku_oids,
            eku_critical,
            san_list,
            san_critical,
        )
        signed_cert = await asyncio.to_thread(
            signed_cert_builder.sign, intermediate_key, hashes.SHA256()
        )

        return self._external_certificate_result(
            signed_cert,
            intermediate_cert,
            serial_number,
            common_name,
            not_valid_before,
            not_valid_after,
            certificate_type,
            ledger_extra,
        )

    def _external_key_error(
        self, public_key, common_name: str
    ) -> dict[str, Any] | None:
        if len(common_name) > 64:
            return {
                "success": False,
                "errors": ["Common Name exceeds 64 characters"],
            }

        key_errors = self._validate_subscriber_key_strength(public_key)
        if key_errors is not None:
            return {"success": False, "errors": key_errors}
        return None

    def _external_certificate_result(
        self,
        signed_cert: x509.Certificate,
        intermediate_cert: x509.Certificate,
        serial_number: int,
        common_name: str,
        not_valid_before: datetime,
        not_valid_after: datetime,
        certificate_type: str,
        ledger_extra: dict[str, Any] | None,
    ) -> dict[str, Any]:
        self._record_issued_certificate(
            serial_number,
            {
                **(ledger_extra or {}),
                "common_name": common_name,
                **self._certificate_san_metadata(signed_cert),
                "issued_date": not_valid_before.isoformat(),
                "expiry_date": not_valid_after.isoformat(),
                "certificate_type": certificate_type,
                "status": "active",
                "issuer": "intermediate",
            },
        )

        signed_cert_pem = signed_cert.public_bytes(serialization.Encoding.PEM).decode()
        intermediate_cert_pem = intermediate_cert.public_bytes(
            serialization.Encoding.PEM
        ).decode()
        full_chain = signed_cert_pem + intermediate_cert_pem

        get_module_logger(__name__).info(
            f"External key signed successfully — Serial: {serial_number}, "
            f"CN: {common_name}, type: {certificate_type}"
        )

        return {
            "success": True,
            "certificate": full_chain,
            "serial_number": serial_number,
            "common_name": common_name,
            "expiry_date": not_valid_after.isoformat(),
        }

    @staticmethod
    def _external_subject_alternative_names(
        common_name: str, san_domains: list[str], san_ips: list[str], cn_in_san: bool
    ) -> list[x509.GeneralName]:
        seen_domains: set[str] = set()
        seen_ips: set[str] = set()
        san_list: list = []

        def add_domain(domain: str):
            if domain not in seen_domains:
                seen_domains.add(domain)
                san_list.append(x509.DNSName(domain))

        def add_ip(ip_str: str):
            if ip_str in seen_ips:
                return
            seen_ips.add(ip_str)
            try:
                san_list.append(x509.IPAddress(ipaddress.ip_address(ip_str)))
            except (ValueError, TypeError) as e:
                get_module_logger(__name__).warning(
                    f"Invalid IP in external SAN {ip_str}: {e}"
                )

        if cn_in_san:
            add_domain(common_name)
        for d in san_domains:
            add_domain(d)
        for ip in san_ips:
            add_ip(ip)
        return san_list

    def _external_leaf_extensions(
        self,
        signed_cert_builder: x509.CertificateBuilder,
        public_key,
        intermediate_key,
        eku_oids: list[x509.ObjectIdentifier],
        eku_critical: bool,
        san_list: list[x509.GeneralName],
        san_critical: bool,
    ) -> x509.CertificateBuilder:
        signed_cert_builder = (
            signed_cert_builder.add_extension(
                x509.BasicConstraints(ca=False, path_length=None),
                critical=True,
            )
            .add_extension(
                _leaf_key_usage(public_key),
                critical=True,
            )
            .add_extension(
                x509.ExtendedKeyUsage(eku_oids),
                critical=eku_critical,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(public_key),
                critical=False,
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(
                    intermediate_key.public_key()
                ),
                critical=False,
            )
            .add_extension(
                self._get_cdp_extension("intermediate_ca.crl"),
                critical=False,
            )
            .add_extension(
                self._get_aia_extension("intermediate_ca.crt", include_ocsp=True),
                critical=False,
            )
            .add_extension(
                _build_internal_cert_policies(),
                critical=False,
            )
        )
        if san_list:
            signed_cert_builder = signed_cert_builder.add_extension(
                x509.SubjectAlternativeName(san_list),
                critical=san_critical,
            )
        return signed_cert_builder

    async def resign_local_server_key(
        self,
        *,
        public_key,
        common_name: str,
        san_domains: list[str],
        san_ips: list[str],
        validity_days: int,
        previous_serial: int | None = None,
    ) -> dict[str, Any]:
        return await self._sign_external_public_key(
            public_key=public_key,
            common_name=common_name,
            san_domains=san_domains,
            san_ips=san_ips,
            validity_days=validity_days,
            certificate_type="local_server",
            ledger_extra=(
                {"renewed_from": str(previous_serial)}
                if previous_serial is not None
                else None
            ),
        )

    async def sign_csr(
        self,
        csr_pem: str,
        validity_days: int = 47,
        *,
        certificate_type: str = "csr_signed",
        signature_algorithm=None,
        override_common_name: str | None = None,
        client_only: bool = False,
        include_cn_san: bool = True,
        ledger_extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        try:
            parsed_csr = self._verified_csr(csr_pem)
            if isinstance(parsed_csr, dict):
                return parsed_csr
            csr = parsed_csr

            identity = self._csr_identity(csr, override_common_name)
            if isinstance(identity, dict):
                return identity
            common_name, san_domains, san_ips = identity

            from .algorithms import SignatureAlgorithm  # noqa: PLC0415

            sig_algo: SignatureAlgorithm
            if isinstance(signature_algorithm, SignatureAlgorithm):
                sig_algo = signature_algorithm
            elif signature_algorithm is None:
                sig_algo = SignatureAlgorithm.CLASSICAL
            else:
                from .algorithms import (  # noqa: PLC0415
                    parse_signature_algorithm,
                )

                sig_algo = parse_signature_algorithm(str(signature_algorithm))

            if client_only:
                if sig_algo is SignatureAlgorithm.PQ:
                    return {
                        "success": False,
                        "errors": [
                            "A client-only certificate uses the classical chain"
                        ],
                    }
                return await self._sign_external_public_key(
                    public_key=csr.public_key(),
                    common_name=common_name,
                    san_domains=[],
                    san_ips=[],
                    validity_days=validity_days,
                    certificate_type=certificate_type,
                    extended_key_usages=[x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH],
                    eku_critical=False,
                    san_critical=False,
                    cn_in_san=include_cn_san and _is_dns_hostname(common_name),
                )

            if sig_algo is SignatureAlgorithm.PQ:
                return await self._sign_csr_with_pq(
                    csr_pem=csr_pem,
                    common_name=common_name,
                    validity_days=validity_days,
                    certificate_type=certificate_type,
                    ledger_extra=ledger_extra,
                )

            return await self._sign_external_public_key(
                public_key=csr.public_key(),
                common_name=common_name,
                san_domains=san_domains,
                san_ips=san_ips,
                validity_days=validity_days,
                certificate_type=certificate_type,
            )

        except (ValueError, TypeError, OSError, subprocess.SubprocessError) as e:
            error_msg = f"Failed to sign CSR: {e}"
            get_module_logger(__name__).error(error_msg)
            return {"success": False, "errors": [error_msg]}

    @staticmethod
    def _verified_csr(csr_pem: str) -> x509.CertificateSigningRequest | dict[str, Any]:
        try:
            csr = x509.load_pem_x509_csr(csr_pem.encode("utf-8"))
        except (ValueError, TypeError) as e:
            return {
                "success": False,
                "errors": [f"Malformed CSR: {e}"],
            }

        if not csr.is_signature_valid:
            return {
                "success": False,
                "errors": ["CSR signature verification failed"],
            }
        return csr

    def _csr_identity(
        self, csr: x509.CertificateSigningRequest, override_common_name: str | None
    ) -> tuple[str, list[str], list[str]] | dict[str, Any]:
        cn_attrs = csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        common_name: str | None = cn_attrs[0].value if cn_attrs else None

        san_domains: list[str] = []
        san_ips: list[str] = []
        try:
            san_ext = csr.extensions.get_extension_for_class(
                x509.SubjectAlternativeName
            )
            for entry in san_ext.value:
                if isinstance(entry, x509.DNSName):
                    san_domains.append(entry.value)
                elif isinstance(entry, x509.IPAddress):
                    san_ips.append(str(entry.value))
        except x509.ExtensionNotFound as _silent_err:
            _audit_silent_logger.debug(
                f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
            )

        reserved_hits = self._reserved_hostnames_in(
            [common_name] if common_name else [], san_domains
        )
        if reserved_hits:
            return {
                "success": False,
                "errors": [
                    "CSR names a hostname reserved by the router: "
                    + ", ".join(sorted(reserved_hits))
                ],
            }

        if override_common_name:
            common_name = override_common_name
        elif not common_name:
            if san_domains:
                common_name = san_domains[0]
            else:
                return {
                    "success": False,
                    "errors": ["CSR has neither Common Name nor SAN dNSName entries"],
                }
        return common_name, san_domains, san_ips

    @staticmethod
    def _pq_csr_subject(
        csr: x509.CertificateSigningRequest, common_name: str
    ) -> x509.Name | None:
        cn = csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        if len(cn) == 1 and cn[0].value == common_name:
            return None
        attributes = [n for n in csr.subject if n.oid != NameOID.COMMON_NAME]
        attributes.append(x509.NameAttribute(NameOID.COMMON_NAME, common_name))
        return x509.Name(attributes)

    async def _verify_pq_csr_leaf(
        self,
        certificate: x509.Certificate,
        intermediate: x509.Certificate,
        csr: x509.CertificateSigningRequest,
        common_name: str,
    ) -> None:
        encoding = serialization.Encoding.DER
        form = serialization.PublicFormat.SubjectPublicKeyInfo
        if certificate.public_key().public_bytes(
            encoding, form
        ) != csr.public_key().public_bytes(encoding, form):
            raise ValueError("PQ signed certificate public key does not match CSR")
        cn = certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        if [n.value for n in cn] != [common_name]:
            raise ValueError("PQ signed certificate Common Name does not match request")
        if self._certificate_san_metadata(
            certificate
        ) != self._certificate_san_metadata(csr):
            raise ValueError("PQ signed certificate SAN does not match CSR")
        if certificate.extensions.get_extension_for_class(
            x509.BasicConstraints
        ).value.ca:
            raise ValueError("PQ signed certificate is a CA certificate")
        if not intermediate.extensions.get_extension_for_class(
            x509.BasicConstraints
        ).value.ca:
            raise ValueError("PQ signing intermediate is not a CA certificate")
        try:
            names = list(
                certificate.extensions.get_extension_for_class(
                    x509.SubjectAlternativeName
                ).value
            )
        except x509.ExtensionNotFound:
            names = []
        if any(not isinstance(n, (x509.DNSName, x509.IPAddress)) for n in names):
            raise ValueError(
                "PQ signed certificate SAN contains an unsupported name type"
            )
        violations = self._name_constraint_violations(intermediate, names)
        if violations:
            raise ValueError("; ".join(violations))
        try:
            await asyncio.to_thread(certificate.verify_directly_issued_by, intermediate)
        except (InvalidSignature, ValueError) as exc:
            raise ValueError(
                "PQ signed certificate issuer or signature verification failed"
            ) from exc

    async def _sign_csr_with_pq(
        self,
        *,
        csr_pem: str,
        common_name: str,
        validity_days: int,
        certificate_type: str,
        ledger_extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        from .openssl_cli import (  # noqa: PLC0415
            is_openssl_cli_pqc_available,
            sign_csr_with_pq_intermediate,
        )

        if not is_openssl_cli_pqc_available():
            return {
                "success": False,
                "errors": [
                    "openssl CLI lacks ML-DSA-65 support — PQ chain unavailable"
                ],
            }
        if not await self._pq_intermediate_exists():
            return {
                "success": False,
                "errors": [
                    "PQ Intermediate CA not provisioned — enable CA_PQ_ENABLED and restart"
                ],
            }

        try:
            csr = x509.load_pem_x509_csr(csr_pem.encode("utf-8"))
            subscriber_public_key = csr.public_key()
        except (ValueError, TypeError) as exc:
            return {
                "success": False,
                "errors": [f"Malformed CSR: {exc}"],
            }
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey

        if len(common_name) > 64 or not isinstance(
            subscriber_public_key, MLDSA65PublicKey
        ):
            key_error = self._external_key_error(subscriber_public_key, common_name)
            if key_error is not None:
                return key_error

        sans: list[str] = []
        try:
            san_ext = csr.extensions.get_extension_for_class(
                x509.SubjectAlternativeName
            ).value
            for dns in san_ext.get_values_for_type(x509.DNSName):
                sans.append(f"DNS:{dns}")
            for ip in san_ext.get_values_for_type(x509.IPAddress):
                sans.append(f"IP:{ip}")
        except x509.ExtensionNotFound:
            sans = []

        validity_days = max(1, min(int(validity_days), 100))
        passphrase = self._get_or_create_key_passphrase()
        gadnet_host = _get_system_value("GADNET_HOSTNAME", "gadnet.lan")
        captive_port = _get_system_value("CAPTIVE_PORTAL_PORT", "8080")
        crl_url = f"http://{gadnet_host}:{captive_port}/crl/intermediate-pq.crl"
        ocsp_url = f"http://{gadnet_host}:{captive_port}/pq-ocsp"
        ca_issuers_url = (
            f"http://{gadnet_host}:{captive_port}/pki/pq/intermediate_ca.crt"
        )

        try:
            async with self._serial_lock:
                cert_pem_bytes = await sign_csr_with_pq_intermediate(
                    csr_pem=csr_pem.encode("utf-8"),
                    ca_cert=self.pq_intermediate_ca_cert,
                    ca_key=self.pq_intermediate_ca_key,
                    passphrase=passphrase,
                    validity_days=validity_days,
                    subject=self._pq_csr_subject(csr, common_name),
                    ext_conf=self._pq_leaf_ext_conf(
                        crl_url, ocsp_url, ca_issuers_url, sans
                    ),
                )

            return await self._pq_csr_certificate_result(
                cert_pem_bytes,
                csr,
                common_name,
                certificate_type,
                validity_days,
                ledger_extra=ledger_extra,
            )
        except Exception as exc:
            get_module_logger(__name__).error(
                "PQ CSR sign failed (CN=%s): %s", common_name, exc
            )
            return {
                "success": False,
                "errors": [f"PQ CSR sign failed: {exc}"],
            }

    async def _pq_csr_certificate_result(
        self,
        cert_pem_bytes: bytes,
        csr: x509.CertificateSigningRequest,
        common_name: str,
        certificate_type: str,
        validity_days: int,
        ledger_extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        signed_cert = x509.load_pem_x509_certificate(cert_pem_bytes)
        intermediate_bytes = await asyncio.to_thread(
            self.pq_intermediate_ca_cert.read_bytes
        )
        intermediate_cert = x509.load_pem_x509_certificate(intermediate_bytes)
        await self._verify_pq_csr_leaf(signed_cert, intermediate_cert, csr, common_name)
        serial_number = signed_cert.serial_number
        not_valid_before = signed_cert.not_valid_before_utc
        not_valid_after = signed_cert.not_valid_after_utc
        full_chain = (
            signed_cert.public_bytes(serialization.Encoding.PEM)
            + intermediate_cert.public_bytes(serialization.Encoding.PEM)
        ).decode("ascii")
        entry: dict[str, Any] = {
            "common_name": common_name,
            **self._certificate_san_metadata(signed_cert),
            "issued_date": not_valid_before.isoformat(),
            "expiry_date": not_valid_after.isoformat(),
            "certificate_type": certificate_type,
            "status": "active",
            "issuer": "pq_intermediate",
        }
        if ledger_extra:
            entry.update(ledger_extra)
        self._record_issued_certificate(serial_number, entry)
        get_module_logger(__name__).info(
            "CSR signed by PQ Intermediate (CN=%s, serial=%s, "
            "validity=%dd, type=%s)",
            common_name,
            serial_number,
            validity_days,
            certificate_type,
        )
        return {
            "success": True,
            "certificate": full_chain,
            "serial_number": serial_number,
            "common_name": common_name,
            "expiry_date": not_valid_after.isoformat(),
            "signature_algorithm": "ml-dsa-65",
        }

    async def sign_self_signed_cert(
        self,
        cert_pem: str,
        validity_days: int = 47,
        *,
        certificate_type: str = "local_imported",
        extra_sans: list[str] | None = None,
    ) -> dict[str, Any]:
        try:
            verified = self._verified_self_signed_cert(cert_pem)
            if isinstance(verified, dict):
                return verified
            cert, public_key = verified
            eligibility_error = self._self_signed_eligibility_error(cert)
            if eligibility_error is not None:
                return eligibility_error
            identity = self._self_signed_identity(cert, extra_sans)
            if isinstance(identity, dict):
                return identity
            common_name, san_domains, san_ips = identity

            return await self._sign_external_public_key(
                public_key=public_key,
                common_name=common_name,
                san_domains=san_domains,
                san_ips=san_ips,
                validity_days=validity_days,
                certificate_type=certificate_type,
            )

        except (ValueError, TypeError, OSError, subprocess.SubprocessError) as e:
            error_msg = f"Failed to sign self-signed cert: {e}"
            get_module_logger(__name__).error(error_msg)
            return {"success": False, "errors": [error_msg]}

    @staticmethod
    def _verified_self_signed_cert(
        cert_pem: str,
    ) -> tuple[x509.Certificate, Any] | dict[str, Any]:
        try:
            cert = x509.load_pem_x509_certificate(cert_pem.encode("utf-8"))
        except (ValueError, TypeError) as e:
            return {
                "success": False,
                "errors": [f"Malformed certificate: {e}"],
            }

        if cert.issuer.rfc4514_string() != cert.subject.rfc4514_string():
            return {
                "success": False,
                "errors": ["Certificate is not self-signed (issuer DN ≠ subject DN)"],
            }

        try:
            public_key = cert.public_key()
            sig_hash = cert.signature_hash_algorithm
            if sig_hash is None:
                return {
                    "success": False,
                    "errors": [
                        "Certificate uses a signature algorithm without a "
                        "hash (cannot verify)"
                    ],
                }
            if isinstance(public_key, (rsa.RSAPublicKey, ec.EllipticCurvePublicKey)):
                cert.verify_directly_issued_by(cert)
            else:
                return {
                    "success": False,
                    "errors": [
                        "Unsupported public key type for self-signature verify: "
                        f"{type(public_key).__name__}"
                    ],
                }
        except Exception as e:
            return {
                "success": False,
                "errors": [f"Self-signature verification failed: {e}"],
            }
        return cert, public_key

    @staticmethod
    def _self_signed_eligibility_error(cert: x509.Certificate) -> dict[str, Any] | None:
        try:
            bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
            if bc.ca:
                return {
                    "success": False,
                    "errors": [
                        "Refusing to sign a CA certificate "
                        "(BasicConstraints CA=TRUE)"
                    ],
                }
        except x509.ExtensionNotFound as _silent_err:
            _audit_silent_logger.debug(
                f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
            )

        now = datetime.now(UTC)
        try:
            not_after = cert.not_valid_after_utc
            not_before = cert.not_valid_before_utc
        except AttributeError:
            not_after = cert.not_valid_after.replace(tzinfo=UTC)
            not_before = cert.not_valid_before.replace(tzinfo=UTC)
        if not_after < now:
            return {
                "success": False,
                "errors": ["Self-signed certificate is expired"],
            }
        if not_before > now + timedelta(days=1):
            return {
                "success": False,
                "errors": [
                    "Self-signed certificate is not yet valid "
                    "(notBefore is in the future)"
                ],
            }
        return None

    def _self_signed_identity(
        self, cert: x509.Certificate, extra_sans: list[str] | None
    ) -> tuple[str, list[str], list[str]] | dict[str, Any]:
        cn_attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        common_name: str | None = cn_attrs[0].value if cn_attrs else None

        san_domains: list[str] = []
        san_ips: list[str] = []
        try:
            san_ext = cert.extensions.get_extension_for_class(
                x509.SubjectAlternativeName
            )
            for entry in san_ext.value:
                if isinstance(entry, x509.DNSName):
                    san_domains.append(entry.value)
                elif isinstance(entry, x509.IPAddress):
                    san_ips.append(str(entry.value))
        except x509.ExtensionNotFound as _silent_err:
            _audit_silent_logger.debug(
                f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
            )

        san_domains.extend(extra_sans or [])
        reserved_hits = self._reserved_hostnames_in(
            [common_name] if common_name else [], san_domains
        )
        if reserved_hits:
            return {
                "success": False,
                "errors": [
                    "Self-signed certificate names a hostname reserved by the router: "
                    + ", ".join(sorted(reserved_hits))
                ],
            }

        if not common_name:
            if san_domains:
                common_name = san_domains[0]
            else:
                return {
                    "success": False,
                    "errors": [
                        "Self-signed certificate has neither Common Name "
                        "nor SAN dNSName entries"
                    ],
                }
        return common_name, san_domains, san_ips

    def _initialize_serial_counter(self, start_serial: int = 2) -> None:
        del start_serial
        get_module_logger(__name__).debug(
            "_initialize_serial_counter() is a deprecated no-op "
            "(PKI-MED-09); serials are now random per CA/B BR §7.1"
        )

    async def _get_next_serial_number(self) -> int:
        return x509.random_serial_number()

    def _initialize_cert_database(self):
        with _CERT_LEDGER_LOCK:
            try:
                if not self.cert_db.exists():
                    initial_db = {
                        "certificates": {},
                        "created": datetime.now(UTC).isoformat(),
                        "version": "1.0",
                    }

                    self._write_cert_db(initial_db)
                    get_module_logger(__name__).debug(
                        "Certificate database initialized"
                    )
                else:
                    _parse_certificate_ledger(_read_file_privileged(str(self.cert_db)))

            except (OSError, subprocess.SubprocessError) as e:
                get_module_logger(__name__).error(
                    f"Failed to initialize certificate database: {e}"
                )
                raise

    def _cleanup_legacy_serial_file(self) -> None:
        try:
            if not self.serial_number_file.exists():
                return

            get_module_logger(__name__).info(
                f"PKI-MED-09 cleanup: removing legacy {self.serial_number_file} "
                "(serials are now random per CA/B BR §7.1)"
            )

            if IS_WINDOWS or IS_DEVELOPMENT:
                try:
                    self.serial_number_file.unlink()
                except OSError as e:
                    get_module_logger(__name__).warning(
                        f"Could not unlink legacy serial.txt (dev mode): {e}"
                    )
                return

            try:
                subprocess.run(
                    ["doas", "/bin/rm", "-f", str(self.serial_number_file)],
                    timeout=5,
                    check=False,
                    capture_output=True,
                )
            except (OSError, subprocess.SubprocessError) as e:
                get_module_logger(__name__).warning(
                    f"Could not remove legacy serial.txt via doas: {e}"
                )
        except Exception as e:
            get_module_logger(__name__).warning(
                f"Legacy serial.txt cleanup skipped: {e}"
            )

    def _allocate_crl_number(self, now: datetime | None = None) -> int:
        now = now or datetime.now(UTC)
        ts_candidate = int(now.timestamp() * 1_000_000)
        value = max(self._read_persisted_crlnumber(), ts_candidate) + 1
        self._persist_crlnumber(value)
        return value

    def _read_persisted_crlnumber(self) -> int:
        try:
            if not self.crlnumber_file.exists():
                return 0
            content = self.crlnumber_file.read_text(encoding="utf-8").strip()
            if not content:
                return 0
            return int(content)
        except (OSError, ValueError) as e:
            get_module_logger(__name__).warning(
                f"Could not read persisted CRLNumber: {e}; defaulting to 0"
            )
            return 0

    def _persist_crlnumber(self, value: int) -> None:
        try:
            _write_file_privileged(
                str(self.crlnumber_file),
                f"{value}\n".encode(),
                mode="644",
            )
        except (OSError, subprocess.SubprocessError) as e:
            get_module_logger(__name__).warning(
                f"Could not persist CRLNumber={value}: {e}"
            )

    def _write_cert_db(self, db_data: dict[str, Any], *, prune: bool = False) -> None:
        with _CERT_LEDGER_LOCK:
            if prune:
                self._prune_expired_ledger_rows(db_data)
            payload = json.dumps(db_data, separators=(",", ":")).encode()
            try:
                _write_file_privileged(
                    str(self.cert_db),
                    payload,
                    mode="644",
                    max_size=MAX_CERT_LEDGER_SIZE,
                )
            except (ValueError, OSError, subprocess.SubprocessError) as e:
                get_module_logger(__name__).error(
                    f"Failed to write certificate ledger {self.cert_db}: {e}"
                )
                raise CertificateLedgerError(str(e)) from e

    @staticmethod
    def _prune_expired_ledger_rows(db_data: dict[str, Any]) -> int:
        retention_days = _get_system_value("CERT_LEDGER_RETENTION_DAYS", 30, int)
        cutoff = datetime.now(UTC) - timedelta(days=max(2, retention_days))
        certificates = db_data.get("certificates", {})
        doomed: list[str] = []
        for serial_str, row in certificates.items():
            expiry_raw = row.get("expiry_date")
            if not isinstance(expiry_raw, str):
                continue
            try:
                expiry = datetime.fromisoformat(expiry_raw.replace("Z", "+00:00"))
            except ValueError:
                continue
            if expiry.tzinfo is None:
                expiry = expiry.replace(tzinfo=UTC)
            if expiry >= cutoff:
                continue
            doomed.append(serial_str)
        for serial_str in doomed:
            del certificates[serial_str]
        if doomed:
            get_module_logger(__name__).info(
                "Pruned %d expired certificate ledger rows (retention %d d)",
                len(doomed),
                retention_days,
            )
        return len(doomed)

    def _record_issued_certificate(self, serial_number: int, cert_info: dict[str, Any]):
        with _CERT_LEDGER_LOCK:
            try:
                if self.cert_db.exists():
                    db_data = _parse_certificate_ledger(
                        _read_file_privileged(str(self.cert_db))
                    )
                else:
                    self._initialize_cert_database()
                    db_data = _parse_certificate_ledger(
                        _read_file_privileged(str(self.cert_db))
                    )
            except (ValueError, OSError, subprocess.SubprocessError) as e:
                get_module_logger(__name__).error(
                    f"Failed to read certificate ledger before recording: {e}"
                )
                raise CertificateLedgerError(str(e)) from e

            certificates = db_data["certificates"]
            serial_str = str(serial_number)
            if serial_str in certificates:
                raise CertificateLedgerError("Certificate serial is already registered")
            certificates[serial_str] = cert_info
            db_data["last_updated"] = datetime.now(UTC).isoformat()

            self._write_cert_db(db_data, prune=True)

    async def _load_cert_db(self) -> dict[str, Any]:
        try:
            async with aiofiles.open(self.cert_db, "rb") as f:
                return _parse_certificate_ledger(await f.read())
        except FileNotFoundError:
            return {"certificates": {}}

    async def get_certificate_by_serial(
        self, serial_number: int, *, strict: bool = False
    ) -> dict[str, Any] | None:
        try:
            db_data = await self._load_cert_db()
        except (OSError, ValueError) as e:
            get_module_logger(__name__).error(f"Failed to read certificate DB: {e}")
            if strict:
                raise
            return None
        row = db_data.get("certificates", {}).get(str(serial_number))
        if not row:
            return None
        return {**row, "serial_number": serial_number}

    async def _get_issued_certificates_count(self) -> int:
        try:
            db_data = await self._load_cert_db()
            return len(db_data.get("certificates", {}))

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to get certificate count: {e}")
            return 0

    async def list_certificates(self, *, strict: bool = False) -> dict[str, Any]:
        try:
            if not strict and not self.cert_db.exists():
                return {"certificates": {}, "count": 0}

            db_data = await self._load_cert_db()

            certificates = db_data.get("certificates", {})

            return {
                "certificates": certificates,
                "count": len(certificates),
                "database_created": db_data.get("created"),
                "last_updated": db_data.get("last_updated"),
            }

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to list certificates: {e}")
            if strict:
                raise
            return {"error": str(e)}

    @staticmethod
    def _revocation_history(record: dict[str, Any], reason: str) -> tuple[str, str]:
        timestamp = datetime.now(UTC).isoformat()
        if record.get("status") == "revoked":
            previous_time = record.get("revocation_date")
            previous_reason = record.get("revocation_reason")
            if isinstance(previous_time, str) and previous_time:
                timestamp = previous_time
            if isinstance(previous_reason, str) and previous_reason:
                reason = previous_reason
        return timestamp, reason

    async def revoke_certificate(
        self,
        serial_number: int,
        reason: str = "unspecified",
        actor: str | None = None,
    ) -> dict[str, Any]:
        try:
            return await drain_owned(
                self._revoke_certificate_owned(serial_number, reason, actor),
                context=f"ca-revoke:{serial_number}",
            )
        except OwnedOperationCancelled as exc:
            raise asyncio.CancelledError() from exc

    def _revoke_certificate_in_ledger(
        self, serial_number: int, reason: str
    ) -> tuple[dict[str, Any], str, str] | None:
        with _CERT_LEDGER_LOCK:
            db_data = _parse_certificate_ledger(
                _read_file_privileged(str(self.cert_db))
            )
            row = db_data["certificates"].get(str(serial_number))
            if row is None:
                return None
            revocation_time, reason = self._revocation_history(row, reason)
            row["status"] = "revoked"
            row["revocation_date"] = revocation_time
            row["revocation_reason"] = reason
            db_data["last_updated"] = revocation_time
            self._write_cert_db(db_data)
            return row, revocation_time, reason

    async def _revoke_certificate_owned(
        self, serial_number: int, reason: str, actor: str | None
    ) -> dict[str, Any]:
        actor_for_audit = actor or "system"
        try:
            requested_reason = reason
            mutation = await asyncio.to_thread(
                self._revoke_certificate_in_ledger, serial_number, reason
            )
            if mutation is None:
                return {"success": False, "error": "Certificate not found"}
            cert_record, revocation_time, reason = mutation
            cert_subject = cert_record.get("subject") or cert_record.get("common_name")
            serial_str = str(serial_number)

            get_module_logger(__name__).info(
                f"Certificate {serial_number} revoked - Reason: {reason}"
            )

            revoke_marker = {
                "serial": serial_str,
                "reason": reason,
                "revoked_at": revocation_time,
                "actor": actor_for_audit,
            }
            enforcement_pending, enforcement_retry_scheduled = (
                await self._enforce_ledger_revocation(
                    serial_str, cert_record, revoke_marker
                )
            )

            try:
                from api.infrastructure.logging.audit_logger import audit_logger

                await audit_logger.log_security_event(
                    event_type="certificate_revoked",
                    username=actor_for_audit,
                    details={
                        "cert_serial": serial_number,
                        "cert_subject": cert_subject,
                        "revocation_reason": reason,
                        "requested_revocation_reason": requested_reason,
                        "revocation_time": revocation_time,
                    },
                    severity="medium",
                )
            except Exception as audit_err:
                get_module_logger(__name__).warning(
                    f"Audit event for cert revocation {serial_number} "
                    f"could not be emitted: {audit_err}"
                )

            return {
                "success": True,
                "serial_number": serial_number,
                "revocation_date": revocation_time,
                "enforcement_pending": enforcement_pending,
                "enforcement_retry_scheduled": enforcement_retry_scheduled,
            }

        except (ValueError, TypeError, OSError, subprocess.SubprocessError) as e:
            error_msg = f"Failed to revoke certificate: {e}"
            get_module_logger(__name__).error(error_msg)
            return {"success": False, "error": error_msg}

    async def _schedule_revocation_retry(
        self, serial_str: str, revoke_marker: dict[str, Any], ttl: int | None
    ) -> bool:
        return (
            await db.set(
                f"cert_revocation_pending:{serial_str}",
                {
                    "serial": serial_str,
                    "marker": revoke_marker,
                    "deny_expires_at": (
                        datetime.now(UTC).timestamp() + ttl if ttl else None
                    ),
                    "attempts": 0,
                    "next_attempt_at": 0,
                },
            )
            is True
        )

    async def _enforce_ledger_revocation(
        self,
        serial_str: str,
        cert_record: dict[str, Any],
        revoke_marker: dict[str, Any],
    ) -> tuple[bool, bool]:
        enforcement_pending = False
        enforcement_retry_scheduled = False
        try:
            ttl: int | None = None
            expiry_raw = cert_record.get("expiry_date")
            if expiry_raw:
                try:
                    remaining = (
                        datetime.fromisoformat(expiry_raw) - datetime.now(UTC)
                    ).total_seconds()
                    ttl = int(remaining) if remaining > 0 else None
                except (ValueError, TypeError):
                    ttl = None
            enforcement_retry_scheduled = await self._schedule_revocation_retry(
                serial_str, revoke_marker, ttl
            )
            if (
                await db.set(f"cert_revoked:{serial_str}", revoke_marker, expire=ttl)
                is not True
            ):
                raise RuntimeError("Could not publish certificate deny marker")

            from api.certificates.network.ip_binding import (
                cert_ip_binding_manager,
            )

            unbound = await cert_ip_binding_manager.unbind(serial_str)
            if unbound is not True:
                if unbound is not False:
                    raise RuntimeError("Firewall binding cleanup was not confirmed")
                remaining_binding = await cert_ip_binding_manager.get_binding(
                    serial_str, identifier_type="cert", strict=True
                )
                if remaining_binding is not None:
                    raise RuntimeError("Firewall binding cleanup is incomplete")
            from api.certificates.network.revocation_recovery import (
                retire_assignment,
            )

            await retire_assignment(serial_str, database=db)
            if (
                await db.delete_durable(f"cert_revocation_pending:{serial_str}")
                is not True
            ):
                raise RuntimeError("Revocation retry cleanup was not confirmed")
            enforcement_retry_scheduled = False
        except Exception as enforce_err:
            enforcement_pending = True
            enforcement_retry_scheduled = False
            try:
                enforcement_retry_scheduled = await self._schedule_revocation_retry(
                    serial_str, revoke_marker, ttl
                )
            except Exception as queue_err:
                get_module_logger(__name__).error(
                    "Could not persist pending revocation enforcement: %s",
                    queue_err,
                )
            get_module_logger(__name__).error(
                f"Certificate {serial_str} marked revoked in cert-DB, but "
                f"hot-path enforcement (Redis deny marker / binding teardown) "
                f"failed: {enforce_err}. Revocation is NOT rolled back; CRL "
                f"regen and binding TTL remain as fallbacks.",
                exc_info=True,
            )

        return enforcement_pending, enforcement_retry_scheduled

    async def generate_crl(self, ca_type: str = "intermediate") -> dict[str, Any]:
        try:
            config = get_config()
            if ca_type == "root":
                ca_cert_path = self.root_ca_cert
                ca_key_path = self.root_ca_key
                crl_filename = "root_ca.crl"
            else:
                ca_cert_path = self.intermediate_ca_cert
                ca_key_path = self.intermediate_ca_key
                crl_filename = "intermediate_ca.crl"

            if not ca_cert_path.exists() or not ca_key_path.exists():
                return {"success": False, "error": f"{ca_type.title()} CA not found"}

            ca_cert, ca_key = await asyncio.to_thread(
                self._load_ca_signing_material, ca_cert_path, ca_key_path
            )

            now = datetime.now(UTC)
            next_update = now + timedelta(
                days=getattr(config.security, "CRL_VALIDITY_DAYS", 1)
            )
            crl_builder = self._build_crl_issuer_header(
                ca_cert,
                ca_key,
                now,
                next_update,
                f"{config.security.PKI_BASE_URL}/{crl_filename}",
            )

            revoked_certs = await self._get_revoked_certificates_for_crl(
                ca_type=ca_type
            )
            crl_bytes = await asyncio.to_thread(
                self._sign_classical_crl, crl_builder, ca_key, revoked_certs
            )

            crl_path = self.ca_dir / crl_filename
            _write_file_privileged(
                str(crl_path),
                crl_bytes,
                mode="644",
            )

            get_module_logger(__name__).info(
                f"CRL generated: {crl_path}, valid until {next_update.isoformat()}, "
                f"revoked_count={len(revoked_certs)}"
            )

            return {
                "success": True,
                "crl_path": str(crl_path),
                "ca_type": ca_type,
                "last_update": now.isoformat(),
                "next_update": next_update.isoformat(),
                "revoked_count": len(revoked_certs),
            }

        except Exception as e:
            error_msg = f"Failed to generate CRL: {e}"
            get_module_logger(__name__).error(error_msg)
            return {"success": False, "error": error_msg}

    def _load_ca_signing_material(
        self, cert_path: Path, key_path: Path
    ) -> tuple[x509.Certificate, Any]:
        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
        return cert, self._load_private_key_with_migration(key_path)

    def _build_crl_issuer_header(
        self,
        ca_cert: x509.Certificate,
        ca_key: Any,
        now: datetime,
        next_update: datetime,
        distribution_point: str,
    ) -> x509.CertificateRevocationListBuilder:
        crl_builder = x509.CertificateRevocationListBuilder()
        crl_builder = crl_builder.issuer_name(ca_cert.subject)
        crl_builder = crl_builder.last_update(now)
        crl_builder = crl_builder.next_update(next_update)

        crl_builder = crl_builder.add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        crl_number_value = self._allocate_crl_number(now)
        crl_builder = crl_builder.add_extension(
            x509.CRLNumber(crl_number_value),
            critical=False,
        )

        crl_builder = crl_builder.add_extension(
            x509.IssuingDistributionPoint(
                full_name=[x509.UniformResourceIdentifier(distribution_point)],
                relative_name=None,
                only_contains_user_certs=False,
                only_contains_ca_certs=False,
                only_some_reasons=None,
                indirect_crl=False,
                only_contains_attribute_certs=False,
            ),
            critical=True,
        )
        return crl_builder

    @staticmethod
    def _sign_classical_crl(
        crl_builder: x509.CertificateRevocationListBuilder,
        ca_key: Any,
        revoked_certs: list[dict[str, Any]],
    ) -> bytes:
        for revoked in revoked_certs:
            try:
                revoked_cert_builder = x509.RevokedCertificateBuilder()
                revoked_cert_builder = revoked_cert_builder.serial_number(
                    revoked["serial_number"]
                )
                revoked_cert_builder = revoked_cert_builder.revocation_date(
                    datetime.fromisoformat(
                        revoked["revocation_date"].replace("Z", "+00:00")
                    )
                    if isinstance(revoked["revocation_date"], str)
                    else revoked["revocation_date"]
                )
                reason_str = revoked.get("revocation_reason")
                if reason_str and reason_str != "unspecified":
                    revoked_cert_builder = revoked_cert_builder.add_extension(
                        x509.CRLReason(map_revocation_reason(reason_str)),
                        critical=False,
                    )
                crl_builder = crl_builder.add_revoked_certificate(
                    revoked_cert_builder.build()
                )
            except Exception as e:
                get_module_logger(__name__).warning(
                    f"Failed to add revoked cert {revoked.get('serial_number')}: {e}"
                )
                continue
        return crl_builder.sign(ca_key, hashes.SHA256()).public_bytes(
            serialization.Encoding.DER
        )

    @staticmethod
    def _ledger_row_expired(row: dict[str, Any], now: datetime) -> bool:
        expiry_raw = row.get("expiry_date")
        if not isinstance(expiry_raw, str):
            return False
        try:
            expiry = datetime.fromisoformat(expiry_raw.replace("Z", "+00:00"))
        except ValueError:
            return False
        if expiry.tzinfo is None:
            expiry = expiry.replace(tzinfo=UTC)
        security = get_config().security
        validity_days = getattr(security, "CRL_VALIDITY_DAYS", 1)
        refresh_hours = getattr(security, "CRL_REFRESH_HOURS", 12)
        if not isinstance(validity_days, int) or not isinstance(refresh_hours, int):
            validity_days, refresh_hours = 1, 12
        grace = max(
            timedelta(hours=24),
            timedelta(days=validity_days) + timedelta(hours=refresh_hours),
        )
        return expiry + grace < now

    async def _get_revoked_certificates_for_crl(
        self, ca_type: str = "intermediate", *, strict: bool = False
    ) -> list[dict[str, Any]]:
        try:
            db_data = await self._load_cert_db()

            revoked = []
            now = datetime.now(UTC)
            for serial_str, cert_info in db_data.get("certificates", {}).items():
                if cert_info.get("status") != "revoked":
                    continue
                if cert_info.get("issuer", "intermediate") != ca_type:
                    continue
                if self._ledger_row_expired(cert_info, now):
                    continue
                revoked.append(
                    {
                        "serial_number": int(serial_str),
                        "revocation_date": cert_info.get(
                            "revocation_date", datetime.now(UTC).isoformat()
                        ),
                        "revocation_reason": cert_info.get(
                            "revocation_reason", "unspecified"
                        ),
                    }
                )

            return revoked

        except Exception as e:
            get_module_logger(__name__).warning(
                f"Failed to load revoked certificates: {e}"
            )
            if strict:
                raise
            return []

    async def generate_all_crls(self) -> dict[str, Any]:
        results = {
            "success": True,
            "root_crl": None,
            "intermediate_crl": None,
            "errors": [],
        }

        root_result = await self.generate_crl("root")
        results["root_crl"] = root_result
        if not root_result.get("success"):
            results["errors"].append(f"Root CRL: {root_result.get('error')}")
            results["success"] = False

        intermediate_result = await self.generate_crl("intermediate")
        results["intermediate_crl"] = intermediate_result
        if not intermediate_result.get("success"):
            results["errors"].append(
                f"Intermediate CRL: {intermediate_result.get('error')}"
            )
            results["success"] = False

        if await self._pq_intermediate_exists():
            pq_ok = await self.generate_pq_crl()
            results["pq_intermediate_crl"] = {"success": pq_ok}
            if not pq_ok:
                get_module_logger(__name__).warning(
                    "PQ CRL regeneration failed (classical CRLs unaffected)"
                )
            pq_root_ok = await self.generate_pq_root_crl()
            results["pq_root_crl"] = {"success": pq_root_ok}
            if not pq_root_ok:
                get_module_logger(__name__).warning(
                    "PQ Root CRL regeneration failed (classical CRLs unaffected)"
                )

            try:
                await self._ensure_pq_leaf_cert(results)
            except Exception as exc:
                get_module_logger(__name__).warning(
                    "PQ leaf renewal raised through boot-safety wrapper: %s", exc
                )

        if results["success"]:
            get_module_logger(__name__).info("All CRLs generated successfully")
        else:
            get_module_logger(__name__).error(
                f"CRL generation failed: {results['errors']}"
            )

        return results

    async def backup_ca_keys(
        self, include_root: bool = True, include_intermediate: bool = True
    ) -> dict[str, Any]:
        try:
            timestamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
            backup_dir = self.ca_dir / "backups" / timestamp

            if IS_WINDOWS or IS_DEVELOPMENT:
                backup_dir.mkdir(parents=True, exist_ok=True)
            else:
                from ..infrastructure.system.privileged import priv_chmod_async
                from ..infrastructure.system.subprocess_manager import (
                    run_command_with_timeout,
                )

                return_code, stdout, stderr = await run_command_with_timeout(
                    ["doas", "/bin/mkdir", "-p", str(backup_dir)],
                    timeout=5.0,
                )
                if return_code != 0:
                    raise OSError(f"mkdir failed: {stderr.decode()}")
                try:
                    await priv_chmod_async("750", str(backup_dir), timeout=5.0)
                except Exception as e:
                    raise OSError(f"chmod via gadnet-priv failed: {e}") from e

            files: list[tuple[Path, str]] = []
            if include_root:
                files.extend(((self.root_ca_cert, "640"), (self.root_ca_key, "640")))
            if include_intermediate:
                files.extend(
                    (
                        (self.intermediate_ca_cert, "640"),
                        (self.intermediate_ca_key, "640"),
                    )
                )
            files.append((self.cert_db, "644"))

            included = []
            for source, mode in files:
                if source.exists():
                    content = _read_file_privileged(str(source))
                    _write_file_privileged(
                        str(backup_dir / source.name), content, mode=mode
                    )
                    included.append(source.name)

            keypass_file = self.ca_dir / ".keypass"
            excluded: list[str] = []
            if keypass_file.exists():
                excluded.append(".keypass")
                get_module_logger(__name__).warning(
                    "CA backup excludes .keypass by design (PKI-MED-11). "
                    "On restore, the operator must re-supply the passphrase "
                    "out-of-band; back it up to a separate keystore."
                )

            get_module_logger(__name__).info(
                f"CA backup created: {backup_dir} "
                f"({len(included)} files, excluded={excluded or 'none'})"
            )

            return {
                "success": True,
                "backup_path": str(backup_dir),
                "timestamp": timestamp,
                "included": included,
                "excluded": excluded,
            }

        except Exception as e:
            error_msg = f"CA backup failed: {e}"
            get_module_logger(__name__).error(error_msg)
            return {"success": False, "error": error_msg}

    async def list_ca_backups(self, *, strict: bool = False) -> list[dict[str, Any]]:
        return await asyncio.to_thread(self._list_ca_backup_directories, strict)

    def _list_ca_backup_directories(self, strict: bool) -> list[dict[str, Any]]:
        result = []
        backups_dir = self.ca_dir / "backups"
        try:
            if strict:
                self.ca_dir.stat()
            try:
                entries = sorted(backups_dir.iterdir(), reverse=True)
            except FileNotFoundError:
                return result
            for entry in entries:
                if entry.is_dir():
                    files = [f.name for f in entry.iterdir() if f.is_file()]
                    result.append(
                        {
                            "id": entry.name,
                            "timestamp": entry.name,
                            "created_at": entry.name,
                            "included": files,
                            "file_count": len(files),
                        }
                    )
        except Exception as e:
            get_module_logger(__name__).error(f"Failed to list CA backups: {e}")
            if strict:
                raise

        return result

    async def restore_ca_keys(self, backup_id: str) -> dict[str, Any]:
        try:
            import re

            if not re.fullmatch(r"\d{8}_\d{6}", backup_id):
                return {"success": False, "error": "Invalid backup ID format"}

            backup_dir = self.ca_dir / "backups" / backup_id

            if not backup_dir.exists():
                return {"success": False, "error": f"Backup not found: {backup_id}"}

            try:
                resolved = backup_dir.resolve()
                expected_parent = (self.ca_dir / "backups").resolve()
                if resolved.parent != expected_parent:
                    return {
                        "success": False,
                        "error": "Security: path traversal detected",
                    }
            except (OSError, ValueError):
                return {"success": False, "error": "Invalid backup path"}

            backup_files = list(resolved.iterdir())
            if any(path.is_symlink() for path in backup_files):
                return {"success": False, "error": "Security: symbolic link in backup"}

            restored = []
            for backup_file in backup_files:
                if backup_file.is_file():
                    dst = self.ca_dir / backup_file.name
                    content = _read_file_privileged(str(backup_file))
                    mode = (
                        "640"
                        if backup_file.suffix == ".key"
                        or backup_file.name == ".keypass"
                        else "644"
                    )
                    _write_file_privileged(str(dst), content, mode=mode)
                    restored.append(backup_file.name)

            keypass_warning: str | None = None
            keypass_present = (self.ca_dir / ".keypass").exists()
            if ".keypass" not in restored and not keypass_present:
                keypass_warning = (
                    ".keypass missing — operator must re-enter the CA-key "
                    "passphrase via the secrets keystore or recovery flow "
                    "before any CA-signing operation will succeed "
                    "(PKI-MED-11)."
                )
                get_module_logger(__name__).warning(keypass_warning)

            get_module_logger(__name__).info(
                f"CA restored from backup {backup_id}: {restored}"
            )

            response: dict[str, Any] = {
                "success": True,
                "backup_id": backup_id,
                "restored_files": restored,
            }
            if keypass_warning is not None:
                response["warning"] = keypass_warning
                response["requires_passphrase_reentry"] = True

            try:
                from api.infrastructure.logging.audit_logger import audit_logger

                await audit_logger.log_security_event(
                    event_type="ca_keys_restored",
                    severity="critical",
                    details={
                        "backup_id": backup_id,
                        "restored_files": restored,
                        "requires_passphrase_reentry": (keypass_warning is not None),
                    },
                )
            except Exception as audit_err:
                get_module_logger(__name__).warning(
                    f"Audit event for CA restore {backup_id} could not be "
                    f"emitted: {audit_err}"
                )

            return response

        except Exception as e:
            error_msg = f"CA restore failed: {e}"
            get_module_logger(__name__).error(error_msg)
            return {"success": False, "error": error_msg}


_internal_ca_manager_instance = None


def get_internal_ca_manager():
    global _internal_ca_manager_instance
    if _internal_ca_manager_instance is None:
        _internal_ca_manager_instance = InternalCAManager()
    return _internal_ca_manager_instance


class _InternalCAManagerProxy:

    _instance = None

    def __getattr__(self, name):
        if _InternalCAManagerProxy._instance is None:
            _InternalCAManagerProxy._instance = InternalCAManager()
        return getattr(_InternalCAManagerProxy._instance, name)

    def __repr__(self):
        return f"<InternalCAManagerProxy -> {self._instance}>"


internal_ca_manager = _InternalCAManagerProxy()


__all__ = [
    "InternalCAManager",
    "get_internal_ca_manager",
    "internal_ca_manager",
]
