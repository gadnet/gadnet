from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

BACKUP_SCRIPT = Path("router/scripts/maintenance/gadnet-backup.sh").resolve()

REDIS_KEY = "redis-key-UNIQUE-7f3a9c"
ADMIN_KEY = "admin-key-UNIQUE-2b8e41"
JWT = "jwt-secret-UNIQUE-91d0"
PEPPER = "pin-pepper-UNIQUE-55aa"
SALT = "file-salt-UNIQUE-c0ffee"
PII_SALT = "pii-salt-UNIQUE-0d15ea5e"
LEGACY_MASTER = "legacy-raw-master-UNIQUE"
SECRET_VALUES = (REDIS_KEY, ADMIN_KEY, JWT, PEPPER, SALT, PII_SALT, LEGACY_MASTER)
PLAIN_PEM_MARKERS = (
    b"-----BEGIN PRIVATE KEY-----",
    b"-----BEGIN EC PRIVATE KEY-----",
    b"-----BEGIN RSA PRIVATE KEY-----",
)


def _find_bash() -> str | None:
    if sys.platform == "win32":
        for base in filter(
            None, (os.environ.get("PROGRAMFILES"), os.environ.get("PROGRAMW6432"))
        ):
            for rel in ("Git/bin/bash.exe", "Git/usr/bin/bash.exe"):
                candidate = Path(base) / rel
                if candidate.is_file():
                    return str(candidate)
        found = shutil.which("bash")
        return found if found and "system32" not in found.lower() else None
    return shutil.which("bash")


BASH = _find_bash()
pytestmark = pytest.mark.skipif(BASH is None, reason="no usable bash on this host")


def _plain_pem() -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def _encrypted_pem() -> bytes:
    key = ec.generate_private_key(ec.SECP384R1())
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(b"ca-passphrase"),
    )


CERT_PEM = b"-----BEGIN CERTIFICATE-----\nMIIBfake\n-----END CERTIFICATE-----\n"
SEALED_MASTER = b"GSK1" + b"\x01" * 64


def _fake_etc(tmp_path: Path) -> dict[str, Path]:
    gadnet = tmp_path / "etc" / "gadnet"
    (gadnet / "certs").mkdir(parents=True)
    (gadnet / "ca" / "pq").mkdir(parents=True)
    for name in ("server", "device-identity", "setup-ap"):
        (gadnet / "certs" / f"{name}.key").write_bytes(_plain_pem())
        (gadnet / "certs" / f"{name}.pem").write_bytes(CERT_PEM)
    (gadnet / "fleet-attestation.key").write_bytes(_plain_pem())
    (gadnet / "redis.key").write_text(REDIS_KEY + "\n", encoding="utf-8")
    (gadnet / "redis.enc").write_text("U2FsdGVkX1+ciphertext\n", encoding="utf-8")
    (gadnet / "admin.key").write_text(ADMIN_KEY + "\n", encoding="utf-8")
    (gadnet / "admin.enc").write_text("U2FsdGVkX1+ciphertext\n", encoding="utf-8")
    (gadnet / "ca" / "root_ca.key").write_bytes(_encrypted_pem())
    (gadnet / "ca" / "root_ca.crt").write_bytes(CERT_PEM)
    (gadnet / "ca" / "pq" / "root_ca_pq.key").write_bytes(_encrypted_pem())
    (gadnet / "ca" / ".keypass").write_text("ca-passphrase\n", encoding="utf-8")
    (gadnet / "config.env").write_text(
        "# GADNET\n"
        "GADNET_PORT=8443\n"
        f"JWT_SECRET_KEY={JWT}\n"
        f"ZT_PIN_PEPPER={PEPPER}\n"
        f"ZT_FILE_STORAGE_SALT={SALT}\n",
        encoding="utf-8",
    )
    (gadnet / "system.conf").write_text("ROUTER_IP=192.0.2.1\n", encoding="utf-8")

    zt = tmp_path / "etc" / "zt-keys"
    zt.mkdir(parents=True)
    (zt / ".master.key").write_bytes(SEALED_MASTER)
    (zt / ".salt").write_bytes(b"\x02" * 32)

    unbound = tmp_path / "etc" / "unbound"
    unbound.mkdir(parents=True)
    for name in ("unbound_server", "unbound_control"):
        (unbound / f"{name}.key").write_bytes(_plain_pem())
        (unbound / f"{name}.pem").write_bytes(CERT_PEM)

    data = tmp_path / "var" / "lib" / "gadnet"
    data.mkdir(parents=True)
    (data / "pii_salt").write_text(PII_SALT, encoding="utf-8")
    (data / "users.json").write_text("{}", encoding="utf-8")
    return {"gadnet": gadnet, "zt": zt, "unbound": unbound, "data": data}


def _bash(
    script: str, *, root: Path, bindir: Path, src: dict[str, Path]
) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["GADNET_BACKUP_LIB_ONLY"] = "1"
    env["GADNET_BACKUP_ROOT"] = root.as_posix()
    env["STUB_DIR"] = bindir.as_posix()
    g, z, u, d = (src[k].as_posix() for k in ("gadnet", "zt", "unbound", "data"))
    body = (
        'PATH="$(cygpath -u "$STUB_DIR" 2>/dev/null || printf %s "$STUB_DIR"):$PATH"\n'
        f"source '{BACKUP_SCRIPT.as_posix()}'\n"
        "CURRENT_STAGE=complete\n"
        f"CONFIG_SOURCE='{g}'; KEYS_SOURCE='{z}'; SQLITE_SOURCE='{d}'\n"
        f"VPN_CA_DIRS=('{g}/ca')\n"
        f"UNBOUND_KEYS=('{u}/unbound_server.key' '{u}/unbound_server.pem' "
        f"'{u}/unbound_control.key' '{u}/unbound_control.pem')\n"
        "SYSTEM_CONFIGS=(); SYSTEM_FILES_HIGH=(); SYSTEM_CONFIGS_MEDIUM=(); "
        "SYSTEM_DIRS=(); UNBOUND_CONFIGS=(); UNBOUND_DATA_DIRS=()\n"
        "DHCP_ZONES_SOURCE=/nonexistent; DHCP_HOSTS_SOURCE=/nonexistent; "
        "DNSMASQ_SOURCE=/nonexistent; INIT_SCRIPTS_PATTERN=/nonexistent/x\n"
        f"{script}\n"
    )
    return subprocess.run(
        [str(BASH), "-c", body],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
        check=False,
        env=env,
    )


@pytest.fixture
def bindir(tmp_path: Path) -> Path:
    d = tmp_path / "bin"
    d.mkdir()
    stub = d / "rsync"
    stub.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8", newline="\n")
    stub.chmod(0o755)
    return d


def _assert_no_cleartext_secret(root: Path) -> None:
    leaked = []
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        data = path.read_bytes()
        if any(m in data for m in PLAIN_PEM_MARKERS):
            leaked.append(f"{path.relative_to(root)}: plain PEM private key")
        for value in SECRET_VALUES:
            if value.encode() in data:
                leaked.append(f"{path.relative_to(root)}: secret value")
        if path.name == ".keypass":
            leaked.append(f"{path.relative_to(root)}: CA passphrase")
    assert not leaked, leaked


def test_config_and_keys_backup_writes_no_cleartext_secret(
    tmp_path: Path, bindir: Path
) -> None:
    src = _fake_etc(tmp_path)
    root = tmp_path / "backup"
    root.mkdir()

    result = _bash(
        "sync_config >/dev/null; sync_keys >/dev/null; "
        'sync_dir "$SQLITE_SOURCE" "$BACKUP_ROOT/data" "JSON data files"',
        root=root,
        bindir=bindir,
        src=src,
    )
    log = result.stdout + result.stderr

    _assert_no_cleartext_secret(root)

    assert (root / "config/gadnet/certs/server.pem").read_bytes() == CERT_PEM, log
    assert (root / "config/gadnet/redis.enc").is_file()
    assert (root / "keys/zt-keys/.master.key").read_bytes() == SEALED_MASTER
    assert b"ENCRYPTED PRIVATE KEY" in (root / "keys/ca/root_ca.key").read_bytes()
    assert (
        b"ENCRYPTED PRIVATE KEY" in (root / "config/gadnet/ca/root_ca.key").read_bytes()
    )
    assert (root / "keys/unbound/unbound_server.pem").is_file()
    assert (root / "data/users.json").is_file()

    for rel in (
        "config/gadnet/redis.key",
        "config/gadnet/admin.key",
        "config/gadnet/fleet-attestation.key",
        "config/gadnet/certs/server.key",
        "certs/server.key",
        "keys/unbound/unbound_control.key",
        "data/pii_salt",
    ):
        assert not (root / rel).exists(), rel

    env = (root / "config/gadnet/config.env").read_text(encoding="utf-8")
    assert "GADNET_PORT=8443" in env
    assert "JWT_SECRET_KEY=***REDACTED***" in env
    assert "ZT_PIN_PEPPER=***REDACTED***" in env
    assert "ZT_FILE_STORAGE_SALT=***REDACTED***" in env
    assert "not written to backup media" in log


def test_rsync_path_is_handed_the_exclusions(tmp_path: Path, bindir: Path) -> None:
    src = _fake_etc(tmp_path)
    root = tmp_path / "backup"
    root.mkdir()
    captured = tmp_path / "rsync-exclude.txt"
    stub = bindir / "rsync"
    stub.write_text(
        "#!/bin/sh\n"
        'for a in "$@"; do case "$a" in --exclude-from=*) '
        f"cp \"${{a#--exclude-from=}}\" '{captured.as_posix()}' ;; esac; done\n"
        "exit 0\n",
        encoding="utf-8",
        newline="\n",
    )

    result = _bash(
        'sync_dir "$CONFIG_SOURCE" "$BACKUP_ROOT/config/gadnet" "GADNET config" '
        "config.env system.conf",
        root=root,
        bindir=bindir,
        src=src,
    )

    excluded = set(captured.read_text(encoding="utf-8").split())
    assert {
        "/redis.key",
        "/admin.key",
        "/fleet-attestation.key",
        "/certs/server.key",
        "/certs/device-identity.key",
        "/certs/setup-ap.key",
        "/ca/.keypass",
        "/config.env",
        "/system.conf",
    } <= excluded, (
        result.stdout + result.stderr
    )
    assert "/ca/root_ca.key" not in excluded
    assert "/ca/pq/root_ca_pq.key" not in excluded


def test_next_run_purges_what_earlier_runs_left(tmp_path: Path, bindir: Path) -> None:
    src = _fake_etc(tmp_path)
    root = tmp_path / "backup"
    shutil.copytree(src["gadnet"], root / "config" / "gadnet")
    shutil.copytree(src["gadnet"] / "certs", root / "certs")
    shutil.copytree(src["zt"], root / "keys" / "zt-keys")
    shutil.copytree(src["unbound"], root / "keys" / "unbound")
    shutil.copytree(src["data"], root / "data")
    (root / "keys" / "unbound" / "root.key").write_text(
        "; autotrust trust anchor file\n", encoding="utf-8"
    )

    result = _bash(
        'purge_cleartext_secrets_from_backup; printf "%s\\n" "${BACKUP_SUCCESSES[@]}"',
        root=root,
        bindir=bindir,
        src=src,
    )

    _assert_no_cleartext_secret(root)
    assert "Purged" in result.stdout, result.stdout + result.stderr
    assert (root / "keys/zt-keys/.master.key").read_bytes() == SEALED_MASTER
    assert (root / "keys/unbound/root.key").is_file()
    assert b"ENCRYPTED" in (root / "config/gadnet/ca/root_ca.key").read_bytes()
    assert "GADNET_PORT=8443" in (root / "config/gadnet/config.env").read_text(
        encoding="utf-8"
    )


def test_classifier_by_content_and_name(tmp_path: Path, bindir: Path) -> None:
    src = _fake_etc(tmp_path)
    d = tmp_path / "probe"
    d.mkdir()
    (d / "renamed.pem").write_bytes(_plain_pem())
    (d / "legacy.key").write_text(LEGACY_MASTER, encoding="utf-8")
    (d / "sealed.key").write_bytes(SEALED_MASTER)
    (d / "ca.key").write_bytes(_encrypted_pem())
    (d / "cert.pem").write_bytes(CERT_PEM)
    (d / "root.key").write_text("; autotrust trust anchor file\n", encoding="utf-8")

    result = _bash(
        f"list_cleartext_secrets '{d.as_posix()}'",
        root=tmp_path / "unused",
        bindir=bindir,
        src=src,
    )

    assert sorted(result.stdout.split()) == ["legacy.key", "renamed.pem"], (
        result.stdout + result.stderr
    )


SETTINGS_WITH_SECRET_SOUNDING_NAMES = (
    'export MIN_PASSWORD_LENGTH="12"',
    'export PASSWORD_REQUIRE_UPPER="true"',
    'export BROWSER_TOKEN_TTL_SECONDS="900"',
    'export BROWSER_RATE_TOKEN="60/300"',
    'export ADMIN_ALERT_CREDENTIAL_EXPIRING="info"',
    'export AUDIT_CHAIN_HEAD_KEY="audit_chain:head"',
    'export PII_SALT_PATH="/var/lib/gadnet/pii_salt"',
    'export AUDIT_BACKUP_SSH_KEY="/etc/gadnet/backup-ssh-key"',
    'export SWITCH_ADMIN_PASSWORD=""',
)
REAL_SECRETS = (
    f'export JWT_SECRET_KEY="{JWT}"',
    f"ZT_PIN_PEPPER='{PEPPER}'",
    "export ADMIN_TOKEN=12345678901234567890123",
    'export WIFI_PSK="correct horse battery"',
    'export ROUTER_PASSWORD="hunter2/xyz"',
)


def test_redaction_keeps_settings_and_hides_secrets(
    tmp_path: Path, bindir: Path
) -> None:
    src = _fake_etc(tmp_path)
    root = tmp_path / "backup"
    root.mkdir()
    feed = tmp_path / "in.env"
    feed.write_text(
        "\n".join(SETTINGS_WITH_SECRET_SOUNDING_NAMES + REAL_SECRETS) + "\n",
        encoding="utf-8",
        newline="\n",
    )

    result = _bash(
        f"redact_env_stream < '{feed.as_posix()}'", root=root, bindir=bindir, src=src
    )

    out = result.stdout.splitlines()
    for line in SETTINGS_WITH_SECRET_SOUNDING_NAMES:
        assert line in out, result.stdout + result.stderr
    for line in REAL_SECRETS:
        key = line.split("=", 1)[0]
        assert f"{key}=***REDACTED***" in out, result.stdout
    for value in (JWT, PEPPER, "hunter2", "correct horse"):
        assert value not in result.stdout
