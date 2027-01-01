from __future__ import annotations

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
S3_BACKUP = (
    REPO_ROOT / "router" / "scripts" / "maintenance" / "gadnet-redis-backup-s3.sh"
)
FIRST_BOOT_SEC = (
    REPO_ROOT / "router" / "system" / "first-boot" / "lib" / "apps" / "security.sh"
)
SYSTEM_CONF = REPO_ROOT / "config" / "system.conf"


REDIS_SNAPSHOT_LIB = REPO_ROOT / "scripts" / "lib" / "redis-snapshot.sh"
MANIFEST_TOOL = REPO_ROOT / "scripts" / "lib" / "backup_manifest.py"


def test_backup_script_signs_manifest_with_slhdsa():
    text = S3_BACKUP.read_text(encoding="utf-8")
    assert "redis-snapshot.sh" in text
    assert 'redis_snapshot_seal "$STAGE" "s3"' in text
    lib = REDIS_SNAPSHOT_LIB.read_text(encoding="utf-8")
    assert "BACKUP_SLHDSA_PRIV_KEY_PATH" in lib
    assert '"$BACKUP_MANIFEST_TOOL" sign' in lib
    tool = MANIFEST_TOOL.read_text(encoding="utf-8")
    assert '"pkeyutl"' in tool and '"-sign"' in tool and '"-rawin"' in tool
    assert "SLH-DSA-SHA2-128s" in tool


def test_backup_script_uploads_signature_sidecar():
    text = S3_BACKUP.read_text(encoding="utf-8")
    pos_data = text.find("rclone sync")
    pos_man = text.find('"$DEST/MANIFEST.json" >>"$RCLONE_OUT"')
    pos_sig = text.find('"$DEST/MANIFEST.json.slhdsa.sig" >>"$RCLONE_OUT"')
    assert (
        0 < pos_data < pos_man < pos_sig
    ), "upload order must be data, MANIFEST, sidecar"


def test_backup_script_silent_no_op_when_key_absent():
    lib = REDIS_SNAPSHOT_LIB.read_text(encoding="utf-8")
    assert '[ -r "$_rs_key" ]' in lib
    assert "integrity-checked only" in lib


def test_first_boot_generates_backup_keypair():
    text = FIRST_BOOT_SEC.read_text(encoding="utf-8")
    assert "openssl genpkey -algorithm SLH-DSA-SHA2-128s" in text
    assert "BACKUP_SLHDSA_PRIV_KEY_PATH" in text
    assert "BACKUP_SLHDSA_PUB_KEY_PATH" in text


def test_first_boot_keygen_is_idempotent():
    text = FIRST_BOOT_SEC.read_text(encoding="utf-8")
    assert 'if [ ! -f "$backup_priv" ]' in text


def test_first_boot_sets_secure_permissions_on_priv_key():
    text = FIRST_BOOT_SEC.read_text(encoding="utf-8")
    assert 'chmod 0400 "$backup_priv"' in text


def test_system_conf_declares_backup_slhdsa_paths():
    text = SYSTEM_CONF.read_text(encoding="utf-8")
    assert "BACKUP_SLHDSA_PRIV_KEY_PATH=" in text
    assert "BACKUP_SLHDSA_PUB_KEY_PATH=" in text


def test_system_conf_declares_audit_chain_keys():
    text = SYSTEM_CONF.read_text(encoding="utf-8")
    assert "AUDIT_CHAIN_HEAD_KEY=" in text
    assert "AUDIT_CHAIN_ANCHOR_DIR=" in text
