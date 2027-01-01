from __future__ import annotations

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
LBU_WRAPPER = REPO_ROOT / "scripts" / "lib" / "lbu-commit-wrapper.sh"
OVERLAY_CHECK = REPO_ROOT / "router" / "system" / "init.d" / "overlay-check"
FIRST_BOOT_SEC = (
    REPO_ROOT / "router" / "system" / "first-boot" / "lib" / "apps" / "security.sh"
)
SYSTEM_CONF = REPO_ROOT / "config" / "system.conf"
BACKUP_SIGNING_DOC = REPO_ROOT / "docs" / "security" / "backup-signing.md"


def test_system_conf_declares_lbu_apkovl_keys():
    text = SYSTEM_CONF.read_text(encoding="utf-8")
    assert 'LBU_APKOVL_SIG_SUFFIX=".slhdsa.sig"' in text
    assert (
        'LBU_APKOVL_PUBKEY_BOOT_PATH="/media/mmcblk0p1/gadnet/apkovl-pubkey.slhdsa.pem"'
        in text
    )
    assert 'OVERLAY_SIG_ENFORCE="warn"' in text


def test_system_conf_documents_enforce_modes():
    text = SYSTEM_CONF.read_text(encoding="utf-8")
    assert "OVERLAY_SIG_ENFORCE:" in text
    assert "strict" in text
    assert "warn" in text


def test_wrapper_defines_sign_overlay_helper():
    text = LBU_WRAPPER.read_text(encoding="utf-8")
    assert "sign_overlay_slhdsa()" in text
    assert "openssl pkeyutl -sign" in text
    assert "-rawin -in" in text
    assert "${LBU_APKOVL_SIG_SUFFIX}" in text


def test_wrapper_defines_pubkey_mirror():
    text = LBU_WRAPPER.read_text(encoding="utf-8")
    assert "refresh_apkovl_pubkey_mirror()" in text
    assert "LBU_APKOVL_PUBKEY_BOOT_PATH" in text
    assert "BACKUP_SLHDSA_PUB_KEY_PATH" in text


def test_wrapper_calls_sign_and_mirror_in_commit_block():
    text = LBU_WRAPPER.read_text(encoding="utf-8")
    pos_sign = text.find('sign_overlay_slhdsa "$OVERLAY_FILE"')
    pos_mirror = text.find("refresh_apkovl_pubkey_mirror")
    pos_copy = text.find('fat_atomic_install "$OVERLAY_FILE" "$BACKUP_FILE"')
    assert pos_sign > 0 and pos_mirror > 0 and pos_copy > 0
    assert pos_sign < pos_copy, "Sign before backup-copy so sidecar travels"
    assert pos_mirror < pos_copy


def test_wrapper_copies_sidecar_to_backup():
    text = LBU_WRAPPER.read_text(encoding="utf-8")
    assert 'BACKUP_SIG_FILE="${BACKUP_FILE}${LBU_APKOVL_SIG_SUFFIX}"' in text
    assert 'fat_atomic_install "$OVERLAY_SIG_FILE" "$BACKUP_SIG_FILE"' in text


def test_wrapper_rotates_sidecar_alongside_tarball():
    text = LBU_WRAPPER.read_text(encoding="utf-8")
    assert '"$BACKUP_FILE.1${LBU_APKOVL_SIG_SUFFIX}"' in text
    assert '"$BACKUP_FILE.2${LBU_APKOVL_SIG_SUFFIX}"' in text


def test_wrapper_cleanup_does_not_match_live_sidecar():
    text = LBU_WRAPPER.read_text(encoding="utf-8")
    assert '-name "backup.apkovl.tar.gz.[0-9]*"' in text
    assert '-name "backup.apkovl.tar.gz.*"' not in text


def test_wrapper_does_not_fail_on_signing_error():
    text = LBU_WRAPPER.read_text(encoding="utf-8")
    helper_start = text.find("sign_overlay_slhdsa() {")
    helper_end = text.find("refresh_apkovl_pubkey_mirror()", helper_start)
    helper_body = text[helper_start:helper_end]
    assert "exit" not in helper_body
    assert "LBU_SUCCESS=false" not in helper_body


def test_overlay_check_defines_verify_function():
    text = OVERLAY_CHECK.read_text(encoding="utf-8")
    assert "verify_apkovl_signature()" in text
    assert "openssl pkeyutl -verify" in text
    assert "$LBU_APKOVL_PUBKEY_BOOT_PATH" in text


def test_overlay_check_invokes_verifier_before_file_loop():
    text = OVERLAY_CHECK.read_text(encoding="utf-8")
    pos_call = text.find("if ! verify_apkovl_signature; then")
    pos_loop = text.find("for file in $OVERLAY_CRITICAL_FILES;")
    assert pos_call > 0 and pos_loop > 0
    assert pos_call < pos_loop, "Verifier must run before critical-files loop"


def test_overlay_check_sets_run_markers_for_each_state():
    text = OVERLAY_CHECK.read_text(encoding="utf-8")
    for marker in (
        "/run/gadnet-apkovl-signed-ok",
        "/run/gadnet-apkovl-sig-invalid",
        "/run/gadnet-apkovl-unsigned",
        "/run/gadnet-apkovl-unverified",
    ):
        assert marker in text, f"missing marker {marker}"


def test_overlay_check_strict_fails_boot_on_mismatch():
    text = OVERLAY_CHECK.read_text(encoding="utf-8")
    func_start = text.find("verify_apkovl_signature()")
    func_end = text.find("# Main verification function", func_start)
    body = text[func_start:func_end]
    assert body.count('OVERLAY_SIG_ENFORCE" = "strict"') >= 2
    assert body.count("return 1") >= 2


def test_overlay_check_fails_open_when_openssl_missing():
    text = OVERLAY_CHECK.read_text(encoding="utf-8")
    func_start = text.find("verify_apkovl_signature()")
    func_end = text.find("# Main verification function", func_start)
    body = text[func_start:func_end]
    openssl_branch_start = body.find("command -v openssl")
    openssl_branch_end = body.find("if [ ! -f", openssl_branch_start)
    openssl_branch = body[openssl_branch_start:openssl_branch_end]
    assert "return 0" in openssl_branch, "openssl-missing must fail-open (return 0)"


def test_first_boot_mirrors_pubkey_to_boot_partition():
    text = FIRST_BOOT_SEC.read_text(encoding="utf-8")
    assert "LBU_APKOVL_PUBKEY_BOOT_PATH" in text
    assert "T1-4" in text
    assert "cmp -s" in text


def test_first_boot_mirror_runs_after_keygen():
    text = FIRST_BOOT_SEC.read_text(encoding="utf-8")
    pos_keygen = text.find("Generating backup SLH-DSA-SHA2-128s keypair")
    pos_mirror = text.find("LBU apkovl tamper-evidence pubkey mirror")
    assert pos_keygen > 0 and pos_mirror > 0
    assert pos_mirror > pos_keygen, "Mirror block must run after keygen"


def test_backup_signing_doc_covers_t1_4():
    text = BACKUP_SIGNING_DOC.read_text(encoding="utf-8")
    assert "LBU apkovl tamper-evidence (PQC-A-ext T1-4)" in text
    assert "OVERLAY_SIG_ENFORCE" in text
    assert "/media/mmcblk0p1/gadnet/apkovl-pubkey.slhdsa.pem" in text


def test_backup_signing_doc_cross_references_new_files():
    text = BACKUP_SIGNING_DOC.read_text(encoding="utf-8")
    assert "scripts/lib/lbu-commit-wrapper.sh" in text
    assert "router/system/init.d/overlay-check" in text
