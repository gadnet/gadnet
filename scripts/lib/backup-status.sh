#!/bin/sh

backup_status_write() {
    _bs_job="$1"
    _bs_ok="$2"
    _bs_detail=$(printf '%s' "${3:-}" | tr -d '"\\' | tr '\n\r\t' '   ' | cut -c1-400)
    _bs_dir="${BACKUP_STATUS_DIR:-/var/lib/gadnet/backup-status}"
    case "$_bs_ok" in true|false) ;; *) _bs_ok=false ;; esac
    _bs_evidence=""
    _bs_keep_verified=false
    if [ "$_bs_job" = restore-test ] && [ "$#" -eq 6 ]; then
        _bs_manifest=$4
        _bs_sandbox=$5
        _bs_snapshot=$6
        case "$_bs_manifest" in signed|integrity_only|failed|not_checked) ;; *) _bs_manifest=not_checked ;; esac
        case "$_bs_sandbox" in loaded|failed|not_checked) ;; *) _bs_sandbox=not_checked ;; esac
        case "$_bs_snapshot" in
            [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z) ;;
            *) _bs_snapshot="" ;;
        esac
        _bs_evidence=$(printf ',"manifest_verification":"%s","sandbox_redis":"%s","snapshot_iso":"%s"' \
            "$_bs_manifest" "$_bs_sandbox" "$_bs_snapshot")
        if [ "$_bs_ok" = true ] && [ "$_bs_manifest" = signed ] && \
                [ "$_bs_sandbox" = loaded ] && [ -n "$_bs_snapshot" ]; then
            _bs_keep_verified=true
        fi
    fi
    mkdir -p "$_bs_dir" 2>/dev/null || return 0
    chmod 0755 "$_bs_dir" 2>/dev/null || true
    _bs_tmp="$_bs_dir/.$_bs_job.json.$$"
    if printf '{"at":%s,"ok":%s,"detail":"%s"%s}\n' "$(date +%s)" "$_bs_ok" "$_bs_detail" "$_bs_evidence" \
            > "$_bs_tmp" 2>/dev/null; then
        chmod 0644 "$_bs_tmp" 2>/dev/null || true
        if [ "$_bs_keep_verified" = true ]; then
            _bs_verified="$_bs_dir/.restore-test-verified.json.$$"
            if ! cp -p "$_bs_tmp" "$_bs_verified" 2>/dev/null || \
                    ! mv -f "$_bs_verified" "$_bs_dir/restore-test-verified.json" 2>/dev/null; then
                rm -f "$_bs_verified"
            fi
        fi
        mv -f "$_bs_tmp" "$_bs_dir/$_bs_job.json" 2>/dev/null || rm -f "$_bs_tmp"
    fi
    return 0
}

backup_status_offsite() {
    case "$1" in ssh|s3) ;; *) return 0 ;; esac
    if [ "$2" = true ]; then
        backup_status_write "offsite-$1-success" true
    fi
    backup_status_write "offsite-$1" "$2"
}

backup_status_progress() (
    _bp_phase=$1
    _bp_done=$2
    _bp_running=$3
    case "$_bp_phase" in prepare|logs|config|keys|database|diagnostics|seal|complete|failed) ;; *) return 0 ;; esac
    case "$_bp_done" in [0-8]) ;; *) return 0 ;; esac
    case "$_bp_running" in true|false) ;; *) return 0 ;; esac
    _bp_dir=${BACKUP_STATUS_DIR:-/var/lib/gadnet/backup-status}
    mkdir -p "$_bp_dir" 2>/dev/null || return 0
    _bp_tmp=$(mktemp "$_bp_dir/.nightly-progress.XXXXXX") || return 0
    _bp_boot=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || true)
    printf '{"phase":"%s","completed":%s,"total":8,"running":%s,"pid":%s,"boot_id":"%s","at":%s}\n' \
        "$_bp_phase" "$_bp_done" "$_bp_running" "$$" "$_bp_boot" "$(date +%s)" > "$_bp_tmp" && \
        chmod 0644 "$_bp_tmp" && mv -f "$_bp_tmp" "$_bp_dir/nightly-progress.json"
    rm -f "$_bp_tmp"
    return 0
)
