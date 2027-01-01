#!/bin/sh

GADNET_ENCRYPTED_SUBDIRS="general users devices zones sessions .tmp
sensitive cache policies emergency device-cache"

ensure_shared_state_dirs() {
    python3 -I - "$1" "$2" "$3" \
        "${ML_ANOMALY_MODEL_PATH:+$(dirname "${ML_ANOMALY_MODEL_PATH}")}" "$1/ml" \
        "${THREAT_IP_CACHE_DIR:-}" "$1/threat-ip" \
        "${AUDIT_CHAIN_ANCHOR_DIR:-}" "$1/audit" "" "$1/.security-locks" \
        <<'STATEPY'
import grp
import os
import pwd
import stat
import sys
import syslog

data, user, group, *pairs = sys.argv[1:]
flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
failed = False


def drop_link(name, fd, path):
    try:
        if not stat.S_ISLNK(os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode):
            return
    except FileNotFoundError:
        return
    target = os.readlink(name, dir_fd=fd)
    os.unlink(name, dir_fd=fd)
    message = f"Removed a symlink in {path} ({name} -> {target!r}); possible tampering"
    print(message, file=sys.stderr)
    syslog.openlog("gadnet-shared-state", 0, syslog.LOG_AUTH)
    syslog.syslog(syslog.LOG_WARNING, message)


def repair_file(name, mode, uid, gid, directory=data):
    try:
        fd = os.open(directory, flags | os.O_DIRECTORY)
    except FileNotFoundError:
        return
    try:
        try:
            item = os.open(name, flags | os.O_NONBLOCK, dir_fd=fd)
        except FileNotFoundError:
            return
        try:
            info = os.fstat(item)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ValueError("not a plain file")
            if info.st_uid == 0:
                os.fchown(item, uid, gid)
            if stat.S_IMODE(info.st_mode) != mode:
                os.fchmod(item, mode)
        finally:
            os.close(item)
    finally:
        os.close(fd)


def prepare(path, uid, gid):
    data_path = os.path.normpath(data)
    path = os.path.normpath(path)
    if not path.startswith(data_path + "/"):
        raise ValueError("outside the data directory, set its access by hand")
    fd = os.open(data_path, flags | os.O_DIRECTORY)
    try:
        for part in os.path.relpath(path, data_path).split("/"):
            drop_link(part, fd, path)
            try:
                os.mkdir(part, 0o750, dir_fd=fd)
                os.chown(part, uid, gid, dir_fd=fd, follow_symlinks=False)
            except FileExistsError:
                pass
            child = os.open(part, flags | os.O_DIRECTORY, dir_fd=fd)
            os.close(fd)
            fd = child
        os.fchown(fd, uid, gid)
        os.fchmod(fd, 0o2770)
        locks = os.path.basename(path) == ".security-locks"
        for name in os.listdir(fd):
            try:
                item = os.open(name, flags | os.O_NONBLOCK, dir_fd=fd)
            except OSError:
                continue
            try:
                info = os.fstat(item)
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    continue
                if info.st_uid == 0:
                    os.fchown(item, uid, gid)
                mode = (stat.S_IMODE(info.st_mode) | 0o640) & 0o644
                os.fchmod(item, 0o660 if locks else mode)
            finally:
                os.close(item)
    finally:
        os.close(fd)


uid, gid = pwd.getpwnam(user).pw_uid, grp.getgrnam(group).gr_gid
for configured, default in zip(pairs[::2], pairs[1::2]):
    target = configured or default
    try:
        prepare(target, uid, gid)
    except (OSError, ValueError) as error:
        failed = True
        print(f"Cannot prepare {target}: {error}", file=sys.stderr)
for name, mode, directory in (
    ("audit-failover.jsonl", 0o660, data),
    ("pii_salt", 0o640, data),
    ("state.json", 0o640, os.path.join(data, "updates")),
):
    try:
        repair_file(name, mode, uid, gid, directory)
    except (OSError, ValueError) as error:
        failed = True
        print(f"Cannot repair {name}: {error}", file=sys.stderr)
sys.exit(1 if failed else 0)
STATEPY
}

ensure_encrypted_store() {
    _esa_data_dir="${1:-/var/lib/gadnet}"
    _esa_user="${2:-gadnet}"
    _esa_group="${3:-gadnet}"
    _esa_probe_user="${4:-${_esa_user}}"
    if [ "$#" -ge 5 ]; then
        _esa_keys_dir="$5"
    elif [ "${_esa_data_dir}" = "/var/lib/gadnet" ]; then
        _esa_keys_dir="/etc/zt-keys"
    else
        _esa_keys_dir=""
    fi
    _esa_root="${_esa_data_dir}/encrypted"
    _esa_history="${_esa_data_dir}/history"

    if [ ! -d "${_esa_data_dir}" ]; then
        unset _esa_data_dir _esa_user _esa_group _esa_probe_user _esa_keys_dir _esa_root _esa_history
        return 0
    fi

    mkdir -p "${_esa_root}" "${_esa_history}/ai-usage" 2>/dev/null || true
    for _esa_sub in ${GADNET_ENCRYPTED_SUBDIRS}; do
        mkdir -p "${_esa_root}/${_esa_sub}" 2>/dev/null || true
    done
    unset _esa_sub

    chown -R "${_esa_user}:${_esa_group}" "${_esa_root}" 2>/dev/null || true
    find "${_esa_root}" -type d -exec chmod 2770 {} + 2>/dev/null || true
    find "${_esa_root}" -type f -exec chmod 660 {} + 2>/dev/null || true

    chown -R "${_esa_user}:${_esa_group}" "${_esa_history}" 2>/dev/null || true
    find "${_esa_history}" -type d -exec chmod 2770 {} + 2>/dev/null || true
    find "${_esa_history}" -type f -exec chmod 660 {} + 2>/dev/null || true

    ensure_shared_state_dirs "${_esa_data_dir}" "${_esa_user}" "${_esa_group}" \
        || ewarn "shared state: the worker may be unable to save the anomaly model, threat lists or audit records"

    if [ -n "${_esa_keys_dir}" ] && [ -d "${_esa_keys_dir}" ]; then
        chown -R "${_esa_user}:${_esa_group}" "${_esa_keys_dir}" 2>/dev/null || true
        chmod 0750 "${_esa_keys_dir}" 2>/dev/null || true
        find "${_esa_keys_dir}" -type f -exec chmod 0640 {} + 2>/dev/null || true
        if [ -f "${_esa_keys_dir}/.salt" ]; then
            if ! su -s /bin/sh "${_esa_probe_user}" -c "test -r '${_esa_keys_dir}/.salt'" 2>/dev/null; then
                ewarn "key store: ${_esa_probe_user} cannot read ${_esa_keys_dir}/.salt — key manager init will fail"
            fi
        fi
    fi

    for _esa_probe in "${_esa_root}/general" "${_esa_root}/.tmp" "${_esa_history}/ai-usage"; do
        if ! su -s /bin/sh "${_esa_probe_user}" -c "test -w '${_esa_probe}'" 2>/dev/null; then
            ewarn "encrypted store: ${_esa_probe_user} cannot write ${_esa_probe} — encrypted saves will fail"
        fi
    done
    unset _esa_probe

    unset _esa_data_dir _esa_user _esa_group _esa_probe_user _esa_keys_dir _esa_root _esa_history
    return 0
}
