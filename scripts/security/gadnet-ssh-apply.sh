#!/bin/sh

umask 022
unset LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT ENV BASH_ENV CDPATH
IFS=$(printf ' \t\nX')
IFS="${IFS%X}"

P="${GADNET_TEST_ROOT:-}"
if [ -z "$P" ]; then
    PATH="/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin"
    export PATH
fi

REQUEST="$P/run/gadnet/ssh-apply.request"
WORK="$P/run/gadnet-ssh"
LOCK="$P/run/gadnet-ssh-apply.lock"
SSH_DIR="$P/etc/ssh"
GD="$SSH_DIR/gadnet"
SSHD_CONFIG="$SSH_DIR/sshd_config"
HOST_KEY="$SSH_DIR/ssh_host_ed25519_key"
DOAS_DROPIN="$P/etc/doas.d/gadnet-ssh-admin.conf"
MESSAGES="$P/var/log/messages"
LBU_COMMIT="$P/usr/local/sbin/gadnet-lbu-commit.sh"
LBU_LIST="$P/etc/apk/protected_paths.d/lbu.list"
PROC="$P/proc"

DETAIL=""
log() { logger -t gadnet-ssh-apply "$*" 2>/dev/null || true; }
finish() {
    echo "RESULT=$1"
    echo "DETAIL=$2"
    log "result: $1 ${2:+($2)}"
    rm -rf "$WORK/stage" "$WORK/request"
    [ "$1" = ok ] && exit 0
    exit 1
}

mkdir -p "$P/run" 2>/dev/null
exec 9> "$LOCK" || finish failed "lock"
if command -v flock >/dev/null 2>&1; then
    _tries=0
    until flock -n 9; do
        _tries=$((_tries + 1))
        [ "$_tries" -lt 30 ] || finish failed "another apply is running"
        sleep 1
    done
fi

( umask 077; mkdir -p "$WORK" ) || finish failed "work dir"
[ ! -L "$WORK" ] || finish failed "work dir is a symlink"
chmod 700 "$WORK"
rm -rf "$WORK/stage" "$WORK/backup" "$WORK/request"
( umask 077; mkdir "$WORK/stage" "$WORK/backup" ) || finish failed "stage dir"

IN="$WORK/request.in"
rm -f "$IN"
if ! mv -f "$REQUEST" "$IN" 2>/dev/null; then
    [ -e "$REQUEST" ] || [ -L "$REQUEST" ] || finish failed "no request"
    rm -f "$REQUEST"
    finish failed "request unreadable"
fi
if [ -L "$IN" ]; then
    rm -f "$IN"
    finish failed "request is a symlink"
fi
[ -f "$IN" ] || { rm -rf "$IN"; finish failed "request is not a file"; }
_links=$(stat -c %h "$IN" 2>/dev/null || echo 0)
[ "$_links" = 1 ] || { rm -f "$IN"; finish failed "request has other links"; }
if ! timeout 5 head -c 65537 "$IN" > "$WORK/request" 2>/dev/null; then
    rm -f "$IN"
    finish failed "request unreadable"
fi
rm -f "$IN"
[ "$(wc -c < "$WORK/request")" -le 65536 ] || finish failed "request too large"

_re_ip4='^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])$'
_re_b64='^[A-Za-z0-9+/]+={0,2}$'
_b64_ok() { [ "${#1}" -ge 16 ] && [ "${#1}" -le 2048 ] && _match "$1" "$_re_b64"; }
_match() { printf '%s\n' "$1" | grep -Eq "$2"; }
_algo_ok() {
    case "$1" in
        ssh-ed25519|sk-ssh-ed25519@openssh.com|ecdsa-sha2-nistp256|sk-ecdsa-sha2-nistp256@openssh.com) return 0 ;;
    esac
    return 1
}
_count() { [ -s "$1" ] && wc -l < "$1" || echo 0; }
_local_ip() { case "$1" in 127.*|0.*) return 0 ;; esac; return 1; }

NONCE=""; ENABLED=""; ALLOW_ROOT="0"; CA=""; ADMIN_DOAS="0"
ADMIN_PASSWORD=""; ADMIN_PASSWORD_RANDOM="0"; KILL_ALL="0"; PERSIST="1"
S="$WORK/stage"
: > "$S/listen"; : > "$S/from"; : > "$S/keys"; : > "$S/krl.spec"
: > "$S/kill_serials"; : > "$S/kill_fps"; : > "$S/kill_pids"
set -f
# shellcheck disable=SC2086,SC2015
while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
        NONCE=*) NONCE="${line#NONCE=}" ;;
        ENABLED=*) ENABLED="${line#ENABLED=}" ;;
        ALLOW_ROOT=*) ALLOW_ROOT="${line#ALLOW_ROOT=}" ;;
        LISTEN=*)
            v="${line#LISTEN=}"
            _match "$v" "$_re_ip4" || finish failed "bad LISTEN"
            _local_ip "$v" && finish failed "LISTEN on a local address"
            echo "$v" >> "$S/listen" ;;
        FROM=*)
            v="${line#FROM=}"
            _ip="${v%/*}"
            _match "$_ip" "$_re_ip4" || finish failed "bad FROM"
            _local_ip "$_ip" && finish failed "FROM a local address"
            if [ "$_ip" != "$v" ]; then
                _len="${v#*/}"
                case "$_len" in ""|*[!0-9]*) finish failed "bad FROM prefix" ;; esac
                [ "$_len" -ge 8 ] && [ "$_len" -le 32 ] || finish failed "FROM prefix out of range"
            fi
            echo "$v" >> "$S/from" ;;
        CA=*)
            v="${line#CA=}"
            set -- $v
            [ "$#" -eq 2 ] && [ "$1" = ssh-ed25519 ] && _b64_ok "$2" \
                || finish failed "bad CA"
            CA="$1 $2" ;;
        KEY=*)
            v="${line#KEY=}"
            set -- $v
            [ "$#" -eq 4 ] || [ "$#" -eq 5 ] || finish failed "bad KEY field count"
            case "$1" in admin|root) ;; *) finish failed "bad KEY account" ;; esac
            _algo_ok "$2" || finish failed "bad KEY algorithm"
            _b64_ok "$3" || finish failed "bad KEY blob"
            _match "$4" '^[0-9a-f]{16}$' || finish failed "bad KEY id"
            if [ "$#" -eq 5 ]; then
                [ "$5" = verify ] || finish failed "bad KEY option"
                case "$2" in sk-*) ;; *) finish failed "verify needs a security key" ;; esac
            fi
            echo "$*" >> "$S/keys" ;;
        REVOKE_SERIAL=*)
            v="${line#REVOKE_SERIAL=}"
            case "$v" in ""|*[!0-9]*) finish failed "bad REVOKE_SERIAL" ;; esac
            [ "${#v}" -le 18 ] || finish failed "bad REVOKE_SERIAL"
            echo "serial: $v" >> "$S/krl.spec" ;;
        REVOKE_KEY=*)
            v="${line#REVOKE_KEY=}"
            set -- $v
            [ "$#" -eq 2 ] && _algo_ok "$1" && _b64_ok "$2" \
                || finish failed "bad REVOKE_KEY"
            echo "key: $1 $2" >> "$S/krl.spec" ;;
        KILL_SERIAL=*)
            v="${line#KILL_SERIAL=}"
            case "$v" in ""|*[!0-9]*) finish failed "bad KILL_SERIAL" ;; esac
            [ "${#v}" -le 18 ] || finish failed "bad KILL_SERIAL"
            echo "$v" >> "$S/kill_serials" ;;
        KILL_FP=*)
            v="${line#KILL_FP=}"
            _match "$v" '^SHA256:[A-Za-z0-9+/]{43}$' || finish failed "bad KILL_FP"
            echo "$v" >> "$S/kill_fps" ;;
        KILL_PID=*)
            v="${line#KILL_PID=}"
            _match "$v" '^[1-9][0-9]{0,9}:[0-9]{1,20}$' || finish failed "bad KILL_PID"
            echo "$v" >> "$S/kill_pids" ;;
        KILL_ALL=1) KILL_ALL="1" ;;
        PERSIST=*) PERSIST="${line#PERSIST=}" ;;
        ADMIN_DOAS=*) ADMIN_DOAS="${line#ADMIN_DOAS=}" ;;
        ADMIN_PASSWORD=*) ADMIN_PASSWORD="${line#ADMIN_PASSWORD=}" ;;
        ADMIN_PASSWORD_RANDOM=1) ADMIN_PASSWORD_RANDOM="1" ;;
        "") ;;
        *) _bad_line=1; break ;;
    esac
done < "$WORK/request"
rm -f "$WORK/request"
set +f
[ "${_bad_line:-0}" = 0 ] || finish failed "unknown request line"

_match "$NONCE" '^[0-9a-f]{32}$' || finish failed "bad nonce"
case "$ENABLED" in 0|1) ;; *) finish failed "bad ENABLED" ;; esac
case "$ALLOW_ROOT" in 0|1) ;; *) finish failed "bad ALLOW_ROOT" ;; esac
case "$ADMIN_DOAS" in 0|1) ;; *) finish failed "bad ADMIN_DOAS" ;; esac
case "$PERSIST" in 0|1) ;; *) finish failed "bad PERSIST" ;; esac
if [ -n "$ADMIN_PASSWORD" ]; then
    _match "$ADMIN_PASSWORD" '^[A-Za-z0-9]{16,64}$' || finish failed "bad ADMIN_PASSWORD"
fi
[ "$(_count "$S/listen")" -ge 1 ] && [ "$(_count "$S/listen")" -le 8 ] || finish failed "LISTEN count"
[ "$(_count "$S/from")" -ge 1 ] && [ "$(_count "$S/from")" -le 64 ] || finish failed "FROM count"
[ "$(_count "$S/keys")" -le 32 ] || finish failed "too many keys"
[ "$(_count "$S/krl.spec")" -le 4352 ] || finish failed "too many revocations"
[ "$(_count "$S/kill_pids")" -le 256 ] || finish failed "too many KILL_PID"
[ -n "$CA" ] || finish failed "no CA"

_from=$(paste -sd, "$S/from")
for user in admin root; do
    : > "$S/ak.$user"
    while read -r acct algo blob id opt; do
        [ "$acct" = "$user" ] || continue
        _opts="restrict,pty,from=\"$_from\""
        [ "$opt" = verify ] && _opts="$_opts,verify-required"
        printf '%s %s %s gadnet-key:%s\n' "$_opts" "$algo" "$blob" "$id" >> "$S/ak.$user"
    done < "$S/keys"
done
printf '%s\n' admin > "$S/pr.admin"
printf '%s\n' root > "$S/pr.root"
printf '%s gadnet-ssh-ca\n' "$CA" > "$S/user_ca.pub"

ROOT_LOGIN="no"
ALLOW_USERS="admin"
if [ "$ALLOW_ROOT" = 1 ]; then
    ROOT_LOGIN="prohibit-password"
    ALLOW_USERS="admin root"
fi

{
    echo "# GADNET admin SSH - written by gadnet-ssh-apply.sh, do not edit."
    echo "# Change it from Settings > Security > SSH access in the admin panel."
    echo "Port 22"
    echo "AddressFamily inet"
    while read -r ip; do echo "ListenAddress $ip"; done < "$S/listen"
    echo "HostKey /etc/ssh/ssh_host_ed25519_key"
    echo "HostKeyAlgorithms ssh-ed25519"
    echo "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256"
    echo "Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com"
    echo "MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com"
    echo "PubkeyAcceptedAlgorithms ssh-ed25519,ssh-ed25519-cert-v01@openssh.com,sk-ssh-ed25519@openssh.com,sk-ssh-ed25519-cert-v01@openssh.com,ecdsa-sha2-nistp256,ecdsa-sha2-nistp256-cert-v01@openssh.com,sk-ecdsa-sha2-nistp256@openssh.com,sk-ecdsa-sha2-nistp256-cert-v01@openssh.com"
    echo "CASignatureAlgorithms ssh-ed25519"
    echo "AuthenticationMethods publickey"
    echo "PubkeyAuthentication yes"
    echo "PasswordAuthentication no"
    echo "KbdInteractiveAuthentication no"
    echo "PermitEmptyPasswords no"
    echo "PermitRootLogin $ROOT_LOGIN"
    echo "AllowUsers $ALLOW_USERS"
    echo "AuthorizedKeysFile /etc/ssh/gadnet/authorized_keys/%u"
    echo "TrustedUserCAKeys /etc/ssh/gadnet/user_ca.pub"
    echo "AuthorizedPrincipalsFile /etc/ssh/gadnet/principals/%u"
    echo "RevokedKeys /etc/ssh/gadnet/revoked_keys"
    echo "DisableForwarding yes"
    echo "PermitTunnel no"
    echo "PermitUserEnvironment no"
    echo "PermitUserRC no"
    echo "StrictModes yes"
    echo "LoginGraceTime 30"
    echo "MaxAuthTries 3"
    echo "MaxSessions 2"
    echo "MaxStartups 3:50:10"
    echo "PerSourcePenalties yes"
    echo "ClientAliveInterval 300"
    echo "ClientAliveCountMax 2"
    echo "Compression no"
    echo "PrintMotd no"
    echo "LogLevel VERBOSE"
    echo "Subsystem sftp internal-sftp"
    _self="127.0.0.0/8"
    while read -r ip; do _self="$_self,$ip/32"; done < "$S/listen"
    echo "Match Address $_self"
    echo "    DenyUsers *"
} > "$S/sshd_config"

mkdir -p "$SSH_DIR"
if [ ! -s "$HOST_KEY" ]; then
    ssh-keygen -q -t ed25519 -N "" -C "gadnet-host" -f "$HOST_KEY" </dev/null >/dev/null 2>&1 \
        || finish failed "cannot create the host key"
fi
rm -f "$SSH_DIR"/ssh_host_rsa_key* "$SSH_DIR"/ssh_host_dsa_key* "$SSH_DIR"/ssh_host_ecdsa_key*

if ! ssh-keygen -q -k -f "$S/revoked_keys" -s "$S/user_ca.pub" "$S/krl.spec" >/dev/null 2>&1; then
    finish failed "cannot build the revocation list"
fi

_bname() { printf '%s' "${1#"$P"}" | tr '/' '_'; }
backup() {
    _b="$WORK/backup/$(_bname "$1")"
    if [ -e "$1" ]; then cp -p "$1" "$_b"; else : > "$_b.absent"; fi
}
restore_all() {
    for _f in $TOUCHED; do
        _b="$WORK/backup/$(_bname "$_f")"
        if [ -f "$_b.absent" ]; then rm -f "$_f"; elif [ -f "$_b" ]; then cp -p "$_b" "$_f"; fi
    done
}
TOUCHED=""
install_file() {
    backup "$2"
    TOUCHED="$TOUCHED $2"
    cp "$1" "$2.gadnet-new" && chmod "$3" "$2.gadnet-new" && chown 0:0 "$2.gadnet-new" 2>/dev/null
    mv -f "$2.gadnet-new" "$2"
}
fail_restore() {
    restore_all
    finish failed "$1"
}

mkdir -p "$GD/authorized_keys" "$GD/principals"
chmod 755 "$GD" "$GD/authorized_keys" "$GD/principals"
chown 0:0 "$GD" "$GD/authorized_keys" "$GD/principals" 2>/dev/null
for user in admin root; do
    install_file "$S/ak.$user" "$GD/authorized_keys/$user" 644 || fail_restore "install keys"
    install_file "$S/pr.$user" "$GD/principals/$user" 644 || fail_restore "install principals"
done
install_file "$S/user_ca.pub" "$GD/user_ca.pub" 644 || fail_restore "install CA"
install_file "$S/revoked_keys" "$GD/revoked_keys" 644 || fail_restore "install KRL"

if ! sshd -t -f "$S/sshd_config" >"$WORK/sshd-t.out" 2>&1; then
    log "sshd -t: $(head -c 300 "$WORK/sshd-t.out" | tr '\n' ' ')"
    fail_restore "sshd rejected the configuration"
fi
install_file "$S/sshd_config" "$SSHD_CONFIG" 644 || fail_restore "install sshd_config"

if [ "$ADMIN_PASSWORD_RANDOM" = 1 ] && [ -z "$ADMIN_PASSWORD" ]; then
    ADMIN_PASSWORD=$(head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 32)
fi
if [ -n "$ADMIN_PASSWORD" ]; then
    if ! printf 'admin:%s\n' "$ADMIN_PASSWORD" | chpasswd >/dev/null 2>&1; then
        ADMIN_PASSWORD=""
        fail_restore "cannot set the admin password"
    fi
fi
ADMIN_PASSWORD=""

mkdir -p "${DOAS_DROPIN%/*}"
if [ "$ADMIN_DOAS" = 1 ]; then
    printf '%s\n' "# GADNET: the SSH admin may become root with their own password." \
        "permit persist admin as root" > "$S/doas"
    if command -v doas >/dev/null 2>&1 && ! doas -C "$S/doas" >/dev/null 2>&1; then
        fail_restore "doas rejected the admin rule"
    fi
    install_file "$S/doas" "$DOAS_DROPIN" 600 || fail_restore "install doas rule"
else
    backup "$DOAS_DROPIN"
    TOUCHED="$TOUCHED $DOAS_DROPIN"
    rm -f "$DOAS_DROPIN"
fi

_kill_pid() {
    case "$1" in ""|*[!0-9]*) return 0 ;; esac
    _comm=$(cat "$PROC/$1/comm" 2>/dev/null)
    case "$_comm" in sshd-session|sshd) kill "$1" 2>/dev/null ;; esac
}
_start_time() {
    _st=$(cat "$PROC/$1/stat" 2>/dev/null) || return 1
    printf '%s\n' "${_st##*) }" | cut -d' ' -f20
}
_kill_pid_at() {
    _pid="${1%%:*}"
    [ "$(_start_time "$_pid")" = "${1#*:}" ] && _kill_pid "$_pid"
}
_kill_matching() {
    for _log in "$MESSAGES" "$MESSAGES".[0-9]*; do
        [ -r "$_log" ] || continue
        grep -F "Accepted publickey" "$_log" 2>/dev/null | grep -F -- "$1"
    done | sed -n 's/.*sshd[-a-z]*\[\([0-9][0-9]*\)\]: Accepted publickey.*/\1/p' \
        | sort -u | while read -r pid; do _kill_pid "$pid"; done
}
while read -r entry; do
    _kill_pid_at "$entry"
done < "$S/kill_pids"
if [ "$KILL_ALL" = 1 ]; then
    for d in "$PROC"/[0-9]*; do
        [ -r "$d/comm" ] || continue
        [ "$(cat "$d/comm" 2>/dev/null)" = sshd-session ] && kill "${d##*/}" 2>/dev/null
    done
fi
while read -r serial; do
    _kill_matching "(serial $serial) CA "
done < "$S/kill_serials"
while read -r fp; do
    _kill_matching " $fp"
done < "$S/kill_fps"

if [ "$ENABLED" = 1 ]; then
    rc-update add sshd default >/dev/null 2>&1 || log "rc-update add sshd failed"
    if rc-service sshd status >/dev/null 2>&1; then
        rc-service sshd reload >/dev/null 2>&1 || rc-service sshd restart >/dev/null 2>&1 \
            || fail_restore "sshd did not reload"
    else
        rc-service sshd start >/dev/null 2>&1 || fail_restore "sshd did not start"
    fi
else
    rc-service sshd stop >/dev/null 2>&1 || true
    rc-update del sshd default >/dev/null 2>&1 || true
fi

if [ -f "$LBU_LIST" ] || [ -d "${LBU_LIST%/*}" ]; then
    for line in '+etc/ssh' '+etc/doas.d'; do
        grep -qxF "$line" "$LBU_LIST" 2>/dev/null || printf '%s\n' "$line" >> "$LBU_LIST"
    done
fi
if [ "$PERSIST" = 1 ] && [ -x "$LBU_COMMIT" ] && ! "$LBU_COMMIT" >/dev/null 2>&1 9>&-; then
    DETAIL="applied; overlay commit failed"
fi
finish ok "${DETAIL:-applied}"
