#!/bin/sh

REPO="${1:-.}"
BASE="${2:-${TMPDIR:-/tmp}/gadnet-ssh-apply}"
FAILED=0
rm -rf "$BASE"
mkdir -p "$BASE/bin" "$BASE/root/run/gadnet" "$BASE/root/etc/ssh" "$BASE/root/proc" \
    "$BASE/root/usr/local/sbin" "$BASE/root/var/log"
R="$BASE/root"
CALLS="$BASE/calls"
: > "$CALLS"

fake() {
    printf '#!/bin/sh\n%s\n' "$2" > "$BASE/bin/$1"
    chmod +x "$BASE/bin/$1"
}
fake sshd 'echo "sshd $*" >> "'"$CALLS"'"; [ "$1" = -t ] && grep -q FAIL_SSHD "$3" && exit 1; exit 0'
fake ssh-keygen 'echo "ssh-keygen $*" >> "'"$CALLS"'"
while [ $# -gt 0 ]; do case "$1" in -f) f="$2"; shift ;; esac; shift; done
case " $* " in *) : ;; esac
[ -n "$f" ] && echo krl > "$f" && echo "ssh-ed25519 AAAA host" > "$f.pub"; exit 0'
fake rc-service 'echo "rc-service $*" >> "'"$CALLS"'"; [ "$2" = status ] && exit 3; exit 0'
fake rc-update 'echo "rc-update $*" >> "'"$CALLS"'"; exit 0'
fake chpasswd 'read -r line; echo "chpasswd ${line%%:*} len=${#line}" >> "'"$CALLS"'"; exit 0'
fake doas 'echo "doas $*" >> "'"$CALLS"'"; exit 0'
fake flock 'exit 0'
fake logger 'exit 0'
printf '#!/bin/sh\necho lbu-commit >> "%s"\n' "$CALLS" > "$R/usr/local/sbin/gadnet-lbu-commit.sh"
chmod +x "$R/usr/local/sbin/gadnet-lbu-commit.sh"

PATH="$BASE/bin:$PATH"
export PATH

check() {
    _label="$1"; shift
    if "$@"; then
        echo "PASS $_label"
    else
        echo "FAIL $_label"
        FAILED=1
    fi
}

KEY="AAAAC3NzaC1lZDI1NTE5AAAAIBDt2LjsobCwBnSu0kYwo1zV2vgr3ER1aD9zkITIWi0D"
request() {
    {
        echo "NONCE=0123456789abcdef0123456789abcdef"
        echo "ENABLED=${ENABLED:-1}"
        echo "ALLOW_ROOT=${ALLOW_ROOT:-0}"
        echo "LISTEN=192.168.1.1"
        echo "FROM=192.168.1.2/31"
        echo "FROM=192.168.1.4/30"
        echo "CA=ssh-ed25519 $KEY"
        echo "KEY=admin ssh-ed25519 $KEY 0011223344556677"
        [ -n "${EXTRA:-}" ] && printf '%s\n' "$EXTRA"
    } > "$R/run/gadnet/ssh-apply.request"
}
run() {
    GADNET_TEST_ROOT="$R" sh "$REPO/scripts/security/gadnet-ssh-apply.sh" > "$BASE/out" 2>&1
}

request; : > "$CALLS"
run; rc=$?
check "ok exit" [ "$rc" -eq 0 ]
check "ok result" grep -qx "RESULT=ok" "$BASE/out"
check "request consumed" [ ! -e "$R/run/gadnet/ssh-apply.request" ]
check "listen" grep -qx "ListenAddress 192.168.1.1" "$R/etc/ssh/sshd_config"
check "no root" grep -qx "PermitRootLogin no" "$R/etc/ssh/sshd_config"
check "allow users" grep -qx "AllowUsers admin" "$R/etc/ssh/sshd_config"
check "no passwords" grep -qx "PasswordAuthentication no" "$R/etc/ssh/sshd_config"
check "key line" grep -q '^restrict,pty,from="192.168.1.2/31,192.168.1.4/30" ssh-ed25519 '"$KEY"' gadnet-key:0011223344556677$' "$R/etc/ssh/gadnet/authorized_keys/admin"
check "root keys empty" [ ! -s "$R/etc/ssh/gadnet/authorized_keys/root" ]
check "principals" grep -qx admin "$R/etc/ssh/gadnet/principals/admin"
check "ca" grep -q "^ssh-ed25519 $KEY" "$R/etc/ssh/gadnet/user_ca.pub"
check "krl" [ -s "$R/etc/ssh/gadnet/revoked_keys" ]
check "sshd -t ran" grep -q "^sshd -t -f" "$CALLS"
check "runlevel" grep -q "rc-update add sshd default" "$CALLS"
check "started" grep -q "rc-service sshd start" "$CALLS"
check "committed" grep -q "lbu-commit" "$CALLS"
check "no doas rule" [ ! -e "$R/etc/doas.d/gadnet-ssh-admin.conf" ]
cp "$R/etc/ssh/sshd_config" "$BASE/good_config"

EXTRA="SHELL=/bin/sh" request; : > "$CALLS"
run; rc=$?
check "bad line refused" [ "$rc" -ne 0 ]
check "bad line reason" grep -q "unknown request line" "$BASE/out"
check "nothing touched" cmp -s "$BASE/good_config" "$R/etc/ssh/sshd_config"
check "no service call" sh -c "! grep -q rc-service '$CALLS'"

EXTRA='KEY=admin ssh-ed25519 '"$KEY"' 0011223344556677 command="sh"' request
run; check "key option refused" grep -q "RESULT=failed" "$BASE/out"
EXTRA="FROM=0.0.0.0/0" request
run; check "wide FROM refused" grep -q "FROM a local address" "$BASE/out"
EXTRA="FROM=10.0.0.0/7" request
run; check "short FROM prefix refused" grep -q "FROM prefix out of range" "$BASE/out"
EXTRA="LISTEN=127.0.0.1" request
run; check "loopback LISTEN refused" grep -q "LISTEN on a local address" "$BASE/out"
EXTRA="FROM=127.0.0.1/32" request
run; check "loopback FROM refused" grep -q "FROM a local address" "$BASE/out"
EXTRA="KILL_PID=12;rm" request
run; check "bad KILL_PID refused" grep -q "bad KILL_PID" "$BASE/out"
EXTRA="ADMIN_PASSWORD=short" request
run; check "weak password refused" grep -q "bad ADMIN_PASSWORD" "$BASE/out"

EXTRA="REVOKE_SERIAL=7" request
mv "$BASE/bin/sshd" "$BASE/bin/sshd.real"
fake sshd 'exit 1'
: > "$CALLS"
run; rc=$?
check "sshd -t failure fails" [ "$rc" -ne 0 ]
check "config restored" cmp -s "$BASE/good_config" "$R/etc/ssh/sshd_config"
mv "$BASE/bin/sshd.real" "$BASE/bin/sshd"

ALLOW_ROOT=1 EXTRA="ADMIN_PASSWORD=Abcdefgh12345678XYZ
ADMIN_DOAS=1
PERSIST=0" request
: > "$CALLS"
run; rc=$?
check "password ok" [ "$rc" -eq 0 ]
check "chpasswd admin" grep -q "^chpasswd admin len=" "$CALLS"
check "doas rule" grep -qx "permit persist admin as root" "$R/etc/doas.d/gadnet-ssh-admin.conf"
check "doas checked" grep -q "^doas -C" "$CALLS"
check "root allowed" grep -qx "PermitRootLogin prohibit-password" "$R/etc/ssh/sshd_config"
check "allow root user" grep -qx "AllowUsers admin root" "$R/etc/ssh/sshd_config"
check "no commit" sh -c "! grep -q lbu-commit '$CALLS'"
check "password not in output" sh -c "! grep -q Abcdefgh '$BASE/out'"

ENABLED=0 request; : > "$CALLS"
run; rc=$?
check "off ok" [ "$rc" -eq 0 ]
check "stopped" grep -q "rc-service sshd stop" "$CALLS"
check "runlevel removed" grep -q "rc-update del sshd default" "$CALLS"
check "doas rule removed" [ ! -e "$R/etc/doas.d/gadnet-ssh-admin.conf" ]

proc() {
    mkdir -p "$R/proc/$1"
    echo "$2" > "$R/proc/$1/comm"
    printf '%s (%s) S 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 %s 0 0\n' "$1" "$2" "$3" > "$R/proc/$1/stat"
}
proc 4100 sshd-session 777
proc 4200 sshd-session 555
proc 4300 sshd-session 1
proc 4400 bash 2
echo "Oct 16 01:00:00 gadnet auth.info sshd-session[4300]: Accepted publickey for admin from 192.168.1.3 port 1 ssh2: ED25519 SHA256:rotatedrotatedrotatedrotatedrotatedrotated1" > "$R/var/log/messages.0"
: > "$R/var/log/messages"
EXTRA="KILL_PID=4100:777
KILL_PID=4200:999
KILL_PID=4400:2
KILL_FP=SHA256:rotatedrotatedrotatedrotatedrotatedrotated1" request
: > "$CALLS"
GADNET_TEST_ROOT="$R" sh -c '
kill() { echo "kill $*" >> "'"$CALLS"'"; }
. "'"$REPO"'/scripts/security/gadnet-ssh-apply.sh"' > "$BASE/out" 2>&1; rc=$?
check "kill ok" [ "$rc" -eq 0 ]
check "pid with its start time killed" grep -qx "kill 4100" "$CALLS"
check "reused pid spared" sh -c "! grep -qx 'kill 4200' '$CALLS'"
check "non-sshd pid spared" sh -c "! grep -qx 'kill 4400' '$CALLS'"
check "rotated log searched" grep -qx "kill 4300" "$CALLS"
check "self match block" grep -qx "Match Address 127.0.0.0/8,192.168.1.1/32" "$R/etc/ssh/sshd_config"
check "self deny" grep -qx "    DenyUsers \*" "$R/etc/ssh/sshd_config"
check "match block last" sh -c "tail -n 1 '$R/etc/ssh/sshd_config' | grep -qx '    DenyUsers \*'"

request
ln "$R/run/gadnet/ssh-apply.request" "$BASE/second-name" 2>/dev/null && {
    run; check "hard link refused" grep -q "request has other links" "$BASE/out"
    rm -f "$BASE/second-name"
}

ln -s /etc/passwd "$R/run/gadnet/ssh-apply.request" 2>/dev/null &&
    { run; check "symlink refused" grep -q "request is a symlink" "$BASE/out"; }

if [ "$FAILED" -eq 0 ]; then
    echo "ALL SSH APPLY FIXTURES PASS"
    exit 0
fi
exit 1
