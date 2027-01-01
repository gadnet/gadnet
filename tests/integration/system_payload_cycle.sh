#!/bin/sh
# shellcheck disable=SC2016,SC2046,SC2086,SC2116
set -u
apk add -q python3 py3-pip abuild build-base >/dev/null 2>&1 || { echo "no python"; exit 9; }
R=/repo; export GADNET_HOME=/opt/gadnet
bad=0
ok() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; bad=1; fi; }
mkdir -p /opt/gadnet/scripts/lib /pk /var/lib/gadnet-update/apk/rollback
chmod 700 /var/lib/gadnet-update
cp $R/scripts/lib/update-state.sh $R/scripts/lib/system-payload.sh /opt/gadnet/scripts/lib/
abuild-keygen -a -n >/kg 2>&1 || cat /kg; cp /root/.abuild/*.pub /etc/apk/keys/; export REPODEST=/rd
mk() {
  mkdir -p /ab/x/$1; cd /ab/x/$1 || exit 7; a=$3; [ $a = noarch ] || a=all
  cat > APKBUILD <<EOF
pkgname=$1
pkgver=${2%-r*}
pkgrel=${2#*-r}
pkgdesc="x"
url="https://example.invalid"
arch="$a"
license="MIT"
depends="${4:-}"
options="!check !tracedeps !strip"
source=""
builddir="\$srcdir"
package() { mkdir -p "\$pkgdir"/usr/share/$1; echo $2 > "\$pkgdir"/usr/share/$1/v; }
EOF
  abuild -F -d -P /rd >/ab.log 2>&1 || tail -20 /ab.log; cd /; cp $(find /rd -name "$1-$2.apk" | head -1) /pk/ || exit 7; }
mk foo 1.0-r0 aarch64; mk foo 2.0-r0 aarch64 bar; mk bar 1.0-r0 noarch; mk keep 1.0-r0 noarch
mk extra 1.0-r0 aarch64; mk extra 2.0-r0 aarch64; mk absent 1.0-r0 aarch64
newvenv() {
  rm -rf /opt/gadnet/venv; python3 -m venv --system-site-packages --without-pip /opt/gadnet/venv
  sp=$(echo /opt/gadnet/venv/lib/python3*/site-packages); mkdir -p $sp/gpkg "$sp/with space"; echo "V='$1'" > $sp/gpkg/__init__.py; echo x > "$sp/with space/a b.txt"
  mkdir -p $sp/gpkg-$1.dist-info; printf 'Metadata-Version: 2.1\nName: gpkg\nVersion: %s\n' $1 > $sp/gpkg-$1.dist-info/METADATA; echo t > $sp/gpkg-$1.dist-info/INSTALLER; : > $sp/gpkg-$1.dist-info/RECORD
  printf '#!/opt/gadnet/venv/bin/python3\nimport gpkg;print(gpkg.V)\n' > /opt/gadnet/venv/bin/gcmd; chmod 755 /opt/gadnet/venv/bin/gcmd
  echo "lock $1" > /opt/gadnet/requirements.lock; }
cp /etc/apk/world /w0
apk add -q --allow-untrusted --no-network /pk/bar-1.0-r0.apk /pk/foo-2.0-r0.apk /pk/extra-2.0-r0.apk /pk/absent-1.0-r0.apk || echo addfail
newvenv 2
printf 'foo>=2\n~nothere>=1\n' > /req; cp /opt/gadnet/requirements.lock /lock2
cat > /pack.py <<'E'
import sys; sys.path.insert(0,'/repo/release/ota'); sys.dont_write_bytecode=True
import build_system_payload as b
b.IMPORTS=('gpkg','json')
# The container's own packages are not the subject: only ours travel.
_all=b.installed_packages; ours={'foo','bar','extra','absent'}
b.installed_packages=lambda r: {n:i for n,i in _all(r).items() if n in ours}
sys.exit(b.main(sys.argv[1:]))
E
plan=$(python3 /pack.py plan --rootfs / --requires /req); echo "plan: $plan"
mkdir /ad; for s in $plan; do cp /pk/${s%%=*}-${s#*=}.apk /ad/; done
(cd /ad && apk index --allow-untrusted --rewrite-arch aarch64 -o APKINDEX.tar.gz ./*.apk)
P="python3 /pack.py pack --rootfs / --requires /req --version 9.9.9 --lock /lock2 --apk-dir /ad"
$P --output /o1; $P --output /o2 >/dev/null
ok "payload is reproducible" 'cmp -s /o1/gadnet-system-9.9.9.tar.gz /o2/gadnet-system-9.9.9.tar.gz'
cat /o1/*.json
python3 - <<'E'
import json,sys; sys.path.insert(0,'/repo/release/ota'); from pathlib import Path
import build_update_bundle as b
b.requirements_lock_digest=lambda r,f: json.load(open('/o1/gadnet-system-9.9.9.json'))['requirements_sha256']
open('/conf','wb').write(b._system_members(None,'',"9.9.9",Path('/o1/gadnet-system-9.9.9.json'))[b.SYSTEM_MEMBER])
E
cat /conf; [ -s /o1/gadnet-system-9.9.9.tar.gz ] || exit 8
device() {
  apk del -q foo bar keep extra absent >/dev/null 2>&1; cp /w0 /etc/apk/world; apk fix -q >/dev/null 2>&1
  apk add -q --allow-untrusted --no-network /pk/foo-1.0-r0.apk /pk/keep-1.0-r0.apk /pk/extra-1.0-r0.apk; pin=$(grep "^extra><" /etc/apk/world) || echo "FAIL no pinned world entry"; { cat /w0; echo foo; echo keep; echo "$pin"; } | sort -u > /etc/apk/world
  newvenv 1; rm -rf /var/lib/gadnet-update/* /var/cache/gadnet; mkdir -p /var/lib/gadnet-update/apk/rollback /var/lib/gadnet-update/rollback /var/cache/gadnet/pycache/opt/gadnet/venv; echo old > /var/cache/gadnet/pycache/opt/gadnet/venv/mark
  cp /pk/foo-1.0-r0.apk /pk/keep-1.0-r0.apk /pk/extra-1.0-r0.apk /var/lib/gadnet-update/apk/rollback/; cp /etc/apk/world /w1; cp /o1/*.tar.gz /p.tgz; }
L='log() { echo "  log: $*"; }; . /opt/gadnet/scripts/lib/update-state.sh; . /opt/gadnet/scripts/lib/system-payload.sh;'
oldstate() { [ "$(/opt/gadnet/venv/bin/gcmd)" = 1 ] && [ "$(cat /usr/share/foo/v)" = 1.0-r0 ] && [ "$(cat /usr/share/extra/v)" = 1.0-r0 ] && ! apk info -e bar >/dev/null && cmp -s /etc/apk/world /w1 && [ "$(cat /opt/gadnet/requirements.lock)" = "lock 1" ]; }
full='sp_needed /conf && sp_stage /p.tgz /conf && sp_install_packages T1 && sp_check_venv && sp_swap_venv T1 && sp_clean_stage'
device
sh -c "$L $full" || echo "rc=$?"
ok "new venv live" '[ "$(/opt/gadnet/venv/bin/gcmd)" = 2 ]'
ok "names with spaces kept" '[ -f "$(echo /opt/gadnet/venv/lib/python3*/site-packages)/with space/a b.txt" ]'
ok "packages new" '[ "$(cat /usr/share/foo/v)" = 2.0-r0 ] && apk info -e bar >/dev/null'
ok "world plain" 'sed "s/><.*//" /w1 | cmp -s /etc/apk/world -'
ok "world still solves" 'apk add --no-network --simulate >/sim && ! grep -q Purging /sim'
ok "installed upgrade applied" '[ "$(cat /usr/share/extra/v)" = 2.0-r0 ]'
ok "a package the router lacks is not added" '! apk info -e absent >/dev/null'
ok "copies kept for the next release" '[ -f /var/lib/gadnet-update/apk/rollback/foo-2.0-r0.apk ] && [ -f /var/lib/gadnet-update/apk/rollback/extra-2.0-r0.apk ] && [ ! -e /var/lib/gadnet-update/apk/rollback/absent-1.0-r0.apk ]'
ok "marker for reboot" 'grep -qx foo /var/lib/gadnet-update/system-packages-changed'
ok "bytecode installed at the final path" 'find /var/cache/gadnet/pycache/opt/gadnet/venv/lib -name "__init__*.pyc" | grep -q gpkg'
ok "bytecode is used as is" '[ -d /var/cache/gadnet/pycache/opt/gadnet/venv/lib ] || false; f=$(find /var/cache/gadnet/pycache -name "__init__*.pyc" | grep gpkg); m=$(stat -c %Y-%i $f); PYTHONPYCACHEPREFIX=/var/cache/gadnet/pycache /opt/gadnet/venv/bin/gcmd >/dev/null; [ "$(stat -c %Y-%i $f)" = "$m" ]'
ok "not needed twice" '! sh -c "$L sp_needed /conf"'
ok "rollback ready" 'sh -c "$L sp_rollback_ready T1"'
sh -c "$L sp_rollback T1"; ok "rollback restores everything" oldstate
ok "old bytecode back" '[ -f /var/cache/gadnet/pycache/opt/gadnet/venv/mark ]'
sh -c "$L sp_rollback T1"; ok "rollback twice is harmless" oldstate
device; rm /var/lib/gadnet-update/apk/rollback/extra*; sh -c "$L $full"
ok "no copy: the upgrade stays out" '[ "$(cat /usr/share/extra/v)" = 1.0-r0 ] && [ "$(cat /usr/share/foo/v)" = 2.0-r0 ]'
sh -c "$L sp_rollback T1"; ok "and the rest still rolls back" oldstate
device; rm /var/lib/gadnet-update/apk/rollback/extra*; mkdir -p /opt/gadnet/scripts/lib/security-apk; cp /pk/extra-1.0-r0.apk /opt/gadnet/scripts/lib/security-apk/
sh -c "$L $full"; ok "the release's own copy is used" '[ "$(cat /usr/share/extra/v)" = 2.0-r0 ]'
sh -c "$L sp_rollback T1"; ok "and goes back" oldstate; rm -r /opt/gadnet/scripts/lib/security-apk
device; printf '#!/bin/sh\n[ "$(cat /usr/share/extra/v)" = 1.0-r0 ]\n' > /usr/local/bin/unbound-checkconf; chmod 755 /usr/local/bin/unbound-checkconf; : > /ub.conf
sh -c "$L SP_UNBOUND_CONF=/ub.conf; { $full; } || echo \"refused: \$SP_ERROR\"; sp_rollback T1" 2>&1 | grep -q 'refused: the new unbound' || { echo "FAIL config check"; bad=1; }
ok "refused configuration restores the packages" oldstate; rm /usr/local/bin/unbound-checkconf
n=1; while [ $n -le 40 ]; do
  device; rm -f /died
  K='N=0; _c() { N=$((N+1)); [ $N -ne '$n' ] || { : > /died; kill -9 $$; }; }; mv() { _c; command mv "$@"; }; cp() { _c; command cp "$@"; }; rm() { _c; command rm "$@"; }; timeout() { _c; command timeout "$@"; }; sync() { _c; };'
  sh -c "$L $K $full" >/out 2>&1
  [ -f /died ] || { echo "cut points: $((n-1))"; break; }
  sh -c "$L sp_rollback T1; sp_clean_stage" >/out2 2>&1
  oldstate || { echo "FAIL power cut at $n"; cat /out /out2; ls -la /var/lib/gadnet-update/rollback/deps-T1; bad=1; }
  n=$((n+1)); done
n=1; while [ $n -le 40 ]; do
  device; rm -f /died; sh -c "$L $full" >/out 2>&1
  sh -c "$L N=0; _c() { N=\$((N+1)); [ \$N -ne $n ] || { : > /died; kill -9 \$\$; }; }; mv() { _c; command mv \"\$@\"; }; cp() { _c; command cp \"\$@\"; }; rm() { _c; command rm \"\$@\"; }; timeout() { _c; command timeout \"\$@\"; }; sp_rollback T1" >/out 2>&1
  [ -f /died ] || { echo "rollback cut points: $((n-1))"; break; }
  sh -c "$L sp_rollback T1" >/out2 2>&1; oldstate || { echo "FAIL rollback cut at $n"; cat /out2; bad=1; }
  n=$((n+1)); done
refuse() { sh -c "$L $2 || echo \"refused: \$SP_ERROR\"; sp_rollback T1" 2>&1 | grep refused; oldstate || { echo "FAIL $1 changed the device"; bad=1; }; }
device; echo x >> /p.tgz; refuse digest "$full"
device; sed 's/^python=.*/python=3.1/' /conf > /c2; refuse python "sp_needed /c2 && sp_stage /p.tgz /c2"
device; sed 's/^arch=.*/arch=x86_64/' /conf > /c2; refuse arch "sp_needed /c2 && sp_stage /p.tgz /c2"
device; sed 's/^unpacked_kb=.*/unpacked_kb=999999999/' /conf > /c2; refuse space "sp_needed /c2 && sp_stage /p.tgz /c2"
device; rm /var/lib/gadnet-update/apk/rollback/foo*; refuse nomaterial "$full"
device; refuse import "sp_needed /conf && sp_stage /p.tgz /conf && echo nosuchmod >> \$SP_STAGE/system/imports && sp_install_packages T1 && sp_check_venv"
device; mkdir /x; tar xzf /p.tgz -C /x; ln -s /etc/passwd /x/system/evil; tar czf /p.tgz -C /x system; s=$(sha256sum /p.tgz | cut -d' ' -f1); sed "s/^system_sha256=.*/system_sha256=$s/" /conf > /c2; refuse link "sp_needed /c2 && sp_stage /p.tgz /c2"
echo "RESULT bad=$bad"
exit "$bad"
