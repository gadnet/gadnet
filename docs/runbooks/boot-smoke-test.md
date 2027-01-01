# Boot smoke test

## What this document covers

A re-runnable cold-boot verification checklist the operator executes on
RPi5 (or qemu) after every deployment. Confirms the Pass A-R fix campaign's
gates still hold: the auth bootstrap is closed, the OCSP responder answers,
captive-portal probes match the byte table, the CA fingerprint banner
renders, the pre-admin LAN + Setup AP dual path is reachable, OpenRC
ordering is honoured, and the single-worker invariant is intact.

This is the **operator-facing** doc. The audit findings driving each
scenario are referenced inline; the authoritative status tracker is
`audit-reports/_fix-progress.md`.

**Device dead after a restart?** (banner but no `login:`, no LAN, no logs) —
go straight to `docs/runbooks/restart-triage.md`; it maps symptoms to SD-card
evidence paths and recovery moves.

**Audience:** operator with SSH to the router or qemu console.

**Prerequisites:**

- A fresh **cold boot** (power-cycle, not soft reboot) since the previous
  test. A soft reboot leaves Redis / kernel module state warm and masks
  ordering bugs that only manifest on a true cold start.
- A curl-capable client on **br-lan** AND another on the **wlan0 Setup AP**
  (`192.168.100.0/24`). Some scenarios verify both paths separately.
- Admin credentials (PIN + WebAuthn key) if any test reaches Stage 2.
- Console or `tail -F /var/log/messages` access during the boot window for
  scenarios 5 and 6.

**Total runtime estimate:** ~20 minutes for an operator who has run the
checklist before. First-time runs take 30-40 minutes.

**How to use this document:** run the seven scenarios in order on every
deployment. Stop at the first failure; do not "skip ahead" — each scenario
assumes its predecessors passed. Each scenario links to the audit finding
to reopen if the test does not pass.

---

## 1. `/finalize-setup` rejects without setup token

**Why this exists**: SEC-BLOCKER-01 closed an unauthenticated path through
`/finalize-setup` that previously fell through to a literal
`username="admin"` when cookie decode failed. Combined with the intentional
CSRF exemption on the `/registration/certificate/` prefix (no carry-over
CSRF cookie after the captive -> HTTPS hop), this allowed any
unauthenticated network-local POST during the pre-admin window to fabricate
the admin and flip the Stage 1 -> Stage 2 flag. The gate now requires
either a valid admin JWT in the `gadnet_access_token` cookie OR a
`setup_verified_key:{client_ip}` Redis token minted by the wizard's
PIN + WebAuthn-handshake completion path. The truth source for the
Stage 1 / Stage 2 flag itself is `api/core/admin_state.py:24-48`. If this
gate regresses, the entire Zero Trust posture collapses on the pre-admin
window.

**How to run:**

From any LAN client:

```sh
curl -X POST http://router/finalize-setup \
    -H "Content-Type: application/json" \
    -d '{}' \
    -i
```

**Expected output:**

- HTTP `403 Forbidden`.
- Response body contains the literal string `finalize-setup requires a valid admin token or a completed wizard verification`.
- `/var/log/gadnet/audit.log` gains a `finalize_setup_unauthenticated` event with `severity=critical`, `username=unknown`, and `details.reason=no_jwt_and_no_setup_verified_key`.

The gate is implemented at `api/registration/certificate/core_routes.py:1111-1179`.

**Failure -> escalation:** reopen SEC-BLOCKER-01 in
`audit-reports/_fix-progress.md` and `audit-reports/security-audit.md`.
A 200 / 201 / 500 response here is a Zero-Trust break.

---

## 2. OCSP `/pki/ocsp` returns 200

**Why this exists**: PKI-BLOCKER-01 + RFC-D-03/04/05 covered the canonical
RFC 6960 / RFC 5019 OCSP responder at `api/routes/pki.py:657-932`. Two
independent regressions are possible: the canonical responder breaking, or a
duplicate OCSP route reappearing in the captive-portal HTTP/80 sub-app
(which would attempt to load the encrypted Intermediate key with
`password=None` and silently 500). The captive-portal twin lives at
`api/network/captive_portal/pki_distribution.py` — it intentionally does
NOT register an OCSP route and the test below confirms that.

**How to run:**

POST a DER-encoded OCSP request to the canonical responder:

```sh
# Build a probe request for an arbitrary serial — the responder MUST answer
# with cert_status=UNKNOWN (RFC 6960 §2.2) for serials it does not know,
# so we do not need a real cert to test the wire path.
openssl ocsp -issuer /etc/gadnet/ca/intermediate_ca.crt \
    -cert /etc/gadnet/ca/intermediate_ca.crt \
    -reqout /tmp/ocsp.der \
    -no_nonce

curl -X POST -H 'Content-Type: application/ocsp-request' \
    --data-binary @/tmp/ocsp.der \
    http://localhost/pki/ocsp \
    -i
```

GET base64 path (RFC 5019 §5):

```sh
# RFC 5019 limits the URL-encoded request to 255 bytes.
B64=$(base64 -w0 /tmp/ocsp.der | tr '+/' '-_' | tr -d '=')
curl -i "http://localhost/pki/ocsp/${B64}"
```

Confirm the captive-portal sub-app does NOT register `/ocsp`:

```sh
# Grep for any /ocsp route registration in the HTTP/80 distribution sub-app.
# Must return zero matches.
grep -nE '"/ocsp"|/pki/ocsp' /opt/gadnet/api/network/captive_portal/pki_distribution.py | grep -v '^[[:space:]]*#'
```

**Expected output:**

- POST: HTTP `200 OK`, `Content-Type: application/ocsp-response`,
  `Cache-Control: public, max-age=...`, `Last-Modified: ...`,
  `ETag: "..."`, `X-Content-Type-Options: nosniff`.
- GET: same headers as POST. Requests >255 bytes return HTTP `422`
  with the literal `OCSP GET request exceeds 255 bytes (RFC 5019)`.
- Captive-portal grep: zero non-comment matches.

**Failure -> escalation:** reopen PKI-BLOCKER-01 + RFC-D-03 / RFC-D-04 /
RFC-D-05. A 5xx from the canonical endpoint, a duplicate route in the
captive-portal sub-app, or a missing cache header is a regression.

---

## 3. Captive-portal probes match rule 40 byte table

**Why this exists**: Group A (SEC-HIGH-04 + RFC-A-00..04 + RFC-A-05/06)
consolidated the OS captive-detection probes into a single helper at
`api/network/captive_portal/_vendor_probes.py`. Both the HTTP/80 sub-app
(`api/network/captive_portal/detection.py`) and the HTTPS/8443 portal
router (`api/network/captive_portal/portal.py`) now call
`register_vendor_probes(...)`, so a fix to a probe shape lands in one
place and propagates to both surfaces. The byte contract is captured in
`.claude/rules/40-captive-portal-bytes.md`. A regression in body bytes,
status code, or `Content-Type` parameters causes the OS captive sheet to
either never appear (user thinks Wi-Fi is broken) or loop indefinitely
(battery drain, support tickets).

**How to run:**

From a device on **br-lan** in setup mode (no admin yet), curl each probe
URL and verify status + body byte-for-byte against the table. Then repeat
for **wlan0** (Setup AP, `192.168.100.0/24`).

```sh
# br-lan (replace 192.168.1.1 if your LAN subnet differs)
LAN=192.168.1.1
for url in \
    /hotspot-detect.html \
    /library/test/success.html \
    /generate_204 \
    /gen_204 \
    /connecttest.txt \
    /ncsi.txt \
    /canonical.html
do
    echo "== ${url} =="
    curl -s -o /tmp/body -w "status=%{http_code}\n" "http://${LAN}${url}"
    echo "body=$(xxd /tmp/body | head -2)"
done

# Setup AP
SETUP=192.168.100.1
for url in \
    /hotspot-detect.html \
    /library/test/success.html \
    /generate_204 \
    /gen_204 \
    /connecttest.txt \
    /ncsi.txt \
    /canonical.html
do
    echo "== ${url} =="
    curl -s -o /tmp/body -w "status=%{http_code}\n" "http://${SETUP}${url}"
    echo "body=$(xxd /tmp/body | head -2)"
done

# RFC 8908 endpoint (HTTPS only)
curl -k -i -H 'Accept: application/captive+json' \
    https://${LAN}/.well-known/captive-portal
```

**Expected output:**

| URL | OS | Setup mode (no admin) | Post-setup (admin exists) |
|---|---|---|---|
| `/hotspot-detect.html` | iOS / macOS / tvOS | `302` to `/captive-portal/portal` | `200` body `<HTML><BODY>Success</BODY></HTML>`, `Content-Type: text/html` (NO charset suffix) |
| `/library/test/success.html` | iOS legacy | `302` | `200` body `<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>` |
| `/generate_204` | Android / ChromeOS | `302` | `204`, empty body, `Content-Length: 0` |
| `/gen_204` | Android alt | `302` | `204`, empty body |
| `/connecttest.txt` | Windows 10/11 | `302` | `200` body `Microsoft Connect Test` (no leading whitespace, no trailing newline) |
| `/ncsi.txt` | Windows 7 / Vista | `302` | `200` body `Microsoft NCSI` |
| `/canonical.html` | Firefox detectportal | `302` | `200` body `success` (lowercase, no markup, no newline) |
| `/.well-known/captive-portal` | RFC 8908 (HTTPS only) | `200` `application/captive+json` with `captive: true` | `200` `application/captive+json` with `captive: false` |

The probe table is enforced at
`api/network/captive_portal/_vendor_probes.py:61-217` (HTTP/HTTPS-shared
bodies and routes) and `_vendor_probes.py:227-313` (HTTPS-only RFC 8908
endpoint).

**Failure -> escalation:** reopen Group A in `audit-reports/_fix-progress.md`
(SEC-HIGH-04 + RFC-A-00 + RFC-A-01 + RFC-A-02 + RFC-A-03 + RFC-A-04 +
RFC-A-05 + RFC-A-06). If the failure is one probe shape, the fix is in
`_vendor_probes.py` only — do NOT add a one-off override in `detection.py`
or `portal.py`, that is the dual-registration trap the consolidation was
designed to prevent (see `.claude/rules/40-captive-portal-bytes.md`).

---

## 4. `install_ca` page renders SHA256 fingerprint

**Why this exists**: UI-TRUST-01 + PKI-HIGH-07 ensure every trust-moment
surface (the `install_ca` admin page, the captive-portal HTTP/80 download
page, the HTTPS download partial) shows the same SHA256 fingerprint of
the Root CA so the user has a value to compare against the printed setup
card. The shared partial is at
`api/templates/partials/ca_download_section.html:31-42`. The `install_ca`
route handler at `api/registration/admin_registration.py:1193`
(`serve_install_ca_page`) injects `ca_fingerprint` by calling
`compute_root_ca_fingerprint()` at `api/routes/pki.py:105`. The function
reads the DER encoding (RFC 5280 §4.1) so the value matches what
`openssl x509 -fingerprint` and the OS cert-install dialog show.

**How to run:**

After completing the PIN + WebAuthn handshake, load the install_ca page
in a browser (or via curl with the post-handshake session cookie):

```sh
# With a valid admin session cookie:
curl -k -b "gadnet_access_token=<JWT>" \
    https://router/registration/admin/install-ca \
    | grep -A1 'ca-fingerprint-banner\|SHA256:'
```

Compare against the wire-level fingerprint:

```sh
curl -sI http://router/ca.pem | grep -i X-CA-Fingerprint
curl -s http://router/ca.pem | openssl x509 -noout -fingerprint -sha256
```

**Expected output:**

- The HTML response contains a `<div ... id="ca-fingerprint-banner">`
  block with a `SHA256: AA:BB:CC:...` paragraph (uppercased,
  colon-separated bytes).
- The fingerprint string in the HTML matches the value in the
  `X-CA-Fingerprint` header AND the value `openssl x509` prints.
- All three values match the string printed on the router's setup card.

**Failure -> escalation:** reopen UI-TRUST-01 + PKI-HIGH-07. A missing
banner means `compute_root_ca_fingerprint()` returned `""` (CA file
missing or unparseable) — check that `/etc/gadnet/ca/root_ca.crt` exists
and is readable. A mismatch between the three witnesses means the
runtime is serving a different cert than the one on disk; restart and
retest before reopening the finding.

---

## 5. Pre-admin invariant — both br-lan and wlan0 reach captive portal

**Why this exists**: Rule `90-pre-admin-isolation.md` mandates that LAN
and Setup AP are co-equal first-class paths during Stage 1. Past
production-shape bugs included isolation enforced before the admin
existed (router became unreachable) and the LAN path being demoted to
"secondary" while privileging Setup AP (first-boot users on Ethernet
got dead-end pages). The pre-admin dnsmasq at
`router/system/init.d/dnsmasq-gadnet-setup` serves DHCP+DNS on
both bridges while `/etc/gadnet/.setup-complete` is absent. PERF-RACE-01
added the atomic `setup:zones_creating` lock at
`api/network/wireless/setup_ap.py:1898-1918` so concurrent
`finalize-setup` calls do not race the zone-creation background task.

**How to run:**

Connect a device to br-lan, get a DHCP lease, then probe the captive
detection URL:

```sh
curl -I http://192.168.1.1/hotspot-detect.html
```

Repeat from a device on the wlan0 Setup AP (`192.168.100.0/24`):

```sh
curl -I http://192.168.100.1/hotspot-detect.html
```

For the lock idempotency check, trigger `/finalize-setup` twice
back-to-back from a session with valid setup-verified-key proof; the
second call should short-circuit with the `zone_creation_duplicate_skipped`
audit event:

```sh
grep zone_creation_duplicate_skipped /var/log/gadnet/audit.log
# expected after a double-submit test: one entry per duplicate call
```

**Expected output:**

- br-lan probe: `HTTP/1.1 302 Found`, `Location: /captive-portal/portal`.
- wlan0 probe: `HTTP/1.1 302 Found`, same `Location` header.
- DHCP leases on both bridges (check `/var/lib/misc/dnsmasq.leases` or
  the dnsmasq log).
- Concurrent finalize-setup test: exactly one `zone_creation_duplicate_skipped`
  event per duplicate call beyond the first; only one downstream
  zone-creation completion.

**Failure -> escalation:** reopen PERF-RACE-01 if the lock test shows
duplicate zone creations. If either bridge fails the captive probe
during Stage 1, verify rule `90-pre-admin-isolation.md` invariants
(no `is_admin_configured()` check in front of pre-admin captive
endpoints; no isolation pool membership for new devices).

---

## 6. Boot ordering — `rc_start_timeout` honoured

**Why this exists**: ABU-MED-02 + ABU-MED-04 closed two distinct boot-loop
sources. The default OpenRC service-start timeout is 60 s — too short for
the gadnet service (180 s budget for Redis AOF replay + cert chain load
+ 6-phase Python lifespan) and far too short for first-boot-stage2
(2-5 minutes of RSA-4096 generation). The dnsmasq pre-admin service
also moved its PID file from `/var/run/...` to the canonical `/run/...`
to match sibling services. A regression in any of these surfaces as a
silent SIGTERM mid-init followed by an OpenRC restart loop with no log
signal beyond a generic "service failed" message.

**How to run:**

After a cold boot, on the router console:

```sh
# All services should be 'started' — none should be 'crashed' or 'failed'.
rc-status -a

# The boot window should NOT contain SIGTERM hits on gadnet or first-boot-stage2.
grep -i sigterm /var/log/messages | head -20

# The dnsmasq pre-admin PID file lives under /run, NOT /var/run.
ls -la /run/dnsmasq-gadnet-setup.pid
```

Verify the timeout values are intact in the init scripts:

```sh
grep -n rc_start_timeout /etc/init.d/gadnet
# expected: line 16, value 180

grep -n rc_start_timeout /etc/init.d/first-boot-stage2
# expected: line 11, value 600

grep -n _pidfile /etc/init.d/dnsmasq-gadnet-setup
# expected: line ~50, value /run/dnsmasq-gadnet-setup.pid
```

**Expected output:**

- `rc-status -a` shows every gadnet-managed service as `started`.
- Zero SIGTERM hits in `/var/log/messages` for the boot window
  (specifically targeting `gadnet`, `first-boot-stage2`, or
  `dnsmasq-gadnet-setup`).
- `/run/dnsmasq-gadnet-setup.pid` exists post-boot with a valid PID
  (verify with `kill -0 $(cat /run/dnsmasq-gadnet-setup.pid)`).
- The grep targets above return the expected lines and values.

The timeouts are set at:

- `router/system/init.d/gadnet:16` — `rc_start_timeout=180`.
- `router/system/init.d/first-boot-stage2:11` — `rc_start_timeout=600`.
- `router/system/init.d/dnsmasq-gadnet-setup:50` —
  `_pidfile=/run/dnsmasq-gadnet-setup.pid`.

**Failure -> escalation:** reopen ABU-MED-02 (timeout regression) and/or
ABU-MED-04 (PID file path regression). If `rc-status` shows `crashed`
state, run `rc-service <name> zap` then `rc-service <name> start` and
capture the start log — the failure was likely silent at boot time.

---

## 7. Single-worker invariant

**Why this exists**: `CLAUDE.md` declares **single worker mode required**.
Anything that uses module-level state (the cache layer, the scheduler,
the WebSocket connection registry) assumes one process. A worker count
above 1 silently desynchronizes state across processes — cache misses
look like cache poisoning, scheduled jobs run twice, WebSocket
broadcasts reach half the connected clients. The invariant is enforced
at `router/system/init.d/gadnet:76` (`GADNET_WORKERS="1"`).

**How to run:**

```sh
# Exactly two lines — one master, one worker. More than two = regression.
ps -ef | grep -v grep | grep uvicorn

# Confirm the init-script default is intact.
grep -n 'GADNET_WORKERS=' /etc/init.d/gadnet
# expected: line 76, value "1"

# Confirm no /etc/conf.d/gadnet.local override has set it higher.
test -f /etc/conf.d/gadnet.local && grep -n WORKERS /etc/conf.d/gadnet.local || echo "no override"
```

**Expected output:**

- `ps -ef | grep uvicorn` returns exactly two lines (the uvicorn master
  process and one worker).
- `/etc/init.d/gadnet` line 76 reads `GADNET_WORKERS="1"`.
- Either no `/etc/conf.d/gadnet.local` exists, or the file does not
  override `GADNET_WORKERS`.

**Failure -> escalation:** the init-script default has been changed or
overridden. Audit any cache / scheduler / WebSocket-registry change
since the last green run for module-level state assumptions, then
restore `GADNET_WORKERS="1"`. There is no audit-finding ID for this
regression because the invariant predates the audit campaign — file a
new finding under `audit-reports/backend-perf-audit.md` if you find
code that assumed multi-worker safety.

---

## 8. Power-cut torture test — survive an unclean power-off

**Why:** incident 2026-06-21. An operator cut mains power to the RPi5 with no
clean shutdown. The unjournaled FAT32 boot partition (`mmcblk0p1`) — which
holds firmware + kernel + initramfs **and** the 71 MB lbu apkovl, backups and
synced logs that GADNET rewrites at runtime — was left corrupt (`fsck.fat`
reclaimed 37 orphaned cluster chains; the apkovl signature sidecar was lost).
The device then booted to a black screen with no network, no console, and no
new logs. The hardening below must make the device boot to a healthy state
after a power-cut at **any** moment.

**What the fix provides (so you know what "good" looks like):**

- Every FAT writer is atomic + fsync'd via `scripts/lib/fat-atomic.sh`
  (staged temp → fsync → verify → rename → fsync).
- The FAT is mounted `dirsync` (synchronous allocation-table updates) and
  `fsck.vfat -a` runs **preventively before every mount**
  (`init.d/mount-boot-media`).
- `lbu-commit-wrapper.sh` verifies the freshly written live apkovl and keeps
  a `<host>.apkovl.tar.gz.prev` last-known-good; a torn write is rolled back
  instead of propagated to backup.
- `init.d/overlay-check` `heal_live_overlay_on_fat()` promotes `.prev` or
  `.lbu-backup/backup.apkovl.tar.gz` over a corrupt live overlay so the next
  boot's initramfs applies a good one (markers in `/run`:
  `gadnet-apkovl-corrupt`, `gadnet-apkovl-healed`).
- `cmdline.txt` now carries `console=tty1`, so a failed boot is visible on
  HDMI instead of a black screen.

**Procedure (destructive; run on a throwaway card built from the new image):**

1. Boot to healthy Stage 2 (admin created, `/health` reports `healthy`).
2. **Cut power mid-commit.** From the admin client, trigger a state change
   that starts an apkovl commit (e.g. register a device, or change a
   setting), then pull power within 1-3 s while the 71 MB commit is in
   flight. Re-apply power. The device MUST boot to healthy. Repeat **≥10×**.
3. **Cut power during Stage 1 and during the Stage 1→2 transition.** Reflash,
   boot, and pull power at ~10 s, then at first-reboot. Each subsequent boot
   must converge (Stage 1 re-runs idempotently, or recovery mode promotes the
   backup; see Scenario 6 for the ordering signals).
4. After each cut, mount the card on a PC and check the FAT:

   ```sh
   sudo fsck.fat -n /dev/<card>p1        # read-only check: expect "0 files, 0 dirs" reclaimed
   gzip -t  /media/<card>p1/<host>.apkovl.tar.gz   # must pass
   tar -tzf /media/<card>p1/<host>.apkovl.tar.gz >/dev/null && echo OK
   ```

   Across the run, `fsck.fat` must **stop accumulating** `FSCK*.REC` reclaim
   files, and the live apkovl must always pass both checks (or have been
   healed from `.prev` / `.lbu-backup`).
5. **Console visibility.** With an HDMI display attached, confirm kernel boot
   messages now appear on screen (no more silent black screen) and a `tty1`
   login prompt is reachable. The serial UART console behaviour is unchanged
   (`console=serial0,115200` remains primary `/dev/console`).

**Pass criteria:** every power-cut yields a healthy boot; the FAT stops
accumulating reclaim chains; the live apkovl is always valid or auto-healed;
a genuinely failed boot is visible on HDMI rather than silent.

**Boot-hang recovery + diagnostics (incident 2026-06-21, follow-up).** A hang
*after* the boot-display "System Ready" used to be invisible (it dies before
log-sync) and unrecoverable. Now:

- **HDMI login is usable after "System Ready":** `boot-display.py` restores
  kernel `printk` to 3 (not 7), so `console=tty1` no longer floods the tty1
  getty with kernel network messages. Confirm a clean login prompt appears.
- **Breadcrumbs:** read `/media/mmcblk0p1/.gadnet-logs/boot-progress.txt` on the
  SD from any PC — `last_stage=<mount-boot-media|overlay-check|gadnet-start|
  gadnet-started|system-ready|healthy>` pinpoints exactly how far a hung boot
  got. `last_stage=healthy` means the boot completed.
- **fsck can't hang the boot:** `mount-boot-media` runs `fsck.vfat` under
  `timeout … </dev/null` + `rc_start_timeout`.
- **Hardware watchdog:** `gadnet-watchdog` feeds `/dev/watchdog`; a TOTAL freeze
  auto-resets within `WATCHDOG_TIMEOUT_SEC`. Disable for bench debugging with
  `WATCHDOG_ENABLED=false`.
- **Boot-loop rollback:** after `BOOT_ATTEMPT_RECOVERY_THRESHOLD` (default 3)
  consecutive boots that never reach `healthy`, `overlay-check` rolls back to
  the `.lbu-backup` overlay once and leaves
  `/media/mmcblk0p1/.gadnet-logs/BOOT_LOOP_DETECTED.txt`. Both clear on the next
  healthy boot. To reproduce: force N incomplete boots and confirm the rollback
  + marker, then a healthy boot clears them.

**Static guard:** `tests/test_power_cut_resilience.py` pins the presence of
every mechanism above (atomic writers, preventive fsck, `dirsync`, overlay
self-heal, `console=tty1`, `OVERLAY_SIG_ENFORCE=warn`). It runs in the normal
`pytest` gate — there is no device in CI, so this static guard plus this
on-device torture test together form the verification.

---

## 9. FAT read-only-by-default + rw windows (Alpine best-practice)

**Why:** official Alpine diskless guidance keeps persistent media read-only and
remounts it writable only for the duration of a write. The FAT boot media is now
mounted `ro` by default (`init.d/mount-boot-media`); every non-lbu writer opens a
short rw window via `scripts/lib/fat-rw-window.sh` (`fat_rw_begin` → write →
`fat_rw_end`, refcounted) and the media returns to `ro`. This shrinks the
unjournaled-FAT power-cut corruption window from "all of uptime" to "only during
a write". `lbu commit` itself remounts internally and needs no window.

**Procedure (on-device):**

1. **Default state is ro:**

   ```sh
   findmnt /media/mmcblk0p1        # expect OPTIONS to contain 'ro'
   ```

2. **A commit flips rw then back to ro:** trigger a state change from the admin
   client (registers a device → debounced `lbu commit`), then immediately:

   ```sh
   findmnt -no OPTIONS /media/mmcblk0p1   # 'rw' briefly during the commit/backup
   # a few seconds later:
   findmnt -no OPTIONS /media/mmcblk0p1   # back to 'ro'
   cat /run/gadnet/fat-rw.lock/count      # expect 0 (no window held)
   ```

3. **`gadnet-backup --all` opens rw only for its run** (answer to the operator's
   concern about long backups):

   ```sh
   gadnet-backup --all &                  # start the (long) full backup
   findmnt -no OPTIONS /media/mmcblk0p1   # 'rw' WHILE it runs (rsync + pcaps)
   wait                                   # let it finish
   findmnt -no OPTIONS /media/mmcblk0p1   # back to 'ro' on completion
   ```

   The `--all` run can exceed `FAT_RW_WINDOW_MAX_SEC` (120 s) — confirm it is
   **not** interrupted: the rw-window watchdog (`gadnet-fat-rw-watchdog.sh`, cron
   every minute) only forces `ro` when the window owner PID is dead.

4. **Leaked window is reclaimed:** simulate a crashed writer —

   ```sh
   . /opt/gadnet/scripts/lib/fat-rw-window.sh; fat_rw_begin   # open + leak it
   # do NOT call fat_rw_end; wait > FAT_RW_WINDOW_MAX_SEC, then:
   /usr/local/sbin/gadnet-fat-rw-watchdog.sh
   findmnt -no OPTIONS /media/mmcblk0p1   # forced back to 'ro'
   ```

**Pass criteria:** media is `ro` at rest, `rw` only while a writer runs, always
restored to `ro` afterwards (including after a long `gadnet-backup --all`), and a
leaked window is reclaimed within ~1 min of crossing the age threshold.

**Static guard:** `tests/test_power_cut_resilience.py` pins the helper API, the
ro-default mount, the writer wrapping, and the watchdog PID-liveness check.

---

## 10. Recover from a bad overlay commit (`lbu revert`)

**Why:** if a commit captured a config change that wedges the app but the device
still boots, the operator can roll the *next* boot back to an earlier apkovl
generation. Alpine keeps `LBU_BACKUP_LIMIT` (`config/system.conf`, default 3)
datestamped generations; `gadnet-lbu-revert.sh` wraps the official
`lbu list-backup` / `lbu revert` path. (This is the MANUAL counterpart to the
AUTOMATIC boot-loop rollback in `overlay-check` from Scenario 8.)

**Procedure (on-device, as root):**

```sh
gadnet-lbu-revert.sh list                 # newest-first list of apkovl backups
gadnet-lbu-revert.sh revert <backup-file> # select it for the NEXT boot
reboot                                     # the running system is untouched until now
```

`lbu revert` only changes which overlay the next boot applies — the running
system is unaffected until the reboot. After rebooting, confirm the app behaves
and the breadcrumb reaches `last_stage=healthy` (Scenario 8).

**Pass criteria:** `list` shows ≤ `LBU_BACKUP_LIMIT` generations; `revert`
selects one without error; the post-reboot device runs the older overlay.

---

## What this checklist does NOT cover

These items are deliberately out of scope for this smoke test. Either
they require infrastructure the operator does not have on hand (CI runner,
Linux+qemu host) or they are partial-close findings gated on upstream
library work. Refer to `audit-reports/_fix-progress.md` for the
authoritative status of each.

| Excluded | Reason |
|---|---|
| REL-CRIT-01..04, REL-HIGH-02..05 (CI gates) | Accepted-risk per `CONTRIBUTING.md` — there is no CI runner attached to the project, the gates are documented but unenforced. |
| REL-MED-02 (alpine SBOM canonical commit) | Requires a Linux + qemu host to regenerate, not reproducible on the operator's RPi5. |
| RFC-F-03 (OCSP stapling) | Partial-close, gated on CPython adding `ssl.SSLContext.set_ocsp_response_callback`. The runtime is ready to staple; the standard library is not. |
| PKI-MED-08 (OCSP `archive_cutoff` SingleResponse extension) | Partial-close, gated on the `cryptography` library exposing single-response extensions. The interim mitigation (extended `nextUpdate` for revoked certs) is in `api/routes/pki.py:799-827` and IS exercised by Scenario 2 above; the proper extension cannot be emitted yet. |

When CPython or `cryptography` upstream resolves the gating issue, the
relevant `_fix-progress.md` rows will move from partial to closed and
this checklist will gain new scenarios.

## Cross-references

- `audit-reports/_fix-progress.md` — authoritative status of every
  audit finding referenced above.
- `audit-reports/security-audit.md` — SEC-BLOCKER-01, SEC-HIGH-04.
- `audit-reports/pki-cert-audit-2026-09-17.md` — PKI-BLOCKER-01, PKI-HIGH-07,
  PKI-MED-08.
- `audit-reports/rfc-compliance.md` — RFC-A-00..06, RFC-D-03..05,
  RFC-F-03.
- `audit-reports/alpine-build-audit.md` — ABU-MED-02, ABU-MED-04.
- `audit-reports/backend-perf-audit.md` — PERF-RACE-01.
- `.claude/rules/40-captive-portal-bytes.md` — byte table reference for
  Scenario 3.
- `.claude/rules/90-pre-admin-isolation.md` — invariants for Scenario 5.
- `.claude/rules/30-startup-order.md` — OpenRC dependency chain context
  for Scenario 6.
- `docs/runbooks/ca-rotation.md` — the operator runbook that produces a
  new fingerprint for Scenario 4 to verify.
