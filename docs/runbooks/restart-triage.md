# Restart triage — device dead after a reboot

Incident class this runbook covers (2026-07-02): after Settings → Restart the
console shows a banner but no `login:` prompt, LAN devices get no DHCP, and
the SD card seems to hold no useful logs.

## 1. Symptom → first move

| Symptom on the screen | Most likely state | First move |
|---|---|---|
| Banner ("READY" or diagnostic) but no `login:`; keyboard dead | Default runlevel never settled — a service hung in `start()` held the inittab gettys hostage (pre-fix images) | Wait for the console guard (≥180 s) on fixed images; otherwise pull the SD card and read the evidence (section 2) |
| `GADNET boot did NOT complete cleanly` diagnostic banner | Boot settled but a service failed; console works | Press Enter, log in, run `rc-status -a` and `dmesg \| grep -E 'bridge-interfaces\|overlay-check\|net-recovery'` |
| Black screen, no banner | Boot hung before the banner stage, or HDMI handoff failed | Blind-Enter test on the keyboard; serial console (section 4); then SD evidence |
| Device reboots in a loop | Watchdog or boot-loop backstop | SD: `.gadnet-logs/BOOT_LOOP_DETECTED.txt`, `ROLLBACK_PERFORMED.txt`, `.full-boot-attempts` |
| Boots, console works, but LAN dead | Network cluster failed permanently (`cannot start X as bridge-interfaces would not start`) | On fixed images `gadnet-net-recovery` retries automatically; manually: `rc-service bridge-interfaces restart` then `rc-service gadnet start` |

## 2. Evidence on the SD card — FAT partition (readable directly on Windows)

Pull the card, insert it into a PC. The FAT boot partition mounts natively.
Timestamp note: FAT timestamps are stored without timezone — compare against
the `ts=` lines inside the files, not the file mtimes.

| Path | What it tells you |
|---|---|
| `.gadnet-logs/boot-progress.txt` | `last_stage=` + `boot_id` of the newest recorded stage. `healthy` is trustworthy only on images with the gated log-sync (2026-07-03+); older images stamped it unconditionally from cron |
| `.gadnet-logs/boot-stages.log` | Cumulative ordered trail: `overlay-loaded` / `overlay-degraded` / `br-lan-up` / `dnsmasq-serving` / `default-settled` / `net-recovery-*` / `system-ready` / `banner-diagnostic` / `zones-applied` / `healthy`. Where it stops is where the boot stopped |
| `.gadnet-logs/BOOT_LOOP_DETECTED.txt` | ≥3 consecutive incomplete boots |
| `.gadnet-logs/ROLLBACK_PERFORMED.txt` | The backstop promoted the backup apkovl (≥5 incomplete boots) — the configuration on the device is the OLDER generation |
| `.gadnet-logs/.full-boot-attempts` | Current incomplete-boot count |
| `.gadnet-logs/messages`, `boot-sequence.log`, `api.log`, … | Synced copies of the runtime logs (as of the last successful sync — check `ts=`/timestamps inside) |
| `FSCK0000.REC` (root of the FAT) | fsck.vfat recovered a lost cluster chain at some boot — the FAT has been corrupted at least once. Treat the card as suspect |
| `<host>.apkovl.tar.gz`, `.prev`, `.lbu-backup/backup.apkovl.tar.gz` | Overlay generations. Integrity check from Git Bash/WSL: `gzip -t <file>`; completion flag: `tar tzf <file> \| grep first-boot-completed` |

## 3. Evidence on the ext4 partition (needs WSL2 / Linux reader)

Windows cannot mount ext4 natively. Options: WSL2
(`wsl --mount \\.\PHYSICALDRIVEn --partition 2 --type ext4`), 7-Zip (opens
ext4 images read-only), or DiskInternals Linux Reader.

| Path | What it tells you |
|---|---|
| `/var/lib/gadnet/boot-stages.log` + `boot-progress.txt` | The breadcrumb trail that keeps working when the FAT refuses writes (2026-07-03+) |
| `/var/lib/gadnet/fat-rw-failures` | Lifetime count of failed FAT rw windows — the single best signal of a card that refuses writes |
| `/var/lib/gadnet/.full-boot-attempts` | ext4 mirror of the boot-loop counter |

## 4. Live-device recovery paths

- **Serial console:** ttyAMA0 on the GPIO header (pin 6 GND, 8 TXD, 10 RXD),
  115200 8N1 via a USB-UART adapter. A getty is guaranteed there on fixed
  images; root logs in with an empty password (console only).
- **Blind-Enter test:** the boot TUI may have painted over an alive getty —
  press Enter once or twice before concluding the console is dead.
- **Console guard (2026-07-03+):** if the default runlevel does not settle
  within `CONSOLE_GUARD_TIMEOUT_SEC` (180 s), a diagnostic banner appears and
  emergency gettys are spawned on tty1 + ttyAMA0 even though OpenRC is stuck.
- **Network recovery (2026-07-03+):** `gadnet-net-recovery` retries
  bridge-interfaces → dnsmasq → gadnet up to `NET_RECOVERY_ATTEMPTS` times
  after the runlevel settles; every attempt lands in kmsg, on the console and
  in the breadcrumbs.
- **Power-cycle:** when the overlay on the card verifies clean (section 2),
  a plain power-cycle is safe and usually revives the device — the failure
  class is a wedged service start, not lost configuration.

## 5. /run marker glossary (visible only on a live console)

`gadnet-overlay-degraded` (reason= inside — dependents refuse to start),
`gadnet-recovery-mode`, `gadnet-degraded-mode`, `gadnet-boot-loop`,
`gadnet-apkovl-corrupt` / `-healed` / `-unsigned` / `-sig-invalid`,
`overlay-check-failed` / `-success`, `gadnet/default-settled`,
`gadnet/console-diag-shown`, `gadnet/fat-rw-degraded`,
`bridge-interfaces.state` (`NO-CARRIER` is normal without cables).

## 6. When to reflash / replace the card

- `fat-rw-failures` climbing, `FSCK0000.REC` present, or writes visibly
  stopped (FAT mtimes frozen while the device kept running) → test the card
  with H2testw or `f3write`/`f3read`. Errors → replace the card.
- The console-always-available fix (inittab `::once` + console guard) lives in
  the BASE image — deployed devices only get it via reflash. Interim live
  repair (survives only while the overlay loads):
  1. edit `/etc/inittab`: first line `::sysinit:/usr/local/sbin/gadnet-console-guard`,
     replace `::wait:/sbin/openrc default` with
     `::once:/usr/local/sbin/gadnet-run-default`;
  2. install both scripts from `image/build-lib/alpine-packages.sh`
     heredocs into `/usr/local/sbin/` (chmod 755);
  3. `lbu include /usr/local/sbin/gadnet-run-default /usr/local/sbin/gadnet-console-guard`,
     commit, then `kill -HUP 1`.
  The base image remains authoritative: if the overlay fails to load, only a
  reflashed image still has the guard.

Cross-reference: `docs/runbooks/boot-smoke-test.md` (full boot walk),
`audit-reports/restart-recovery-verification.md` (V-01..V-04 analysis).
