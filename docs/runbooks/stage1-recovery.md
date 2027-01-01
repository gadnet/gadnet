# Stage 1 first-boot recovery

When GADNET's Stage 1 first-boot fails mid-way, the device boots into
**RECOVERY MODE** instead of retrying Stage 1 automatically. This page
is what the operator does next.

## Why no automatic retry?

Pre-Round-6 (≤ 2026-05-23) GADNET retried Stage 1 from phase 1 on every
boot until `.stage1-completed` appeared. A device with a flaky SD card,
weak power supply, or a misconfigured `system.conf` could loop for hours
before the operator noticed. Round 6 changed the policy: **one error =
one failure, operator must intervene to re-arm**.

The implementation is `init.d/first-boot` preflight at start():

- Reads `/etc/gadnet/.stage1-failed` (ext4 rootfs, written by the
  init.d-level writer when Stage 1's previous run exited non-zero
  without `.stage1-completed`).
- Reads `/media/mmcblk0p1/.gadnet-stage1-failed` (FAT32 root, the
  operator-extractable mirror).
- If either exists, emits a multi-line recovery banner on `eerror`,
  mirrors it to `/dev/console`, `/dev/ttyAMA0`, `/dev/kmsg`, and calls
  `eend 1` — the OpenRC service is marked red, Stage 1 does NOT run.

## When you see the banner

```
═══════════════════════════════════════════════════════════════
STAGE 1 RECOVERY MODE — previous Stage 1 attempt FAILED
═══════════════════════════════════════════════════════════════
  exit_code=…
  last_completed_phase=…
  timestamp=…
  wall_seconds=…
  verdict=…
  host=…
---------------------------------------------------------------
  Stage 1 will NOT auto-retry. To re-enable first-boot:
  1. Power off the device.
  2. Remove the SD card, mount it on another machine.
  3. Delete /media/mmcblk0p1/.gadnet-stage1-failed (FAT32 root).
  4. Reinsert the SD and power on.
═══════════════════════════════════════════════════════════════
```

### Recovery steps (5 minutes)

1. **Power off the device.** Wait 5 seconds.
2. **Remove the SD card.** Mount it on another machine:
   - Windows: the card appears as a FAT32 drive in Explorer.
   - Linux: `sudo mount /dev/sdX1 /mnt` (where `sdX1` is the SD).
   - macOS: the card auto-mounts under `/Volumes/`.
3. **Read** `.gadnet-stage1-failed` at the FAT32 root. Inspect:
   - `exit_code` — Stage 1's exit code (0 means success, non-zero means
     a phase exited with error or `timeout` killed it).
   - `last_completed_phase` — the highest phase that emitted
     `phase_complete` before the failure (`unknown` if the failure
     happened during phase 1 itself).
   - `timestamp` — UTC time the writer fired (when the previous boot
     ended).
   - `verdict` — one of:
     - `wall_clock_ceiling_hit` (exit 124) — outer `timeout 1800`
       fired; a phase ran longer than 30 minutes.
     - `SIGKILL_likely_watchdog_or_oom` (exit 137) — kernel killed
       Stage 1; check `dmesg` or `journalctl -k` for OOM lines.
     - `SIGTERM` (exit 143) — OpenRC sent a shutdown signal.
     - `other_exit_code` — Stage 1 exited non-zero via an explicit
       `exit 1` (most-common failure mode; the phase function returned
       an error).
4. **Inspect logs** (optional but recommended).
   - `.gadnet-logs/fbs1.log` — Stage 1's main log. Search for the last
     `PHASE N/15` line to identify exactly which phase hung.
     ```
     grep "PHASE.*FAILED\|PHASE.*STARTING" .gadnet-logs/fbs1.log | tail -20
     ```
   - `.gadnet-logs/stage1-exit-pending.txt` — the boot-level verdict
     beacon (mirrors the same fields as `.gadnet-stage1-failed`).
   - `.gadnet-logs/stage1-duplicate-invocation-*.log` — present only
     if a duplicate-invocation forensic dump fired.
5. **Diagnose by verdict**:

   | Verdict | Most-likely root cause | First thing to check |
   |---|---|---|
   | `wall_clock_ceiling_hit` | a single phase ran >budget | `STAGE1_PHASE_TIMEOUTS` budgets vs the phase that hung |
   | `SIGKILL_likely_watchdog_or_oom` | OOM during phase 10 (Redis + lbu commit) | RPi5 has ≥4GB RAM; SD card is class-10+ |
   | `SIGTERM` | OpenRC initiated shutdown | system uptime, power supply |
   | `other_exit_code` (1) | phase function returned non-zero | search fbs1.log for the matching `PHASE N FAILED` line |

6. **Delete** `.gadnet-stage1-failed` from the FAT32 partition.
   ```
   rm /media/your-sd-card/.gadnet-stage1-failed
   ```
7. **Unmount, reinsert the SD, power on.** Stage 1 will run from phase
   1. The rootfs flag (`/etc/gadnet/.stage1-failed`) is auto-cleared by
   the EXIT trap of a Stage 1 that reaches `.stage1-completed`, so you
   do NOT need to mount the ext4 partition to delete it manually.
8. **Watch progress** (optional). Attach a UART cable (RPi5 pin 8/10,
   115200 8N1) and monitor:
   ```
   screen /dev/ttyUSB0 115200
   ```
   The console emits `PHASE N/15 STARTING` and `phase_complete N`
   lines you can correlate against `STAGE1_PHASE_TIMEOUTS`.
9. **If the failure repeats** with the same verdict and same
   `last_completed_phase`, file an issue. Attach:
   - `.gadnet-logs/fbs1.log` (full).
   - `.gadnet-stage1-failed` content.
   - `.gadnet-logs/stage1-duplicate-invocation-*.log` if present.
   - The RPi5 hardware revision (`cat /proc/cpuinfo | grep Revision`).

## Dev escape hatch (for iterating engineers)

If you're iterating on Stage 1 itself and don't want to USB-extract the
SD on every failed test, set the bypass env var in `/etc/conf.d/first-boot`:

```
GADNET_BYPASS_STAGE1_FAILED_GATE=1
```

The preflight then emits a recognizable WARN (`bypassing fail-loud gate
(dev escape hatch)`) and proceeds to run Stage 1 normally, ignoring both
the rootfs and SD flags. The flags are NOT auto-deleted by the bypass —
they remain in place so an operator returning to the device later still
sees the prior failure.

**Do not ship a device with this flag set** — it defeats the entire
fail-loud policy.

## What if both writes fail (brownout)?

If the SD partition has gone read-only (typical brownout symptom: ext4
`remount-ro`), the writer at `init.d/first-boot` cannot persist
`.stage1-failed`. The writer falls back to a `/dev/kmsg` line:

```
gadnet-stage1: FAIL-LOUD WRITE FAILED — flag NOT persisted, next boot will retry
```

A UART-attached operator can see this via `dmesg` on the next boot. The
next boot WILL retry Stage 1 (gate cannot fire without a flag). If the
SD itself is failing, the retry will likely fail again — replace the
card.

## Cross-references

- Audit: `audit-reports/stage1-first-boot-audit.md` (Round 6 closure).
- Source: `router/system/init.d/first-boot` (preflight + writer).
- Source: `router/system/first-boot/first-boot-stage1.sh` (EXIT
  trap clears `.stage1-failed` on success).
- Sweep memory: `project_sweep_stage1_round6_fail_loud_2026_05_24.md`.
