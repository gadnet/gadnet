# scripts/deployment

Build tooling for the GADNET Alpine Linux image.

- [`image/build-alpine-image.sh`](../../image/build-alpine-image.sh) - main orchestrator (see `image/build-lib/` for modules).
  **One command, card in the reader:** `sudo bash image/build-alpine-image.sh`
  builds the image, attaches a usbipd-bound reader to WSL by itself, picks the
  card, and on a card that already holds a configured router asks
  `[1] clean system / [2] update keeping the configuration` (the update keeps
  the CA, admin, zones, Redis data and the completed setup - no wizard, no
  first boot). First time only, in an admin PowerShell: `usbipd list`, then
  `usbipd bind --busid <reader>`.
- [`tools/router-recovery/sd-reflash-keep-data.sh`](../../tools/router-recovery/sd-reflash-keep-data.sh) - the offline update path. See disaster recovery, Scenario E.
- `image/build-lib/sd-reflash-lib.sh` - what `deploy.sh flash` and the build's flash step use to ask `[1] clean / [2] update` on a card that already holds a configured router
- `image/build-lib/sbom-generator.sh` - emits CycloneDX 1.6 SBOMs (see below)
- `image/build-lib/manifest-generator.sh` - emits the GADNET-specific build manifest
- [`router/system/init.d/README.md`](../../router/system/init.d/README.md) - service unit documentation

## Host prerequisites

In addition to the Alpine build chain (chroot, qemu-aarch64-static, apk
tooling), the following host binaries are required:

| Tool | Purpose | Required | Install |
|---|---|---|---|
| `docker` | builds `py3-urllib3` and the OpenSSL probe in a `linux/arm64` container | yes | `apt install docker.io`; on x86 also `docker run --privileged --rm tonistiigi/binfmt --install arm64` |
| `go` 1.27+ | checks the finished image | yes | <https://go.dev/dl/> |
| `bmaptool` | block map for faster flashing | release builds | `apt install bmap-tools` |
| `jq` | SBOM post-processing (sort, validate, inject source hash) | yes | `apk add jq` / `apt install jq` / Chocolatey `choco install jq` |
| `python3 -m cyclonedx_py` | Python SBOM generation | yes | `pip install cyclonedx-bom` (already in `requirements-dev.txt`) |
| `@cyclonedx/cyclonedx-npm` | PWA SBOM generation | yes | `cd scripts && npm install` (already in `package.json`) |
| `syft` | Alpine apk SBOM generation | yes | `curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh \| sh` |
| `grype` | CVE report `artifacts/cve-<version>.json` (Phase 11, via `scripts/sbom_vex_report.py`) + weekly monitoring scan | release builds; dev builds warn and skip | `curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh \| sh` |
| `cosign` | SBOM signing | future (see `docs/security/sbom-consumer.md`) | not yet required |

Setting `SBOM_SKIP=1` bypasses SBOM generation for dev builds that lack the
toolchain. Never use `SBOM_SKIP=1` for a release build — the release is
incomplete without a fresh `artifacts/sbom-*.json`.

**CVE report.** Phase 11 ends by scanning the SBOMs it just wrote and emitting
`artifacts/cve-<version>.json` — the purl-keyed VEX-lite document the device
fetches from the update server as `security/cve-<version>.json` and
correlates against its baked-in inventory (`docs/security/system-updates.md`
§"How vulnerabilities are determined"). It is named after the same
`GADNET_VERSION` as the SBOMs, so a version bump never leaves a stale
`cve-*.json` behind. A failed scan (grype present, DB refresh or scan error)
fails the step on every build; a missing grype fails only release builds.
Triage lives in `audit-reports/waivers/cve-waivers.json` (read by default;
`SBOM_CVE_REPORT_ARGS="--waivers other.json"` overrides it - see
`docs/security/sbom-operator.md` §Triage for the entry format and the 30-day
`review_by` rule). `scripts/sbom_regen_local.sh` runs the same step for the
developer workflow.

**CVE auto-heal (Phase 2.8).** Before the image is assembled, the build
re-scans the committed SBOMs into `artifacts/cve-<version>.json` (falling back
to the copy the previous Phase 11 left when grype is absent), applies the
waiver overlay, and raises the dependency pins whose findings carry a fixed
version — `scripts/cve_autoheal.py`, wired as `run_cve_autoheal` in
`image/build-lib/cve-autoheal.sh`. Phase 2.9 then asks the healer one question:
does an at-threshold finding remain that nothing fixed and no unexpired
waiver covers?

**Phase 2.9 records the answer and always continues.** Since 2026-09-24 the
gate takes a *stage* — `cve_gate_decision <scan_rc> <heal_rc> construction` here,
`publication` at Phase 11.5 — and only the publication stage may exit non-zero.
A CVE verdict gates publication, not construction: Phase 2.9 can only read the
SBOMs the *previous* build committed, so for an apk installed from the mirror the
rebuild it would block **is** the remediation. On 2026-09-24 that killed a build
over `libexpat` / CVE-2026-93990 while Alpine 3.24 already served the fixed
`expat 2.8.5-r0`, and no SBOM could have proved it, because only a completed
build writes `artifacts/sbom-alpine-*.json`.

The healer's exit codes still mean what they meant — 0 clean, 10 a refusal
**something could fix**, 11 deferred, 12 **upstream has not fixed** it, 1 a
broken gate — but at this stage each only sets `CVE_PUBLICATION_VERDICT`
(`fit` / `deferred` / `unknown` / `unfit:<rc>`), which Phase 11.5, the sidecar
writer and the SD-card flash consult. The Phase 2.7 delta against
`sbom-scan-baseline.json` is reported but does not decide — it refreshes
on every run, which used to let the build after an alert pass untouched.

**Deferral (exit 11) and the Phase 11.5 re-gate.** Two distinct kinds of refusal
are nobody's to judge before the image exists, and both land on exit 11.

*Stale SBOM.* A package dropped from `alpine-packages.sh` kept producing findings
no edit to this repo could clear: on 2026-09-17 `binutils`, GNU `wget` and the
apk `py3-pillow` were all removed and the build still refused to start over them.
The healer checks each finding's purl against every committed SBOM, using the
same `gadnet:source-sha256` property the `sbom-freshness` hook reads. A component
appearing **only** in an SBOM whose manifests have moved on describes the last
image, so it defers; one that also appears in a fresh SBOM still counts.

*Settled by rebuild* (`SETTLED_BY_REBUILD_REASONS` in `cve_autoheal.py`). apk
pins are `>=` floors, and a transitive apk such as `libexpat` has no pin site
here at all, so the fix arrives by rebuilding against the mirror. Members:
`apk-floor-already-newest`, `apk-transitive-no-pin-site`, `surface-disabled`,
`vendored-in-apk`, `candidate-not-stable`. These defer too — the same reasoning,
one step further: not "this SBOM is out of date" but "no edit here changes the
answer".

**Phase 11.5** re-runs the healer against the SBOMs Phase 11 has just generated,
with `--no-defer`, which collapses *both* kinds back to blocking. A finding still
standing there is real: the image is marked not fit to publish, a
`<image>.NOT-FIT-TO-PUBLISH.txt` sidecar is written beside it, the SD-card flash
refuses it, and a release build exits non-zero. Late and expensive, but it is the
first moment the question can be asked about *this* image. With `SBOM_SKIP=1`
nothing regenerates the SBOMs, so exit 11 degrades to exit 10: a deferral to a
phase that will not run is how a gate becomes a no-op.

**The single release-strictness switch** is `_cve_publication_is_fatal` in
`image/build-lib/cve-autoheal.sh` — the only place in the repo where an adverse CVE
verdict becomes a non-zero exit. It defaults to `GADNET_RELEASE_BUILD`, so a dev
build always finishes with an image and exit 0 while a release build stops. A
dev build's green log therefore no longer means "clean"; the sidecar and
`audit-reports/cve-autoheal-REFUSED.md` do.

Only `requirements.txt` is rewritten. apk pins are `>=` floors, so the rebuild
is already the heal; vendor-exception pins (the `CLAUDE.md` table, and anything
this repo builds itself such as the DNS-over-QUIC `unbound`) are refused with
the by-hand action, because raising them can drop a compile-time capability.
Go modules vendored inside an Alpine binary have no pin site here at all and are
reported with the owning binary named. Read
`audit-reports/supply-chain/cve-autoheal.md` after a build;
`audit-reports/cve-autoheal-REFUSED.md` exists only while something was refused.

A release build (`GADNET_RELEASE_BUILD=1`) computes the plan and writes the
report but rewrites nothing, then refuses to publish the result: the python SBOM embeds
`sha256(requirements.txt)` and `api/updates/planner.py` keys `requires_offline`
on that digest, so a build-time mutation would leave the tag dirty or silently
turn a network-applicable release into a reflash-only one. Heal on a dev build,
review `git diff requirements.txt`, regenerate the SBOMs, commit, then tag.

| Knob | Default | Effect |
|---|---|---|
| `CVE_AUTOHEAL` | `1` | `0` restores the previous behaviour exactly |
| `CVE_AUTOHEAL_MIN_SEVERITY` | `critical,high` | which findings are acted on |
| `CVE_AUTOHEAL_TARGET` | `fixed` | `fixed` = the lowest version that closes every finding for that component; `latest` = newest stable on PyPI |
| `CVE_AUTOHEAL_SURFACES` | `python` | `python`, `alpine`, `pwa` (only python is rewritten) |
| `CVE_AUTOHEAL_ALLOW_RELEASE` | `0` | let a release build rewrite pins — only for a tree you will commit |
| `CVE_AUTOHEAL_REQUIRE_CLEAN` | `1` | `0` allows healing an already-dirty `requirements.txt` |
| `CVE_AUTOHEAL_RESCAN` | `1` | `0` skips the pre-heal rescan and heals from the seeded `artifacts/cve-*.json` |
| `CVE_AUTOHEAL_VERIFY_RESOLVE` | host is Linux | run `pip install --dry-run` on the result. Off by default elsewhere because pip resolves for the host, not for Alpine aarch64 (`uvloop` has no Windows wheel) |
| `CVE_AUTOHEAL_ARGS` | — | extra arguments passed to `scripts/cve_autoheal.py` |
| `CVE_GATE_STRICT_UNACTIONABLE` | `0` | `1` makes healer exit 12 (findings with no upstream fix) fatal at Phase 11.5 for a dev build too. Its own variable because `SBOM_SCAN_FAIL_CLOSED` already defaults to `1`, so an explicit `1` there could not express the choice |
| `CVE_GATE_PUBLICATION_FATAL` | `$GADNET_RELEASE_BUILD` | **The** release-strictness switch. `1` makes an adverse Phase 11.5 verdict exit non-zero, `0` leaves only the sidecar and the reports. Nothing else in the repo turns a CVE verdict into an exit code |
| `SBOM_SCAN_FAIL_CLOSED` | `1` | `0` means no CVE verdict is ever fatal, release included. The verdict, the sidecar and the REFUSED report are still written |
| `CVE_ALLOW_UNFIT_FLASH` | `0` | `1` flashes an image marked not fit to publish. Without it the flash step refuses — it otherwise skips its confirmation prompt whenever exactly one card is detected |

Per-pin freeze: put `no-autoheal` in a pin's trailing comment in
`requirements.txt` and the healer refuses that pin by name.

Release builds MUST set `GADNET_RELEASE_BUILD=1`. With that flag, missing SBOM
toolchain causes the build to exit non-zero before the success log, and
`SBOM_SKIP=1` is rejected as a release-time override.

Dev builds without `GADNET_RELEASE_BUILD` warn and return 0 for a missing SBOM
toolchain and for **every** CVE verdict: since 2026-09-24 a dev build always ends
with an image on disk and exit 0. The teeth moved rather than disappearing — an
unresolved finding still marks the image not fit to publish, writes the sidecar,
blocks the SD-card flash and stops a release build at Phase 11.5.

This paragraph has been wrong twice, in opposite directions: until 2026-09-19 it
promised an unconditional "warnings continue, build returns 0" that Phase 2.9 had
never done, and until 2026-09-24 the gate aborted a dev build on findings only a
rebuild could fix. Check `cve_gate_decision` before trusting a rewrite of it.

On WSL Debian, one-shot the user-level toolchain (Python venv + npm + syft)
with `bash scripts/wsl_bootstrap_sbom.sh` — it reports any remaining
`sudo apt-get` steps for system packages.

**Auto-bootstrap (dev builds):** When `SBOM_SKIP` is unset and any of the
three SBOM generators are missing, Phase 11 of `build-alpine-image.sh`
invokes `scripts/wsl_bootstrap_sbom.sh` automatically. The bootstrap is
idempotent — subsequent builds skip the install step. Release builds
(`GADNET_RELEASE_BUILD=1`) **do not** auto-bootstrap; operators must run
the bootstrap explicitly so the toolchain version is auditable.

## Phase 12: sign and publish (release/notes/<version>.json)

A build publishes itself when `release/notes/<GADNET_VERSION>.json` exists (format
in `release/notes/README.md`). Without it, Phase 12 prints one line and skips, so
a dev build never reaches the fleet. With it, after Phase 11.5 and before the
SD-card flash (`release/publishing/release-publish.sh`):

Phase 2.1 (`publish_release_preflight`) checks the prerequisites that do not
depend on the build - shipped tree committed, update-server checkout, signing
key, docker, local channel manifest - before anything is built, and stops the
build when one is missing. Until 2026-10-09 an uncommitted file surfaced only
after the full build and the flash. `GADNET_PUBLISH=0` builds a version that has
release notes without publishing it.

1. Refuses unless the CVE verdict is `fit`, `api/ scripts/ config/`, the locks
   and `release/notes/` are committed (the bundle is built from HEAD), the four
   `artifacts/{cve,sbom-condensed,sbom-python,sbom-pwa}-<v>.json` exist, and
   the local `gadnet-strona/update-server/releases/<channel>/manifest.json` is
   byte-identical to the one on the VPS (signing a stale copy drops releases).
2. Builds the OTA bundle with `release/ota/build_update_bundle.py --ref HEAD`.
3. Signs in `alpine:3.24` with the production key through
   `release/publishing/sign_release.py` -> update-server `tools/publish_release.py`, which
   verifies with the public key before it returns.
4. Uploads every file whose SHA-256 differs from the VPS's own listing, as one
   tarball with `SHA256SUMS`; `release/publishing/vps_install_release.sh` backs up what it
   replaces, installs the manifest last, fixes modes, reloads, runs the
   server's `check` and restores the backup if that fails.
5. Waits for `https://updates.gadnet.pl/releases/<channel>/<v>` to name the version.

A publishing failure does not unmake the image: the flash still runs, then the
build exits 1. A failed upload is resumed without re-signing:
`bash release/publishing/publish-release.sh --resume <version>`. A rerun of a
published version is a no-op.

Needs: Docker, the key at `../gadnet-release-keys/release-prod-slhdsa-priv.pem`,
the update-server checkout at `../gadnet-strona/update-server`, and SSH to the VPS
(PuTTY `plink`/`pscp` with `gadnet-vps.ppk` loaded in **Pageant**, else OpenSSH
with an agent). Overrides: `GADNET_PUBLISH` (`auto`/`1`/`0`),
`GADNET_PUBLISH_CHANNEL`, `GADNET_UPDATE_SERVER_REPO`, `GADNET_RELEASE_KEY_DIR`,
`GADNET_RELEASE_KEY_NAME`, `GADNET_VPS_HOST`, `GADNET_VPS_TRANSPORT`.

Since 0.1.52 the full image is published too, as `images/gadnet-<v>.img.gz` (+
`.bmap`), named with its digest in the release's `image` entry of the signed
manifest. Routers never download it: it is what the GADNET Card Updater writes
for a release that cannot go over the air (`requires_offline_update`). The tool
itself is published under `tools/card-updater/<v>/` from
`scripts/deployment/build/card-updater/<v>/` (`scripts/tools/build_card_updater.sh`,
needs Go; `GADNET_CARD_UPDATER_DIR` overrides). See
`docs/operations/offline-update.md`.

## GADNET Browser installers in the image (Phase 8)

`bake_client_apps` (`image/build-lib/image-finalize.sh`, helper
`image/build-lib/bake_client_apps.py`) copies the installer the local
`gadnet-strona/update-server/releases/<channel>/manifest.json` picks for
`GADNET_VERSION` into `CLIENT_APPS_DIR` (`index.json` +
`<platform>/<sha256[:16]>/<file>`, plus `.sig.json` when published). It checks
sha256 and size against the manifest. A fresh router therefore serves the
installer before its first update check, and without WAN. It must be the
manifest's own pick: `sync_client_apps` compares only the sha256 at the head of
the index and would replace anything else on the first check.

Order: publish the installer first (update-server
`tools/publish_client_app.sh <apk> android <ver> <signer-sha256> 0.1.23`), then
build, and upload the catalogue to the VPS before the next release build, or
Phase 12 refuses the differing manifest. `GADNET_BAKE_CLIENT_APPS` = `android,windows`
(default, Windows adds ~235 MB), `android` or `0`. A
miss only warns. The tree is root-owned in the image; `users.sh` hands it to
`gadnet` at first boot. Configured cards skip that step: the shared
`scripts/lib/runtime-permissions.sh` repairs the installer cache after Card
Updater restoration, before an OTA restart, and on every application start.
It uses the target card's service UID/GID, sets directories to 0750 and files
to 0640, and preserves installer, index and signature contents. Symlinks,
hard links and overlap with the root-only update store are refused. The fix
must ship in the router image/scripts bundle; rebuilding only the Windows
Card Updater executable does not replace the image's restoration scripts.

## Monitoring (Windows Task Scheduler)

Set the repository path in `scripts/sbom_scan_task.xml`, then import the
weekly CVE scan task once per host:

```
schtasks /Create /XML scripts\sbom_scan_task.xml /TN GadnetSbomScan
```

The task runs `scripts/sbom_scan.sh` every Monday at 06:00, writes
`audit-reports/supply-chain/sbom-scan.md`, and creates
`audit-reports/sbom-scan-ALERT.md` when a new HIGH or CRITICAL finding
appears against a shipped component. Optional integrations:

- `GADNET_SBOM_ALERT_WEBHOOK` - POSTs the JSON alert to a Slack/Discord webhook
- `GADNET_SBOM_ALERT_EMAIL` - sends the alert body via local `mail(1)`

Both are opt-in; when unset the task logs the alert to the audit-reports
directory only.
