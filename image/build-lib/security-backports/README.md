# Stable ABI security backports

## CPython FIPS fix (2026-11-13)

`image/config/python-security.conf` pins Alpine's Python 3.14.10 recipe and official
CPython commit `7d9da9208fc3dc126bebca6844dfe312afc43c34` for CVE-2026-119170.
The downstream APK version is `3.14.10_p1-r0`; Python's 3.14 ABI is unchanged.
`image/tools/build-python-security-package.sh` builds it on Alpine
3.24/aarch64 with alpine-sdk and the upstream recipe's build dependencies.
Set `PYTHON_SECURITY_WORK_DIR` to native scratch storage and
`PYTHON_SECURITY_SIGNING_KEY` to the private APK key corresponding to the
committed public key. The private key must remain outside the repository.
The helper verifies source hashes, preserves PGO/LTO, and runs the upstream
hashlib, HMAC and SSL suites before signing the APKs.

Packages are cached under `scripts/deployment/.cache/python-security/`.
The image installer checks their signatures, runs the actual FIPS-policy
regression, and seeds matching rollback archives. It prefers a future stable
mirror Python that already passes the regression rather than downgrading it.
The standalone regression enables FIPS properties only in its child process,
with OpenSSL configuration disabled and no FIPS provider loaded.

The committed curl 8.23.0 and certifi 2026.10.19 APKBUILD files are from
Alpine aports (`main/curl` and `main/py3-certifi`), retrieved 2026-10-21:

- https://github.com/alpinelinux/aports/tree/master/main/curl
- https://github.com/alpinelinux/aports/tree/master/main/py3-certifi

Their upstream source archives and the certifi Alpine patch are SHA-512 pinned
in the recipes. The certifi source archive additionally matches PyPI's SHA-256
`035c1e85572b141bf1c3a3eff0e33a8eb74917522f2559075ff8d2fea780a1ae`.

Builds use Alpine 3.24 stable's SDK and libraries, never edge binaries or an edge
repository. The disposable container signs APKs and its index; only public APK
keys, packages and checksum receipts leave it. The installed image trusts that
public key. No APK private signing key is put in the image or in the release.
curl's official nonflaky suite completed 1683/1683 tests during validation.

Reasons and removal conditions:

- filelock: CVE-2026-112940 / GHSA-v4x8-3wr5-3wq8 affects SQLite-backed
  reader/writer locks through 4.2.0. The official 4.2.1 wheel is SHA-512 pinned
  and matches PyPI SHA-256
  `7be2662e9e826b9bba28afc0f843a123280d799a2ea44bb5d35ccec67905ae44`.
  The APK build checks exclusive, reader and writer locks on Alpine's Python.
  https://github.com/tox-dev/filelock/security/advisories/GHSA-v4x8-3wr5-3wq8

- curl: CVE-2026-92392 affects 8.22.0; upstream fixes it in 8.23.0.
  https://curl.se/docs/CVE-2026-92392.html
- certifi: the fixed Python distribution is 2026.10.19. Alpine's patch keeps
  using the system CA bundle. `scripts/lib/system-ca-distrust.sh` therefore
  disables emSign roots there and regenerates the bundle, including after an
  overlay restore. HTTPS works and OpenSSL rejects the withdrawn emSign G1 root
  after regeneration.
  https://github.com/certifi/python-certifi/security/advisories/GHSA-6q48-6c7w-9gw2

Reviewed 2026-11-05: Alpine 3.24 stable now provides curl 8.23.0-r0,
py3-certifi 2026.10.23-r0 and ca-certificates 20261020-r0. The active build no
longer compiles curl or certifi; their recipes remain historical references.
The installer retains minimum-version checks and system CA distrust handling.
The fresh image must still pass the security gate before publication.
Stable py3-filelock remains 3.29.0-r0, so its 4.2.1 backport remains active;
review it by 2026-11-19.

GLib backport prepared 2026-11-03: Alpine 3.24 `main/glib` 2.88.1-r1 with
GNOME commit `c9da977c178fbfc0e4caf99f9fdf5dc433d6fcc2` and its upstream
invalid-introspection XML regression vectors. The recipe becomes 2.88.1-r2;
source archives, companion patches and the security patch are SHA-512 pinned.
The targeted upstream `gdbus-introspection` suite must pass before packaging.
No edge ABI enters the image. Removal: Alpine stable provides the parser fix.

- https://github.com/GNOME/glib/commit/c9da977c178fbfc0e4caf99f9fdf5dc433d6fcc2
- https://raw.githubusercontent.com/alpinelinux/aports/3.24-stable/main/glib/APKBUILD

Validation 2026-11-03: upstream gdbus-introspection passed all 5 subtests.
A separate signed-APK installation rejected all five malformed XML vectors via
the real libgio API and accepted a valid node. The fixed VEX assessment is
restricted to revision 2.88.1-r2; older revisions remain affected.

## Additional high-severity fixes for 0.1.63 (2026-11-05)

The stable mirror still has ALSA 1.2.15.3-r0, hostapd/wpa_supplicant 2.11-r4
and system urllib3 2.7.0. These now receive real fixes rather than renewed
unreachable-code exceptions:

- ALSA 1.2.15.3-r1 applies upstream commit
  `536dd6f8affdf5197c12a63a71c92a70b2833cc0`. The SHA-512-pinned patch adds the
  missing error-return check in `parse_def`. The actual library parser passes
  two valid and six malformed EOF configurations during build and after signed
  APK installation in a separate container.
- hostapd 2.11-r5 applies AP-mode patches 1 and 4 from
  https://w1.fi/security/2026-1/. wpa_supplicant 2.11-r5 applies all five official
  v2.11 rebased patches, retaining the stable Alpine build configuration. The
  package builds, binary version checks and independent installation pass.
  hostapd's linked binary is checked for the new link-ID rejection path. These
  checks do not substitute for a physical radio/hwsim test.
- py3-urllib3 2.8.0-r0 installs the official wheel for the SYSTEM interpreter,
  matching the application's fixed 2.8.0 dependency. The downloaded wheel's
  SHA-256 matches PyPI metadata and its SHA-512 is pinned in APKBUILD. Build
  tests cover parsing, timeout and retry setup; a separate installation verifies
  urllib3/requests imports and request preparation. Expired urllib3 2.7 exceptions
  are removed so older system packages remain reported as affected.

All packages build against Alpine 3.24 stable, never edge binaries. New mandatory
floors require the offline SD image update from prior releases. Reviews are due
2026-11-19; replace local builds when stable mirrors ship equivalent fixes.
The exact-version VEX assessments are supported by
`artifacts/release-0.1.63/backports.log` and `installed-backports-smoke.log`.

## SQLite 3.54.1 library update (2026-11-05)

Alpine stable still provides 3.53.4-r0. The library recipe retains stable ABI
and feature flags but builds the upstream 3.54.1 source archive, SHA-512 pinned.
Its manifest UUID matches the official release source ID:
`555e07ef33f69a0957d24d8e555b702464a131d6f1607f4c3c1e4551e8e6ca76`.

The build must pass upstream `sessioncorrupt.test`, `fts5prefix2.test` and
`fts5corruptB.test`, covering the corrupt changeset and both FTS5 overflows
(CVE-2026-119379, CVE-2026-119373, CVE-2026-119374). Independent signed-package
installation must verify Python uses the new library and passes the negative
rowid prefix-query regression.

The recipe deliberately packages no CLI, testfixture or recovery extension.
CVE-2026-119586 concerns CLI `.recover` output; it is not described as fixed.
Publication additionally requires inspection of the final image for absence of
the CLI and of the loaded library for absence of recovery APIs. Reassess before
adding any recovery tool, including to rollback archives. Review by 2026-11-19.

- https://sqlite.org/releaselog/3_54_1.html
- https://sqlite.org/recovery.html
- https://github.com/sqlite/sqlite/commit/64459c87cc702d600704fb77ee40ca1782398a52
- https://github.com/sqlite/sqlite/commit/e1c9934f9f11a499029abb020ea715a08970da80
- https://github.com/sqlite/sqlite/commit/d9de6eedbe918c074c7556400fa21df5960704d9

## rclone HTML parser fix (2026-11-05)

A refreshed scan of the prior image found GO-2026-6860 / CVE-2026-78661 in
golang.org/x/net 0.60.0, bundled by the latest official rclone 1.75.2 binary.
The local 1.75.2-r1 package rebuilds the SHA-512-pinned upstream source against
x/net 0.62.0. The exact updated go.mod and go.sum are committed and SHA-512
pinned; they were resolved by Go 1.26.10 with the official module checksum
database. `go build -mod=readonly` forbids resolution drift and
`go mod verify` checks the downloaded module contents. The necessary x/crypto,
x/sys, x/term, x/text, x/sync and x/tools versions follow that locked closure.

Checks require the upstream x/net/html tests, the actual binary's module version
and a local-copy integrity test. Independent installation repeats the binary
and copy checks; fresh image scanning must confirm the fixed module inventory.
The binary identifies itself as `v1.75.2-gadnet.1` to distinguish this rebuild.

The existing image installer first downloads its pinned bootstrap rclone binary.
The final security-backport phase MUST replace it with the signed r1 package;
the mandatory APK floor and final binary check reject an image that retains
the bootstrap. Its temporary archive is removed before the SBOM is generated.
This is a dependency fix, not an unused-backend exception. Review by 2026-11-19.

- https://pkg.go.dev/vuln/GO-2026-6860
- https://raw.githubusercontent.com/rclone/rclone/v1.75.2/go.mod
- https://sum.golang.org/lookup/golang.org/x/net@v0.62.0

## Additional fixes for 0.1.65 (2026-11-06)

rclone 1.75.2-r2 retains the upstream application and stable ABI, updating
checksum-locked brotli to 1.2.7 and klauspost/compress to 1.20.2. The build
checks embedded module versions and runs upstream brotli, zstd, s2 and HTML
parser tests, then verifies a local backup copy.

Nmap 7.99-r1 retains the Alpine 3.24 recipe and applies the packet.lua part
of official commit 7ef4ee030a0023fe22616387a000032e1a678b6a. The source and
patch are SHA512-pinned. A real NSE parser regression checks two malformed
zero-length-option cases and valid data under a 20-second deadline. The VEX
assessment applies only to revision r1; previous revisions remain affected.

- https://github.com/andybalholm/brotli/releases/tag/v1.2.7
- https://github.com/klauspost/compress/releases/tag/v1.20.2
- https://github.com/nmap/nmap/commit/7ef4ee030a0023fe22616387a000032e1a678b6a

Independent installed-package checks are required before publication. Review
by 2026-11-20 and retire these backports when Alpine stable provides the fixes.

## curl 8.24.0 and SQLite 3.55.0-r1 fixes for 0.1.85 (2026-12-26)

Alpine 3.24/aarch64 stable still provides `curl 8.23.0-r0` and
`sqlite-libs 3.54.1-r1`, and no upstream SQLite release newer than `3.55.0` is
published yet.

- **`curl` / `libcurl` `8.24.0-r0`**: reactivated the Alpine aports
  `main/curl` recipe at `8.24.0-r0` (SHA-512 pinned `curl-8.24.0.tar.xz`).
  Built on `alpine:3.24` (`linux/arm64`); `nonflaky-test` passed 1818/1818.
  Fresh-container install verified `curl 8.24.0` linked against `OpenSSL/3.5.x`.
  Grype reports zero findings for `curl@8.24.0-r0` and `libcurl@8.24.0-r0`.
- **`sqlite-libs` `3.55.0-r1`**: applies the `ext/fts5/` portions of official
  upstream commits `2e21a28e8d6f579abceae3e995797a866e83356e`
  (`fts5-prefix-merge-overflow.patch`, CVE-2026-154740) and
  `2f98790dd224128726c92a5771334d50fbab5f3a`
  (`fts5-near-query-overflow.patch`, CVE-2026-154739), both SHA-512 pinned.
  Upstream `testfixture` passed `sessioncorrupt.test` (27/27),
  `fts5prefix2.test` (30/30), `fts5corruptB.test` (17/17),
  `fts5corruptD.test` (4/4), `fts5secure.test` (3577/3577), and
  `fts5misc.test` (300/300). Fresh-container install confirmed `sqlite 3.55.0`
  with no CLI binary and no `sqlite3_recover_init` symbol. Evidence:
  `audit-reports/waivers/sqlite-backport-scan.json`.

Review by 2027-01-25 and retire each local backport once Alpine 3.24 stable
ships an equivalent or newer revision.
