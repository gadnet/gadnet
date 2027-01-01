# Supply-chain vendor exceptions

Read by `scripts/cve_autoheal.py` and `scripts/hooks/vendor-exception-revisit.py`:
keep the heading and the five-column table format.

#### Vendor exceptions

The independent exact-lock audit (`scripts/dependency_audit.py`) must also
complete successfully without advisories before publication. It audits both
the router lock and Browser Relay lock without resolving newer dependencies.
Missing tools, invalid/incomplete responses and unknown scan results refuse
publication. `scripts/lock_regen.sh` regenerates and checks the relay closure
under the main lock constraints. The final gate also verifies the vendored
Forge hash and API restriction; its scoped not-affected assessment is valid
only while that restriction is present and its regression tests pass.


Every floating apk pin (`~`, `>=`, or local-build replacement) carries a revisit-by date
so a maintainer two years from now knows whether the choice was deliberate or
forgotten.

| Pin | Site (file:line) | Form | Floor / rationale | Revisit by |
|---|---|---|---|---|
| `py3-pip` (`>=26.1.2-r1`) | `config/package-requirements.conf`, `image/build-lib/alpine-packages.sh` | Alpine stable security floor | Alpine 3.24 revision for CVE-2026-133949. The image venv imports pip from this system package. | 2027-02-23 |
| `openssl`, `libcrypto3`, `libssl3` (3.5.10-r0) | `image/build-lib/openssl-security/`, `image/config/openssl-security.conf` | Alpine stable | Alpine 3.24/aarch64 3.5.10-r0 includes the upstream DANE fix and passed the project AES-GCM-SIV and EC order probe on ARM64. The image and OTA both require this version or newer. Reviewed 2026-12-23 against the Alpine 3.24/aarch64 package index (SA-01): stable is still 3.5.10-r0, the image requirement; keep the floor. | 2027-01-22 |
| `glib` (2.90.2-r0) | `image/build-lib/security-backports/glib/` | stable recipe with SHA-512-pinned upstream parser fix | Reviewed 2026-12-08. Alpine 3.24/aarch64 offers 2.88.4-r0. Its stable recipe lacks the project parser patch. Keep the patched revision and its upstream tests. Reviewed 2026-12-23 against the Alpine 3.24/aarch64 package index (SA-01): the build pins 2.90.2-r0 (`security-backports.sh:51`). Stable 2.88.4-r1 now carries the same CVE-2026-58016 patch, so the local build may be retired for stable at the next image build after a fresh SBOM comparison. | 2027-01-22 |
| `py3-filelock` (4.3.3) | `image/build-lib/security-backports/py3-filelock/` | SHA-512-pinned upstream wheel rebuilt for Alpine Python | Reviewed 2026-11-20: Alpine stable still carries 3.29.0-r0. The installed 4.2.1 package passes exclusive and SQLite reader/writer lock probes. Retain the fixed pinned wheel until stable meets the security floor; do not infer that 4.2.1 is the latest upstream release. Evidence: artifacts/release-0.1.71/security-review-2026-11-20/. Fresh final-image SBOM and gates remain required. Reviewed 2026-12-08 against the Alpine 3.24/aarch64 package index. The stable revision remains below the project floor. Reviewed 2026-12-23 against the Alpine 3.24/aarch64 package index (SA-01): the build pins 4.3.3; stable is still 3.29.0-r0, below the floor. | 2027-01-22 |
| `alsa-lib` (1.2.16.1-r1) | `image/build-lib/security-backports/alsa-lib/` | stable source + pinned upstream parser fix | Reviewed 2026-11-20: stable remains 1.2.15.3-r0 without the pinned parser fix. The installed 1.2.15.3-r1 library passes 2 valid and 6 malformed EOF cases. Retain the stable ABI and upstream patch pending a fixed stable package. Evidence: artifacts/release-0.1.71/security-review-2026-11-20/. Fresh final-image SBOM and gates remain required. Reviewed 2026-12-08 against the Alpine 3.24/aarch64 package index. The stable revision remains below the project floor. Reviewed 2026-12-23 against the Alpine 3.24/aarch64 package index (SA-01): the build pins 1.2.16.1-r1; stable is still 1.2.15.3-r0. | 2027-01-22 |
| `hostapd` / `wpa_supplicant` (2.12.2-r0) | `image/build-lib/security-backports/` | stable recipes + official rebased multi-link parser patches | Reviewed 2026-11-20: both stable recipes remain 2.11-r4 without the official 2026-1 patches. Installed 2.11-r5 versions and the linked AP link-ID rejection check passed. Retain AP patches 1 and 4 and all five supplicant patches. No radio/hwsim validation is claimed. Evidence: artifacts/release-0.1.71/security-review-2026-11-20/. Fresh final-image SBOM and gates remain required. Reviewed 2026-12-08 against the Alpine 3.24/aarch64 package index. The stable revision remains below the project floor. Reviewed 2026-12-23 against the Alpine 3.24/aarch64 package index (SA-01): the build pins 2.12.2-r0; both stable recipes are still 2.11-r4. | 2027-01-22 |
| `py3-urllib3` (2.8.0-r0) | `image/build-lib/security-backports/py3-urllib3/` | official wheel with SHA-512 and PyPI SHA-256 verification | Reviewed 2026-11-20: stable system package remains 2.7.0-r0; the installed system interpreter loads pinned 2.8.0. Retain the independently hash-verified wheel so the system interpreter receives the fix as well as the application venv. Evidence: artifacts/release-0.1.71/security-review-2026-11-20/. Fresh final-image SBOM and gates remain required. Reviewed 2026-12-08 against the Alpine 3.24/aarch64 package index. The stable revision remains below the project floor. Reviewed 2026-12-23 against the Alpine 3.24/aarch64 package index (SA-01): stable is still 2.7.0-r0. | 2027-01-22 |
| `sqlite-libs` (3.55.0-r1) | `image/build-lib/security-backports/sqlite/` | SHA-512-pinned upstream release + official FTS5 security patches, Alpine stable ABI and feature flags | Reviewed 2026-12-26 (0.1.85): Alpine 3.24/aarch64 stable carries 3.54.1-r1. Local signed backport bumped to `3.55.0-r1` with official upstream commits `2e21a28e8d6f` (CVE-2026-154740) and `2f98790dd224` (CVE-2026-154739), passing `sessioncorrupt.test`, `fts5prefix2.test`, `fts5corruptB.test`, `fts5corruptD.test` (4/4), `fts5secure.test` (3577/3577), and `fts5misc.test` (300/300). Library-only (no CLI, no recovery API). Evidence: `audit-reports/waivers/sqlite-backport-scan.json`. | 2027-01-25 |
| `rclone` (1.76.0-r2, final image) | `image/build-lib/security-backports/rclone/` | pinned source plus fixed go.mod/go.sum | Reviewed 2026-12-08. Alpine community/aarch64 offers 1.75.2-r0. Upstream 1.76.0 fixes the SFTP authentication issue. The bootstrap archive SHA-256 matches GitHub and downloads.rclone.org. The final package uses the upstream Go module lock. Reviewed 2026-12-23 against the Alpine 3.24/aarch64 package index (SA-01): the build pins 1.76.0-r2 (Go 1.26.12, x/net v0.64.0); community stable is still 1.75.2-r0. | 2027-01-22 |
| `node-forge` (1.4.3) | `scripts/package-lock.json`, `scripts/vendor_forge.py` | npm-integrity pinned with appended restriction | Reviewed 2026-11-22: 1.4.3 includes upstream Ed25519 verification and TLS fixes. The browser supports encrypted PKCS#12 export only. RSA and certificate-chain verification remain disabled on every public-key factory pending interoperability review. CI and publication check the exact bytes and capability restriction. Reviewed 2026-12-23 against the Alpine 3.24/aarch64 package index (SA-01): npm `latest` is now 1.4.5. Read its changelog and advisories before the next release; an upgrade needs the lock regeneration and vendored-Forge regression tests of this rule. | 2027-01-22 |
| `linux-rpi=~6.18` | `image/build-lib/alpine-packages.sh:341` | major.minor floor | RPi5 6.18 LTS series; 6.19+ may break out-of-tree drivers | 2027-04-01 |
| `openssl>=3.5.10-r0` | `image/build-lib/alpine-packages.sh:695` | version floor | Native ML-KEM-768 / ML-DSA-65 in libssl/libcrypto (FIPS 203/204) for hybrid TLS KEMs `X25519MLKEM768` + `SecP256r1MLKEM768` (PQC-A-01). **Migrated to Alpine 3.24 stable 2026-06-21 (ABU-H-01):** 3.24 ships OpenSSL ≥3.5, so the former `openssl@edge-main` tag is dropped — now a plain stable floor. Reviewed 2026-12-26 against Alpine 3.24/aarch64 stable (3.5.10-r0) and 0.1.84 SBOM; floor remains required for native ML-KEM-768/ML-DSA-65. See `docs/security/pqc-posture.md` | **2027-04-01** |
| `hostapd>=2.11` | `image/build-lib/alpine-packages.sh:1312` | floor | WPA3-SAE support. Raised 2.10 -> 2.11 on 2026-08-29: `package-requirements.conf` enforces 2.11 in a fatal post-install check, so the looser apk floor could install a version the build then rejected. As-built is 2.11-r4. Reviewed 2026-12-25 against the Alpine 3.24/aarch64 package index and the 0.1.84 image SBOM (SB-07): the image carries the local 2.12.2-r0, enforced by `security-backports.sh:49`; stable is still 2.11-r4, so this first-install floor cannot rise before the local build is retired. | 2027-04-01 |
| `unbound>=1.25.0` (+ `-libs`, `-openrc`) | `image/build-lib/alpine-packages.sh:1350-1352` | floor | DNS over TLS improvements. Raised 1.17.0 -> 1.25.0 on 2026-08-29 for the same reason as hostapd: the enforced floor in `package-requirements.conf` was already 1.25.0. As-built is 1.25.2-r0. Reviewed 2026-12-25 against the Alpine 3.24/aarch64 package index and the 0.1.84 image SBOM (SB-07): the image and stable both have 1.25.2-r2; the floor stays, the SBOM scan gates its CVEs. | 2027-04-01 |
| `rclone` (upstream static release, `RCLONE_UPSTREAM_VERSION=1.76.0`) | `image/build-lib/alpine-packages.sh:129` | local replacement (SHA-256 pinned) | Reviewed 2026-12-08. Alpine community/aarch64 offers 1.75.2-r0. Upstream 1.76.0 fixes the SFTP authentication issue. The bootstrap archive SHA-256 matches GitHub and downloads.rclone.org. The final package uses the upstream Go module lock. Reviewed 2026-12-23 against the Alpine 3.24/aarch64 package index (SA-01): community stable is still 1.75.2-r0. | 2027-01-22 |
| `python3>=3.14.0` (+ `py3-*` siblings) | `image/build-lib/alpine-packages.sh:1682` | version floor | Python 3.13+ stdlib `ssl.SSLObject.group()` required by `TLSHandshakeTelemetryMiddleware` for the `hybrid_pqc` audit-log field (PQC-A-04). **Migrated to Alpine 3.24 stable 2026-06-21 (ABU-H-01):** 3.24 ships Python ≥3.14 with matching `py3-*`, so the former `python3@edge-main` + `py3-*@edge-*` ABI pins are resolved — now a plain stable floor. See `docs/security/pqc-posture.md` | **2027-04-01** |
| `avahi>=0.8` + `avahi-tools>=0.8` | `image/build-lib/alpine-packages.sh:1394-1395` | floor | mDNS/DNS-SD reflector; 0.8 is the first release with the per-interface `allow-interfaces` semantics the reflector containment relies on (`config/package-requirements.conf:67`). Added to this table 2026-08-29 - the floor existed in the build since before the table was written but was never recorded here. | 2027-04-01 |
| `curl>=8.0` / `curl` (8.24.0-r0) | `image/build-lib/alpine-packages.sh:1404`, `image/build-lib/security-backports/curl/` | floor + local signed ARM64 backport | Installed next to the cups pair for the audit-mode printer path. Reviewed 2026-12-26 (0.1.85): Alpine 3.24/aarch64 stable remains `8.23.0-r0` with 15 new HIGH CVEs fixed upstream in `8.24.0`. Reactivated local signed backport from Alpine aports `main/curl` `8.24.0-r0` (SHA-512 pinned); `nonflaky-test` passed 1818/1818 and smoke-test confirmed `curl 8.24.0` with `OpenSSL/3.5.x`. Enforced by `security-backports.sh`, `release-apk-security.conf`, and `security-apk/requirements.conf`. Retire local build once Alpine 3.24 stable ships `>=8.24.0-r0`. | 2027-01-25 |
| `cups-filters>=1.28` + `cups-libs>=2.4` | `image/build-lib/alpine-packages.sh:1409-1410` | floor | cups-client supplies the standalone `ippeveprinter` binary for the audit-mode printer feature. NOT installing full `cups` daemon — audit mode hands jobs from ippeveprinter directly to `api/network/printing/ipp_proxy.py` via `--command` wrapper. Stock Alpine 3.24 main ships `cups-filters` >=1.28. CVE-tracking obligation: monitor `cups-filters` advisories quarterly (CVE-2024-47076/47175/47176/47177 history). Daemon only runs when `PRINT_MODE=audit` AND Stage 2 admin exists (two-gate per init.d/ippeveprinter). Risk: if upstream backports a new CUPS family RCE class to cups-filters, audit-mode listener becomes the attack surface — disable PRINT_MODE temporarily via overlay file. | **2027-04-01** |

**Historical, unshipped DoQ recipe — reviewed 2026-11-02:**
`build-lib/unbound-quic/APKBUILD` is not an active package exception. The image
builder installs the stable `unbound`, `unbound-libs` and `unbound-openrc` APKs;
no build script invokes this recipe, and `deployment/build-lib` is excluded from
the OTA scripts overlay. Its old 1.25.1 pin is historical reference, not an
approved alternative to the image's resolver. Do not deploy it as-is. Any future
activation requires an updated upstream pin and verified checksums, a successful
package build, capability/configuration tests, a fresh SBOM/CVE assessment and a
new active exception with a review date. This review does not authorize using
the old pin or claiming that stock Unbound serves DoQ.

Upstream review: [Alpine 3.24 recipe](https://raw.githubusercontent.com/alpinelinux/aports/3.24-stable/main/unbound/APKBUILD)
still lacks the QUIC build flags; [NLnet Labs](https://www.nlnetlabs.nl/projects/unbound/download/)
lists 1.26.2 and security fixes newer than the historical recipe. The release's
actual stable APK contents and vulnerabilities remain subject to the mandatory
fresh-image SBOM and publication gates.

**Notes:**
- **Alpine 3.24 stable migration (ABU-H-01, 2026-06-21):** the image no longer
  configures any `@edge-main` / `@edge-community` repository in
  `/etc/apk/repositories`. `redis` (+ `redis-openrc`), `openssl`, `python3`, the
  `py3-*` family, and the custom DoQ build's `ngtcp2-dev` / `nghttp3-dev` /
  `openssl-dev` makedepends are all satisfied by Alpine 3.24 **stable**. The
  previously `@edge`-tagged rows were therefore collapsed; what remains are plain
  version floors (`>=` / `~`) inside stable plus the local `unbound` DoQ build
  replacement. No package crosses the stable boundary anymore.
- When a pin's revisit date passes, regenerate the affected SBOM and update
  this table. Cross-references: `audit-reports/alpine-build-audit.md` D2-M-01,
  `audit-reports/release-pipeline-audit.md` REL-MED-01.

Reviewed 2026-11-05: Alpine 3.24 stable provides curl 8.23.0-r0 and py3-certifi 2026.10.23-r0 with ca-certificates 20261020-r0. Removed their active local builds; retained version floors and system CA distrust. Recipes remain historical. The filelock 4.2.1 and GLib 2.88.1-r2 stable-ABI backports remain active pending fixed stable packages. Fresh-image scanning is still required before publication.
