# Changelog

All notable changes to GADNET are documented here.

The format is based on [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Versions are tagged `v$version` (commitizen `tag_format`) and bumped via
`cz bump`, which appends a new entry here automatically. Until the next
bump, accumulate user-visible changes under `[Unreleased]`.

## [Unreleased]

### Fixed

- Router federation in flat mode: a zone is now its address range, so a partner's service is open only to the zones you chose, and only a device outside the admin and isolation zones can be shared
- A malformed VLAN page from a TP-Link switch can no longer stall the panel
- The device browser opens only http and https addresses, and error replies no longer carry internal details
- The setup portal no longer writes its session link to the browser console

## [0.1.86] - 2026-12-31

Router federation, WordPress monitoring and the update path are hardened, Alpine packages now arrive with a release, and an access code registers a router for updates.

- Updates: an access code registers the router with the update server right away
- Updates: Alpine packages come with a tested release; the nightly job only checks for new ones
- Router federation: works over the real relay, live revocation lists, suspend and resume of a partner, per-partner secrets, adjustable limits and shared web sites
- WordPress agents: secret of its own for every agent, settings per host, known plugin vulnerabilities, an OWASP Top 10 sheet and alerts in plain words
- Security enforcer: starts again and may write its own logs
- Router logs: slowdowns and permission errors from the log review fixed
- Study mode is an internet access profile kept on the router
- Managed TP-Link switches restart once after a router boot
- Panel: recovery page inputs and layout, buttons in tables no longer break inside words
- Browser certificate export library updated to node-forge 1.5.0
- Firewall: an unreadable internet port name starts the emergency rules and tells the panel, instead of assuming the default port

## [0.1.85] - 2026-12-26

Release signing keys are now kept in a root-only store verified by an independent chain checker, curl and SQLite receive security updates, and updates, EST, backups, DSAR and anomaly detection are hardened.

- Updates: release signing keys moved to a root-only store verified independently; unchained web key replacement is refused in favor of a root-only rescue command
- Updated curl 8.24.0, libcurl 8.24.0 and sqlite-libs 3.55.0-r1 with upstream security fixes
- Updates and EST: sensitive administrative changes now require a fresh passkey or PIN confirmation
- EST: renewals supersede prior certificates, prevent parallel forks, and cascade revocations across renewal chains
- PKI: post-quantum issuer certificates, CRLs and OCSP are served at corrected paths on port 80
- Anomaly detection: router metric baselines are protected from eviction by device bursts, and security event scans filter before capping
- Privacy and backups: DSAR exports and erases AI usage records and alert exceptions; backups check for cleartext secrets and isolate lock files to a root-only directory
- Browser policy, notifications and root scripts: fail-closed SafeSearch fallback, SMTP timeout and outbound secret redaction, Slack consent gating, and symlink-safe atomic writes
- WordPress security agents: enroll remote WordPress host agents over mTLS/relay, stream FIM/DB/release alerts, and manage revocation in the admin panel

## [0.1.84] - 2026-12-24

Router federation is hardened and its key is kept by a separate root signer. The panel service runs with fewer root permissions, and the Home Hub explains every control on its Start screen.

- Router federation: a partner can no longer claim names outside its own prefix; stricter checks of partner messages and connection limits
- Router federation: the router key is held by a root signer, not by the web service; fixed key by default, optional automatic rotation agreed with partners
- Router federation: connection map, guided steps, trusted fleets and a help panel
- Fewer root permissions for the panel service: firewall tools run through a guard, unused permissions are removed on new installations
- Alert when a LAN port is connected and receives traffic but stops sending
- Alert when the weekly restore test of the off-device backup is missing or overdue
- Home Hub: hints for every control on Start, installation progress window for updates
- More Polish translations

## [0.1.83] - 2026-12-22

Trusted GADNET routers can open chosen services to each other through a relay, signed with post-quantum keys. The Home Hub explains each unusual network event and shows a device's internet traffic over time.

- Router federation: verify another GADNET router by its post-quantum key, trust fleets and routers after a fingerprint check
- Router federation: connection terms per trusted router, signed service offers and a relay chosen per partner
- Router federation: devices in chosen zones reach a partner's HTTP, HTTPS, WebSocket, TCP and UDP services by name; calls go through the partner's TURN relay
- Home Hub: the router reviews each anomaly alert and says whether it looks normal and why
- Device profile: internet traffic chart over the last hour, day, week and month
- Traffic history now agrees with Traffic Destinations
- Home Hub: tips next to the chameleon in steady bubbles with pages, refresh moved to the top bar, advanced tools with icons
- Router logs: clearer admin binding errors, an idle Direct VPN no longer loops, a C2 alert is not repeated after a restart
- The startup health check waits for the security monitor

## [0.1.82] - 2026-12-20

Later releases can bring new system libraries over the network, without taking the SD card out. The Home Hub guides the household with a friendlier chameleon, rules for one person or device and an internet test.

- Updates can carry Python libraries and system packages; a failed update or a power cut returns the code, the libraries and the packages together
- Home Hub: rules and anti-scam shields for one person or device, safe search and AI limits without leaving the page
- Home Hub: an internet test, a one-device check and member sign-in with a code
- Home Hub: router settings open in a side panel, and a restart, an update, Wi-Fi and provider changes ask for a second confirmation
- Home Hub: unusual network events are explained in a side panel with advice
- Lock screen: an expired session is renewed before unlocking, only a refused passkey or PIN counts as an attempt, and the reason is shown
- Home Hub: the chameleon answers without AI, says what state the router is in and follows it with its colour
- Home Hub keeps the session alive when moving to Settings
- The time zone is chosen before the first setup stage, and the setup PIN stays valid when the clock is corrected
- A TP-Link Easy Smart switch with its factory address gets a lease and is shown in the Home Hub
- An expired administrator certificate binding no longer blocks the next sign-in

## [0.1.81] - 2026-12-18

New Home Hub dashboard, one light and dark palette across the panel, an EST certificate enrolment server and a smoother return to the admin phone after a Wi-Fi change.

- Home Hub becomes the main dashboard: a guided start, decisions, household and zones, rules and statistics in one page, with Home and Expert modes
- One colour palette and contrast contract for every admin page and dialog, in light and dark mode
- RFC 7030 EST certificate enrolment server with post-quantum TLS 1.3 and an admin page
- The administrator's iPhone is recognised by a device certificate after a Wi-Fi change
- New devices awaiting approval are shown as decisions, not as blocked devices
- The dashboard opens with data immediately and returns to the sign-in page when the session ends
- EST firewall rules are ordered before the zone chains, with IPv6 parity in flat mode
- Polish translations that showed the wrong text (for example on the Wi-Fi page) are corrected
- The Wi-Fi page script no longer stops on a syntax error

## [0.1.80] - 2026-12-15

Harden certificate validation and recovery, improve iOS captive-portal onboarding, and refine the AURA dashboard.

- Harden certificate validation, release signature trust, and Redis state protection
- Include OpenPGP recovery tools in router images and OTA updates
- Improve iOS captive-portal passkey onboarding and browser handoff during Root CA installation
- Refine AURA dashboard status freshness, device rule labels, and LAN sharing request scoping

## [0.1.79] - 2026-12-12

Improve household onboarding, Browser interoperability, and update reliability.

- Improve household and Browser Only onboarding, including Android Wi-Fi sign-in and QR scanning
- Use standard Browser pairing redirects and tighten DPoP proof validation
- Keep overlay commits out of update swaps and rollbacks
- Isolate Family DNS signing keys and harden DoH limits

## [0.1.78] - 2026-12-11

Improve Family DNS certificate continuity and Browser policy expiry.

- Remove orjson and keep compact JSON responses through the existing Pydantic runtime
- Refresh Family DNS policy leases and let enrolled phones renew their certificates
- Retry pending Family DNS revocations and stop using a certificate after its enrollment is revoked
- Allow GADNET Browser to require a fresh household policy and improve protection against replayed authentication proofs

## [0.1.77] - 2026-12-07

Renew local HTTPS certificates automatically, adjust voice prompt caching and include the audit-mode printer listener.

- Allow an enrolled HTTPS service to fetch its current certificate after proving possession of its registered key. Renewal remains with the router scheduler
- Increase voice prompt cache capacity and panel idle timeout
- Check for the standalone IPP listener during image assembly
- Present factory copy credentials to the official update service when available
- Update rclone to 1.76.0-r1 with patched Go dependencies and require the patched Alpine OpenSSL, BusyBox and libxml2 packages
- Deliver signed ARM64 updates for Wi-Fi authentication, CUPS, ALSA, GLib, SQLite, filelock and pip through OTA and the factory image
- Update the browser certificate export library to node-forge 1.4.4 and the Alpine package manager to 3.0.11

## [0.1.75] - 2026-11-22

Improve voice device lookups, add destination context to anomaly alerts, and strengthen access controls and network recovery.

- Make voice searches faster and base answers on current device information
- Use destination history and current collection settings in anomaly detection
- Confirm passkey, session and remote LAN access changes before reporting success
- Add optional partner IKEv2 integration and improve WAN, zone and DNS recovery
- Complete documented API response contracts and strengthen account data export and erasure
- Update the browser cryptography dependency to node-forge 1.4.3

## [0.1.74] - 2026-11-20

Run catalogue refreshes in the DNS owner and report trained model freshness accurately.

- Delegate signed catalogue refreshes to the initialized DNS scheduler, including retries of failed sources
- Preserve staggered scheduling and deferred persistence when refreshing catalogue lists
- Skip DNS reapplication when a changed source payload contains identical rules
- Keep full Unbound validation at lower CPU priority
- Compute ML model age from trained cohorts while preserving warmup and genuinely stale model alerts

## [0.1.73] - 2026-11-20

Restore priority-tag normalization alongside QoS and verify category list snapshots.

- Load the pinned VLAN action for the supported Raspberry Pi kernel ABI and normalize VID0 before IFB shaping
- Migrate legacy ingress redirects without deleting unrelated filters
- Fetch UT1 categories through digest-verified signed catalogue snapshots and retain the last good list on verification failure
- Read zone operation markers as strings without JSON decode warnings
- Bound native voice CPU threads and lower its scheduling priority to preserve routing capacity

## [0.1.72] - 2026-11-20

Fix online updates rolling back when restoring DNS firewall rules.

- Migrate DNS rate-limit meters atomically when updating older routers
- Preserve IPv4 and IPv6 firewall protection during DNS configuration changes
- Keep the previous firewall intact if a replacement transaction fails

## [0.1.71] - 2026-11-19

More reliable DNS policy enforcement, session revocation and encrypted storage, with an updated installation image.

- Keep DNS protection active when a configuration update cannot be confirmed
- Correctly activate and expire conditional DNS rules
- Apply IPv4 and IPv6 DNS protections only on configured client interfaces
- Prevent stale sessions from remaining usable during concurrent sign-in and revocation
- Keep encrypted data consistent during writes, synchronization and expiry
- Preserve consistent DNS statistics and report query monitor health accurately
- Include GADNET Card Updater 0.1.71 and the current signed GADNET Browser installers
- Detect lookalike internationalized domain names in DNS query logs
- Register this router with the configured update server from the admin panel without a shared image private key

## [0.1.70] - 2026-11-18

Refreshed installation image with GADNET Card Updater and GADNET Browser installers.

- Refresh the Raspberry Pi 5 installation image from the current application sources
- Provide GADNET Card Updater with the installation package
- Include GADNET Browser 0.2.48 for Windows and 0.2.46 for Android
- Restore missing Network Map diagnostics labels and synchronize browser translation catalogues
- Expand the installation image to 12 GiB for the bundled voice models; use a card of at least 16 GB
- Apply the official OpenSSL 3.5 security fixes published on 10 November 2026

## [0.1.69] - 2026-11-13

Updated dashboard voice assistant with local command interpretation and configurable speech synthesis.

- Add local language-model support for interpreting voice commands
- Update voice controls and feedback on the administration dashboard
- Replace Python llama bindings and diskcache with native llama.cpp 0.9.0 over a private Unix socket
- Verify the native inference runtime during ARM64 image builds
- Require a fresh image installation to provision the native runtime and local model

## [0.1.68] - 2026-11-12

Modernized user interface with native form controls, improved dark contrast and Card Updater package selector.

- Standardize native date pickers, file inputs, dialogs, selects and accent colors across administration panels
- Improve DNS filter categories, policy modal interactions, multi-select pickers and dark theme contrast
- Add offline system package candidate finder and custom package picker to GADNET Card Updater
- Provide live medium scanning progress indicators during card preparation

## [0.1.67] - 2026-11-09

XML parser hardening with defusedxml and administrator emergency recovery form security fix.

- Secure emergency administrator recovery form with explicit POST method to prevent query parameter exposure
- Harden XML parsers across camera discovery, ONVIF client, and device scanner with defusedxml against entity expansion attacks
- Add defusedxml dependency to production requirements
- Pass comprehensive SAST and DAST OWASP Top 10 security verification

## [0.1.66] - 2026-11-07

Instant cache hydration and prefetching for fast admin panel navigation.

- Hydrate InstantCache on admin pages to remove loading delay and stale freshness indicators
- Prefetch high-frequency administration routes on login and navigation
- Show live hardware telemetry and refine dashboard navigation
- Repair LAN management connectivity and enforce bidirectional firewall rules
- Stage the complete configuration workspace on disk and preserve verified passkey grants
- Create and verify a full card image backup before installation
- Update rclone compression libraries and apply the upstream Nmap packet parser fix
- Carry verified signed system packages inside the online update so local security backports install without a network repository
- Calculate persistent-storage capacity from atomic replacement and the enabled recovery copies while keeping the configured free-space reserve

## [0.1.65] - 2026-11-06

Refresh the dashboard with live hardware telemetry, repair LAN connectivity and firewall rules, and improve configuration persistence and card-update backups.

- Show live hardware telemetry and refine dashboard navigation
- Repair LAN management connectivity and enforce bidirectional firewall rules
- Stage the complete configuration workspace on disk and preserve verified passkey grants
- Create and verify a full card image backup before installation
- Update rclone compression libraries and apply the upstream Nmap packet parser fix
- Carry verified signed system packages inside the online update so local security backports install without a network repository
- Calculate persistent-storage capacity from atomic replacement and the enabled recovery copies while keeping the configured free-space reserve

## [0.1.64] - 2026-11-05

Repair factory startup services and check the actual Stage 1/2 filesystem before publishing an image or writing a card.

- Install all OpenRC service templates into the factory image without enabling provisioning-dependent services prematurely
- Validate the actual completed image using the same Stage 1/2, ownership, permissions and boot-link checker as Card Updater
- Reject incomplete source images before opening the destination card for writing, while retaining post-write verification
- Keep saved router settings available for recovery after an interrupted card update
- Requires an offline SD-card image update; select the settings folder saved by the earlier update attempt

## [0.1.63] - 2026-11-05

Independent device anomaly baselines, clearer monitoring controls, faster administration panels and more reliable startup and configuration-preserving offline updates.

- Separate machine-learning baselines by device and router metric, with consistent traffic-rate units and independent learning status
- Distinguish unassessed events from normal traffic, preserve working models after failed training and bound detector memory
- Reduce noisy statistical alerts, group recurring incidents and separate router performance warnings from attack findings
- Expose anomaly sensitivity, training and notification controls with clear model readiness and diagnostic evidence
- Speed up camera and device administration and preserve growing encrypted data during configuration persistence
- Wait for API readiness during startup and avoid redundant enumeration of encrypted records during recovery
- Improve card updates, partition expansion and configuration restoration while preserving device settings
- Backport ALSA configuration-parser and hostapd/wpa_supplicant multi-link validation fixes against stable system libraries
- Fix urllib3 in the system interpreter as well as the application environment, and use fixed stable curl and certificate packages
- Update the SQLite library for corrupted changeset and full-text-index handling, without shipping the recovery command-line tool
- Rebuild the offsite-backup client with a fixed HTML parser dependency and verify local-copy integrity
- Security package changes require the offline SD-card image update with configuration preservation
- New anomaly baselines must collect their own normal samples after installation; historical samples are not evidence of model accuracy
- Existing documented LAN management limitations remain; this release does not claim complete threat detection

## [0.1.62] - 2026-11-02

### Added

- Introduce a compact home dashboard with owners, expandable device details, zones, connection types and a system/logs sidebar linked to existing management pages.
- Add configurable Polish and English security news with custom RSS discovery, individual source toggles and browser-local read, remove and restore actions.

### Security

- Restrict recovery management access to validated LAN bridges, enforce IPv6 zone ingress boundaries and keep WAN access blocked when firewall initialization fails.
- Bound streamed ONVIF replies, including compressed, chunked and HTTP error bodies, to prevent unbounded camera responses.
- Upgrade pyasn1 to 0.6.5 and the vendored Forge distribution to 1.4.1; retain restricted cryptographic verification capabilities.
- Backport the upstream GLib D-Bus introspection XML parser fix and its regression cases against Alpine 3.24 stable.

### Fixed

- Separate threat blocking, panel access attempts and AI anomaly monitoring; distinguish log and alert severity.
- Report backup readability without implying integrity, freshness or successful restore verification.
- Accept the exact maximum maintenance hold duration without floating-point subtraction errors, while rejecting deadlines beyond the allowed budget.

### Known limitations

- The eight LAN management gaps documented in `audit-reports/lan-management-2026-10-29/REPORT.md` remain unresolved, including user-specific connection restrictions and rapid rule identifier collisions.


## [0.1.61] - 2026-10-29

### Security

- Enforce opt-in browser device posture and retain retryable connection permission withdrawals when firewall cleanup fails.

### Fixed

- Improve connection picker tag contrast, reopened filtering, empty selections, multi-device review and submission retries.
- Reconcile installed component inventory and retain package vulnerability scan history.

- Enforce client DNS flood limits before connection and zone accepts for IPv4/IPv6, and reject DNS requests on every WAN uplink while preserving upstream replies.

- Check completed compressed overlays against boot-media capacity before changing recovery archives, and use the same atomic commit for scheduled and application saves.
- Coalesce identical pending native notifications and restore backlog limits after reducing the configured capacity while preserving alerts ahead of informational messages.
- Bound remote relay websocket handshakes and reset reconnect backoff after a recovered connection.
- Limit dynamic hairpin snapshots to IPv4 and back off failed conntrack reads while continuing to withdraw stale mappings.

### Known limitations

- The eight LAN management gaps documented in `audit-reports/lan-management-2026-10-29/REPORT.md` remain unresolved, including ignored user-specific connection restrictions, rapid rule identifier collisions, reverse initiation, session/zone enforcement and display-only ordering.

## [0.1.60] - 2026-10-27

### Security

- Serialize configuration read-modify-write operations across threads and processes and reject stale settings edits.
- Compare original field values for Settings, SNI, notifications and alert preferences, including legacy configuration aliases.
- Save Smart Home and post-quantum listener overrides atomically so readers never fall back on partially written files.

### Fixed

- Preserve unsaved drafts during refresh, block duplicate submissions and keep active SNI state consistent across pages.
- Unify administrator navigation and clarify remote VPN, DDNS and shared-resource workflows.
- Correct installed component vulnerability coverage and keep update locks readable for API preflight checks.


## [0.1.59] - 2026-10-27

### Security

- Recheck permissions for cached database counts and scope cached values to the caller's access context.
- Preserve fail-closed WireGuard protection while accepting the shipped server/client nftables NAT hook order.
- Report unreadable encrypted records and unavailable Redis without quarantining files during integrity diagnostics.

### Fixed

- Correct backup health paths, DNS scheduler response validation, captive portal rendering and maintenance telemetry.
- Count emergency recovery methods for the requested account and return server errors for malformed API responses.
- Align documented error responses with runtime payloads and show unavailable compliance history instead of sample data.

### Performance

- Prefer active Redis key enumeration for dashboards with file failover, bounded value batches and permission-aware count caching.
- Share one retention inventory per dashboard render, deduplicate overlapping key patterns and batch daily statistics.


## [0.1.58] - 2026-10-25

### Security
- Pin the Brotli Python decoder to 1.2.1, with fresh dependency hashes and inventory, to remove the vulnerable 1.2.0 transitive dependency.

### Fixed
- Preserve binary archive values and absolute expiry, restore Redis atomically, and verify complete LBU archives before accepting a backup.
- Coordinate maintenance and automatic LBU backups, retain safe packaging diagnostics, and scope atomic write barriers to the target filesystem.
- Reduce repeated authenticated file reads and bounded Redis scan round trips without reducing check frequency, limits or validation.
- Reject DNS source updates when required secrets cannot be resolved; inspect Redis module capabilities through authorized INFO queries.
- Integrate direct WireGuard and DDNS setup with pending router changes; improve administration menus and dashboard layout.
- Use the update server SSH host key verified after the documented server reinstall.

## [0.1.57] - 2026-10-23

### Fixed
- Require BIND tools and libraries 9.20.30-r0 or newer; fail the OTA restart if mandatory security upgrades cannot be installed or verified.
- Reduce router CPU load with fresh worker-assisted session checks and a locked CLI fallback, and skip inactive WireGuard health probes.
- Reduce repeated firewall snapshots, DNS validation and encrypted database work; align session zones, schedules and expiry handling.
- Improve backup verification and finalization, and guard service recovery using process identity checks.

- Keep nightly backup actions and result details in a compact status menu; show manual backup phases in a window that can be hidden and reopened, and report interrupted jobs across API workers instead of retaining an old success.
- Preserve filesystem copy failure details and publish failed backup status on early exit as well as normal completion.
- Restore standard entropy device access on every boot and normalize restored CA passphrase and backup signing-key permissions to the provisioning policy without replacing key contents.
- Allow an explicitly selected signed offline installer to repair the same installed version while continuing to reject downgrades and same-version automatic offers.
- Remove cyclic early-boot ordering, require bridge prerequisites explicitly, give configured-router initialization a bounded 600-second readiness window, and wait for the previous application process to release its listeners before recovery retries.
- Restore Stage 1/2 runtime ownership and modes after offline updates, at boot and before OTA restart; repair both log directories, configuration access, key-store modes and Python cache ownership, and retain the offline handoff if repair fails.
- Build signed curl and system certifi security backports against Alpine stable, withdraw compromised emSign CA trust after overlay restore, and release all host build caches before image inventory or cleanup.
- Enroll and verify Alpine's base OpenRC services in installed images, including root mounts and clean shutdown; refuse missing, non-executable or writable-by-others base scripts.
- Restore application ownership of startup.log before launching the service so early root diagnostics cannot block application logging.

### Security
- Upgrade Pillow to 13.0.0, certifi to 2026.10.19 and the documentation theme to 9.7.7.
- Audit the exact router and Browser Relay dependency locks, block publication on scanner failures or advisories, and keep unavailable severity explicit.
- Regenerate the Browser Relay dependency closure under the main lock constraints and check all locked Python packages for newer releases.
- Vendor integrity-pinned Forge 1.4.0, disable its unused RSA/certificate signature verification APIs, and disclose the upstream advisory with the tested capability restriction and review deadline.

## [0.1.56] - 2026-10-22

- Backport filelock 4.2.1 to fix CVE-2026-112940 in SQLite reader/writer locks.
- Add connection diagnostics, guarded adapter restart, persistent SSH settings and reliable live country-blocking policies.
- Unify admin buttons, tabs, filters and pagination typography and target sizes.
- Standardize form fields, selects, search inputs and spacing across all admin tabs.
- Repair native CSS modifier selectors, isolate credential styles and fix narrow statistic cards.

## [0.1.53] - 2026-10-20

### Security
- Update aiohttp to 3.14.4 and multidict to 6.9.1 with refreshed lockfile hashes and software inventories.

### Fixed
- Unify administration fonts, theme-aware recovery colors, card headings, button interaction states and compact mobile label-value layouts.
- Restore safe update download ownership and script-parent permissions after boot and offline restore; report storage permission failures clearly.
- Avoid loading browser relay nginx locations twice during reinstallation.
- Separate open anomaly alerts from 24-hour access counters on the Threat protection card, label both charts, and show missing security data instead of fabricated zeros.
- Use the large persistent Linux partition for on-device backups instead of filling the FAT boot partition with encrypted data files.
- Coordinate encrypted-file removals with overlay packaging across application processes and cron, and refuse overlapping commits after a lock timeout.
- Refresh installed backup and overlay helper scripts during updates and boot so existing cards receive these fixes.
- State explicitly that permanent SSH keys remain valid until revoked and that adding a passphrase does not change their validity.

## [0.1.31] - 2026-10-10

### Added
- Offer an additional profile PIN or passkey-only pairing on Android, with per-device policy and mandatory PIN on computers.

### Fixed
- Keep Network Map windows closed until requested, fit dialogs and VM windows to phones, align Cancel/Next actions, show its device table as mobile cards, and use readable admin-themed tags.
- Exclude update downloads and other literal LBU exclusions from the overlay size estimate so temporary data cannot falsely block a system commit.
- Show readable passkey choices for security keys, this device and another phone on member sign-in and onboarding enrolment.
- Prevent restarted services from retaining the updater lock after a completed installation.
- Refuse an installation with a readable reason when the updater lock is already held, before showing package verification.

## [0.1.30] - 2026-10-10

### Fixed
- Fit shared LAN services to mobile cards with the panel font and direct edit/removal actions.
- Preserve discovery presence across certificate/session merges and refresh Online/Offline in Devices, dashboard and LAN.
- Repair /dev/null on ordinary boots and service starts so unprivileged update requests can launch.

## [0.1.29] - 2026-10-10

### Changed
- Manage shared LAN services in Devices > Shared services, showing device addresses, ports, people with access and sharing status.

### Fixed
- Validate LAN resource forms and show clear save results while preserving input after a refused save.
- Validate required notification fields before sending.
- Repair legacy notification indexes using native Redis sets while preserving members and expiry.

## [Unreleased]

### Added
- Local pre-push gate enforcing `pytest --cov-fail-under=30` and
  `sbom-freshness --release-mode` (REL-CRIT-01, REL-CRIT-02, REL-HIGH-03/04).
- GPG detached-signature path for the release image, gated on
  `GADNET_GPG_SIGN_KEY` (REL-CRIT-03). See `docs/security/release-signing.md`.
- `CONTRIBUTING.md` with `--no-verify` policy and release checklist.
- Vendor exception table in `CLAUDE.md` covering all six floating apk pins
  (REL-MED-01).
- DNS Cookies (RFC 7873) secret generation moved from build-time chroot to
  first-boot Stage 1 — every flashed router now gets a unique secret
  (REL-HIGH-02).

### Changed
- `scripts/deployment/build-lib/rpi-configuration.sh` writes a deterministic
  `/etc/gadnet/build-timestamp` derived from `SOURCE_DATE_EPOCH` / `git log`
  instead of `date -u` (REL-HIGH-01).
- `scripts/deployment/build-lib/manifest-generator.sh` produces a
  reproducible filename `gadnet-alpine-rpi5-${VERSION}.manifest.json`,
  redacts `whoami`/`hostname` unless `GADNET_MANIFEST_INCLUDE_HOST=1`, and
  is now copied to `OUTPUT_DIR` next to the image (REL-MED-03).

### Fixed
- `bandit-report.json` now in `.gitignore` (REL-LOW-03).
- Stale path references in `.claude/skills/release-pipeline-audit/SKILL.md`
  (REL-LOW-01, REL-LOW-02).

## [2.0.0] - 2026-05-05

### Added
- Zero Trust router on Raspberry Pi 5 + Alpine Linux 3.22, single-worker
  FastAPI + Pydantic 2.x backend with Vanilla JS / PWA frontend.
- WebAuthn 2.0 / FIDO2 passwordless authentication; Argon2id /
  PBKDF2-HMAC-SHA256 password hashing as fallback.
- Two-stage onboarding: Stage 1 (factory, no admin) → Stage 2 (admin
  exists, isolation enforced); RFC 8908 captive portal with vendor probes
  (Apple/Android/Windows); Setup AP dual-path (br-lan + wlan0).
- Full PKI: internal Root CA + Intermediate CA, X.509 lifecycle automation,
  CRL/OCSP responder, ACME (Let's Encrypt) client.
- Redis 8.x deployment via `@edge-community` (ACL v2, sharded pub/sub,
  query engine); RDB+AOF persistence; per-entry encryption gate
  (`ENCRYPT_REDIS_DATA`).
- 18-layer middleware stack (CSRF double-submit cookies, rate limiting
  with escalation, secure headers: CSP, HSTS, X-Frame-Options).
- Multi-tier cache (`api/cache/advanced_cache.py`) with tag-based
  invalidation and write-back.
- Structured audit logging (`audit_logger`) with stable event-type
  literals across auth / admin / device / cert / network domains.
- LBU diskless mode with apkovl persistence; backup tiers (LBU apkovl,
  on-device snapshot, off-device SSH, off-device S3).
- CycloneDX 1.5 SBOM emission for Python, Alpine, and PWA surfaces;
  `sbom-freshness` pre-commit hook gates drift.
- Image build pipeline: minirootfs SHA verification, qemu-aarch64-static
  chroot, RPi5 kernel + bootloader, image SHA256 sidecar, `.bmap` block-
  map for fast flash.
- 11 custom local pre-commit hooks: `prevent-config-circular-import`,
  `gadnet-security-check`, `fastapi-route-validation`,
  `redis-key-pattern-check`, `env-var-security`, `db-migration-check`,
  `sbom-freshness`, `lint-router-admin-gate`, `lint-csrf-coverage`,
  `lint-no-raw-error-dict`, `reject-crlf-in-initd`.
- Polish localization scaffolding (`locale/pl/`).

### Security
- OWASP Top 10 input validation via Pydantic across every route.
- Pre-admin no-isolation invariant (Stage 1 must have full WAN access for
  setup wizard).

[Unreleased]: https://github.com/gadnet/gadnet/compare/v2.0.0...HEAD
[2.0.0]: https://github.com/gadnet/gadnet/releases/tag/v2.0.0
