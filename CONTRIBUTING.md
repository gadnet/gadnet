# Contributing to GADNET

GADNET ships from this repository onto Raspberry Pi 5 routers. There is no
hosted CI yet, so the local gates below are what stands between a change and a
flashed device.

## Setup

Python 3.13 or newer (the image runs 3.14):

```bash
python -m venv .venv
. .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
```

The full test suite also needs a Redis server on `127.0.0.1:6379`. Shell checks
need `shellcheck`, the release gate also needs `pip-audit`, `jq` and `grype`.

## Before opening a pull request

Run the checks for what you changed:

```bash
python -m ruff check <files>
python -m black <files>
python -m mypy <files>
python -m pytest -q <tests of the touched modules>
SKIP_SLOW=1 sh scripts/ci-gate.sh     # lint-only pass over the tree
```

The full gate runs once, right before an image is built:

```bash
sh scripts/ci-gate.sh --image-preflight
```

It adds the full test suite, at least 88% line and branch coverage of
`router/api`, a floor of 78% for every top-level package, `pip-audit` and the
SBOM scan. A red gate blocks the build: fix it, do not build around it.

`.pre-commit-config.yaml` describes additional hooks, but it is **not** an
enforced gate: it needs an update for pre-commit 4 stage names, and the
`ggshield` hook needs a GitGuardian account.

## Rules for a change

- Source, comments, logs and UI strings are in English. User-visible text goes
  through the translator, with the Polish translation in `router/locale/pl/`.
- Values an operator may want to change (addresses, ports, paths, timeouts)
  come from `config/system.conf`, never from a literal in `router/api/`.
- Shell and OpenRC files use LF line endings. CRLF in `init.d` stops the boot.
- Never commit keys, certificates, `.env` files, logs or data from a real
  router. Use `203.0.113.0/24` and `02:00:5E:00:53:xx` in examples and tests.
- After a change to `requirements.txt` run `sh scripts/lock_regen.sh`, then
  `bash scripts/sbom_regen_local.sh`. Pins that deviate from Alpine stable are
  recorded in
  [docs/security/vendor-exceptions.md](docs/security/vendor-exceptions.md).
- Report a vulnerability privately, see [SECURITY.md](SECURITY.md).

Contributions are accepted under the license of the core,
[AGPL-3.0-only](LICENSE).

## Releases

The maintainer builds the image on Linux with `image/build-alpine-image.sh`,
see [scripts/deployment/README.md](scripts/deployment/README.md) and
release signing.
Releases are signed with `SLH-DSA-128s`; the private key never enters the
repository.

## Accepted risks - no hosted CI

| Finding ID | Summary | Will close when |
|---|---|---|
| REL-CRIT-01 | No hosted CI pipeline: the gates above are run by hand | A CI workflow runs them on every pull request and tag |
| REL-MED-02 | Some apk packages float within the Alpine branch, so two builds can differ. The Alpine SBOM of each build is the record | Every package is pinned |

## Accepted risks - protocol gaps (as of 2026-05-09)

Some RFC-compliance findings are bounded by upstream-tooling support and not
by GADNET code we can edit. They are documented here so a future maintainer
knows the gap exists, when it can close, and the operator workaround.

| Finding ID | Summary | Workaround | Will close when |
|------------|---------|------------|-----------------|
| RFC-B-06 | Clients that use SLAAC without DHCPv6 Information-Request need the RFC 8910 §2.3 CAPPORT Router Advertisement option. The current dnsmasq emitter has no option 37 support. | DHCPv4 114 and DHCPv6 103 require `CAPTIVE_PORTAL_API_TRUSTED=true` for clients with established trust. Setup DHCPv4 additionally requires `SETUP_DHCP_CAPTIVE_API=true`. The IPv4 portal provides the Root CA. | Use an RA emitter with native option 37 support. A migration to radvd would use `AdvCaptivePortalAPI` and transfer RA ownership on the affected interface, including its prefix and router lifetimes. `IPV6_CAPTIVE_RA_OPT37` is reserved for that future work. |
| RFC-DHCP-04 | `dhcp-authoritative` makes dnsmasq answer an INIT-REBOOT REQUEST from a client it has no record of, where RFC 2131 §4.3.2 says the server MUST remain silent. Deliberate: the MUST exists for links shared by several servers, and GADNET is the only one on each segment (the bridge drops UDP sport 67/547 from any MAC but the router's; Wi-Fi uses AP isolation). It lets clients recover at once after lease-database loss on the diskless image. | None needed. | A deployment ever shares a segment with a second DHCP server. |

## Accepted risks - Security migration deadlines (as of 2026-05-10)

Some security-hardening patches keep a legacy code path alive solely so an
existing user base does not get locked out at upgrade time. Every such path
must carry an explicit removal date so it does not live in the codebase
forever.

| Finding ID | Site (file:line) | Legacy path kept | Why kept | Remove after |
|---|---|---|---|---|
| SEC-LOW-03 | `router/api/infrastructure/security/crypto_utils.py:719-728` (verify_password CryptContext) | `bcrypt` scheme listed alongside `argon2` in CryptContext, marked `deprecated`. `pwd_context.needs_update()` re-hashes to Argon2id on next successful login. | Migration window for password hashes minted before GADNET defaulted to Argon2id. New hashes are Argon2id-only; bcrypt verifies legacy hashes only. | **2027-01-01** — by then any pre-Argon2 admin who has not logged in for 18+ months should re-bootstrap via the recovery flow rather than carry a bcrypt hash forward. |

When a deadline passes:

1. Delete the legacy scheme and the `deprecated=` clause.
2. Update this table (move row to a "Removed" sub-section or delete).
3. Name the finding ID in the commit message, so the closure is traceable.

## Accepted risks - PKI (as of 2026-05-09)

| Finding ID  | Summary | Workaround | Will close when |
|-------------|---------|------------|-----------------|
| PKI-LOW-08  | CA private keys live at mode `0640` owned `root:gadnet` (`router/api/certificates/utils.py:_fix_cert_permissions`). The `gadnet` runtime user is in the `gadnet` group and therefore has read access — a full RCE inside the FastAPI worker can read both the Root CA and Intermediate CA private keys. | Defence-in-depth today: `_validate_key_permissions` blocks world-readable, doas wrapper enforces an owner+path allowlist on writes, audit-log emits on every CA key load. | All key-load sites refactored to go through a `doas`-wrapped helper (key never readable by `gadnet` group; uvicorn calls `doas key-loader` which holds the file descriptor and pipes PEM back). Tracked future hardening. |
