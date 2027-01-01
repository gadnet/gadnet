# Security Policy

GADNET is a Zero Trust router image for Raspberry Pi 5 (Alpine Linux). This
document describes how to report a vulnerability, what we commit to, and
which versions receive security updates.

It is the project's CRA Annex II(5) coordinated-disclosure policy. Effective
date: 2026-05-14.

## Reporting a vulnerability

Email **security@gadnet.pl**.

Please include:

- A short description of the issue and its impact.
- Affected version(s) (image tag / build date) and platform (RPi5 4 GB / 8 GB).
- Reproduction steps or a proof-of-concept. Logs and config snippets are
  welcome; redact PII.
- Whether the issue is already public, embargoed, or assigned a CVE.

PGP encryption is welcomed but not required for the first contact. We will
provide a PGP key on request for follow-up that contains exploitation detail.

**Do not** open public GitHub issues, pull requests, or chat messages for
suspected security issues. Public disclosure before a fix lands puts every
deployed router at risk.

## Service-level commitment

| Phase | Target |
|---|---|
| Acknowledge receipt | within 72 hours |
| First status update | within 14 days |
| Coordinated public disclosure | within 90 days of report (negotiable for complex issues) |

Severity is scored using CVSS v3.1; critical and high issues are prioritized
ahead of the regular release cadence.

## Coordinated disclosure

We follow the principles in RFC 9116 (`security.txt`) and the OASIS CSAF /
CVD model:

- We will not disclose your identity without your consent.
- We will credit you in the release notes and in any CVE record we file,
  unless you ask us not to.
- We ask reporters to honour an embargo until a fix is released and operators
  have had a reasonable window (default 90 days from report; extendable for
  hardware-firmware coordination).
- If a third-party project is implicated (an upstream library, the Linux
  kernel, Alpine packages), we will coordinate the disclosure with their
  security teams.

A machine-readable `security.txt` (RFC 9116) is served from
<https://updates.gadnet.pl/.well-known/security.txt>.

## Scope

In scope:

- The GADNET router image (Alpine base, kernel, init scripts under
  `router/system/`).
- The FastAPI application under `router/api/` — admin UI, REST endpoints, captive
  portal, WebAuthn flow.
- The internal PKI (Root CA, Intermediate CA, OCSP responder, ACME client)
  under `router/api/certificates/` and related code.
- The static frontend under `router/api/static/` and templates under
  `router/api/templates/`.
- Default configuration and secret-handling in `config/system.conf` and the
  encryption layer in `router/api/infrastructure/security/`.

Out of scope:

- User-uploaded content (operator-provided certificates, custom CA roots,
  uploaded firmware blobs).
- Third-party packages installed via apk or pip — please report those to the
  respective upstream. We will accept reports if the issue is specifically
  in how GADNET *integrates* the package.
- Issues that require physical access to the SD card and an unencrypted disk
  unless they also allow remote exploitation.
- Denial-of-service via raw-bandwidth saturation — we expect deployment
  behind a reasonable WAN.

## Supported versions

GADNET ships from `main` and is in beta, before version 1.0. Released versions
follow semantic versioning.

| Version line | Status | Security updates until |
|---|---|---|
| `main` (development) | active | rolling |
| Latest `0.1.x` release | active | until the next release; fixes ship as a new release |
| Older `0.1.x` releases | update required | not supported |

### Support window

From version 1.0, per CRA Article 13(8), each minor release receives security updates for a
**minimum of 5 years** from its initial release. The end-of-support date for
each release line is published in the release notes when that line is cut.

Operators of the previous minor will receive 12 months of overlap during
which security patches are backported, giving time to upgrade.

## Hardening guidance

Operator-side hardening references:

- `docs/security/device-mtls.md`, `docs/security/admin-device-passkey.md` —
  certificates and administrator sign-in.
- `docs/security/` — operator security documentation tree.

## Acknowledgements

Reporters who help improve GADNET's security will be acknowledged here once
the first coordinated disclosure ships.
