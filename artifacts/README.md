# `artifacts/` — what each file is

Everything here except this file is generated and ignored by git: release SBOMs, CVE
reports and local evidence. The condensed SBOM is copied into the router image.

The release reports below are **generated** and must not be edited by hand.
Files are named after `GADNET_VERSION` (`config/system.conf`, mirrored in
`config/pyproject.toml`), so a version bump produces a fresh set. Old sets are
pruned automatically: after every successful generation (`generate_sbom_all` in
the build, `sbom_regen_local.sh`) `scripts/sbom_prune.py` keeps only the current
release and the one before it (`SBOM_KEEP_VERSIONS`, default 2; ordered as
versions, never lexically; a run whose current release has no files yet prunes
nothing). The previous release is kept because the Alpine surface is rebuilt
only by a full build.

Regenerate the Python and PWA surfaces with `bash scripts/sbom_regen_local.sh`.
The Alpine surface needs a real build (`scripts/deployment/build-alpine-image.sh`)
because syft runs inside the mounted chroot — it cannot be produced on Windows.

| File | Written by | Read by | In git |
|---|---|---|---|
| `sbom-python-<v>.json` | `cyclonedx_py` via `build-lib/sbom-generator.sh:271` | `sbom_scan.sh`, `sbom_vex_report.py`, `sbom_freshness.py` | no |
| `sbom-pwa-<v>.json` | `@cyclonedx/cyclonedx-npm` via `sbom-generator.sh:429` | same three | no |
| `sbom-alpine-<v>.json` | `syft`, inside the chroot, `sbom-generator.sh:331` | same three | no |
| `sbom-condensed-<v>.json` | `sbom-generator.sh:475` | copied into the image as `/etc/gadnet/sbom/components.json` by `rpi-configuration.sh:177`; `sbom_vex_report.py:522` **fails** if a reported purl is missing from it | no |
| `sbom-<v>.json` | `sbom-generator.sh:530` | **nothing** — see below | no |
| `cve-<v>.json` | `scripts/sbom_vex_report.py` (grype + the waiver overlay) | `scripts/cve_autoheal.py`; the device fetches it from the update server as `security/cve-<v>.json` | no |
| `sbom-scan-baseline.json` | `scripts/sbom_scan.sh:220` | `sbom_scan.sh` only | no |
| `cve-autoheal-state.json` | `scripts/cve_autoheal.py:1510` | `cve_autoheal.py` only | no |
| `bandit-report.json` | the `bandit` pre-commit hook | a human | no |

## The three that surprise people

**`sbom-<v>.json` has no programmatic consumer.** It is the CycloneDX "root
composition" that references the three surface SBOMs. Every reader in this repo
filters it out on purpose — `sbom_scan.sh:57-63`, `sbom_vex_report.py:79`,
`sbom_freshness.py:51-62`. It exists so an external auditor following
`docs/security/sbom-consumer.md` has one document naming the whole set. Do not
wire anything to it expecting content.

**`sbom-scan-baseline.json` is refreshed on every run, pass or fail.** So a
finding is reported as "new" exactly once and is part of the baseline from then
on. That is why the build gate does **not** key on the scan delta: a fully
waived report used to abort while the very next build passed untouched. The
gate keys on the healer's verdict instead (`build-lib/cve-autoheal.sh`).

**`cve-autoheal-state.json` is the healer's own memo**, not a report. It holds
attempt counts, the git HEAD and the input report's sha256 so the healer does
not retry the same failed pin bump forever. Gitignored because it is per-machine
and carries no audit value.

## Freshness

The `sbom-freshness` pre-commit hook (`scripts/sbom_freshness.py`) compares a
sha256 of each dependency manifest against the `gadnet:source-sha256` property
inside the matching SBOM, and blocks the commit when they disagree. It checks
**only** the three surface SBOMs — `sbom-<v>.json`, `sbom-condensed-<v>.json`
and `cve-<v>.json` can go stale without any gate noticing, which matters because
the condensed file is baked into the image.

Note that the hook framework is installed but **not active** in this repo
(`.claude/rules/00-environment.md`); `sh scripts/ci-gate.sh` is the real gate.

See `audit-reports/README.md` for the reports these files feed, and
`docs/security/sbom-operator.md` for the triage and release workflow.
