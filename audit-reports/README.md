# `audit-reports/` — what each file is

Two different kinds of thing live here. The published repository carries only the
waivers and this file; the domain reports stay internal.

**1. Domain audit reports** — `device-forensics-<date>.md`, `pki-cert-audit-<date>.md`,
`backend-perf-audit.md` and the rest. Hand-written, one per investigation, kept
forever as the permanent record. Each carries a quick-view table at the top and a detail
section per finding; **both must flip together** when a finding closes.

**2. Generated supply-chain reports** — rewritten by tooling on every run.
Those are the ones below. Do not hand-edit them; your change is gone next build.

## The generated set

```
audit-reports/
  supply-chain/
    sbom-scan.md            latest CVE delta        (scripts/sbom_scan.sh)
    cve-autoheal.md         latest healer verdict   (scripts/cve_autoheal.py)
  sbom-scan-ALERT.md        SIGNAL: new HIGH/CRITICAL since the last baseline
  cve-autoheal-REFUSED.md   SIGNAL: a finding nothing could fix automatically
  history/                  dated copies, newest 10 per family (gitignored)
  waivers/cve-waivers.json  the triage record
```

**The two SIGNAL files exist only while something needs you.** A clean run
deletes them (`sbom_scan.sh`, `cve_autoheal.py`). So their presence is the
whole message — if `cve-autoheal-REFUSED.md` is not there, nothing was
refused. Both are gitignored: `sbom-scan-ALERT.md` used to be tracked, which
meant every clean scan left a pending deletion in `git status` for a file
whose whole contract is to come and go.

The two files under `supply-chain/` are always present and always describe the
most recent run. Until 2026-09-19 they were written as `sbom-scan-<date>.md` and
`cve-autoheal-<date>.md`, one near-identical pair per build-day with nothing to
prune them; `history/` now holds the dated copies, capped at 10 per family.

## Which one answers which question

| Question | File |
|---|---|
| What changed since the last scan? | `supply-chain/sbom-scan.md` |
| Why did the build stop / keep going? | `supply-chain/cve-autoheal.md` |
| What do I personally have to fix? | `cve-autoheal-REFUSED.md` (absent = nothing) |
| What did we already triage, and why? | `waivers/cve-waivers.json` |
| What does `artifacts/*.json` mean? | `artifacts/README.md` |

## The build gate, in one paragraph

Phase 2.7 runs the scan (informational). Phase 2.8 runs the healer, which bumps
what it can in `requirements.txt` and reports the rest. Phase 2.9 turns the
healer's exit code into a verdict (`build-lib/cve-autoheal.sh:cve_gate_decision`):
`0` continue; `10` a refusal stands that **something could fix** — dev build
aborts unless `SBOM_SCAN_FAIL_CLOSED=0`; `11` the finding describes the previous
image, so the verdict defers to the Phase 11.5 re-gate; `12` every refusal is
one **upstream has not fixed**, so a dev build warns and continues while a
release build still aborts. Set `CVE_GATE_STRICT_UNACTIONABLE=1` to block on
`12` as well.

A dev build therefore always produces an image and a report. A release build
(`GADNET_RELEASE_BUILD=1`) still refuses to ship anything untriaged.

## Waivers: the 30-day rule, and the cliff

A waiver is triage, not erasure — the finding still ships in the device-facing
`artifacts/cve-<v>.json` with its status and justification. Format and workflow
are in `docs/security/sbom-operator.md` §Triage. `review_by` may be at most 30
days after `filed`; the loader rejects a longer window and **silently ignores an
expired entry**, at which point the finding is `affected` again and the build
stops. That expiry is the forcing function — do not extend one without
re-reading the advisory.

> **Scheduled obligation — 2026-10-17.** 47 of the 49 current waivers expire
> that day (one more on 10-18, one on 10-19), because they were all filed
> 2026-09-17/18 at the 30-day cap. They will not fail gradually: on 2026-10-17
> the whole set reverts to `affected` at once and every build stops. The 30-day
> cap means the dates cannot be staggered forward, so this needs a deliberate
> triage pass booked *before* that date, not a reaction to a broken build.
> Roughly two thirds of the set is rclone and its vendored Go modules; retiring
> or conditionalising the opt-in Tier-3 S3 backup would remove most of the
> recurring burden in one move.

## Related rules

- `docs/security/sbom-operator.md` — maintainer triage and release workflow
- `docs/security/sbom-consumer.md` — what an external auditor is handed
