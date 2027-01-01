# Data Licenses and Attributions — `api/data/`

This directory ships three curated JSON datasets that the runtime loads for
device recognition and vendor lookup. Each entry below records: the upstream
(if derived), the license under which GADNET redistributes it, the SHA-256
checksum the file must match at load time, and a note on what personal data
(if any) the dataset touches.

Integrity: checksums are stored alongside in `api/data/checksums/*.sha256`.
The build pipeline verifies each dataset against its recorded hash before
packaging the image.

---

## `iot_devices.json`

- **Purpose:** IoT device knowledge base — brand/model/pattern/MAC OUI
  mappings used by the device classifier in `api/devices/`.
- **Upstream:** Curated in-house by the GADNET project from public
  manufacturer datasheets and firmware strings. Not derived from a
  third-party database.
- **License:** Project-internal, redistributed under the same license as
  the GADNET source tree (see root of repository). No third-party
  redistribution restrictions apply.
- **Personal data:** None. Contains only manufacturer and model names
  and OUI prefixes, which are not personal data on their own. A device
  *instance* that matches a pattern becomes PII in the device store —
  the data file itself does not.
- **Checksum file:** `checksums/iot_devices.json.sha256`

---

## `oui_vendors.json`

- **Purpose:** MAC OUI → vendor name lookup. Mapped at first-sight in
  the device classifier so the UI can show "Apple" instead of raw
  `D0:03:4B`.
- **Upstream:** IEEE MA-L (OUI) Registry, retrieved from
  `https://standards-oui.ieee.org/oui/oui.csv`. Snapshot metadata is
  kept inside the JSON at `_metadata` (source URL, fetch date,
  entry count).
- **License:** IEEE OUI assignments are published for public use. The
  IEEE redistribution terms require the source registry to be credited
  — credit appears both in this file and in `_metadata.source`. No
  fee, no commercial restriction.
- **Personal data:** None. Vendor names are legal entities, not natural
  persons. MAC OUI prefixes are public registrations and are not PII
  in isolation; they become linked to a device (and therefore to the
  person owning it) only when joined with observed traffic in Redis.
- **Checksum file:** `checksums/oui_vendors.json.sha256`

---

## `switch_fingerprints.json`

- **Purpose:** Managed-switch auto-discovery fingerprints — MAC OUI
  clusters and HTTP response markers that identify a switch model
  (used by `api/network/switch/`).
- **Upstream:** Curated in-house by the GADNET project from vendor
  firmware captures and admin-UI response bodies. Not derived from a
  third-party fingerprint database.
- **License:** Project-internal, redistributed under the same license
  as the GADNET source tree.
- **Personal data:** None. Contains only manufacturer signatures; a
  switch discovered on-network with these patterns becomes a managed
  asset and is tracked under its own record in Redis.
- **Checksum file:** `checksums/switch_fingerprints.json.sha256`

---

## `dhcp_fingerprints.json`

- **Purpose:** Passive DHCP client fingerprints — Option 60 vendor class
  prefixes and Option 55 parameter request lists that hint at a device's
  OS family / device type (used by `api/devices/dhcp_fingerprint_db.py`
  to fill `os` / `device_type` / `vendor` on a device record when nothing
  stronger is known).
- **Upstream:** Curated in-house by the GADNET project from publicly
  documented DHCP client behaviour (RFC 2132 §8.4 / §9.8 and the
  request-list shapes mainstream OS clients emit). Not a copy of any
  third-party fingerprint database; entries carry a confidence and are
  hints, never truth.
- **License:** Project-internal, redistributed under the same license
  as the GADNET source tree.
- **Personal data:** None. Option 55/60 values are OS/vendor class
  signals, not identifiers; the per-device values they are matched
  against live inside the already-encrypted `device_info:*` record.
- **Checksum file:** `checksums/dhcp_fingerprints.json.sha256`
- **Curated:** 2026-09-12.

---

## GDPR note

None of the three datasets above is itself personal data under Art. 4(1)
GDPR. They become relevant to a Data Subject only once a device on the
network is matched against them, at which point the matched record
lives in the device store (`device_info:*` in Redis) and is governed by
the retention and DSAR workflows in `api/infrastructure/gdpr/` and
`api/infrastructure/persistence/retention_manager.py`.

---

## Refresh cadence (LOW-LIC-02, sweep f)

| Dataset | Cadence | Trigger | Owner |
|---|---|---|---|
| `oui_vendors.json` | **monthly** | IEEE updates the OUI registry monthly; refresh on the 1st of each month or sooner when a new vendor enters the EU CPE market and shows up as "unknown" on the device classifier | GADNET maintainers |
| `iot_devices.json` | **as needed** | refreshed when a new IoT product line appears in support tickets or the classifier shows a > 5 % "unknown" bucket; verify against vendor datasheets before commit | GADNET maintainers |
| `switch_fingerprints.json` | **as needed** | refreshed when a managed switch arrives in support tickets that the auto-discovery fails to identify | GADNET maintainers |

Stale `oui_vendors.json` inflates the device "uncategorised" bucket and
can prompt operators to enable extra fingerprinting — a privacy escalation
that the refresh cadence is meant to forestall (cross-ref `privacy-gdpr.md`
LOW-LIC-02).

## Checksum verification (LOW-LIC-01, sweep f)

`api/data/checksums/*.sha256` files **must ship in every image**. The
build pipeline verifies each dataset's content against its recorded hash
before packaging the image; a missing or mismatched checksum file
**MUST** abort the build. Verify locally before commit:

```
for f in api/data/*.json; do
    expected=$(cat "api/data/checksums/$(basename "$f").sha256" 2>/dev/null || echo MISSING)
    actual=$(python -c "import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],'rb').read()).hexdigest())" "$f")
    [ "$expected" = "$actual" ] && echo "OK   $f" || echo "FAIL $f  expected=$expected  actual=$actual"
done
```

The release-pipeline audit (`audit-reports/release-pipeline-audit.md`)
owns the build-time enforcement; this section is the contributor-facing
companion.

## Updating a dataset

1. Replace the JSON file.
2. Regenerate its checksum:
   ```
   python -c "import hashlib,sys; p=sys.argv[1]; print(hashlib.sha256(open(p,'rb').read()).hexdigest())" api/data/<name>.json > api/data/checksums/<name>.json.sha256
   ```
   (or run the full regeneration helper if one exists in `scripts/`).
3. Update this file — bump the fetch date / in-house curator date, and
   add a row to the changelog below.

## Changelog

- **2026-04-24** — Initial `LICENSES.md` + `checksums/` created as part
  of the GDPR / supply-chain audit remediation (audit report 08 §
  data licenses). No content changes to the datasets themselves.
- **2026-05-14** — Sweep (f): added refresh-cadence section (LOW-LIC-02)
  and checksum-verification recipe (LOW-LIC-01). No dataset content
  changes.
- **2026-09-12** — Added `dhcp_fingerprints.json` (in-house DHCP Option
  55/60 hint table) with its checksum sidecar.
