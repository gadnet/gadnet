# Root CA rotation (PKI-HIGH-03)

## What this document covers

How an operator rotates the on-device Root CA, the operations it forces on
every enrolled device (re-trust through the captive portal), and how to roll
back if the rotation aborts mid-flight. The rotation primitive is **delete +
restart** — the runtime auto-generates a fresh CA on the next start when
`/etc/gadnet/ca/root_ca.{crt,key}` are absent. There is no in-place "re-key"
path; the SHA256 fingerprint of the trust anchor changes by design.

This is the **operator-facing** doc. The audit findings driving it
(PKI-HIGH-03, PKI-MED-11, PKI-LOW-01, UI-TRUST-01, UI-TRUST-02) are in
`audit-reports/pki-cert-audit-2026-09-17.md` (the 2026-05-09 report and
`_fix-progress.md` it cites were never committed; the 2026-09-17 report
re-files the surviving IDs).

## When to run this runbook

Four triggers. Pick the one that applies before you touch anything.

| Trigger | Why it forces rotation | Time pressure |
|---|---|---|
| In-place upgrade past the B5 image | B5 (PKI-HIGH-03) added an `AuthorityKeyIdentifier` extension to the Root CA build at `api/certificates/internal_ca.py:630-729`. An RFC 5280 §6.1 verifier that keys path-construction off AKI->SKI lookup will not chain a B5 leaf back to a pre-B5 Root. The Root must be rebuilt so the new AKI is present on the self-issued cert. | Schedule before users start failing TLS. |
| Suspected Root CA private-key compromise | The current `/etc/gadnet/ca/root_ca.key` can sign arbitrary intermediates and leaves; if the encrypted blob plus `/etc/gadnet/ca/.keypass` are both believed exposed, the trust anchor must be replaced. | Immediate. Take the router off the LAN before step 1. |
| Widening the Intermediate's NameConstraints (PKI-25-04) | The Intermediate carries RFC 5280 §4.2.1.10 `NameConstraints` baked in at creation (`api/certificates/internal_ca.py`, `_build_intermediate_name_constraints`), derived from `GADNET_HOSTNAME`, the local-domain TLD allowlist and the zone subnets, or from `INTERMEDIATE_CA_PERMITTED_DNS_SUFFIXES` / `INTERMEDIATE_CA_PERMITTED_IP_NETWORKS` in `system.conf` when set. Issuance refuses (422) any local, custom or CSR-signed leaf whose SANs fall outside the *on-disk* Intermediate's set — editing `system.conf` alone changes nothing until the Intermediate is re-issued. Older images issued the Intermediate without `home.arpa`; certs for that TLD (and any public FQDN) are refused until rotation. | Plan. Only the Intermediate strictly needs re-issue, but the runbook rotates both; a Root-preserving Intermediate-only rotation is a follow-up. |
| Scheduled rotation before Intermediate validity expires (PKI-LOW-01) | The Intermediate CA at `api/certificates/internal_ca.py:769-807` carries 5-year validity (1825 days from generation). Leaf certs anchored to the Intermediate inherit its identity window — a missed Intermediate rotation is a fleet-wide TLS outage. The operator runbook target is to rotate at +90 d before expiry. | Plan, do not improvise. |

If none of the three apply, do not run this runbook. Rotating "for hygiene" on
a working router forces every device user back through the captive portal for
no security gain.

## Pre-flight checklist

Confirm every item below before step 1. Each missing item turns a 30-minute
rotation into a multi-hour recovery.

1. **Physical or SSH access to the router.** Rotation cannot be initiated
   from a remote dashboard alone; the operator must be able to run
   `rc-service` and inspect logs in real time.
2. **`doas` access from the `gadnet` account.** The rotation steps below
   shell out to `doas` via `/opt/gadnet/scripts/security/gadnet-priv.sh`
   (see `scripts/deployment/doas.conf:256`). Without it, file deletion in
   `/etc/gadnet/ca/` will fail.
3. **A current Setup AP printed setup card OR a printer + the wizard handy.**
   The setup card carries the SHA256 fingerprint string. Step 6 prints a new
   string; users must be able to compare against a known-good value or the
   captive-portal trust banner is unverifiable.
4. **An out-of-band copy of `/etc/gadnet/ca/.keypass`.** PKI-MED-11 deliberately
   excludes `.keypass` from `backup_ca_keys` (`api/certificates/internal_ca.py:2776-2785`)
   so the encrypted CA private keys and their decryption passphrase never
   co-locate in a single backup. The new CA generated in step 4 reuses the
   same passphrase via `_get_or_create_key_passphrase()` at
   `api/certificates/internal_ca.py:737`. If `.keypass` is missing on disk
   the runtime will create a fresh one — but no recovery is then possible
   from older backups. **Verify `.keypass` is present and you have an
   off-router copy before you delete anything.**
5. **Maintenance window scheduled and announced.** The router HTTPS listener
   is offline for the duration of `rc-service gadnet stop` through `start`.
   Devices currently connected via TLS to admin / portal endpoints will see
   connection resets. Device user traffic forwarding (br-lan WAN egress) is
   unaffected.

## Step-by-step procedure

The procedure below assumes you are SSH'd to the router as a user with the
`gadnet` group and `doas` permit. Commands are copy-pasteable. Do not skip
the verification command after each step.

### Step 1 — Quiesce the runtime

```sh
rc-service gadnet stop
```

Verify the service is stopped:

```sh
rc-status -a | grep '^ gadnet'
# expected: ` gadnet                                                          [  stopped  ]`
```

If `rc-status` reports `started` after a 10-second wait, escalate to
`rc-service gadnet zap` and inspect `/var/log/messages` for stuck workers.
Do not proceed to step 2 until the service is stopped — a running uvicorn
will hold open file handles on the CA cert and will resurrect cached
references after deletion.

### Step 2 — Back up the current CA

The `backup_ca_keys()` helper at `api/certificates/internal_ca.py` produces
a timestamped directory under `/etc/gadnet/ca/backups/` containing the
encrypted Root key, encrypted Intermediate key, both certs, and the database
serial-number ledger. **It does not include `.keypass`** — see PKI-MED-11
above.

Because the runtime is stopped, the helper cannot be invoked through the
admin API. Two options:

**Option A — invoke before step 1.** If you have not yet stopped the
service, run the backup first via the admin API (or whichever operator
shell helper your build provides — `Grep` `scripts/` for `backup_ca_keys`
to find the wrapper if one exists; if none does, the backup must be
triggered via the running app's admin endpoint before `rc-service gadnet stop`).
Note the returned `backup_id` (format `YYYYMMDD_HHMMSS`).

**Option B — manual file copy.** With the service stopped, copy the four
files plus the ledger into a timestamped directory by hand:

```sh
TS=$(date +%Y%m%d_%H%M%S)
doas /opt/gadnet/scripts/security/gadnet-priv.sh mkdir -p /etc/gadnet/ca/backups/$TS
doas /opt/gadnet/scripts/security/gadnet-priv.sh cp \
    /etc/gadnet/ca/root_ca.crt \
    /etc/gadnet/ca/root_ca.key \
    /etc/gadnet/ca/intermediate_ca.crt \
    /etc/gadnet/ca/intermediate_ca.key \
    /etc/gadnet/ca/backups/$TS/
echo "backup_id=$TS"
```

Either way, **record the `backup_id`**. Step "Recovery if rotation fails"
below requires it.

### Step 3 — Delete the current Root and Intermediate

```sh
doas /opt/gadnet/scripts/security/gadnet-priv.sh rm -f \
    /etc/gadnet/ca/root_ca.crt \
    /etc/gadnet/ca/root_ca.key \
    /etc/gadnet/ca/intermediate_ca.crt \
    /etc/gadnet/ca/intermediate_ca.key
```

**Do NOT delete `/etc/gadnet/ca/.keypass`.** The new CA generated in step 4
reuses the same passphrase. If you delete `.keypass` here, the runtime will
auto-generate a fresh one on next start — a then-irreversible split between
the new on-disk passphrase and any older backup that depended on the
previous one.

Verify the four files are gone and `.keypass` is intact:

```sh
ls -la /etc/gadnet/ca/
# expected: NO root_ca.{crt,key}, NO intermediate_ca.{crt,key}, .keypass present
```

### Step 4 — Restart the service

```sh
rc-service gadnet start
```

The Python lifespan calls `ensure_ca_infrastructure()` at
`api/certificates/internal_ca.py:476`. Detecting four missing files, it
chains:

- `_create_root_ca()` at `api/certificates/internal_ca.py:630` — generates
  a fresh 4096-bit RSA key, builds the self-signed Root with the new AKI
  extension (PKI-HIGH-03), CDP, KeyUsage, BasicConstraints,
  SubjectKeyIdentifier, and a random 20-byte serial.
- `_create_intermediate_ca()` at `api/certificates/internal_ca.py:769` —
  generates a fresh 4096-bit RSA key for the Intermediate, signs it with
  the new Root.

On RPi5 the two RSA-4096 generations together take 2-6 minutes. The
service-start timeout is 180 s (`router/system/init.d/gadnet:16`),
which covers everything **except** first-boot CA generation; if this is
your first rotation on a fresh image, watch `/var/log/messages` and be
prepared to re-issue `rc-service gadnet start` if OpenRC reports a
SIGTERM.

Verify the runtime is up and serving:

```sh
rc-status -a | grep '^ gadnet'
# expected: started

curl -s -k https://localhost:8443/health
# expected: {"status":"ok",...}
```

### Step 5 — Capture the new fingerprint

Read the SHA256 fingerprint two ways and confirm they match:

```sh
# Direct OpenSSL computation against the served cert.
curl -s http://localhost/ca.pem | openssl x509 -noout -fingerprint -sha256

# Header echo from the captive-portal CA download endpoint.
curl -sI http://localhost/ca.pem | grep -i X-CA-Fingerprint
```

Both surface the same value computed by `compute_root_ca_fingerprint()` at
`api/routes/pki.py:105`. The function reads the DER encoding (RFC 5280 §4.1)
so the value matches what cert-install dialogs and CLI tools print —
record the `AA:BB:CC:...` form (uppercased, colon-separated bytes).

### Step 6 — Update the printed setup card

The captive-portal `install_ca` partial at
`api/templates/partials/ca_download_section.html:31-42` renders the new
fingerprint into the trust banner that every user sees before tapping
"download". The banner reads:

> Verify the certificate fingerprint
>
> Before installing, confirm this SHA256 fingerprint matches the value
> printed on your router's setup card or screen. If they differ, do not
> install — close the page and start setup again.

If the printed card carries a stale fingerprint, every user will be told
to abort. **Reprint the card with the value from step 5 before notifying
users to re-trust.** If you do not have a printer, distribute the
fingerprint string via an out-of-band channel the user can verify
independently (signed email, in-person QR code, intranet page on a
network the user already trusts).

### Step 7 — Re-distribute the CA to every enrolled device

Every enrolled device user must walk the `/install_ca` flow again. There
are two surfaces:

| Surface | Path | When clients use it | Source |
|---|---|---|---|
| HTTPS-trusted (admin dashboard, post-trust device) | `/pki/root_ca.crt`, `/pki/ca.pem`, `/pki/ca.crt`, `/pki/ca.der` | After the admin or device already trusts the previous CA — but the previous CA is now gone. Useful only for fresh sessions where a browser is re-fetching to re-trust. | `api/routes/pki.py:233-329` |
| Pre-trust HTTP/80 (Setup AP, captive portal, devices that have lost trust) | `/ca.pem`, `/ca.der`, `/ca.cer`, `/ca.crt`, `/ca.mobileconfig` | The default path after a rotation. Devices that previously trusted the old Root will see TLS errors on HTTPS, so the HTTP/80 portal is how they recover. | `api/network/captive_portal/ca_downloads.py:49-82` |

Both surfaces emit the `X-CA-Fingerprint: sha256:<hex>` header so a
script-driven install can verify the binding before importing. Encourage
users to compare the banner value, the response header, and the printed
setup card — three independent witnesses to the same string.

The user-facing installation flow (PIN + WebAuthn handshake, then the
install_ca page) is documented in `docs/operations/onboarding.md`.

**Admin client certificates do not survive a rotation.** Every admin `.p12`
was signed by the previous Intermediate; after the new chain is in place each
admin re-enrols through the setup wizard (or logs in with a passkey, which is
unaffected) and re-imports the new file on every device — computer, phone,
YubiKey PIV slot, offline USB copy. The per-platform import steps live in
`docs/security/admin-certificate-install.md`.

#### Remove the previous anchor first (PKI-25-18)

Installing the new Root is only half of it. Since 2026-09-18 each generation
carries an eight-hex tag in its CN — `CN=gadnet.pl Root CA (a3f19c02)`,
derived from the Root's Subject Key Identifier — so the old and new anchors
are told apart by name. Before 2026-09-18 both generations were simply
`CN=gadnet.pl Root CA`, which is why a client could hold two anchors that
differed only by key.

That matters because the platform trust stores resolve issuers by name:

| Platform | What a leftover anchor does | Removal |
|---|---|---|
| Windows | CryptoAPI builds paths by issuer name, so the stale anchor can win and the signature check then fails | `certutil -store -user Root`, `certutil -delstore -user Root <thumbprint>` (and the machine store without `-user`) |
| Android | The user CA store keys on the subject | Settings > Security > Encryption and credentials > Trusted credentials > User |
| iOS / iPadOS | Reinstalling the profile **replaces** the old one, because `PayloadIdentifier` is deliberately constant — no manual removal needed. But trust must be re-enabled: Settings > General > About > Certificate Trust Settings | Settings > General > VPN and Device Management, if a profile must go |
| macOS | Keychain keeps both; the older one can be picked | Keychain Access > System > delete the older certificate |

A client that still fails after installing the new Root has, in order of
likelihood: a stale anchor of the same name still installed, an iOS trust
toggle not switched on, or a Windows install that landed somewhere other than
Trusted Root Certification Authorities. `GET /pki/selftest` on the router
distinguishes those (a client-side problem) from a device-side mismatch: it
reports whether the served chain validates against the CA on disk and whether
`/ca.crt` hands out that same Root.

## Audit signals to monitor

Tail `/var/log/gadnet/audit.log` (or your SIEM equivalent) during and
after the rotation. Two events are load-bearing:

| `event_type` | Severity | Source | Expected on a normal rotation? |
|---|---|---|---|
| `ca_keys_restored` | critical | `api/certificates/internal_ca.py:2865` | NO. Fires from `restore_ca_keys()`. Presence means the runbook diverged into the recovery path below. |
| `certificate_revoked` | medium | `api/certificates/internal_ca.py:2302` | OPTIONAL. Per-serial event from `revoke_certificate()`. Appears only if you chose to revoke specific old leaf certs as part of cleanup. The rotation primitive itself (delete + restart) does not revoke leaf certs. |

If `ca_keys_restored` fires unexpectedly, escalate immediately — the trust
anchor was swapped without going through the rotation steps above.

## Recovery if rotation fails

If step 4's `rc-service gadnet start` fails to bring the service up, or if
post-rotation HTTPS handshakes are silently broken in a way you cannot
diagnose, restore the previous CA from the backup directory captured in
step 2.

```sh
# From an admin shell with the service running, call the restore helper.
# The exact CLI / API surface depends on your build; the underlying call is:
#   await ca_manager.restore_ca_keys(backup_id)
# at api/certificates/internal_ca.py:2764.
```

The function returns a `dict` with `success`, `backup_id`, `restored_files`,
and — per PKI-MED-11 — an explicit:

```json
{
  "warning": ".keypass missing — operator must re-enter the CA-key passphrase ...",
  "requires_passphrase_reentry": true
}
```

if `.keypass` is absent post-restore. When that flag is set, every CA-signing
operation will fail with a key-decryption error until the operator writes
the original passphrase to `/etc/gadnet/ca/.keypass` (mode 0640, owner
gadnet:gadnet). Supply the passphrase out-of-band — it is intentionally
not in the backup.

A successful restore emits the `ca_keys_restored` audit event noted above.
That event is the canonical signal that the trust anchor has been swapped,
visible to any downstream SIEM. After a recovery restore, **the printed
setup card from step 6 is wrong** — the fingerprint from step 5 referred
to the failed new CA, not the restored one. Re-run step 5 and reprint.

## Operator FAQ

### Do I need to revoke the old Root before rotating?

No. Deletion is the rotation primitive. The router stops offering the old
fingerprint at `http://router/ca.pem`, and any leaf cert whose AIA points
at the old Intermediate is no longer chainable. Revocation is only useful
for a CA that remains reachable; a deleted CA cannot answer.

The `revoke_certificate()` helper at `api/certificates/internal_ca.py:2302`
remains useful for revoking specific leaf certs whose private keys you
believe were exposed independently of the Root rotation — but those are
separate operational decisions.

### Why does the browser still warn after the user installs the new CA?

The most common cause is that the install **silently failed**. iOS and
some Android builds present a "profile installed" toast even when the
trust step was deferred or skipped; the user assumes success and tries
to continue.

The `install_ca` page handles this by running an HTTPS HEAD probe before
the "continue" button advances the user (UI-TRUST-02 at
`api/static/js/install-ca.js`, around line 419 — `method: 'HEAD'`). If
the TLS handshake is rejected (the browser does not yet trust the new
Root), the script reveals a `#continue-fallback` info-box with re-install
instructions. Tell users to look for that box; if it appears, re-walk the
install flow. If the box does not appear and the warning persists, the
user is on the wrong network (no longer connected to the router) — verify
SSID first.

### How do I avoid having to do this for the next rotation?

Schedule rotation in advance of the 5-year Intermediate validity expiry
(see "When to run this runbook"). The runbook target is to rotate at +90 d
before expiry; that gives you a window to handle any user who only
re-trusts on next visit. Future PKI-LOW-01 follow-up may shorten the
Intermediate validity to 3 years to make this cycle more frequent and
therefore more rehearsed; track the audit report for status.

## Cross-references

- `audit-reports/pki-cert-audit-2026-09-17.md` — PKI-HIGH-03 (AKI on Root),
  PKI-MED-11 (`.keypass` excluded from backup), PKI-LOW-01 (Intermediate
  validity), UI-TRUST-01 / UI-TRUST-02 (fingerprint banner + HEAD probe).
- `audit-reports/_fix-progress.md` — authoritative status of each finding.
- `docs/operations/disaster-recovery.md` — Scenario C uses the same
  `restore_ca_keys` primitive after full SD-card loss.
- `docs/operations/onboarding.md` — first-boot CA distribution flow,
  reused after every rotation.
- `api/certificates/internal_ca.py` — `ensure_ca_infrastructure`,
  `_create_root_ca`, `_create_intermediate_ca`, `backup_ca_keys`,
  `restore_ca_keys`, `revoke_certificate`.
- `api/routes/pki.py` — `compute_root_ca_fingerprint`, HTTPS-trusted CA
  download endpoints, OCSP responder.
- `api/network/captive_portal/ca_downloads.py` — pre-trust HTTP/80 CA
  download aliases.
