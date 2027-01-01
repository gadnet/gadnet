# Runbook — verify PQC is live on `admin.gadnet`

**Last reviewed:** 2026-05-17 (sweep n+2 — AWAITING_CLIENTS verdict, fail-loud PQ listener misconfig)
**Audience:** admin operators verifying that hybrid post-quantum TLS is
actually being negotiated on the live router (not just compiled in).
**Companion docs:** `docs/security/pqc-posture.md` (what is shipped),
`docs/security/pq-leaf-operator-guide.md` (opt-in PQ leaf flow),
`audit-reports/pqc-expansion-roadmap.md` (T0/T1/T2 tier map).

GADNET ships TLS 1.3 hybrid key exchange:
`X25519MLKEM768` + `SecP256r1MLKEM768` (+ `SecP384r1MLKEM1024` when
OpenSSL exposes `mlkem1024`). Each row below answers "is PQC really
happening?" from a different angle. Use whichever path fits the audience.

## Path 1 — Admin UI (60 seconds, point-and-click)

The quickest answer for any admin.

1. Log in to `https://admin.gadnet/` with your WebAuthn credential.
2. Sidebar → **PQC Status** (between *Certificates* and *Network Map*).
3. Read the verdict card:

   | Verdict | Meaning | Action |
   |---|---|---|
   | **ACTIVE** (green) | OpenSSL ≥3.5 AND ≥50% of last-24h handshakes negotiated a hybrid PQ group | None. |
   | **PRISTINE** (blue) | OpenSSL ≥3.5, PQ CA bring-up healthy, but no handshakes have been recorded in the last 24h | Reload this page over TLS 1.3 — your handshake will record into the next aggregation tick. PRISTINE is the expected first-boot state. |
   | **AWAITING_CLIENTS** (blue) | OpenSSL ≥3.5, CA healthy, handshakes recorded, but **zero** of them negotiated a hybrid PQ group | None today. Mass-market browsers (Chrome <124, Firefox <132, Safari pre-iOS 18) have not shipped hybrid-PQ KeyShare in `ClientHello` yet, so 0% is the expected baseline. The verdict flips to ACTIVE automatically as clients adopt support — projection 2026–2027. |
   | **DEGRADED** (yellow) | OpenSSL ≥3.5, CA healthy, **≥1** hybrid handshake observed but <50% of the last-24h mix is hybrid — *or* Redis aggregation is unavailable | Open browser DevTools (Path 2) — confirm hybrid for your own session. Audit traffic mix in Path 3-A; investigate which clients regressed (e.g. legacy LDAP integrations on classical-only). If Redis is the culprit, check Path 4. |
   | **INACTIVE** (red) | OpenSSL <3.5 — hybrid groups unavailable at the libssl layer | Verify the image build pulled `openssl@edge-main>=3.5.0` per the vendor exception in `CLAUDE.md` (sweep h shipped this; sweep n's `_check_openssl_pqc_posture` event would have audit-logged the regression). |
   | **FAILED** (red, pulsing) | PQ CA bring-up failed at last boot — no PQ trust anchor exists. Classical TLS keeps working; the PQ leaf chain on `admin-pq.gadnet` cannot serve. | A red banner above the verdict card carries the failure timestamp. Diagnose: `grep -E 'pqc_(ca\|leaf)_init_failed' /var/log/gadnet/audit.log`. The historical root cause was `/etc/gadnet/ca/pq/*.srl` EACCES from `openssl x509 -CAcreateserial`; the modern path uses random 159-bit serials with no `.srl` file. Re-runs at every gadnet restart — `rc-service gadnet restart` once the cause is fixed. |

   **Listener misconfig banner.** Independent of the verdict, the **PQ leaf chain** card shows a red banner when `PQ_LISTENER_ENABLED=true` but the ML-DSA-65 leaf cert is absent on disk. In that state `admin-pq.gadnet` silently serves the classical leaf, so browsers reaching the PQ hostname see a hostname-mismatch error. The lifespan emits `pq_listener_misconfigured` HIGH at every boot until resolved. Fix by either provisioning the PQ leaf (see `docs/security/pq-leaf-operator-guide.md`) or setting `PQ_LISTENER_ENABLED=false` until the leaf is ready.

4. The page also shows: linked OpenSSL version, advertised TLS 1.3 group
   order, last-24h handshake breakdown by group, and the PQ leaf chain
   opt-in state. Auto-refreshes every 30 seconds.

## Path 2 — Browser DevTools (30 seconds, your own session)

Confirms that the connection in *your hand* uses hybrid PQ. No router
access needed.

### Chrome / Chromium / Edge

1. Open `https://admin.gadnet/` in a fresh tab.
2. Press `F12` → **Security** panel (in older Chrome: DevTools →
   three-dot menu → "More tools" → "Security").
3. Click the page entry in the left sidebar.
4. Read **"Connection — secure (strong TLS 1.3)"**. The expanded panel
   shows the key-exchange group name, e.g.:

   ```
   The connection is encrypted and authenticated using
   TLS 1.3, X25519MLKEM768, and AES_256_GCM.
   ```

   `X25519MLKEM768` (or `SecP256r1MLKEM768`, or `SecP384r1MLKEM1024`)
   = hybrid PQ. `X25519` / `P-384` / `P-256` alone = classical fallback.

### Firefox

1. `about:preferences#privacy` → scroll to "Certificates" — confirms
   the GADNET Root CA is installed.
2. On `https://admin.gadnet/`: click the padlock → **Connection
   secure** → **More information** → **Security** tab.
3. Look for the "Technical Details" line — Firefox 132+ includes the
   negotiated group name in the connection summary.

### Safari (macOS / iOS 18+)

1. Safari → Develop menu → Web Inspector → **Network** tab.
2. Reload `https://admin.gadnet/`.
3. Click any request → **Security** sub-tab — TLS version and named
   group appear under "Connection".

## Path 3 — CLI (for operators, automation, CI)

### A. Posture summary via the endpoint

```bash
# From a host that holds an admin session cookie:
curl -k --cookie "$ADMIN_COOKIE_JAR" \
    https://admin.gadnet/admin/api/pqc/status \
    | jq '{verdict, ratio: .handshakes_24h.hybrid_pqc_ratio,
           total: .handshakes_24h.total,
           openssl: .openssl.version}'
```

Expected:

```json
{
  "verdict": "ACTIVE",
  "ratio": 0.987,
  "total": 1247,
  "openssl": "OpenSSL 3.5.0 1 Feb 2025"
}
```

The full JSON also carries `tls_groups.advertised` (the runtime allowlist
including `SecP384r1MLKEM1024` if the linked OpenSSL exposes it),
`tls_groups.p384_hybrid_active`, and the per-group breakdown in
`handshakes_24h.by_group`.

### B. Direct handshake probe (from the router itself)

Bypasses telemetry entirely — asks libssl directly what it would negotiate.

```bash
# On the router (SSH in as the gadnet-ops user):
echo | openssl s_client -connect localhost:8443 \
    -groups X25519MLKEM768 -tls1_3 2>&1 \
    | grep -E "Negotiated TLS|Server Temp Key|Protocol"
```

Expected:

```
Server Temp Key: X25519MLKEM768
Protocol: TLSv1.3
```

If you see `Server Temp Key: X25519` (no `MLKEM768`) instead, the linked
OpenSSL is below 3.5 — re-check Path 4 and the vendor exception table in
`CLAUDE.md` (rows `openssl@edge-main`, `python3@edge-main`).

Repeat with `-groups SecP256r1MLKEM768` and `-groups SecP384r1MLKEM1024`
to probe each hybrid individually. P-384 hybrid is only available when
OpenSSL exposes `mlkem1024` (capability-probed at module load —
`HAS_SECP384R1_MLKEM1024` in `api/certificates/ssl_manager.py`).

### C. PQ leaf chain smoke test (opt-in path only)

Only valid when `PQ_LISTENER_ENABLED=true` in `config/system.conf` AND
the ML-DSA-65 leaf chain has been provisioned (see
`docs/security/pq-leaf-operator-guide.md`).

```bash
sh /opt/gadnet/scripts/pq-listener-smoke.sh
```

Exit codes:
- `0` — PASS (hybrid TLS handshake + PQ CRL fetch + PQ OCSP all green,
  with RFC 8954 nonce echo verified)
- `1` — FAIL (drift between roadmap and runtime; stderr names the surface)
- `2` — preconditions missing (openssl/curl absent or PQ chain not on disk)
- `3` — `PQ_LISTENER_ENABLED=false` — opt-in not enabled (no-op)

### D. Audit chain integrity (so telemetry can't lie)

```bash
sh /opt/gadnet/scripts/audit-log-verify.sh
```

Confirms the SHA-3-256 hash chain over `tls_handshake` audit events is
intact (sweep m T0-7). If telemetry says `hybrid_pqc=true` but the
chain is broken, the telemetry numbers can't be trusted — re-issue Path
A to verify the runtime posture independently.

## Path 4 — Startup posture events (post-incident audit)

Two startup events land in the audit log on every boot — silence means
posture is full; presence means something regressed.

```bash
# Either Redis-backed:
redis-cli --scan --pattern 'security_event:*' \
    | xargs -I{} redis-cli get {} \
    | grep -E "pqc_posture_degraded|pqc_p384_hybrid_unavailable"

# Or the failover JSONL (when Redis is unavailable):
grep -E "pqc_posture_degraded|pqc_p384_hybrid_unavailable" \
    /var/lib/gadnet/audit-failover.jsonl
```

Interpretation:

| Event | Severity | Meaning | Action |
|---|---|---|---|
| `pqc_posture_degraded` | HIGH | Linked OpenSSL <3.5 — hybrid groups unavailable at libssl. No PQ at all. | Image-build regression. Re-pull `openssl@edge-main>=3.5.0` per `CLAUDE.md` vendor exception, rebuild image. |
| `pqc_p384_hybrid_unavailable` | LOW | OpenSSL ≥3.5 but does not expose `mlkem1024`. X25519 + P-256 hybrids still active. | CNSA-2.0 P-384 parity gap only. Acceptable; revisit at next OpenSSL rebase. |

No events at all = both probes passed at startup = full posture.

## Troubleshooting matrix

| Symptom | Likely cause | Where to look |
|---|---|---|
| Path-1 verdict is **INACTIVE** | Linked OpenSSL <3.5 | Path 4 (look for `pqc_posture_degraded` HIGH event); `apk info openssl` on the router; `image/build-lib/alpine-packages.sh:615` vendor pin |
| Path-1 verdict is **AWAITING_CLIENTS** | Server hybrid-ready; 0 of the recorded handshakes negotiated a hybrid group. Expected today — browsers are still rolling out support | Path 2 — if your *own* DevTools session shows `X25519MLKEM768`, the per-handshake aggregation reflects only completed records (your in-flight handshake is not yet in the 24h window). Otherwise, no action — verdict flips to ACTIVE once any client negotiates hybrid PQ |
| Path-1 verdict is **DEGRADED** but Path 2 (your own DevTools) shows `X25519MLKEM768` | Aggregate traffic mix is mostly classical despite ≥1 hybrid session — e.g. legacy clients dominating the window | Path 3-A — inspect `handshakes_24h.by_group` to identify which non-hybrid client is dominating |
| Path-1 verdict is **DEGRADED** AND `handshakes_24h: null` in Path 3-A | Redis unavailable; aggregation can't run | Path 4 in failover-JSONL mode; check Redis service status via OpenRC |
| Red banner under **PQ leaf chain**: *"PQ listener enabled but leaf certificate is missing on disk"* | `PQ_LISTENER_ENABLED=true` but the ML-DSA-65 leaf is absent. Browsers hitting `admin-pq.gadnet` see hostname mismatch on the classical cert | Either provision the PQ leaf (`docs/security/pq-leaf-operator-guide.md`) or set `PQ_LISTENER_ENABLED=false` in `/config/system.conf` and `rc-service gadnet restart`. Audit log will carry `pq_listener_misconfigured` HIGH until resolved |
| Path 2 (browser) shows `X25519` (not `X25519MLKEM768`) | Stale browser (Chrome <124, Firefox <132, Safari <iOS 18) — classical fallback per RFC 8446 §4.2.8 | Update the browser; the server is fine |
| Path 3-B shows `Server Temp Key: X25519` despite `-groups X25519MLKEM768` | Linked OpenSSL ignored the unknown group name (pre-3.5) | Same as INACTIVE row above |
| Path 3-C exits 3 | `PQ_LISTENER_ENABLED=false` (default) | This is the safe default per sweep l — Path-1 and Path-2 still apply for the classical SNI `admin.gadnet` |
| Path 3-C exits 2 | PQ leaf cert missing on disk | `docs/security/pq-leaf-operator-guide.md` step 4 (provisioning) |

## Cross-references

- `audit-reports/pqc-expansion-roadmap.md` — tier system (T0/T1/T2),
  what is shipped vs deferred-with-trigger
- `audit-reports/pqc-correctness-audit.md` — May 2026 audit findings
  (closure status in the quick-view table at top of that file)
- `docs/security/pqc-posture.md` §A-1 / §A-2 — phase-A static posture
- `docs/security/pq-leaf-operator-guide.md` — opt-in dual-chain serving
  (Path 3-C above)
- `api/admin/routes/pqc_status.py` — endpoint source (verdict logic +
  24h aggregation)
- `api/infrastructure/middleware/tls_handshake_telemetry.py` — per-handshake
  audit emit consumed by the endpoint
