# Runbook — diagnose slow admin-panel tab loads

**Last reviewed:** 2026-05-23 (Phase 1 admin-slow-load instrumentation shipped)
**Audience:** operators investigating "every admin tab loads slowly on
first click" reports. Once a dominant cause is identified here, Phase 2
will ship the targeted fix — this runbook is the diagnostic surface, not
the remediation.
**Companion docs:** `docs/security/pqc-posture.md` (TLS layer, separate
problem), `audit-reports/backend-perf-audit.md` (if it exists for the
release), `.claude/plans/ka-da-zak-dka-to-bardzo-rosy-treehouse.md` (the
plan that produced this instrumentation).

GADNET emits per-request latency telemetry on every `/admin/api/*` call:

1. **`Server-Timing` response header** — breaks wall-clock into `mw_before`
   / `handler` / `redis` (with op count) / `mw_after` / `total` / optional
   `sched` (scheduler-tick collision).
2. **`perf:admin_slowlog` audit events** — emitted when `total_ms` exceeds
   `ADMIN_SLOWLOG_MS` (default 400 ms). Carry the same breakdown plus the
   top-3 slowest Redis ops by key + duration.
3. **`gadnet_client_perf_seconds` Prometheus histogram** — RUM marks
   shipped by `api/static/js/core/perf-tracer.js`. `metric=time_to_tab_load`
   gives client-side end-to-end time per admin endpoint.

Each section below maps one observation to the dominant cause and to a
Phase 2 fix candidate.

## Path 1 — Single slow request (DevTools, 30 seconds)

Open the admin panel in Chrome → F12 → **Network** tab → click any slow
admin tab. Pick the offending `/admin/api/...` request → **Timing** tab →
**Server Timing** section.

You will see lines like:

```
mw_before     12.30 ms
handler      180.50 ms
redis         92.00 ms   "14 ops"
mw_after       0.00 ms
total        205.40 ms
sched         42.30 ms   "snapshot@active"
```

Read the dominant segment:

| Dominant | Pattern | Cause | Phase 2 fix |
|---|---|---|---|
| `redis` ≥ 50% of total, **≥40 ops** | **A — N+1 in handler** | Handler iterates a list and does per-key `db.get` | Pipeline / `mget`, batch the Redis hop |
| `redis` ≥ 50% of total, **<10 ops** | **D — Redis pool exhaustion** | Few ops but each waits on `REDIS_MAX_CONNECTIONS=20` | Bump pool size in `DatabaseConfig.REDIS_MAX_CONNECTIONS` to `min(50, 2× concurrent admin)` |
| `handler` dominates, `redis` is small | **F — CPU work in handler** | In-memory filter / Pydantic validation on huge list | Paginate at the Redis SCAN level, drop unused `response_model` overhead |
| `mw_before` > 30 ms | **B — middleware stack weight** | Inner middleware (CSRF, replay, integrity prefetch) each hit Redis | Audit the 18-layer stack; consider `Cache-Control: stale-if-error` |
| `sched=…@active` present, retry several times | **C — APScheduler collision** | Snapshot worker (5 s cadence) holds event loop | Offload subprocess in `api/admin/snapshots/worker.py` to `to_thread` |
| All segments small, but client reports "slow" | **G — client side** | Network, TLS handshake, parsing | Check the *Connection Start* + *TTFB* lines above Server-Timing |

## Path 2 — Population-level pattern (audit log, 5 minutes)

Use this when you cannot reliably reproduce the user's complaint but want
to know what shape the slowdowns have in production.

```bash
# All slow admin requests in the last hour, grouped by endpoint:
redis-cli ZREVRANGEBYSCORE audit-log:by_time \
  +inf $(date -d '1 hour ago' +%s) \
  WITHSCORES \
| awk 'NR%2==1' \
| xargs -I{} redis-cli GET audit-log:{} \
| jq -r 'select(.event_type=="perf:admin_slowlog") |
         "\(.details.path) \(.details.total_ms) \(.details.redis_ops)"' \
| sort -k2 -rn | head -20
```

Sample output:

```
/admin/api/devices                  812.4   54
/admin/api/devices                  701.1   48
/admin/api/audit/logs               650.8    3
/admin/api/zones                    420.5    7
```

Read the row shape:

- **`/admin/api/devices` 812 ms / 54 ops** → Pattern A (N+1). Phase 2:
  pipeline / cache.
- **`/admin/api/audit/logs` 650 ms / 3 ops** → Pattern F (CPU-heavy
  handler). Phase 2: paginate, drop in-memory filter.
- **`/admin/api/zones` 420 ms / 7 ops** when `mw_before_ms > 30 ms` →
  Pattern B (middleware stack). Phase 2: pool bump.

### Pattern C verification (scheduler-tick collision)

The collision flag is the easiest to read because it is binary:

```bash
redis-cli ZREVRANGEBYSCORE audit-log:by_time +inf $(date -d '6 hours ago' +%s) \
| xargs -I{} redis-cli GET audit-log:{} \
| jq -r 'select(.event_type=="perf:admin_slowlog" and .details.during_scheduler_tick != null) |
         "\(.details.during_scheduler_tick.job_id) \(.details.total_ms)"' \
| sort | uniq -c | sort -rn
```

Sample output:

```
  42 snapshot 750
  11 device_discovery 410
   3 ip_zone_reconciler 580
```

> If `snapshot` appears in ≥ 30% of slow rows, the **admin snapshot worker
> (5 s cadence)** is the dominant cause. Phase 2 fix is in
> `api/admin/snapshots/worker.py:48-156` — wrap the 3× subprocess calls in
> `asyncio.to_thread`, raise the cadence to 15-30 s under the
> `admin:active_last_5min` gate that already exists in
> `api/admin/dashboard_prewarm.py`.

## Path 3 — Per-tab aggregate (Prometheus / RUM, 1 minute)

```promql
# Top-5 slowest admin tabs (client-side p95) over the last 4 hours:
topk(5,
  histogram_quantile(
    0.95,
    sum by (page, le)(
      rate(gadnet_client_perf_seconds_bucket{metric="time_to_tab_load"}[4h])
    )
  )
)
```

The `page` label carries the API endpoint path (e.g. `/admin/api/devices`,
`/admin/api/zones`). Numeric IDs and UUIDs are collapsed to `{id}` by
`_normalise_page` in `api/admin/routes/rum.py:131-148`.

If client p95 is far above server `total_ms`, the bottleneck is **between**
the server and the browser (TLS handshake, network, response decompression).
Check **Path 1** *Connection Start* / *TTFB* and the SW `X-SW-Cache-Status`
header.

## Path 4 — Knobs (`config/system.conf`)

| Knob | Default | Purpose |
|---|---|---|
| `ADMIN_SERVER_TIMING_ENABLED` | `true` | Emit the `Server-Timing` header at all |
| `ADMIN_SLOWLOG_MS` | `400` | Threshold (ms) above which a request emits `perf:admin_slowlog` |
| `ADMIN_SLOWLOG_AUDIT_ENABLED` | `true` | Toggle just the audit emit; the header keeps working |
| `REDIS_OP_SLOWLOG_MS` | `30` | Per-op floor; ops faster than this never appear in `redis_top` but still count in `redis_ops` |

To silence the audit emit after diagnosis (the audit log is space-bound on
the SD card):

```bash
# /etc/gadnet/system.conf overlay
export ADMIN_SLOWLOG_AUDIT_ENABLED="false"
rc-service gadnet restart
```

The header stays live; restart-free toggling is not supported because the
knob is read at request time but the Pydantic config is cached for the
lifetime of the process.

### Path 4b — Client warm-up knobs

The admin SPA warms itself on load (page shells + each route's primary JSON).
That traffic shares the **single** uvicorn worker with the operator's own
requests, so an over-eager warm shows up as slowness rather than speed.

| Knob | Default | Purpose |
|---|---|---|
| `UI_SHELL_BULK_WARM_ENABLED` | `true` | One `/admin/api/shells` call seeds every page shell |
| `UI_DATA_BULK_WARM_ENABLED` | `true` | Also warm each route's primary JSON. `false` keeps shells + hover prefetch, drops ~15 per-route passes |
| `UI_IDLE_WARM_SPACING_MS` | `300` | Delay between consecutive warm fetches (**milliseconds**). Raise to make warming yield more |
| `UI_DATA_PREFETCH_ENABLED` | `true` | Master switch for hover/idle JSON prefetch |

**Signature of a warm-up stampede** (what 2026-07-29 looked like): groups of
requests in `http_access.log` with near-identical multi-minute durations,
all completing at the same instant — 227 s / 226 s, then 180 s / 180 s.
Identical durations mean queueing, not slow handlers. Cross-check
`api.log` for a burst of ~20 `GET /admin/<page>` renders immediately
before them.

Two fixes landed 2026-07-30, so this signature should not recur:

- The idle warm is now gated on `bulkWarmShells()` completing. Previously
  they raced (`/admin/api/shells` measured 9.2 s vs the warm's 5 s
  `requestIdleCallback` timeout), so the idle pass re-rendered all ~20
  shells individually — the exact work the bulk call exists to avoid.
- The first data-warm pass no longer runs un-spaced, and any warm in
  flight aborts on navigation (`abortIdleWarm` in `admin-router.js`).

If it recurs anyway, set `UI_DATA_BULK_WARM_ENABLED="false"` first — it is
the largest single source of warm volume.

## Path 5 — Disable everything fast

If the instrumentation itself becomes the perf problem (it should not —
overhead is sub-microsecond per request when `_aggregator` ContextVar is
None outside `/admin/api/*`):

```bash
export ADMIN_SERVER_TIMING_ENABLED="false"
export ADMIN_SLOWLOG_AUDIT_ENABLED="false"
rc-service gadnet restart
```

Both flags must be flipped because `ADMIN_SERVER_TIMING_ENABLED=false`
skips the whole middleware path; the audit emit only fires from inside it.

## Phase 2 mapping

After 24-48 h of normal use the audit log + Prometheus give population
shape. Pick the dominant pattern and open a Phase 2 plan against:

- **Pattern A (N+1)** → `api/admin/routes/devices.py:329-346` (mac_cert_binding
  SCAN + per-key GET) is the first known hit. Pipeline + `mget`.
- **Pattern B (middleware)** → `api/startup/middleware_config.py` —
  consider `Cache-Control: max-age=30, stale-while-revalidate=60` on
  read-only admin GETs.
- **Pattern C (snapshot worker)** → `api/admin/snapshots/worker.py:48-156`.
  Offload to thread pool; gate behind `admin:active_last_5min`.
- **Pattern D (Redis pool)** → `api/core/config.py` `DatabaseConfig.REDIS_MAX_CONNECTIONS`
  bump from 20 → 50.
- **Pattern E (cold > warm × 10)** → add `@cached` (30-60 s) to admin
  list endpoints; invalidate via the existing SSE event bus.
- **Pattern F (CPU)** → `api/admin/routes/devices.py:248-260` in-memory
  filter before pagination.

Each pattern has its own micro-plan; do not bundle them into one sweep
unless the audit log shows two patterns co-dominant.

## Decision — no reverse proxy, no HTTP/2, no QUIC (2026-07-04)

Evaluated and rejected while fixing the 2 s tab-switch / 10-15 s
full-load report. Do not re-propose nginx (or any TLS-terminating
proxy), HTTP/2, or HTTP/3/QUIC as an admin-latency fix without new
evidence that invalidates the following:

1. **HTTP/1.1 head-of-line is not the bottleneck.** The dashboard uses
   one aggregated endpoint (`/admin/api/dashboard/aggregated`); statics
   are ETag/86400-cached and de-duped across SPA swaps; brotli+gzip and
   ORJSON are already in place. There is almost nothing for h2/h3
   multiplexing to multiplex — the measured cost is backend-side
   (middleware + auth Redis round-trips + Jinja render + cold list
   endpoints), which Server-Timing now exposes for HTML routes too.
2. **TLS serving is inseparable from the Python process.** The
   SNI-callback PQC dual-chain (ML-DSA-65 leaf on `admin-pq.gadnet`,
   `api/certificates/ssl_manager.py:362-400`), the monkey-patched
   `uvicorn.config.create_ssl_context` with hybrid PQC `set_groups`
   (`api/main.py:1558-1640`), and the admin client-cert read from the
   live transport (`api/infrastructure/middleware/admin_cert.py:563-584`)
   all live in the in-process SSLContext. A TLS-terminating proxy would
   have to reproduce the PQC chain and pass `X-Client-Cert` headers;
   TCP passthrough buys nothing.
3. **RPi5 single-worker budget.** An extra proxy adds RAM, an OpenRC
   service, and a failure domain for zero measured gain.

Also explicitly NOT doing:

- **Multi-worker uvicorn** — hard invariant (CLAUDE.md); in-process SSE
  subscriber sets, replay buffers, and module-level caches desynchronize
  across processes.
- **Service-worker HTML caching** — `sw.js` stays network-first for
  documents by design (captive-portal poisoning guard); the admin-router
  sessionStorage shell cache (`admin-router.js`, `route-html:*` keys)
  provides the instant tab switch instead.

What WAS done instead (2026-07-04): router HTML shell cache + idle
prefetch of sidebar routes, auth-probe freshness floor on SPA re-entry,
`window.GADNET_UI_PERF` knobs (`UI_*` in system.conf), auth-path user
memo (`AUTH_USER_LOOKUP_TTL_SEC`), Server-Timing widened to `/admin/*`
HTML renders, `SNAPSHOT_INTERVAL_SEC` made operator-tunable.

Second wave (same day, from production access-log evidence — every
endpoint incl. static PNGs stalled seconds in shared windows =
event-loop / Redis-queue starvation, NOT middleware cost; measured
middleware+auth floor was min 128 ms / p50 250 ms):

- network-map: removed the duplicate full-keyspace scan (topology reuses
  the request's device list), replaced per-device
  `db.keys("zone_assignment:<mac>_*")` + awaited write-on-read with one
  scan + pipelined GETs + a single write-behind pipeline
  (`api/network/ui/network_map.py`). Was 24-25 s, the #1 Redis monopolizer.
- wifi/status: 3 sources gathered concurrently, `rc-service status`
  budget 10 s → `WIFI_STATUS_RC_TIMEOUT_SEC` (2 s), result memoized for
  `WIFI_STATUS_CACHE_TTL_SEC` (10 s, invalidated on config writes /
  hostapd restarts). Was avg 10.8 s.
- periodic full sync (`database.py`): cooperative yield every 20 keys,
  `request_history_z:` / `index:session:active` registered as expected
  zsets (kills the per-cycle WARNING + pointless GETs), `snapshot:*`
  excluded from mirroring. Was a 10-19 s loop-hold every 10 min.
- /health: 5 sub-checks gathered (was serial; p50 676 ms).
- SecurityMonitoring frequency check: 4 serial Redis ops → 1 gather
  round-trip on every monitored request (`api/security/monitor.py`).
- NOT done: /static early-exit from outer middleware — measured baseline
  (min 1 ms / p50 61 ms) shows statics were starvation victims, not
  middleware victims; `SecurityMiddleware` already exempts `/static/`.
