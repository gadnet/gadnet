'use strict';
const assert = require('node:assert/strict');
const path = require('node:path');
require(path.resolve(__dirname, '../../router/api/static/js/dashboard-snapshot.js'));
const Snapshot = globalThis.GadnetDashboardSnapshot;
const snapshot = new Snapshot(), start = 1700000000000;
assert.equal(snapshot.accept({ dns_summary: { unavailable: true } }, start).dns_summary.unavailable, true);
let value = snapshot.accept({
    dns_summary: { blocked_24h: 462, queries_24h: 42848 }, blocked_today: 0,
    ai_summary: { enabled: true, queries_today: 7157, blocked_today: 2 },
    security_summary: { metrics_available: true, failed_auth_24h: 2, anomaly_available: true, anomaly_active: 0 },
    health_checks: { checks: { firewall: { status: 'healthy' }, redis: { status: 'healthy' } } }
}, start);
assert.deepEqual(value._retained_panels, []);
value = snapshot.accept({ dns_summary: { unavailable: true }, blocked_today: null, ai_summary: { unavailable: true } }, start + 20000);
assert.equal(value.dns_summary.blocked_24h, 462);
assert.equal(value.blocked_today, 0, 'a prior zero is retained without being fabricated');
assert.equal(value.ai_summary.queries_today, 7157);
assert.equal(value._data_freshness.dns_summary.last_success_at, start);
assert.equal(value._data_freshness.dns_summary.stale, true);
value = snapshot.accept({ dns_summary: { unavailable: true } }, start + 40000);
assert.equal(value._data_freshness.dns_summary.last_success_at, start, 'repeated failures never reset the timestamp');
value = snapshot.accept({ dns_summary: { blocked_24h: 0, queries_24h: 50000 } }, start + 50000);
assert.equal(value.dns_summary.blocked_24h, 0);
assert.equal(value._data_freshness.dns_summary.stale, false);
assert.equal(value._data_freshness.dns_summary.last_success_at, start + 50000);
value = snapshot.accept({ ai_summary: { enabled: false } }, start + 60000);
assert.equal(value.ai_summary.enabled, false, 'a real policy change must replace cached measurements');
value = snapshot.accept({ security_summary: { metrics_available: false, anomaly_available: true, anomaly_active: 381, anomaly_severity: { critical: 9 } } }, start + 70000);
assert.equal(value.security_summary.anomaly_active, 381, 'a fresh critical result wins even when another source failed');
assert.equal(value.security_summary.failed_auth_24h, 2);
assert.equal(value._data_freshness.security_summary.stale, true);
value = snapshot.accept({ security_summary: { unavailable: true } }, start + 80000);
assert.equal(value.security_summary.anomaly_active, 381, 'a later timeout must not resurrect an older all-clear reading');
value = snapshot.accept({ health_checks: { checks: { firewall: { status: 'unhealthy' } } } }, start + 90000);
assert.equal(value.health_checks.checks.firewall.status, 'unhealthy', 'confirmed failures remain visible');
assert.equal(value.health_checks.checks.redis.status, 'healthy');
assert.equal(value._data_freshness.health_checks.stale, true);
const offline = snapshot.failed(value);
assert.equal(offline.security_summary.anomaly_active, 381, 'a complete fetch failure keeps the latest critical reading');
assert.ok(offline._retained_panels.includes('dns_summary'));
const hydrated = new Snapshot().accept(JSON.parse(JSON.stringify(value)), start + 100000);
assert.equal(hydrated._data_freshness.health_checks.last_success_at, start, 'cache hydration preserves the real reading time');
const independent = new Snapshot().accept({ dns_summary: { unavailable: true } }, start);
assert.equal(independent.dns_summary.blocked_24h, undefined, 'dashboard instances do not share history');
console.log(JSON.stringify({ status: 'passed', checks: ['no fabricated readings', 'partial failures', 'zero values', 'recovery', 'policy changes', 'critical updates', 'timestamps', 'cache hydration', 'isolated instances'] }));
