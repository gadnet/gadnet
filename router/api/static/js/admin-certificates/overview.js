import { apiFetch, esc, formatDate, formatRelative, statusBadge, t } from './shared.js';

let dirty = false;
let busHandle = null;

const CACHE_OPTS = { storage: 'session' };
const CACHE_KEY = 'certs:status';

function mockOn() {
    return !!(window.MockDataService && window.MockDataService.useMockData);
}

function renderCACard(el, data) {
    if (!el) return;
    if (!data || !data.exists) {
        el.innerHTML = statusBadge('missing') + `<p class="ca-card__message">${esc(t('admin.certs.ca.notInitialized', 'CA not initialized'))}</p>`;
        return;
    }
    if (data.error) {
        el.innerHTML = statusBadge('error') + `<p class="ca-card__message">${esc(data.error)}</p>`;
        return;
    }
    el.innerHTML = `
        ${statusBadge(data.status)}
        <div class="ca-card__details">
            <div class="ca-detail"><span class="label">${esc(t('admin.certs.ca.subject', 'Subject'))}</span><span class="value value--wrap">${esc(data.subject || t('admin.certs.notAvailable', 'N/A'))}</span></div>
            <div class="ca-detail"><span class="label">${esc(t('admin.certs.ca.validUntil', 'Valid Until'))}</span><span class="value">${esc(formatDate(data.not_valid_after))}</span></div>
            <div class="ca-detail"><span class="label">${esc(t('admin.certs.ca.daysRemaining', 'Days Remaining'))}</span><span class="value">${esc(data.days_remaining ?? t('admin.certs.notAvailable', 'N/A'))}</span></div>
            <div class="ca-detail"><span class="label">${esc(t('admin.certs.ca.keySize', 'Key Size'))}</span><span class="value">${esc(data.key_size || t('admin.certs.notAvailable', 'N/A'))} bit</span></div>
            <div class="ca-detail"><span class="label">${esc(t('admin.certs.ca.algorithm', 'Algorithm'))}</span><span class="value">${esc(data.signature_algorithm || t('admin.certs.notAvailable', 'N/A'))}</span></div>
        </div>`;
}

function applyCAStatus(data, meta) {
    if (window.PageFreshness) window.PageFreshness.markFrom(meta);
    renderCACard(document.getElementById('root-ca-status'), data.root_ca);
    renderCACard(document.getElementById('intermediate-ca-status'), data.intermediate_ca);
    const statsEl = document.getElementById('cert-stats');
    if (statsEl) {
        statsEl.innerHTML = `
            <div class="ca-detail"><span class="label">${esc(t('admin.certs.ca.certificatesIssued', 'Certificates Issued'))}</span><span class="value">${esc(data.certificates_issued)}</span></div>
            <div class="ca-detail"><span class="label">${esc(t('admin.certs.ca.infrastructure', 'Infrastructure'))}</span><span class="value">${esc(data.infrastructure_ready ? t('admin.certs.ca.ready', 'Ready') : t('admin.certs.ca.notReady', 'Not Ready'))}</span></div>`;
    }
}

async function loadCAStatus(signal) {
    if (!mockOn() && window.InstantCache) {
        const painted = window.InstantCache.hydrate(CACHE_KEY, applyCAStatus, CACHE_OPTS);
        if (painted && window.InstantCache.read(
            CACHE_KEY,
            Object.assign({}, CACHE_OPTS, { maxAgeSeconds: window.InstantCache.swrFloorSeconds() })
        )) {
            return;
        }
    }
    try {
        const data = await apiFetch('/ca/status', { signal });
        applyCAStatus(data);
        if (!mockOn() && window.InstantCache) {
            window.InstantCache.store(CACHE_KEY, data, CACHE_OPTS);
        }
    } catch (e) {
        if (e && e.name === 'AbortError') return;
        const root = document.getElementById('root-ca-status');
        if (root) root.textContent = t('admin.certs.errorWith', 'Error: {error}', { error: e.message });
    }
}

function severityTitle(sev) {
    switch (sev) {
    case 'critical': return t('admin.certs.expiry.critical', 'Critical: certificate has expired (<0 days remaining)');
    case 'high': return t('admin.certs.expiry.high', 'High: expires in fewer than 30 days');
    case 'medium': return t('admin.certs.expiry.medium', 'Medium: expires in fewer than 90 days');
    default: return t('admin.certs.expiry.low', 'Low: expires in 90+ days');
    }
}

async function loadExpirationStatus(signal) {
    const el = document.getElementById('expiry-status');
    if (!el) return;
    try {
        const data = await apiFetch('/expiration/status', { signal });
        if (!data.certificates || data.certificates.length === 0) {
            el.innerHTML = `<div class="empty-state">${esc(t('admin.certs.expiry.none', 'No certificates monitored'))}</div>`;
            return;
        }
        el.innerHTML = data.certificates.map(c => {
            const sev = c.severity || 'low';
            const title = severityTitle(sev);
            return `
            <div class="expiry-item">
                <span class="expiry-name">${esc(c.name || t('admin.certs.unknown', 'Unknown'))} <span class="cert-type cert-type-${esc(c.type || 'server')}">${esc(c.type || '')}</span></span>
                <span class="status-badge ${c.status === 'valid' ? 'status-healthy' : 'status-expired'}">${esc(c.status === 'valid' ? t('admin.certs.expiry.valid', 'VALID') : (c.status === 'expired' ? t('admin.certs.status.expired', 'EXPIRED') : (c.status || t('admin.certs.status.unknown', 'UNKNOWN')).toUpperCase()))}</span>
                <span class="expiry-days expiry-severity-${esc(sev)}" title="${esc(title)}">${esc(c.days_until_expiry != null ? t('admin.certs.domains.daysShort', '{days}d', { days: c.days_until_expiry }) : t('admin.certs.notAvailable', 'N/A'))}</span>
            </div>`;
        }).join('');
    } catch (e) {
        if (e && e.name === 'AbortError') return;
        el.textContent = t('admin.certs.errorWith', 'Error: {error}', { error: e.message });
    }
}

const ACTIVITY_ICON = {
    revoked: '/static/images/icons/18/shield-off.png',
    renew_failed: '/static/images/icons/18/alert-circle.png',
};
const ACTIVITY_ICON_EVENTS = new Set(['revoked', 'renew_failed']);

function activityLabel(type) {
    switch (type) {
    case 'issued': return t('admin.certs.activity.issued', 'Certificate issued');
    case 'revoked': return t('admin.certs.activity.revoked', 'Certificate revoked');
    case 'renew_failed': return t('admin.certs.activity.renewFailed', 'Auto-renew failed');
    case 'ca_backup': return t('admin.certs.activity.caBackup', 'CA backup created');
    default: return type;
    }
}

function pushActivityEvent(events, raw) {
    if (!raw || !raw.ts) return;
    if (Number.isNaN(Date.parse(raw.ts))) return;
    events.push(raw);
}

function buildActivity(certListData, backupsData, localListData) {
    const events = [];

    for (const c of (certListData?.certificates || [])) {
        const status = c.status || 'active';
        if (status === 'revoked') {
            pushActivityEvent(events, {
                type: 'revoked',
                severity: 'warning',
                ts: c.revoked_at || c.issued_date,
                cn: c.common_name,
                serial: c.serial_number,
            });
        } else {
            pushActivityEvent(events, {
                type: 'issued',
                severity: 'info',
                ts: c.issued_date,
                cn: c.common_name,
                serial: c.serial_number,
            });
        }
    }

    for (const r of (localListData?.records || [])) {
        if (r.auto_renew_failed_at) {
            pushActivityEvent(events, {
                type: 'renew_failed',
                severity: 'high',
                ts: r.auto_renew_failed_at,
                cn: r.domain,
                serial: r.cert_serial,
            });
        }
    }

    for (const b of (backupsData?.backups || [])) {
        pushActivityEvent(events, {
            type: 'ca_backup',
            severity: 'info',
            ts: b.created_at || b.timestamp,
            label: b.id || b.timestamp,
        });
    }

    events.sort((a, b) => Date.parse(b.ts) - Date.parse(a.ts));
    return events.slice(0, 10);
}

function renderActivity(events) {
    const el = document.getElementById('activity-feed');
    if (!el) return;
    if (events.length === 0) {
        el.innerHTML = `<li class="activity-feed__empty">${esc(t('dashboard.activity.empty', 'No recent activity'))}</li>`;
        return;
    }
    el.innerHTML = events.map(ev => {
        const label = activityLabel(ev.type);
        const subject = ev.cn || ev.label || ev.serial || '';
        const sev = ev.severity || 'info';
        const sevCls = ` activity-feed__item--${esc(sev)}`;
        const indicator = ACTIVITY_ICON_EVENTS.has(ev.type)
            ? `<img src="${ACTIVITY_ICON[ev.type]}" alt="" class="icon-png activity-feed__icon" aria-hidden="true">`
            : `<span class="activity-feed__dot activity-feed__dot--${esc(sev)}" aria-hidden="true"></span>`;
        return `
            <li class="activity-feed__item${sevCls}">
                ${indicator}
                <span class="activity-feed__label">${esc(label)}</span>
                ${subject ? `<span class="activity-feed__subject">${esc(subject)}</span>` : ''}
                <time class="activity-feed__time" datetime="${esc(ev.ts)}">${esc(formatRelative(ev.ts))}</time>
            </li>`;
    }).join('');
}

async function loadRecentActivity(signal) {
    const el = document.getElementById('activity-feed');
    if (!el) return;
    try {
        const settle = (p) => p.then(v => v).catch(() => null);
        const [certs, backups, local] = await Promise.all([
            settle(apiFetch('/list?limit=50&offset=0', { signal })),
            settle(apiFetch('/ca/backups', { signal })),
            settle(apiFetch('/list', { base: '/admin/api/certificates/local', signal })),
        ]);
        renderActivity(buildActivity(certs, backups, local));
    } catch (e) {
        if (e && e.name === 'AbortError') return;
        el.innerHTML = `<li class="activity-feed__empty">${esc(t('admin.certs.activity.loadFailed', 'Failed to load activity: {error}', { error: e.message }))}</li>`;
    }
}

async function loadAll(signal) {
    await Promise.all([
        loadCAStatus(signal),
        loadExpirationStatus(signal),
        loadRecentActivity(signal),
    ]);
    if (window.PageFreshness) window.PageFreshness.mark();
}

function subscribeBusOnce(bus) {
    if (busHandle || !bus) return;
    const markDirty = () => { dirty = true; };
    bus.on('ca:backup-created', markDirty);
    bus.on('ca:restored', markDirty);
    bus.on('cert:revoked', markDirty);
    bus.on('cert:issued', markDirty);
    bus.on('mtls:toggled', markDirty);
    busHandle = true;
}

export default {
    async activate(ctx) {
        subscribeBusOnce(ctx && ctx.bus);
        dirty = false;
        await loadAll(ctx && ctx.signal);
    },
    async refresh(ctx) {
        dirty = false;
        await loadAll(ctx && ctx.signal);
    },
};
