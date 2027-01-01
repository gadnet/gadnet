/* eslint-disable no-restricted-syntax */

export const API_BASE = '/admin/api/certificates';

export function getCsrfToken() {
    const cookie = document.cookie.match(/(?:^|;\s*)__Host-csrf_token=([^;]+)/)
        || document.cookie.match(/(?:^|;\s*)csrf_token=([^;]+)/);
    if (cookie) {
        return decodeURIComponent(cookie[1]);
    }
    const el = document.getElementById('csrf-token');
    return (el && el.value) || '';
}

function buildFetchError(res, body) {
    const detail = body && (body.detail || body);
    const message = (typeof detail === 'string' && detail) || body?.detail?.message || res.statusText || t('admin.certs.requestFailed', 'Request failed');
    const err = new Error(message);
    err.status = res.status;
    err.detail = body;
    return err;
}

function _mockCertRoute(method, base, path, rawBody) {
    if (typeof window === 'undefined' || !window.MockDataService || !window.MockDataService.useMockData) {
        return undefined;
    }
    const m = window.MockDataService;
    const isLocal = base === `${API_BASE}/local`;
    const p = path.split('?')[0];
    let body = {};
    if (rawBody && typeof rawBody === 'string') {
        try { body = JSON.parse(rawBody); } catch (_e) { }
    } else if (rawBody && typeof rawBody === 'object') {
        body = rawBody;
    }

    if (method === 'GET') {
        if (isLocal && p === '/list') return m.fetch('cert-local-list', base + path);
        switch (p) {
            case '/ca/status': return m.fetch('cert-ca-status', base + path);
            case '/expiration/status': return m.fetch('cert-expiration', base + path);
            case '/list': return m.fetch('cert-list', base + path);
            case '/ca/backups': return m.fetch('cert-ca-backups', base + path);
            case '/mtls/status': return m.fetch('cert-mtls-status', base + path);
            default: return undefined;
        }
    }
    if (method === 'POST') {
        if (p === '/revoke') return m.revokeCertificate(body.serial_number);
        if (p === '/crl/regenerate') return { success: true, message: 'CRLs regenerated' };
        if (p === '/mtls/toggle') return m.toggleMtls(body.enabled);
        if (p === '/ca/backup') return m.createCaBackup();
        if (p.startsWith('/ca/restore/')) return { success: true };
        if (p === '/issue') {
            if (isLocal) return m.createLocalDomain(body);
            return {
                common_name: body.common_name || body.domain || 'custom.example',
                serial_number: '0x0C01',
                expiry_date: new Date(Date.now() + 365 * 86400000).toISOString(),
                cert_pem: '-----BEGIN CERTIFICATE-----\nMOCK-DEV-CERTIFICATE\n-----END CERTIFICATE-----',
            };
        }
        if (p.startsWith('/renew/')) return { success: true, message: 'Renewed' };
        return { success: true };
    }
    if (method === 'DELETE') {
        const custom = p.match(/^\/custom\/(.+)$/);
        if (custom) return m.revokeCertificate(decodeURIComponent(custom[1]));
        const local = p.match(/^\/local\/(.+)$/);
        if (local) return m.deleteLocalDomain(decodeURIComponent(local[1]));
        return { success: true };
    }
    return undefined;
}

async function _refreshSessionOnce() {
    try {
        const auth = (window.GadnetAuth && typeof window.GadnetAuth.refreshToken === 'function')
            ? window.GadnetAuth
            : (window.SharedAuthService && typeof window.SharedAuthService.getInstance === 'function'
                ? window.SharedAuthService.getInstance()
                : null);
        if (auth && typeof auth.refreshToken === 'function') {
            return (await auth.refreshToken()) === true;
        }
    } catch (_e) { }
    return false;
}

export async function apiFetch(path, options = {}) {
    const { base = API_BASE, headers: extraHeaders, ...rest } = options;
    const mocked = _mockCertRoute((rest.method || 'GET').toUpperCase(), base, path, rest.body);
    if (mocked !== undefined) return mocked;
    const doFetch = () => fetch(base + path, {
        ...rest,
        headers: {
            'Content-Type': 'application/json',
            'X-CSRF-Token': getCsrfToken(),
            ...extraHeaders,
        },
        credentials: 'same-origin',
    });
    let res = await doFetch();
    if (res.status === 401) {
        if (await _refreshSessionOnce()) {
            res = await doFetch();
        }
        if (res.status === 401) {
            if (window.SharedAuthService
                && typeof window.SharedAuthService._redirectToLoginOnce === 'function') {
                window.SharedAuthService._redirectToLoginOnce('session_expired');
            }
        }
    }
    if (!res.ok) {
        const body = await res.json().catch(() => ({ detail: res.statusText }));
        throw buildFetchError(res, body);
    }
    return res.json();
}

export async function apiPostMultipart(path, formData, options = {}) {
    const { base = API_BASE, headers: extraHeaders, signal } = options;
    if (typeof window !== 'undefined' && window.MockDataService && window.MockDataService.useMockData) {
        return {
            common_name: 'imported.lan',
            serial_number: '0x0D01',
            expiry_date: new Date(Date.now() + 365 * 86400000).toISOString(),
            cert_pem: '-----BEGIN CERTIFICATE-----\nMOCK-DEV-CERTIFICATE\n-----END CERTIFICATE-----',
        };
    }
    const doFetch = () => fetch(base + path, {
        method: 'POST',
        body: formData,
        credentials: 'same-origin',
        headers: { 'X-CSRF-Token': getCsrfToken(), ...extraHeaders },
        signal,
    });
    let res = await doFetch();
    if (res.status === 401 && await _refreshSessionOnce()) {
        res = await doFetch();
    }
    if (!res.ok) {
        const body = await res.json().catch(() => ({ detail: res.statusText }));
        throw buildFetchError(res, body);
    }
    return res.json();
}

export function formatDate(iso) {
    if (!iso) return t('admin.certs.notAvailable', 'N/A');
    try {
        const locale = (typeof document !== 'undefined' && document.documentElement.lang) || 'en-US';
        return new Date(iso).toLocaleDateString(locale, { year: 'numeric', month: 'short', day: 'numeric' });
    } catch (_) {
        return String(iso);
    }
}

export function formatRelative(iso) {
    if (!iso) return t('admin.certs.notAvailable', 'N/A');
    const ts = Date.parse(iso);
    if (Number.isNaN(ts)) return String(iso);
    const diff = Date.now() - ts;
    if (diff < 0) return formatDate(iso);
    const min = 60_000;
    const hr = 60 * min;
    const day = 24 * hr;
    if (diff < min) return t('admin.certs.rel.justNow', 'just now');
    if (diff < hr) return t('admin.certs.rel.minutesAgo', '{n}m ago', { n: Math.floor(diff / min) });
    if (diff < day) return t('admin.certs.rel.hoursAgo', '{n}h ago', { n: Math.floor(diff / hr) });
    if (diff < 7 * day) return t('admin.certs.rel.daysAgo', '{n}d ago', { n: Math.floor(diff / day) });
    return formatDate(iso);
}

export const esc = (typeof window !== 'undefined' && typeof window.HTMLSecurity !== 'undefined')
    ? window.HTMLSecurity.escapeHtml.bind(window.HTMLSecurity)
    : (s) => (s == null ? '' : String(s)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;')
        .replace(/`/g, '&#96;'));

const STATUS_CLASS = {
    healthy: 'status-healthy',
    warning: 'status-warning',
    expired: 'status-expired',
    error: 'status-error',
    missing: 'status-missing',
};

const STATUS_LABEL = {
    healthy: ['admin.certs.status.healthy', 'HEALTHY'],
    warning: ['admin.certs.status.warning', 'WARNING'],
    expired: ['admin.certs.status.expired', 'EXPIRED'],
    error: ['admin.certs.status.error', 'ERROR'],
    missing: ['admin.certs.status.missing', 'MISSING'],
    unknown: ['admin.certs.status.unknown', 'UNKNOWN'],
};

export function statusBadge(status) {
    const cls = STATUS_CLASS[status] || 'status-missing';
    const known = STATUS_LABEL[status || 'unknown'];
    const label = known ? t(known[0], known[1]) : String(status).toUpperCase();
    return `<span class="status-badge ${cls}">${esc(label)}</span>`;
}

export function setupDialogA11y(dialog) {
    if (!dialog || dialog.dataset.a11yWired === '1') return;
    dialog.dataset.a11yWired = '1';
    dialog.addEventListener('keydown', (e) => {
        if (e.key !== 'Tab') return;
        const focusable = dialog.querySelectorAll('button, select, input, textarea, [tabindex]:not([tabindex="-1"])');
        if (focusable.length === 0) return;
        const first = focusable[0];
        const last = focusable[focusable.length - 1];
        if (e.shiftKey && document.activeElement === first) {
            e.preventDefault();
            last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
            e.preventDefault();
            first.focus();
        }
    });
}

export const RESERVED_HOSTNAMES = new Set([
    'admin.gadnet', 'setup.gadnet', 'pki.gadnet', 'gadnet', 'gadnet.local',
    'gadnet.lan', 'admin.gadnet.lan', 'setup.gadnet.lan', 'pki.gadnet.lan', 'onboarding.gadnet.lan',
]);

export const ALLOWED_LOCAL_TLDS = ['lan', 'internal', 'home.arpa', 'gadnet'];

const DOMAIN_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
export const IPV4_RE = /^(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;

export function validateLocalDomain(raw) {
    const value = String(raw || '').toLowerCase().trim();
    if (!value) return t('admin.certs.validate.domainRequired', 'Domain is required');
    if (!DOMAIN_RE.test(value)) return t('admin.certs.validate.invalidHostname', 'Invalid hostname');
    if (RESERVED_HOSTNAMES.has(value)) return t('admin.certs.validate.reserved', 'This name is reserved');
    const onAllowed = ALLOWED_LOCAL_TLDS.some(tld => value === tld || value.endsWith(`.${tld}`)) || value.endsWith('.gadnet.local');
    if (!onAllowed) return t('admin.certs.validate.localTld', 'Hostname must end with .lan, .internal, .home.arpa, .gadnet, or .gadnet.local');
    return null;
}

export function validateFqdn(raw) {
    const value = String(raw || '').toLowerCase().trim();
    if (!value) return t('admin.certs.validate.fqdnRequired', 'FQDN is required');
    if (!DOMAIN_RE.test(value)) return t('admin.certs.validate.invalidFqdn', 'Invalid FQDN');
    if (RESERVED_HOSTNAMES.has(value)) return t('admin.certs.validate.reserved', 'This name is reserved');
    return null;
}

export function splitCsv(raw) {
    return String(raw || '')
        .split(',')
        .map(s => s.trim())
        .filter(Boolean);
}

export function formStateController(form, options = {}) {
    if (!form) throw new Error('formStateController: form is required');
    const submitBtn = options.submitBtn
        || form.querySelector('button[type="submit"]')
        || null;
    const liveStatus = options.liveStatus || null;
    let originalLabel = null;

    function fieldErrorEl(field) {
        if (!field || !field.id) return null;
        return document.getElementById(`${field.id}-err`);
    }

    function setError(field, message) {
        if (!field) return;
        field.setAttribute('aria-invalid', 'true');
        const errEl = fieldErrorEl(field);
        if (errEl) {
            errEl.textContent = message || '';
            errEl.hidden = !message;
        }
    }

    function clearError(field) {
        if (!field) return;
        field.removeAttribute('aria-invalid');
        const errEl = fieldErrorEl(field);
        if (errEl) {
            errEl.textContent = '';
            errEl.hidden = true;
        }
    }

    function clearAll() {
        form.querySelectorAll('[aria-invalid="true"]').forEach(clearError);
    }

    function setBusy(busy, busyText) {
        if (!submitBtn) return;
        if (busy) {
            if (originalLabel == null) originalLabel = submitBtn.innerHTML;
            submitBtn.dataset.busy = 'true';
            submitBtn.disabled = true;
            const label = busyText || t('admin.certs.submitting', 'Submitting…');
            submitBtn.innerHTML = `<span class="btn-spinner" aria-hidden="true"></span>${esc(label)}`;
            if (liveStatus) liveStatus.textContent = label;
        } else {
            delete submitBtn.dataset.busy;
            submitBtn.disabled = false;
            if (originalLabel != null) {
                submitBtn.innerHTML = originalLabel;
                originalLabel = null;
            }
            if (liveStatus) liveStatus.textContent = '';
        }
    }

    function applyServerErrors(detail) {
        if (!detail) return false;
        if (Array.isArray(detail)) {
            let any = false;
            for (const item of detail) {
                if (!item || !item.loc) continue;
                const fieldName = item.loc[item.loc.length - 1];
                const field = form.elements && form.elements[fieldName];
                if (field) {
                    setError(field, item.msg || t('admin.certs.validate.invalidValue', 'Invalid value'));
                    any = true;
                }
            }
            return any;
        }
        if (typeof detail === 'object') {
            let any = false;
            for (const [name, msg] of Object.entries(detail)) {
                const field = form.elements && form.elements[name];
                if (field) {
                    setError(field, String(msg));
                    any = true;
                }
            }
            return any;
        }
        return false;
    }

    return { setError, clearError, clearAll, setBusy, applyServerErrors };
}

export const toast = {
    success(msg) { (window.Toast && window.Toast.success) ? window.Toast.success(msg) : console.info(msg); },
    error(msg)   { (window.Toast && window.Toast.error)   ? window.Toast.error(msg)   : console.error(msg); },
    warning(msg) { (window.Toast && window.Toast.warning) ? window.Toast.warning(msg) : console.warn(msg); },
    info(msg)    { (window.Toast && window.Toast.info)    ? window.Toast.info(msg)    : console.info(msg); },
};

export function t(key, fallback, params) {
    if (typeof window !== 'undefined' && typeof window.t === 'function') {
        const v = window.t(key, fallback, params);
        if (v && v !== key) return v;
    }
    return String(fallback ?? '').replace(/\{(\w+)\}/g, (m, n) => (params && n in params ? String(params[n]) : m));
}
