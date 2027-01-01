import { apiFetch, esc, formatDate, setupDialogA11y, t, toast } from './shared.js';

const PAGE_SIZE = 20;
let currentPage = 0;
let totalCerts = 0;
let busRef = null;
function _panelToWire(id) {
    const root = document.getElementById(id);
    if (!root || root.dataset.certWired === '1') return null;
    return root;
}

const CACHE_OPTS = { storage: 'session' };
const CACHE_KEY = 'certs:list';

function mockOn() {
    return !!(window.MockDataService && window.MockDataService.useMockData);
}

function openRevokeDialog(serial, certType) {
    const serialEl = document.getElementById('revoke-serial');
    const dialog = document.getElementById('revoke-dialog');
    if (!dialog || !serialEl) return;
    serialEl.textContent = '#' + serial;
    dialog.dataset.serial = serial;
    dialog.dataset.certType = certType || '';
    const dnsField = document.getElementById('revoke-dns-field');
    const dnsBox = document.getElementById('revoke-remove-dns');
    const ownsDns = ['server_custom', 'csr_signed', 'local_server', 'local_imported']
        .includes(certType || '');
    if (dnsField) dnsField.hidden = !ownsDns;
    if (dnsBox) dnsBox.checked = true;
    setupDialogA11y(dialog);
    dialog.showModal();
    document.getElementById('revoke-cancel')?.focus();
}

function serialHtml(serial) {
    const s = String(serial ?? '');
    const mid = Math.ceil(s.length / 2);
    return `${esc(s.slice(0, mid))}<wbr>${esc(s.slice(mid))}`;
}

function applyCertificates(data) {
    const container = document.getElementById('cert-table-container');
    if (!container) return;
    totalCerts = data.total || 0;
    if (!data.certificates || data.certificates.length === 0) {
        container.innerHTML = `<div class="empty-state">${esc(t('admin.certs.none', 'No certificates found'))}</div>`;
        return;
    }
    const totalPages = Math.ceil(totalCerts / PAGE_SIZE);
    const _ = (key, fallback, params) => esc(t(key, fallback, params));
    const statusLabel = (status) => {
        if (status === 'active') return _('admin.certs.status.active', 'ACTIVE');
        if (status === 'revoked') return _('admin.certs.status.revoked', 'REVOKED');
        if (status === 'expired') return _('admin.certs.status.expired', 'EXPIRED');
        return esc(String(status).toUpperCase());
    };
    container.innerHTML = `
            <div class="table-responsive">
                <table class="cert-table">
                    <thead><tr>
                        <th scope="col">${_('admin.certs.col.serial', 'Serial')}</th>
                        <th scope="col">${_('admin.certs.col.commonName', 'Common Name')}</th>
                        <th scope="col">${_('admin.certs.col.type', 'Type')}</th>
                        <th scope="col">${_('admin.certs.col.issued', 'Issued')}</th>
                        <th scope="col">${_('admin.certs.col.expires', 'Expires')}</th>
                        <th scope="col">${_('admin.certs.col.status', 'Status')}</th>
                        <th scope="col">${_('admin.certs.col.actions', 'Actions')}</th>
                    </tr></thead>
                    <tbody>${data.certificates.map(c => `
                        <tr>
                            <td data-label="${_('admin.certs.col.serial', 'Serial')}" class="cell-mono cell-serial"><span>${serialHtml(c.serial_number)}</span></td>
                            <td data-label="CN">${esc(c.common_name || t('admin.certs.notAvailable', 'N/A'))}</td>
                            <td data-label="${_('admin.certs.col.type', 'Type')}"><span class="cert-type cert-type-${esc(c.certificate_type || 'server')}">${esc(c.certificate_type || 'unknown')}</span></td>
                            <td data-label="${_('admin.certs.col.issued', 'Issued')}">${esc(formatDate(c.issued_date))}</td>
                            <td data-label="${_('admin.certs.col.expires', 'Expires')}">${esc(formatDate(c.expiry_date))}</td>
                            <td data-label="${_('admin.certs.col.status', 'Status')}"><span class="status-${esc(c.status || 'active')}">${statusLabel(c.status || 'active')}</span>${c.network_cleanup_pending ? `<br><small class="status-error">${esc(_('admin.certs.cleanupPending', 'Network access cleanup pending'))}</small>` : c.network_cleanup_pending === null ? `<br><small>${esc(_('admin.certs.cleanupUnknown', 'Network cleanup status unavailable'))}</small>` : ''}</td>
                            <td data-label="${_('admin.certs.col.actions', 'Actions')}">${c.status === 'active' ? `<button class="btn-revoke" data-serial="${esc(c.serial_number)}" data-cert-type="${esc(c.certificate_type || '')}">${_('admin.certs.revoke', 'Revoke')}</button>` : ''}</td>
                        </tr>`).join('')}
                    </tbody>
                </table>
            </div>
            <div class="cert-pagination">
                <button class="btn btn-secondary btn--compact" id="btn-prev-page" ${currentPage === 0 ? 'disabled' : ''}>${_('admin.certs.prevPage', 'Previous')}</button>
                <span>${_('admin.certs.pageOf', 'Page {page} of {pages} ({total} total)', { page: currentPage + 1, pages: totalPages, total: totalCerts })}</span>
                <button class="btn btn-secondary btn--compact" id="btn-next-page" ${currentPage >= totalPages - 1 ? 'disabled' : ''}>${_('admin.certs.nextPage', 'Next')}</button>
            </div>`;

    container.querySelectorAll('.btn-revoke[data-serial]').forEach(btn => {
        btn.addEventListener('click', () => openRevokeDialog(btn.dataset.serial, btn.dataset.certType));
    });
    document.getElementById('btn-prev-page')?.addEventListener('click', () => {
        if (currentPage > 0) { currentPage--; loadCertificates(); }
    });
    document.getElementById('btn-next-page')?.addEventListener('click', () => {
        if (currentPage < totalPages - 1) { currentPage++; loadCertificates(); }
    });
}

async function loadCertificates(signal) {
    const statusFilter = document.getElementById('filter-status')?.value || '';
    const typeFilter = document.getElementById('filter-type')?.value || '';
    const offset = currentPage * PAGE_SIZE;
    let path = `/list?limit=${PAGE_SIZE}&offset=${offset}`;
    if (statusFilter) path += '&status_filter=' + encodeURIComponent(statusFilter);
    if (typeFilter) path += '&cert_type=' + encodeURIComponent(typeFilter);
    const container = document.getElementById('cert-table-container');
    if (!container) return;

    const isDefaultView = currentPage === 0 && !statusFilter && !typeFilter;
    let painted = false;
    if (isDefaultView && !mockOn() && window.InstantCache) {
        painted = window.InstantCache.hydrate(CACHE_KEY, applyCertificates, CACHE_OPTS);
        if (painted && window.InstantCache.read(
            CACHE_KEY,
            Object.assign({}, CACHE_OPTS, { maxAgeSeconds: window.InstantCache.swrFloorSeconds() })
        )) {
            return;
        }
    }
    try {
        const data = await apiFetch(path, { signal });
        applyCertificates(data);
        if (isDefaultView && !mockOn() && window.InstantCache) {
            window.InstantCache.store(CACHE_KEY, data, CACHE_OPTS);
        }
    } catch (e) {
        if (e && e.name === 'AbortError') return;
        if (!painted) container.textContent = t('admin.certs.errorWith', 'Error: {error}', { error: e.message });
    }
}

function wireFilters() {
    const status = document.getElementById('filter-status');
    const type = document.getElementById('filter-type');
    if (status) status.addEventListener('change', () => { currentPage = 0; loadCertificates(); });
    if (type) type.addEventListener('change', () => { currentPage = 0; loadCertificates(); });
}

function wireRevokeDialog() {
    const dialog = document.getElementById('revoke-dialog');
    const warning = document.getElementById('ca-compromise-warning');
    const reason = document.getElementById('revoke-reason');
    const cancelBtn = document.getElementById('revoke-cancel');
    const confirmBtn = document.getElementById('revoke-confirm');
    if (!dialog || !warning || !reason || !cancelBtn || !confirmBtn) return;

    setupDialogA11y(dialog);

    reason.addEventListener('change', (e) => {
        warning.classList.toggle('hidden', e.target.value !== 'ca_compromise');
    });

    cancelBtn.addEventListener('click', () => {
        dialog.close();
        warning.classList.add('hidden');
        reason.value = 'unspecified';
    });

    confirmBtn.addEventListener('click', async () => {
        const serial = parseInt(dialog.dataset.serial, 10);
        const certType = dialog.dataset.certType || '';
        const reasonValue = reason.value;
        dialog.close();
        warning.classList.add('hidden');
        reason.value = 'unspecified';
        try {
            const removeDns = document.getElementById('revoke-remove-dns')?.checked !== false;
            const params = new URLSearchParams({ reason: reasonValue });
            if (reasonValue === 'ca_compromise') params.set('confirm_ca_compromise', 'true');
            if (certType === 'server_custom' || certType === 'csr_signed') {
                params.set('also_remove_dns_record', removeDns ? 'true' : 'false');
                await apiFetch(`/custom/${encodeURIComponent(serial)}?${params}`, { method: 'DELETE' });
            } else if (certType === 'local_server' || certType === 'local_imported') {
                params.set('also_remove_dns_record', removeDns ? 'true' : 'false');
                await apiFetch(`/local/${encodeURIComponent(serial)}?${params}`, { method: 'DELETE' });
            } else {
                const body = { serial_number: serial, reason: reasonValue };
                if (reasonValue === 'ca_compromise') body.confirm_ca_compromise = true;
                await apiFetch('/revoke', { method: 'POST', body: JSON.stringify(body) });
            }
            toast.success(t('admin.certs.revokedOk', 'Certificate revoked successfully'));
            if (window.InstantCache && window.InstantCache.invalidate) {
                window.InstantCache.invalidate(CACHE_KEY, CACHE_OPTS);
                window.InstantCache.invalidate('certs:status', CACHE_OPTS);
            }
            loadCertificates();
            if (busRef) busRef.emit('cert:revoked', { serial, certType });
        } catch (e) {
            toast.error(t('admin.certs.revokeFailed', 'Revocation failed: {error}', { error: e.message }));
        }
    });
}

function wireCrlRegen() {
    const dialog = document.getElementById('crl-regen-dialog');
    const trigger = document.getElementById('btn-regen-crl');
    const cancelBtn = document.getElementById('crl-regen-cancel');
    const confirmBtn = document.getElementById('crl-regen-confirm');
    if (!dialog || !trigger || !cancelBtn || !confirmBtn) return;

    setupDialogA11y(dialog);

    trigger.addEventListener('click', () => {
        dialog.showModal();
        cancelBtn.focus();
    });
    cancelBtn.addEventListener('click', () => dialog.close());
    confirmBtn.addEventListener('click', async () => {
        dialog.close();
        try {
            await apiFetch('/crl/regenerate', { method: 'POST' });
            toast.success(t('admin.certs.crlRegenerated', 'CRLs regenerated successfully'));
            if (busRef) busRef.emit('cert:revoked');
        } catch (e) {
            toast.error(t('admin.certs.crlRegenFailed', 'CRL regeneration failed: {error}', { error: e.message }));
        }
    });
}

function wireOnce() {
    const _root = _panelToWire('tab-issued');
    if (!_root) return;
    wireFilters();
    wireRevokeDialog();
    wireCrlRegen();
    _root.dataset.certWired = '1';
}

export default {
    async activate(ctx) {
        busRef = (ctx && ctx.bus) || null;
        wireOnce();
        await loadCertificates(ctx && ctx.signal);
    },
    async refresh(ctx) {
        await loadCertificates(ctx && ctx.signal);
    },
};
