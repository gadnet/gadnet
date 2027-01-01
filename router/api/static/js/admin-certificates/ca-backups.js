import { apiFetch, esc, formatDate, setupDialogA11y, t, toast } from './shared.js';

let busRef = null;
function _panelToWire(id) {
    const root = document.getElementById(id);
    if (!root || root.dataset.certWired === '1') return null;
    return root;
}

const CACHE_OPTS = { storage: 'session' };
const CACHE_KEY = 'certs:ca-backups';

function mockOn() {
    return !!(window.MockDataService && window.MockDataService.useMockData);
}

function applyBackups(data, meta) {
    const el = document.getElementById('backup-list');
    if (!el) return;
    if (window.PageFreshness) window.PageFreshness.markFrom(meta);
    if (!data || !data.backups || data.backups.length === 0) {
        el.innerHTML = `<div class="empty-state">${esc(t('admin.certs.backups.none', 'No backups available'))}</div>`;
        return;
    }
    el.innerHTML = data.backups.map(b => `
        <div class="expiry-item">
            <span class="expiry-name backup-item__id">${esc(b.id || b.timestamp || t('admin.certs.unknown', 'Unknown'))}</span>
            <span class="backup-item__meta">${esc(formatDate(b.created_at || b.timestamp))}</span>
            <span class="backup-item__meta">${esc((b.included || []).join(', '))}</span>
            <button class="btn btn-secondary btn-restore" data-backup-id="${esc(b.id)}">${esc(t('admin.certs.backups.restore', 'Restore'))}</button>
        </div>`).join('');

    el.querySelectorAll('.btn-restore[data-backup-id]').forEach(btn => {
        btn.addEventListener('click', () => openRestoreDialog(btn.dataset.backupId));
    });
}

async function loadBackups(signal) {
    const el = document.getElementById('backup-list');
    if (!el) return;
    let painted = false;
    if (!mockOn() && window.InstantCache) {
        painted = window.InstantCache.hydrate(CACHE_KEY, applyBackups, CACHE_OPTS);
        if (painted && window.InstantCache.read(
            CACHE_KEY,
            Object.assign({}, CACHE_OPTS, { maxAgeSeconds: window.InstantCache.swrFloorSeconds() })
        )) {
            return;
        }
    }
    try {
        const data = await apiFetch('/ca/backups', { signal });
        applyBackups(data);
        if (!mockOn() && window.InstantCache) {
            window.InstantCache.store(CACHE_KEY, data, CACHE_OPTS);
        }
    } catch (e) {
        if (e && e.name === 'AbortError') return;
        if (!painted) el.textContent = t('admin.certs.errorWith', 'Error: {error}', { error: e.message });
    }
}

function openRestoreDialog(backupId) {
    const dialog = document.getElementById('restore-dialog');
    const idEl = document.getElementById('restore-backup-id');
    if (!dialog || !idEl) return;
    idEl.textContent = backupId;
    dialog.dataset.backupId = backupId;
    dialog.showModal();
    document.getElementById('restore-cancel')?.focus();
}

function wireBackupDialog() {
    const dialog = document.getElementById('backup-dialog');
    const trigger = document.getElementById('btn-backup-ca');
    const cancelBtn = document.getElementById('backup-cancel');
    const confirmBtn = document.getElementById('backup-confirm');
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
            await apiFetch('/ca/backup', {
                method: 'POST',
                body: JSON.stringify({ include_root: true, include_intermediate: true }),
            });
            toast.success(t('admin.certs.backups.created', 'CA backup created successfully'));
            if (window.InstantCache && window.InstantCache.invalidate) {
                window.InstantCache.invalidate(CACHE_KEY, CACHE_OPTS);
            }
            loadBackups();
            if (busRef) busRef.emit('ca:backup-created');
        } catch (e) {
            toast.error(t('admin.certs.backups.failed', 'CA backup failed: {error}', { error: e.message }));
        }
    });
}

function wireRestoreDialog() {
    const dialog = document.getElementById('restore-dialog');
    const cancelBtn = document.getElementById('restore-cancel');
    const confirmBtn = document.getElementById('restore-confirm');
    if (!dialog || !cancelBtn || !confirmBtn) return;

    setupDialogA11y(dialog);

    cancelBtn.addEventListener('click', () => dialog.close());
    confirmBtn.addEventListener('click', async () => {
        const backupId = dialog.dataset.backupId;
        dialog.close();
        try {
            await apiFetch(`/ca/restore/${encodeURIComponent(backupId)}`, { method: 'POST' });
            toast.success(t('admin.certs.backups.restored', 'CA restored successfully from backup'));
            if (busRef) busRef.emit('ca:restored');
            if (window.InstantCache && window.InstantCache.invalidate) {
                ['certs:status', 'certs:list', 'certs:domains', 'certs:mtls', CACHE_KEY]
                    .forEach((k) => window.InstantCache.invalidate(k, CACHE_OPTS));
            }
            location.reload();
        } catch (e) {
            toast.error(t('admin.certs.backups.restoreFailed', 'CA restore failed: {error}', { error: e.message }));
        }
    });
}

function wireOnce() {
    const _root = _panelToWire('tab-backups');
    if (!_root) return;
    wireBackupDialog();
    wireRestoreDialog();
    _root.dataset.certWired = '1';
}

export default {
    async activate(ctx) {
        busRef = (ctx && ctx.bus) || null;
        wireOnce();
        await loadBackups(ctx && ctx.signal);
    },
    async refresh(ctx) {
        await loadBackups(ctx && ctx.signal);
    },
};
