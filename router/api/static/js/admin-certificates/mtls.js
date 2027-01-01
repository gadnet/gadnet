import { apiFetch, setupDialogA11y, toast, t } from './shared.js';
import deviceCerts from './device-certs.js';

function _panelToWire(id) {
    const root = document.getElementById(id);
    if (!root || root.dataset.certWired === '1') return null;
    return root;
}
let busRef = null;

const CACHE_OPTS = { storage: 'session' };
const CACHE_KEY = 'certs:mtls-observed';

function mockOn() {
    return !!(window.MockDataService && window.MockDataService.useMockData);
}

function applyMtlsStatus(data, meta) {
    const badge = document.getElementById('mtls-status-badge');
    const toggle = document.getElementById('mtls-toggle');
    const modeLabel = document.getElementById('mtls-mode-label');
    if (!badge || !toggle || !modeLabel) return;
    const configured = data?.configured_mtls_enabled;
    const liveMode = data?.live_mode;
    const hasConfiguration = typeof configured === 'boolean';
    const liveEnabled = liveMode === 'CERT_OPTIONAL' || liveMode === 'CERT_REQUIRED';
    const liveDisabled = liveMode === 'CERT_NONE';
    toggle.dataset.mtlsConfigured = hasConfiguration ? '1' : '0';
    toggle.checked = configured === true;
    toggle.disabled = !hasConfiguration || toggle.dataset.mtlsPending === '1';
    if (liveEnabled) {
        badge.textContent = t('admin.certs.mtls.enabled', 'ENABLED');
        badge.className = 'status-badge status-healthy';
    } else if (liveDisabled) {
        badge.textContent = t('admin.certs.mtls.disabled', 'DISABLED');
        badge.className = 'status-badge status-missing';
    } else {
        badge.textContent = badge.dataset.statusUnavailable;
        badge.className = 'status-badge status-error';
    }
    modeLabel.textContent = hasConfiguration
        ? (configured ? 'CERT_OPTIONAL' : 'CERT_NONE')
        : '';
    if (window.PageFreshness) window.PageFreshness.markFrom(meta);
}

async function loadMtlsStatus(signal) {
    const badge = document.getElementById('mtls-status-badge');
    if (!badge) return;
    let painted = false;
    if (!mockOn() && window.InstantCache) {
        painted = window.InstantCache.hydrate(CACHE_KEY, applyMtlsStatus, CACHE_OPTS);
        if (painted && window.InstantCache.read(
            CACHE_KEY,
            Object.assign({}, CACHE_OPTS, { maxAgeSeconds: window.InstantCache.swrFloorSeconds() })
        )) {
            return;
        }
    }
    try {
        const data = await apiFetch('/mtls/status', { signal });
        applyMtlsStatus(data);
        if (!mockOn() && window.InstantCache) {
            window.InstantCache.store(CACHE_KEY, data, CACHE_OPTS);
        }
    } catch (e) {
        if (e && e.name === 'AbortError') return;
        if (!painted) {
            badge.textContent = t('admin.certs.status.error', 'ERROR');
            badge.className = 'status-badge status-error';
        }
    }
}

function wireToggle() {
    const _root = _panelToWire('tab-mtls');
    if (!_root) return;
    const toggle = document.getElementById('mtls-toggle');
    const dialog = document.getElementById('mtls-dialog');
    const dialogTitle = document.getElementById('mtls-dialog-title');
    const dialogMessage = document.getElementById('mtls-dialog-message');
    const cancelBtn = document.getElementById('mtls-cancel');
    const confirmBtn = document.getElementById('mtls-confirm');
    if (!toggle || !dialog || !dialogTitle || !dialogMessage || !cancelBtn || !confirmBtn) return;

    setupDialogA11y(dialog);
    let confirmedTarget;

    toggle.addEventListener('change', () => {
        toggle.checked = !toggle.checked;
        const willEnable = !toggle.checked;
        confirmedTarget = willEnable;
        dialogTitle.textContent = willEnable ? t('admin.certs.mtls.enableTitle', 'Enable mTLS') : t('admin.certs.mtls.disableTitle', 'Disable mTLS');
        dialogMessage.textContent = willEnable
            ? t('admin.certs.mtls.enableWarning',
                'Enabling mTLS will request client certificates during TLS handshake. Browsers with client certificates will show a certificate selection dialog.')
            : t('admin.certs.mtls.disableWarning',
                'Disabling mTLS will stop requesting client certificates. The certificate PIN dialog will no longer appear.');
        dialog.showModal();
        cancelBtn.focus();
    });

    cancelBtn.addEventListener('click', () => dialog.close());
    dialog.addEventListener('close', () => { confirmedTarget = undefined; });

    confirmBtn.addEventListener('click', async () => {
        if (typeof confirmedTarget !== 'boolean') return;
        const enabled = confirmedTarget;
        confirmedTarget = undefined;
        dialog.close();
        toggle.dataset.mtlsPending = '1';
        toggle.disabled = true;
        let restartScheduled = false;
        try {
            const data = await apiFetch('/mtls/toggle', {
                method: 'POST',
                body: JSON.stringify({ enabled }),
            });
            toast.success(data.message || t('admin.certs.mtls.updated', 'mTLS setting updated'));
            if (window.InstantCache && window.InstantCache.invalidate) {
                window.InstantCache.invalidate(CACHE_KEY, CACHE_OPTS);
            }
            if (busRef) busRef.emit('mtls:toggled');
            const payload = data.data;
            if (payload && (payload.restart_scheduled || payload.restart_triggered)) {
                restartScheduled = true;
                window.GadnetRestartOverlay.show(payload.restart_status_url);
            } else {
                await loadMtlsStatus();
            }
        } catch (e) {
            toast.error(t('admin.certs.mtls.toggleFailed', 'Failed to toggle mTLS: {error}', { error: e.message }));
        } finally {
            if (!restartScheduled) {
                delete toggle.dataset.mtlsPending;
                toggle.disabled = toggle.dataset.mtlsConfigured !== '1';
            }
        }
    });

    _root.dataset.certWired = '1';
}

export default {
    async activate(ctx) {
        busRef = (ctx && ctx.bus) || null;
        wireToggle();
        await Promise.all([loadMtlsStatus(ctx && ctx.signal), deviceCerts.activate(ctx)]);
    },
    async refresh(ctx) {
        await Promise.all([loadMtlsStatus(ctx && ctx.signal), deviceCerts.refresh(ctx)]);
    },
};
