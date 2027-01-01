'use strict';

(function () {
    function _(key, fallback) {
        if (typeof window.t === 'function') {
            const translated = window.t(key);
            if (translated && translated !== key) return translated;
        }
        return fallback;
    }

    const BASE = '/admin/api/dns-filter/p2p-block';

    const $ = (id) => document.getElementById(id);

    let pageSignal = undefined;

    function applyStatus(data) {
        const toggle = $('p2p-block-toggle');
        const ports = $('p2p-block-ports');
        if (toggle) toggle.checked = !!data.enabled;
        if (ports) {
            ports.textContent =
                _('admin.p2p.ports', 'Ports') + ': TCP ' + (data.tcp_ports || '-')
                + ' · UDP ' + (data.udp_ports || '-');
        }
    }

    async function loadStatus() {
        const feedback = $('p2p-block-feedback');
        try {
            let data;
            if (window.APIClient && typeof window.APIClient.get === 'function') {
                data = await window.APIClient.get(BASE + '/status',
                    { absolute: true, silentError: true, signal: pageSignal });
            } else {
                const r = await fetch(BASE + '/status',
                    { credentials: 'same-origin', signal: pageSignal });
                if (!r.ok) throw new Error('status ' + r.status);
                data = await r.json();
            }
            applyStatus(data.data || data);
        } catch (err) {
            if (err && err.name === 'AbortError') return;
            if (feedback) {
                feedback.textContent =
                    _('admin.p2p.loadFailed', 'Failed to load P2P block status')
                    + ': ' + err.message;
            }
        }
    }

    async function onToggle(event) {
        const feedback = $('p2p-block-feedback');
        const enabled = !!event.target.checked;
        if (feedback) feedback.textContent = _('admin.p2p.saving', 'Saving…');
        try {
            const data = await window.APIClient.put(BASE, { enabled },
                { absolute: true, silentError: true });
            const status = data.data || data;
            applyStatus(status);
            if (feedback) {
                feedback.textContent = enabled
                    ? (status.last_apply?.applied
                        ? _('admin.p2p.enabled', 'P2P port blocking enabled')
                        : feedback.dataset.labelNotApplied)
                    : _('admin.p2p.disabled', 'P2P port blocking disabled');
            }
        } catch (err) {
            event.target.checked = !enabled;
            if (feedback) {
                feedback.textContent =
                    _('admin.p2p.saveFailed', 'Failed to save') + ': ' + err.message;
            }
        }
    }

    function init(ctx) {
        pageSignal = ctx && ctx.signal;
        const toggle = $('p2p-block-toggle');
        if (!toggle) return;
        toggle.addEventListener('change', onToggle);
        const panel = document.getElementById('tab-connections');
        panel?.addEventListener('dns:tab-open', loadStatus);
        if (!panel?.hidden) loadStatus();
    }

    if (window.registerPageBootstrap) {
        window.registerPageBootstrap('dns-filter', init);
    } else if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
