(function () {
    'use strict';

    function _(key, fallback, params) {
        if (typeof window.t === 'function') return window.t(key, fallback, params);
        return String(fallback).replace(/\{(\w+)\}/g, (m, n) => (params && n in params ? String(params[n]) : m));
    }

    function setBusy(btn, busy, busyText) {
        if (!btn) return;
        if (busy) {
            if (typeof btn.dataset._origText === 'undefined') {
                btn.dataset._origText = btn.textContent;
            }
            btn.textContent = busyText || _('toast.loading', 'Loading…');
            btn.setAttribute('aria-busy', 'true');
            btn.disabled = true;
        } else {
            if (typeof btn.dataset._origText !== 'undefined') {
                btn.textContent = btn.dataset._origText;
                delete btn.dataset._origText;
            }
            btn.removeAttribute('aria-busy');
            btn.disabled = false;
        }
    }

    window.GadnetUI = window.GadnetUI || {};
    window.GadnetUI.setBusy = setBusy;
})();
