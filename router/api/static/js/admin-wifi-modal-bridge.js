'use strict';

(function (global) {
    const SHIM_KEY = '__gadnetWiFiBridgeShim';

    function _(key, fallback) {
        if (typeof global.t === 'function') {
            const translated = global.t(key);
            if (translated && translated !== key) return translated;
        }
        return fallback;
    }

    function _buildShim() {
        if (global[SHIM_KEY]) return global[SHIM_KEY];

        const activeFocusTraps = new Map();

        function closeModalWithFocusTrap(modal, focusTrap) {
            if (focusTrap && typeof focusTrap.deactivate === 'function') {
                focusTrap.deactivate();
            } else {
                const stored = activeFocusTraps.get(modal);
                if (stored) {
                    stored.deactivate();
                    activeFocusTraps.delete(modal);
                }
            }
            if (modal && modal.parentNode) {
                modal.parentNode.removeChild(modal);
            }
        }

        function addEscapeKeyHandler(modal, focusTrap) {
            const handler = (event) => {
                if (event.key === 'Escape') {
                    event.preventDefault();
                    event.stopPropagation();
                    closeModalWithFocusTrap(modal, focusTrap);
                    document.removeEventListener('keydown', handler);
                }
            };
            document.addEventListener('keydown', handler);
            return handler;
        }

        async function apiCall(path, opts) {
            const SAS = global.SharedAuthService;
            const auth = global.GadnetAuth
                || (SAS && typeof SAS.getInstance === 'function' ? SAS.getInstance() : null);
            if (!auth || typeof auth.apiCall !== 'function') {
                throw new Error('GadnetAuth not initialised - cannot reach API.');
            }
            return auth.apiCall(path, opts);
        }

        const shim = {
            apiCall,
            activeFocusTraps,
            addEscapeKeyHandler,
            closeModalWithFocusTrap,
        };
        global[SHIM_KEY] = shim;
        return shim;
    }

    function _resolveAdmin() {
        const existing = global.GadnetAdmin;
        if (existing
            && typeof existing.apiCall === 'function'
            && existing.activeFocusTraps instanceof Map
            && typeof existing.addEscapeKeyHandler === 'function'
            && typeof existing.closeModalWithFocusTrap === 'function') {
            return existing;
        }
        return _buildShim();
    }

    function _observeModalClose(modalSelector, onClose) {
        if (typeof onClose !== 'function') return;

        const observer = new MutationObserver(() => {
            const present = document.querySelector(modalSelector);
            if (!present) {
                observer.disconnect();
                try { onClose(); } catch (err) {
                    console.error('[wifi-modal-bridge] onClose threw:', err);
                }
            }
        });
        observer.observe(document.body, { childList: true, subtree: false });
    }

    global.openWiFiConfigModal = async function openWiFiConfigModal(options) {
        const opts = options || {};
        if (typeof global.AdminWiFi !== 'function') {
            if (global.Toast && typeof global.Toast.error === 'function') {
                global.Toast.error(_('wifi.bridgeNotLoaded', 'WiFi configuration module is not loaded.'));
            }
            console.error('[wifi-modal-bridge] window.AdminWiFi is not defined.');
            return;
        }
        const admin = _resolveAdmin();
        const wifi = new global.AdminWiFi(admin);

        try {
            await wifi.showWiFiSettingsModal({
                editCurrent: opts.editCurrent === true,
                createNew: opts.createNew === true,
            });
            if (document.querySelector('.wifi-modal')) {
                _observeModalClose('.wifi-modal', opts.onClose);
            }
        } catch (err) {
            console.error('[wifi-modal-bridge] showWiFiSettingsModal failed:', err);
            if (global.Toast && typeof global.Toast.error === 'function') {
                global.Toast.error(_('wifi.bridgeOpenFailed', 'Could not open WiFi configuration.'));
            }
        }
    };
})(typeof window !== 'undefined' ? window : this);
