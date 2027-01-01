(function() {
    'use strict';

    async function initializeAuth() {
        if (typeof GadnetAuth !== 'undefined' && GadnetAuth.init) {
            try {
                await GadnetAuth.init();
                console.log('[NetworkMap] GadnetAuth initialized');
            } catch (err) {
                console.error('[NetworkMap] Failed to initialize auth:', err);
            }
        }
    }

    if (typeof window !== 'undefined') {
        window.NetworkMapInit = {
            initializeAuth: initializeAuth
        };
    }
})();
