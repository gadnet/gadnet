(() => {
    'use strict';
    const panelId = crypto.randomUUID();
    let timer;
    let pending = false;
    let lastAttempt = -Infinity;
    const heartbeat = async () => {
        const auth = window.GadnetAuth || window.SharedAuthService?.getInstance();
        const now = performance.now();
        if (document.hidden || pending || !auth?.apiCall || now - lastAttempt < 1000) return;
        lastAttempt = now;
        pending = true;
        try {
            await auth.apiCall('/voice/presence', {
                method: 'POST', body: JSON.stringify({ panel_id: panelId })
            });
        } catch {} finally { pending = false; }
    };
    const start = () => {
        clearInterval(timer);
        void heartbeat();
        timer = setInterval(heartbeat, 30000);
    };
    window.addEventListener('pageshow', start);
    window.addEventListener('pagehide', () => clearInterval(timer));
    document.addEventListener('visibilitychange', heartbeat);
    window.addEventListener('admin:page-ready', heartbeat);
    start();
})();
