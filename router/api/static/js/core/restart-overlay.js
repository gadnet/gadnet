(function (global) {
    'use strict';

    const POLL_INTERVAL_MS = 2000;
    const PROBE_TIMEOUT_MS = 5000;
    const POLL_WINDOW_MS = 120000;
    let active;

    function show(statusUrl) {
        const overlay = document.getElementById('restart-overlay');
        const countdown = document.getElementById('restart-countdown');
        if (!overlay || !countdown) return;
        const fallback = document.getElementById('restart-fallback');
        const url = new URL(statusUrl || '/api/restart-status', location.href);
        active?.();

        let next;
        let deadline;
        let controller;
        let sawDown = false;
        function stop() {
            clearTimeout(next);
            clearTimeout(deadline);
            controller?.abort();
            if (active === stop) active = null;
        }
        active = stop;

        function isCurrent() {
            if (active !== stop) return false;
            if (overlay.isConnected) return true;
            stop();
            return false;
        }

        async function poll() {
            if (!isCurrent()) return;
            controller = new AbortController();
            const timeout = setTimeout(() => controller.abort(), PROBE_TIMEOUT_MS);
            url.searchParams.set('_', String(Date.now()));
            let ready = false;
            try {
                const response = await fetch(url.href, {
                    credentials: 'same-origin',
                    cache: 'no-store',
                    signal: controller.signal,
                });
                if (response.ok) {
                    const data = await response.json().catch(() => null);
                    ready = data?.redirect_ready && !data.restart_in_progress;
                } else {
                    sawDown = true;
                }
            } catch (_) {
                if (!controller.signal.aborted) sawDown = true;
            } finally {
                clearTimeout(timeout);
            }
            if (!isCurrent()) return;
            if (ready && sawDown) {
                stop();
                overlay.classList.add('hidden');
                location.reload();
                return;
            }
            next = setTimeout(poll, POLL_INTERVAL_MS);
        }

        function tick(seconds) {
            if (!isCurrent()) return;
            countdown.textContent = String(seconds);
            if (seconds > 0) {
                next = setTimeout(() => tick(seconds - 1), 1000);
                return;
            }
            deadline = setTimeout(() => {
                if (!isCurrent()) return;
                stop();
                fallback?.classList.remove('hidden');
            }, POLL_WINDOW_MS);
            next = setTimeout(poll, POLL_INTERVAL_MS);
        }

        fallback?.classList.add('hidden');
        overlay.classList.remove('hidden');
        tick(5);
    }

    global.GadnetRestartOverlay = { show };
})(window);
