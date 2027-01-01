'use strict';

class PerfTracer {
    constructor() {
        this._page = (typeof window !== 'undefined' && window.location)
            ? window.location.pathname
            : '<unknown>';
        this._buffer = [];
        this._maxBuffer = 50;
        this._endpoint = '/admin/api/rum';
        this._installed = false;
    }

    install() {
        if (this._installed || typeof window === 'undefined') {
            return;
        }
        this._installed = true;

        const captureNavigation = () => {
            try {
                const nav = performance.getEntriesByType('navigation')[0];
                if (nav && typeof nav.responseStart === 'number' && nav.responseStart > 0) {
                    this._record('time_to_first_byte', nav.responseStart);
                }
            } catch (err) {
            }
        };

        if (document.readyState === 'complete' || document.readyState === 'interactive') {
            captureNavigation();
        } else {
            document.addEventListener('DOMContentLoaded', captureNavigation, { once: true });
        }

        document.addEventListener('visibilitychange', () => {
            if (document.visibilityState === 'hidden') {
                this.flush();
            }
        });
        window.addEventListener('pagehide', () => this.flush());
    }

    mark(name) {
        try {
            performance.mark(name);
        } catch (err) {
            try {
                performance.clearMarks(name);
                performance.mark(name);
            } catch (_) {
            }
        }
    }

    measure(metricName, startMark, endMark) {
        try {
            if (endMark) {
                performance.measure(metricName, startMark, endMark);
            } else {
                performance.measure(metricName, startMark);
            }
            const entries = performance.getEntriesByName(metricName, 'measure');
            const entry = entries[entries.length - 1];
            if (entry && typeof entry.duration === 'number') {
                this._record(metricName, entry.duration);
            }
        } catch (err) {
        }
    }

    _record(name, ms) {
        if (!Number.isFinite(ms) || ms < 0) {
            return;
        }
        this._buffer.push({ name, ms, page: this._page });
        if (this._buffer.length >= this._maxBuffer) {
            this.flush();
        }
    }

    recordDuration(name, ms, pageOverride) {
        if (!Number.isFinite(ms) || ms < 0) {
            return;
        }
        const page = (typeof pageOverride === 'string' && pageOverride)
            ? pageOverride
            : this._page;
        this._buffer.push({ name, ms, page });
        if (this._buffer.length >= this._maxBuffer) {
            this.flush();
        }
    }

    flush() {
        if (this._buffer.length === 0) {
            return;
        }
        const payload = JSON.stringify({ marks: this._buffer });
        this._buffer = [];

        try {
            if (navigator.sendBeacon) {
                const blob = new Blob([payload], { type: 'application/json' });
                navigator.sendBeacon(this._endpoint, blob);
                return;
            }
        } catch (err) {
        }

        try {
            fetch(this._endpoint, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: payload,
                keepalive: true,
                credentials: 'same-origin',
            }).catch(() => { });
        } catch (err) {
        }
    }
}

const perfTracer = new PerfTracer();

if (typeof window !== 'undefined') {
    window.perfTracer = perfTracer;
    window.PerfTracer = PerfTracer;
    perfTracer.install();
}
