(function (global) {
    'use strict';

    const DEFAULT_SLOT = 'page-last-updated';
    const TICK_MS = 30000;

    const stamps = {};
    let timer = null;

    function _(key, fallback) {
        if (typeof global.t === 'function') {
            const translated = global.t(key);
            if (translated && translated !== key) return translated;
        }
        return fallback;
    }

    function resolve(slotId) {
        if (slotId) return document.getElementById(slotId);
        return document.querySelector('[data-page-freshness]');
    }

    function fmtRelative(ts) {
        const fmt = global.GadnetFormat;
        if (fmt && typeof fmt.relative === 'function') return fmt.relative(ts);
        try { return new Date(ts).toLocaleTimeString(); } catch (_e) { return ''; }
    }

    function fmtAbsolute(ts) {
        const fmt = global.GadnetFormat;
        if (fmt && typeof fmt.dateTime === 'function') {
            return fmt.dateTime(ts, { dateStyle: 'medium', timeStyle: 'medium' });
        }
        try { return new Date(ts).toLocaleString(); } catch (_e) { return ''; }
    }

    function render(el) {
        if (!el) return;
        const ts = stamps[el.id];
        if (!ts) return;
        if (el.getAttribute('data-stale') === 'true') {
            el.textContent = _('common.staleData', 'Data from %s - refreshing...')
                .replace('%s', fmtRelative(ts));
        } else {
            const failure = el.getAttribute('data-freshness-error') === 'true'
                ? ' · ' + _('common.updateFailed', 'Could not update') : '';
            el.textContent = _('common.lastUpdated', 'Last updated:') + ' ' + fmtRelative(ts) + failure;
        }
        el.setAttribute('title', fmtAbsolute(ts));
        try { el.setAttribute('datetime', new Date(ts).toISOString()); } catch (_e) { }
    }

    function ensureTick() {
        if (timer === null) {
            timer = global.setInterval(onTick, TICK_MS);
        }
    }

    function onTick() {
        const ids = Object.keys(stamps);
        if (!ids.length) {
            global.clearInterval(timer);
            timer = null;
            return;
        }
        if (global.document && global.document.hidden) return;
        ids.forEach(function (id) {
            const el = document.getElementById(id);
            if (el) render(el);
            else delete stamps[id];
        });
    }

    function mark(slotId, when) {
        const el = resolve(slotId);
        if (!el) return;
        if (!el.id) el.id = DEFAULT_SLOT;
        stamps[el.id] = when instanceof Date ? when.getTime()
            : (typeof when === 'number' ? when : Date.now());
        el.removeAttribute('data-stale');
        el.removeAttribute('data-freshness-error');
        render(el);
        ensureTick();
    }

    function markStale(slotId, when) {
        const el = resolve(slotId);
        if (!el) return;
        if (!el.id) el.id = DEFAULT_SLOT;
        stamps[el.id] = when instanceof Date ? when.getTime()
            : (typeof when === 'number' ? when : Date.now());
        el.setAttribute('data-stale', 'true');
        el.removeAttribute('data-freshness-error');
        render(el);
        ensureTick();
    }

    function markFrom(meta, slotId) {
        if (meta && meta.stale) markStale(slotId, meta.ts);
        else mark(slotId, meta && meta.ts ? meta.ts : undefined);
    }

    function bind(slotId) {
        const el = resolve(slotId);
        if (!el) return;
        if (!el.id) el.id = DEFAULT_SLOT;
        if (el.id in stamps) ensureTick();
    }

    function markFailed(slotId, keepTimestamp = false) {
        const el = resolve(slotId);
        if (!el) return;
        if (!el.id) el.id = DEFAULT_SLOT;
        el.removeAttribute('data-stale');
        el.setAttribute('data-freshness-error', 'true');
        if (keepTimestamp && stamps[el.id]) {
            render(el);
            return;
        }
        delete stamps[el.id];
        el.removeAttribute('title');
        el.removeAttribute('datetime');
        el.textContent = _('common.updateFailed', 'Could not update');
    }

    function reset() {
        Object.keys(stamps).forEach(function (id) { delete stamps[id]; });
    }

    if (global.document && global.document.addEventListener) {
        global.document.addEventListener('visibilitychange', function () {
            if (!global.document.hidden) onTick();
        });
    }

    if (global.addEventListener) {
        global.addEventListener('admin:page-ready', reset);
    }

    global.PageFreshness = {
        mark: mark,
        markStale: markStale,
        markFrom: markFrom,
        markFailed: markFailed,
        bind: bind,
        reset: reset
    };
})(window);
