(function (global) {
    'use strict';

    const PREFIX = 'instant:';
    const DEFAULT_MAX_AGE_SECONDS = 300;
    const DEFAULT_STALE_MAX_AGE_SECONDS = 86400;
    const DEFAULT_STALE_SENSITIVE_SECONDS = 900;

    function storageKey(key) {
        return PREFIX + key;
    }

    function uiPerfNumber(name) {
        const uiPerf = global.GADNET_UI_PERF;
        if (uiPerf && Number.isFinite(uiPerf[name]) && uiPerf[name] > 0) {
            return uiPerf[name];
        }
        return null;
    }

    function swrFloorSeconds(key) {
        return key === 'devices:list:resp'
            ? uiPerfNumber('devicesSwrFloorSec') || 30
            : uiPerfNumber('swrFloorSec') || 10;
    }

    function maxAge(opts) {
        if (opts && typeof opts.maxAgeSeconds === 'number' && opts.maxAgeSeconds >= 0) {
            return opts.maxAgeSeconds;
        }
        return uiPerfNumber('instantMaxAgeSec') || DEFAULT_MAX_AGE_SECONDS;
    }

    function staleMaxAge(opts) {
        let ceiling;
        if (opts && typeof opts.staleMaxAgeSeconds === 'number' && opts.staleMaxAgeSeconds >= 0) {
            ceiling = opts.staleMaxAgeSeconds;
        } else if (opts && opts.storage === 'session') {
            ceiling = uiPerfNumber('instantStaleTtlSensitiveSec') || DEFAULT_STALE_SENSITIVE_SECONDS;
        } else {
            ceiling = uiPerfNumber('instantStaleTtlSec') || DEFAULT_STALE_MAX_AGE_SECONDS;
        }
        return Math.max(ceiling, maxAge(opts));
    }

    function backend(opts) {
        try {
            if (opts && opts.storage === 'session') {
                return global.sessionStorage;
            }
            return global.localStorage;
        } catch (_e) {
            return null;
        }
    }

    function readEntry(key, opts) {
        try {
            const store = backend(opts);
            if (!store) {
                return null;
            }
            const raw = store.getItem(storageKey(key));
            if (!raw) {
                return null;
            }
            const parsed = JSON.parse(raw);
            if (parsed.payload === undefined || parsed.payload === null) {
                return null;
            }
            const ts = parsed._ts || 0;
            const ageSeconds = (Date.now() - ts) / 1000;
            if (ageSeconds >= staleMaxAge(opts)) {
                return null;
            }
            return {
                payload: parsed.payload,
                ts: ts,
                ageSeconds: ageSeconds,
                stale: ageSeconds >= maxAge(opts)
            };
        } catch (_e) {
            return null;
        }
    }

    function read(key, opts) {
        const entry = readEntry(key, opts);
        return entry && !entry.stale ? entry.payload : null;
    }

    function hydrate(key, render, opts) {
        if (typeof render !== 'function') {
            return false;
        }
        const entry = readEntry(key, opts);
        if (entry === null) {
            return false;
        }
        try {
            render(entry.payload, {
                stale: entry.stale,
                ageSeconds: entry.ageSeconds,
                ts: entry.ts
            });
            return true;
        } catch (err) {
            if (typeof console !== 'undefined' && console.error) {
                console.error('[instant-cache] hydrate render failed for', key, err);
            }
            return false;
        }
    }

    function hydrateFirst(keys, render, opts) {
        if (!Array.isArray(keys)) {
            return false;
        }
        for (let i = 0; i < keys.length; i += 1) {
            if (hydrate(keys[i], render, opts)) {
                return true;
            }
        }
        return false;
    }

    function invalidate(key, opts) {
        try {
            const target = backend(opts);
            if (target) {
                target.removeItem(storageKey(key));
            }
        } catch (_e) {
        }
    }

    function store(key, payload, opts) {
        if (payload === undefined || payload === null) {
            return;
        }
        try {
            const target = backend(opts);
            if (!target) {
                return;
            }
            target.setItem(
                storageKey(key),
                JSON.stringify({ _ts: Date.now(), payload: payload })
            );
        } catch (_e) {
        }
    }

    global.InstantCache = {
        swrFloorSeconds: swrFloorSeconds,
        hydrate: hydrate,
        hydrateFirst: hydrateFirst,
        store: store,
        read: read,
        readEntry: readEntry,
        invalidate: invalidate,
    };
})(window);
