'use strict';

(function (global) {
    const SCHEMA_VERSION = '1';

    const LAYOUT_KEY = 'bento-layout';
    const DENSITY_KEY = 'gadnet-density';
    const AUTOREFRESH_KEY = 'dashboard_auto_refresh';

    const DENSITY_VALUES = ['comfortable', 'compact', 'dense'];

    const MAX_IMPORT_BYTES = 256 * 1024;
    const MAX_CARDS = 64;
    const MAX_CARD_ID_LEN = 64;
    const MAX_COLS = 3;
    const MAX_ORDER = 999;
    const MAX_AUTOREFRESH_MS = 3600000;

    const CARD_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
    const SIZE_RE = /^[1-3]x1$/;

    const FORBIDDEN_KEYS = ['__proto__', 'constructor', 'prototype'];

    function _has(obj, key) {
        return Object.prototype.hasOwnProperty.call(obj, key);
    }

    function _isPlainObject(value) {
        return typeof value === 'object' && value !== null && !Array.isArray(value);
    }

    function _isSafeKey(key) {
        return FORBIDDEN_KEYS.indexOf(key) === -1;
    }

    function _isInt(value, min, max) {
        return typeof value === 'number'
            && Number.isInteger(value)
            && value >= min
            && value <= max;
    }

    function _lsGet(key) {
        try {
            return global.localStorage ? global.localStorage.getItem(key) : null;
        } catch (e) {
            return null;
        }
    }

    function _lsSet(key, value) {
        try {
            if (global.localStorage) global.localStorage.setItem(key, value);
        } catch (e) {
        }
    }

    function collect() {
        const envelope = {
            schema_version: SCHEMA_VERSION,
            generated_at: new Date().toISOString(),
            app: 'gadnet-dashboard',
        };

        const rawLayout = _lsGet(LAYOUT_KEY);
        if (rawLayout) {
            try {
                const parsed = JSON.parse(rawLayout);
                if (_isPlainObject(parsed)) envelope.cards = parsed;
            } catch (e) {
            }
        }

        const density = _lsGet(DENSITY_KEY);
        if (DENSITY_VALUES.indexOf(density) >= 0) envelope.density = density;

        const refresh = parseInt(_lsGet(AUTOREFRESH_KEY), 10);
        if (_isInt(refresh, 0, MAX_AUTOREFRESH_MS)) envelope.autoRefreshMs = refresh;

        return envelope;
    }

    function validateImport(raw) {
        if (!_isPlainObject(raw)) return { ok: false, error: 'not_an_object' };
        if (raw.schema_version !== SCHEMA_VERSION) {
            return { ok: false, error: 'bad_schema_version' };
        }

        const value = {};

        if (_has(raw, 'cards')) {
            const cards = raw.cards;
            if (!_isPlainObject(cards)) return { ok: false, error: 'bad_cards' };

            const ids = Object.keys(cards);
            if (ids.length > MAX_CARDS) return { ok: false, error: 'too_many_cards' };

            const clean = {};
            for (const id of ids) {
                if (!_isSafeKey(id)) return { ok: false, error: 'forbidden_key' };
                if (id.length > MAX_CARD_ID_LEN || !CARD_ID_RE.test(id)) {
                    return { ok: false, error: 'bad_card_id' };
                }
                const entry = cards[id];
                if (!_isPlainObject(entry)) return { ok: false, error: 'bad_card_entry' };
                if (typeof entry.size !== 'string' || !SIZE_RE.test(entry.size)) {
                    return { ok: false, error: 'bad_card_size' };
                }
                if (!_isInt(entry.col, 1, MAX_COLS)) return { ok: false, error: 'bad_card_col' };
                if (!_isInt(entry.order, 0, MAX_ORDER)) {
                    return { ok: false, error: 'bad_card_order' };
                }
                clean[id] = { size: entry.size, col: entry.col, order: entry.order };
            }
            value.cards = clean;
        }

        if (_has(raw, 'density')) {
            if (DENSITY_VALUES.indexOf(raw.density) < 0) {
                return { ok: false, error: 'bad_density' };
            }
            value.density = raw.density;
        }

        if (_has(raw, 'autoRefreshMs')) {
            if (!_isInt(raw.autoRefreshMs, 0, MAX_AUTOREFRESH_MS)) {
                return { ok: false, error: 'bad_auto_refresh' };
            }
            value.autoRefreshMs = raw.autoRefreshMs;
        }

        if (!_has(value, 'cards') && !_has(value, 'density')
            && !_has(value, 'autoRefreshMs')) {
            return { ok: false, error: 'empty' };
        }

        return { ok: true, value };
    }

    function parseAndValidate(text) {
        if (typeof text !== 'string') return { ok: false, error: 'not_an_object' };
        if (text.length > MAX_IMPORT_BYTES) return { ok: false, error: 'too_large' };
        let parsed;
        try {
            parsed = JSON.parse(text);
        } catch (e) {
            return { ok: false, error: 'bad_json' };
        }
        return validateImport(parsed);
    }

    function applyConfig(value) {
        if (_has(value, 'cards')) _lsSet(LAYOUT_KEY, JSON.stringify(value.cards));
        if (_has(value, 'density')) _lsSet(DENSITY_KEY, value.density);
        if (_has(value, 'autoRefreshMs')) {
            _lsSet(AUTOREFRESH_KEY, String(value.autoRefreshMs));
        }
    }

    function _exportFilename() {
        const stamp = new Date().toISOString().slice(0, 10);
        return `gadnet-dashboard-${stamp}.json`;
    }

    function exportToFile() {
        const json = JSON.stringify(collect(), null, 2);
        const blob = new Blob([json], { type: 'application/json;charset=utf-8;' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = _exportFilename();
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
    }

    function importFromFile(file) {
        return new Promise(resolve => {
            if (!file) {
                resolve({ ok: false, error: 'no_file' });
                return;
            }
            if (file.size > MAX_IMPORT_BYTES) {
                resolve({ ok: false, error: 'too_large' });
                return;
            }
            const reader = new FileReader();
            reader.onerror = () => resolve({ ok: false, error: 'read_failed' });
            reader.onload = () => {
                const result = parseAndValidate(String(reader.result || ''));
                if (result.ok) applyConfig(result.value);
                resolve(result);
            };
            reader.readAsText(file);
        });
    }

    global.DashboardConfig = {
        SCHEMA_VERSION,
        DENSITY_VALUES: DENSITY_VALUES.slice(),
        MAX_IMPORT_BYTES,
        collect,
        validateImport,
        parseAndValidate,
        applyConfig,
        exportToFile,
        importFromFile,
    };
})(typeof window !== 'undefined' ? window : globalThis);
