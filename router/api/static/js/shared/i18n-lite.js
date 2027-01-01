(function (global) {
    'use strict';
    if (typeof global.t === 'function') return;

    let catalog = {};
    try {
        const node = document.getElementById('gadnet-i18n-catalog');
        if (node) catalog = JSON.parse(node.textContent || '{}') || {};
    } catch (_e) {
        catalog = {};
    }

    function interpolate(str, params) {
        if (!params || typeof str !== 'string') return str;
        return str.replace(/\{(\w+)\}/g, function (match, name) {
            return Object.prototype.hasOwnProperty.call(params, name) ? String(params[name]) : match;
        });
    }

    global.t = function (key, fallbackOrParams, params) {
        let fallback = null;
        let values = params || {};
        if (typeof fallbackOrParams === 'string') {
            fallback = fallbackOrParams;
        } else if (fallbackOrParams && typeof fallbackOrParams === 'object') {
            values = fallbackOrParams;
        }
        const hit = Object.prototype.hasOwnProperty.call(catalog, key) ? catalog[key] : null;
        const text = (typeof hit === 'string' && hit) ? hit : (fallback !== null ? fallback : key);
        return interpolate(text, values);
    };
})(typeof window !== 'undefined' ? window : globalThis);
