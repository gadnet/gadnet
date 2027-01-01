'use strict';

(function(global) {
    function _(key, fallback, params) {
        if (typeof window.t === 'function') return window.t(key, fallback, params);
        return String(fallback).replace(/\{(\w+)\}/g, (m, n) => (params && n in params ? String(params[n]) : m));
    }

    class AdminNetwork {
        constructor(adminInstance) {
            this.admin = adminInstance;
        }

    }

    global.AdminNetwork = AdminNetwork;
})(typeof window !== 'undefined' ? window : this);
