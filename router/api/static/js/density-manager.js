'use strict';

(function () {
    const STORAGE_KEY = 'gadnet-density';
    const LEGACY_DASHBOARD_KEY = 'gadnet:dashboard:density';
    const ATTR = 'data-density';
    const DEFAULT = 'compact';
    const VALUES = ['comfortable', 'compact', 'dense'];

    function _(key, fallback) {
        if (typeof window.t === 'function') {
            const translated = window.t(key);
            if (translated && translated !== key) return translated;
        }
        return fallback;
    }

    function read() {
        try {
            const v = localStorage.getItem(STORAGE_KEY);
            return VALUES.indexOf(v) >= 0 ? v : DEFAULT;
        } catch (e) {
            return DEFAULT;
        }
    }

    function hasStored() {
        try {
            return VALUES.indexOf(localStorage.getItem(STORAGE_KEY)) >= 0;
        } catch (e) {
            return false;
        }
    }

    function migrateLegacyKey() {
        try {
            const legacy = localStorage.getItem(LEGACY_DASHBOARD_KEY);
            if (legacy === null) return;
            if (!hasStored() && VALUES.indexOf(legacy) >= 0) {
                localStorage.setItem(STORAGE_KEY, legacy);
            }
            localStorage.removeItem(LEGACY_DASHBOARD_KEY);
        } catch (e) {
        }
    }

    function write(value) {
        try { localStorage.setItem(STORAGE_KEY, value); } catch (e) { }
    }

    function apply(value) {
        if (VALUES.indexOf(value) < 0) value = DEFAULT;
        document.documentElement.setAttribute(ATTR, value);
    }

    function set(value) {
        if (VALUES.indexOf(value) < 0) return;
        apply(value);
        write(value);
        refreshSwitchers();
        document.dispatchEvent(new CustomEvent('densitychange', {
            detail: { density: value }
        }));
    }

    function refreshSwitchers() {
        const current = read();
        document.querySelectorAll('[data-density-switcher] [data-density-value]').forEach(function (btn) {
            const v = btn.getAttribute('data-density-value');
            const pressed = v === current;
            btn.setAttribute('aria-pressed', pressed ? 'true' : 'false');
            btn.classList.toggle('active', pressed);
        });
    }

    function buildSwitcher(container) {
        if (container.dataset.densityBuilt === '1') return;
        container.dataset.densityBuilt = '1';
        const labels = {
            comfortable: _('Comfortable', 'Comfortable'),
            compact:     _('Compact',     'Compact'),
            dense:       _('Dense',       'Dense')
        };
        const group = document.createElement('div');
        group.className = 'btn-group density-switcher-group';
        group.setAttribute('role', 'group');
        group.setAttribute('aria-label', _('Interface density', 'Interface density'));
        VALUES.forEach(function (v) {
            const btn = document.createElement('button');
            btn.type = 'button';
            btn.className = 'btn btn-secondary btn-sm';
            btn.setAttribute('data-density-value', v);
            btn.setAttribute('aria-pressed', 'false');
            btn.textContent = labels[v];
            btn.addEventListener('click', function () { set(v); });
            group.appendChild(btn);
        });
        container.appendChild(group);
        refreshSwitchers();
    }

    function init() {
        migrateLegacyKey();
        if (hasStored()) apply(read());
        document.querySelectorAll('[data-density-switcher]').forEach(buildSwitcher);
        window.addEventListener('storage', function (e) {
            if (e.key === STORAGE_KEY && VALUES.indexOf(e.newValue) >= 0) {
                apply(e.newValue);
                refreshSwitchers();
            }
        });
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }

    window.DensityManager = {
        get: read,
        set: set,
        apply: apply,
        hasStored: hasStored,
        DEFAULT: DEFAULT,
        VALUES: VALUES.slice()
    };
})();
