(function () {
    'use strict';

    const VALID_TABS = ['overview', 'mtls', 'issued', 'backups', 'domains'];
    const DEFAULT_TAB = 'overview';
    const controllerSrc = document.currentScript?.src;
    const assetQuery = controllerSrc ? new URL(controllerSrc).search : '';

    const TAB_TO_MODULE = {
        overview: 'overview',
        mtls: 'mtls',
        issued: 'issued',
        backups: 'ca-backups',
        domains: 'domains',
    };

    let activeTab = null;
    let abortController = null;
    const moduleCache = Object.create(null);
    const dirtyTabs = new Set();
    const busListeners = Object.create(null);

    const bus = {
        on(event, fn) {
            (busListeners[event] || (busListeners[event] = [])).push(fn);
        },
        off(event, fn) {
            const arr = busListeners[event];
            if (!arr) return;
            const idx = arr.indexOf(fn);
            if (idx !== -1) arr.splice(idx, 1);
        },
        emit(event, payload) {
            const arr = busListeners[event];
            if (!arr) return;
            arr.slice().forEach(fn => {
                try { fn(payload); } catch (e) { console.error('[cert-tab bus]', event, e); }
            });
        },
    };

    bus.on('cert:revoked', () => { dirtyTabs.add('overview'); dirtyTabs.add('issued'); });
    bus.on('cert:issued', () => { dirtyTabs.add('overview'); dirtyTabs.add('issued'); });
    bus.on('ca:backup-created', () => { dirtyTabs.add('overview'); dirtyTabs.add('backups'); });
    bus.on('mtls:toggled', () => { dirtyTabs.add('overview'); });

    function readInitialTab() {
        try {
            const url = new URL(window.location.href);
            const param = url.searchParams.get('tab');
            if (param && VALID_TABS.includes(param)) return param;
        } catch (_) { }
        const hash = (window.location.hash || '').replace(/^#/, '');
        if (VALID_TABS.includes(hash)) return hash;
        return DEFAULT_TAB;
    }

    function linkedDomainTab() {
        const fragment = window.location.hash.slice(1);
        const button = document.getElementById(`${fragment}-btn`);
        return button?.matches('#tab-domains .tab-bar [role="tab"]') &&
            button.getAttribute('aria-controls') === fragment ? button : null;
    }

    function updateUrl(tabName) {
        try {
            const url = new URL(window.location.href);
            if (tabName !== 'domains' && linkedDomainTab()) url.hash = '';
            if (tabName === DEFAULT_TAB) {
                url.searchParams.delete('tab');
            } else {
                url.searchParams.set('tab', tabName);
            }
            const state = window.history.state;
            window.history.replaceState(state?.url ? { ...state, url: url.href } : state, '', url.href);
        } catch (_) { }
    }

    function setButtonsActive(tabName) {
        document.querySelectorAll('.cert-tab-nav .tab-btn').forEach(btn => {
            const isActive = btn.dataset.certTab === tabName;
            btn.classList.toggle('active', isActive);
            btn.setAttribute('aria-selected', isActive ? 'true' : 'false');
            btn.setAttribute('tabindex', isActive ? '0' : '-1');
        });
    }

    function setPanelsActive(tabName) {
        document.querySelectorAll('.cert-tab-panel').forEach(panel => {
            const isActive = panel.id === `tab-${tabName}`;
            panel.classList.toggle('active', isActive);
            panel.hidden = !isActive;
        });
    }

    function _(key, fallback) {
        if (typeof window.t === 'function') {
            const translated = window.t(key);
            if (translated && translated !== key) return translated;
        }
        return fallback;
    }

    function renderTabLoadError(tabName, err) {
        const panel = document.getElementById(`tab-${tabName}`)
            || document.getElementById(`cert-tab-${tabName}`);
        if (!panel) return;
        panel.innerHTML = '';
        const banner = document.createElement('div');
        banner.className = 'info-box info-box-danger';
        banner.setAttribute('role', 'alert');
        const title = document.createElement('strong');
        title.textContent = _('cert.tabLoadFailed', 'Failed to load this section.');
        banner.appendChild(title);
        const detail = document.createElement('p');
        detail.className = 'description';
        detail.textContent = (err && err.message) || String(err || '');
        banner.appendChild(detail);
        const retryBtn = document.createElement('button');
        retryBtn.type = 'button';
        retryBtn.className = 'btn btn-secondary';
        retryBtn.textContent = _('cert.tabRetry', 'Retry');
        retryBtn.addEventListener('click', () => {
            delete moduleCache[tabName];
            panel.innerHTML = '';
            ensureModule(tabName, {
                bus,
                signal: abortController ? abortController.signal : undefined,
                tabName,
            });
        });
        banner.appendChild(retryBtn);
        panel.appendChild(banner);
    }

    async function ensureModule(tabName, ctx) {
        if (moduleCache[tabName] === undefined) {
            const file = TAB_TO_MODULE[tabName] || tabName;
            try {
                const mod = await import(`./admin-certificates/${file}.js${assetQuery}`);
                moduleCache[tabName] = mod && (mod.default || mod);
            } catch (err) {
                moduleCache[tabName] = null;
                console.error('[cert-tab] failed to load module', tabName, err);
                if (window.Toast) {
                    window.Toast.error(
                        _('cert.tabLoadFailedToast', 'Failed to load ') + tabName
                    );
                }
                renderTabLoadError(tabName, err);
                return null;
            }
        }
        const mod = moduleCache[tabName];
        if (!mod) return null;
        try {
            if (typeof mod.activate === 'function') {
                await mod.activate(ctx);
            } else if (typeof mod.refresh === 'function') {
                await mod.refresh(ctx);
            }
        } catch (err) {
            if (err && err.name === 'AbortError') return mod;
            console.error('[cert-tab] activation error', tabName, err);
            if (window.Toast) {
                window.Toast.error(
                    _('cert.tabActivationFailed', 'Section initialization failed: ') +
                        (err && err.message ? err.message : String(err))
                );
            }
        }
        return mod;
    }

    async function switchTab(tabName, linkedSubTab = null) {
        if (!VALID_TABS.includes(tabName)) tabName = DEFAULT_TAB;
        if (activeTab === tabName) return;

        if (abortController) {
            try { abortController.abort(); } catch (_) { }
        }
        abortController = new AbortController();

        setButtonsActive(tabName);
        setPanelsActive(tabName);
        activeTab = tabName;
        updateUrl(tabName);

        const ctx = { bus, signal: abortController.signal, tabName, linkedSubTab };
        await ensureModule(tabName, ctx);

        if (dirtyTabs.has(tabName)) {
            dirtyTabs.delete(tabName);
            const mod = moduleCache[tabName];
            if (mod && typeof mod.refresh === 'function') {
                try { await mod.refresh(ctx); } catch (e) {
                    if (!(e && e.name === 'AbortError')) console.error('[cert-tab] refresh error', tabName, e);
                }
            }
        }
    }

    function bindKeyboardNav() {
        const tabs = Array.from(document.querySelectorAll('.cert-tab-nav .tab-btn'));
        tabs.forEach((btn, idx) => {
            btn.addEventListener('keydown', (e) => {
                let target = null;
                if (e.key === 'ArrowRight') target = tabs[(idx + 1) % tabs.length];
                else if (e.key === 'ArrowLeft') target = tabs[(idx - 1 + tabs.length) % tabs.length];
                else if (e.key === 'Home') target = tabs[0];
                else if (e.key === 'End') target = tabs[tabs.length - 1];
                if (target) {
                    e.preventDefault();
                    switchTab(target.dataset.certTab);
                    target.focus();
                }
            });
        });
    }

    function bindRefresh() {
        const refreshBtn = document.getElementById('btn-refresh');
        if (!refreshBtn) return;
        refreshBtn.addEventListener('click', () => {
            bus.emit('app:refresh', { tab: activeTab });
            const mod = moduleCache[activeTab];
            if (mod && typeof mod.refresh === 'function') {
                try { mod.refresh({ bus, signal: abortController && abortController.signal, tabName: activeTab }); } catch (_) { }
            }
        });
    }

    function init() {
        const nav = document.querySelector('.cert-tab-nav');
        if (!nav) return;

        activeTab = null;
        dirtyTabs.clear();
        if (abortController) {
            try { abortController.abort(); } catch (_) { }
            abortController = null;
        }

        document.querySelectorAll('.cert-tab-nav .tab-btn').forEach(btn => {
            btn.addEventListener('click', (e) => switchTab(e.currentTarget.dataset.certTab));
        });
        bindKeyboardNav();
        bindRefresh();

        const subTab = linkedDomainTab();
        switchTab(subTab ? 'domains' : readInitialTab(), subTab);

        window.GadnetCerts = { switchTab, bus };
    }

    if (window.registerPageBootstrap) {
        window.registerPageBootstrap('certificates', init);
    } else if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
