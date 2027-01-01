'use strict';

async function refreshDashboard() {
    if (window.GadnetAdmin) {
        await window.GadnetAdmin.loadDashboard();
    }
}

const DENSITY_VALUES = ['comfortable', 'compact', 'dense'];

function _densityLabel(value) {
    const key = 'dashboard.density.' + value;
    const fallback = { comfortable: 'Comfortable', compact: 'Compact', dense: 'Dense' };
    return window.t ? window.t(key, fallback[value] || value) : (fallback[value] || value);
}

function _syncDensityButton(btn, value) {
    if (!btn) return;
    const tr = (k, f, p) => (window.t ? window.t(k, f, p) : f);
    btn.setAttribute(
        'aria-label',
        tr('dashboard.density.current', 'Interface density: {density}',
           { density: _densityLabel(value) })
    );
    const labelEl = btn.querySelector('[data-density-label]');
    if (labelEl) labelEl.textContent = _densityLabel(value);
}

window.showDashboardSessionBanner = function showDashboardSessionBanner() {
    if (document.getElementById('session-expired-banner')) { return; }
    const host = document.getElementById('dashboard');
    if (!host || !host.parentElement) { return; }
    const tr = (k, f) => (window.t ? window.t(k, f) : f);
    const banner = document.createElement('div');
    banner.id = 'session-expired-banner';
    banner.className = 'session-expired-banner';
    banner.setAttribute('role', 'alert');
    const msg = document.createElement('span');
    msg.textContent = tr('dashboard.session.expired',
        'Your session has expired. Data below may be out of date.');
    banner.appendChild(msg);
    const cta = document.createElement('a');
    cta.href = '/auth/login';
    cta.className = 'session-expired-cta';
    cta.textContent = tr('dashboard.session.signInAgain', 'Sign in again');
    banner.appendChild(cta);
    const dismiss = document.createElement('button');
    dismiss.type = 'button';
    dismiss.className = 'session-expired-dismiss';
    dismiss.setAttribute('aria-label', tr('common.dismiss', 'Dismiss'));
    dismiss.textContent = '×';
    dismiss.addEventListener('click', () => banner.remove());
    banner.appendChild(dismiss);
    host.parentElement.insertBefore(banner, host);
};

function setLiveState(state) {
    const el = document.getElementById('dash-live-indicator');
    if (!el) { return; }
    const tr = (k, f) => (window.t ? window.t(k, f) : f);
    el.setAttribute('data-live-state', state);
    const label = el.querySelector('.hero-live-label');
    if (label) {
        label.textContent = {
            live: tr('dashboard.live.live', 'Live'),
            polling: tr('dashboard.live.polling', 'Auto-refresh'),
            stalled: tr('dashboard.live.stalled', 'Stalled'),
        }[state] || state;
    }
}

let _dashboardCleanup = null;

function _stopDashboardModuleAutoRefresh() {
    window.GadnetHomeDashboard?.destroy();
    const mod = window.GadnetAdmin && window.GadnetAdmin.dashboardModule;
    if (mod && typeof mod.stopAutoRefresh === 'function') {
        mod.stopAutoRefresh();
    }
    if (mod && typeof mod.detachVisibilityHandler === 'function') {
        mod.detachVisibilityHandler();
    }
}

window.registerPageBootstrap('dashboard', async function (ctx) {
    try {
        window.__dashboardPageSignal = (ctx && ctx.signal) || undefined;

        if (ctx && typeof ctx.addEventListener === 'function') {
            ctx.addEventListener(window, 'gadnet:locale-changed', function () {
                const dash = window.GadnetAdmin && window.GadnetAdmin.dashboardModule;
                if (dash && dash.admin && dash.admin.dashboardData
                    && typeof dash.updateDashboardDisplay === 'function') {
                    try { dash.updateDashboardDisplay(); } catch (_e) { }
                }
            });
        }

        if (_dashboardCleanup) {
            _dashboardCleanup();
            _dashboardCleanup = null;
        }
        window.GadnetHomeDashboard?.mount?.();

        const densityBtn = document.getElementById('btn-density-toggle');
        if (densityBtn) {
            const dm = window.DensityManager;
            if (dm && dm.hasStored()) _syncDensityButton(densityBtn, dm.get());
            densityBtn.addEventListener('click', () => {
                if (!window.DensityManager) return;
                const current = window.DensityManager.get();
                const idx = DENSITY_VALUES.indexOf(current);
                const next = DENSITY_VALUES[(idx + 1) % DENSITY_VALUES.length];
                window.DensityManager.set(next);
                _syncDensityButton(densityBtn, next);
                if (window.perfTracer && typeof window.perfTracer.mark === 'function') {
                    try { window.perfTracer.mark('density_changed_to_' + next); }
                    catch (_) { }
                }
            });
            document.addEventListener('densitychange', e => {
                _syncDensityButton(densityBtn, (e.detail && e.detail.density) || 'compact');
            });
        }

        const resetLayoutBtn = document.getElementById('btn-reset-layout');
        if (resetLayoutBtn) {
            resetLayoutBtn.addEventListener('click', () => {
                const tr = (k, d) => (window.t ? window.t(k, d) : d);
                const msg = tr(
                    'dashboard.bento.resetConfirm',
                    'Reset all cards to their default size, order and position?'
                );
                if (!window.confirm(msg)) return;
                if (window.bentoCardManager
                    && typeof window.bentoCardManager.resetLayout === 'function') {
                    window.bentoCardManager.resetLayout();
                }
            });
        }

        const exportBtn = document.getElementById('btn-export-layout');
        if (exportBtn) {
            exportBtn.addEventListener('click', () => {
                const tr = (k, f) => (window.t ? window.t(k, f) : f);
                try {
                    window.DashboardConfig.exportToFile();
                    if (window.Toast) {
                        window.Toast.success(
                            tr('dashboard.config.exported', 'Dashboard configuration downloaded')
                        );
                    }
                } catch (err) {
                    if (window.Toast) {
                        window.Toast.error(
                            tr('dashboard.config.exportFailed', 'Could not export the configuration')
                        );
                    }
                }
            });
        }

        const importBtn = document.getElementById('btn-import-layout');
        const importInput = document.getElementById('import-layout-file');
        if (importBtn && importInput) {
            importBtn.addEventListener('click', () => importInput.click());
            importInput.addEventListener('change', async () => {
                const tr = (k, f) => (window.t ? window.t(k, f) : f);
                const file = importInput.files && importInput.files[0];
                importInput.value = '';
                if (!file) return;

                const result = await window.DashboardConfig.importFromFile(file);
                if (!result.ok) {
                    const known = {
                        too_large: ['dashboard.config.err.tooLarge', 'That file is too large'],
                        bad_json: ['dashboard.config.err.badJson', 'That file is not valid JSON'],
                        bad_schema_version: [
                            'dashboard.config.err.badVersion',
                            'Unsupported configuration version',
                        ],
                        read_failed: ['dashboard.config.err.readFailed', 'Could not read that file'],
                    };
                    const pair = known[result.error]
                        || ['dashboard.config.err.generic',
                            'That file is not a valid dashboard configuration'];
                    if (window.Toast) window.Toast.error(tr(pair[0], pair[1]));
                    return;
                }
                if (window.Toast) {
                    window.Toast.success(
                        tr('dashboard.config.imported', 'Configuration loaded - reloading')
                    );
                }
                window.setTimeout(() => window.location.reload(), 600);
            });
        }

        if (window.APIClient
            && !(window.MockDataService && window.MockDataService.useMockData)) {
            window.__dashboardPrefetch = {
                ts: Date.now(),
                promise: window.APIClient
                    .get('/dashboard/aggregated', {
                        silentError: true,
                        signal: window.__dashboardPageSignal,
                    })
                    .catch(() => null),
            };
        }

        if (typeof GadnetAdmin !== 'undefined'
            && typeof GadnetAdmin.paintCachedDashboard === 'function') {
            GadnetAdmin.paintCachedDashboard();
        }

        const authed = await GadnetAuth.init();
        if (!authed) {
            window.__dashboardPrefetch = null;
            if (typeof GadnetAdmin !== 'undefined') { GadnetAdmin._pending = null; }
            const reconnecting = window.SharedAuthService
                && window.SharedAuthService._reconnecting;
            if (!reconnecting
                && document.querySelector('.bento-card')
                && typeof window.showDashboardSessionBanner === 'function') {
                window.showDashboardSessionBanner();
            }
            return;
        }

        if (!/[?&]force=1\b/.test(window.location.search)) {
            try {
                const r = await fetch('/admin/api/system/readiness', {
                    credentials: 'same-origin',
                    cache: 'no-store',
                    headers: { 'Accept': 'application/json' },
                    signal: ctx && ctx.signal,
                });
                if (r.ok) {
                    const readiness = await r.json();
                    if (readiness && readiness.ready === false) {
                        window.location.replace('/admin/');
                        return;
                    }
                }
            } catch (_readinessErr) { }
        }

        await GadnetAdmin.init();

        _dashboardCleanup = () => {
            if (window.GadnetAdmin
                && typeof window.GadnetAdmin.stopAutoRefresh === 'function') {
                window.GadnetAdmin.stopAutoRefresh();
            }
            _stopDashboardModuleAutoRefresh();
        };

        if (window.BentoCardManager) {
            if (window.bentoCardManager
                && typeof window.bentoCardManager.destroy === 'function') {
                window.bentoCardManager.destroy();
            }
            window.bentoCardManager = new window.BentoCardManager();
        }

        const _grid = document.getElementById('dashboard');
        if (_grid) {
            _grid.addEventListener('click', (e) => {
                if (!window.perfTracer
                    || typeof window.perfTracer.mark !== 'function') return;
                const card = e.target.closest && e.target.closest('[data-card-id]');
                if (!card) return;
                const cid = card.getAttribute('data-card-id');
                if (!cid) return;
                try { window.perfTracer.mark('click_' + cid); }
                catch (_) { }
            });
        }

        if (window.GadnetAuth && window.GadnetAuth.user
            && window.GadnetAuth.user.has_credentials === false
            && window.GadnetAuth.user.dev_mock_enabled !== true
            && !(window.GadnetAuth.isPasskeyReminderSnoozed
                && window.GadnetAuth.isPasskeyReminderSnoozed())) {
            window.GadnetAuth.showMissingCredentialsModal();
        }

        if (window.adminEventBus) {
            window.adminEventBus.connect([
                'devices', 'firewall', 'zones', 'certs', 'audit', 'system', 'connections'
            ]);

            if (Array.isArray(window._dashboardEventSubs)) {
                window._dashboardEventSubs.forEach(({ name, handler }) => {
                    window.adminEventBus.off(name, handler);
                });
            }
            const _dashboardSubs = [];
            const _onBus = (name, handler) => {
                window.adminEventBus.on(name, handler);
                _dashboardSubs.push({ name, handler });
            };
            window._dashboardEventSubs = _dashboardSubs;

            let _reloadTimer = null;
            const debouncedReload = () => {
                if (_reloadTimer) return;
                _reloadTimer = setTimeout(() => {
                    _reloadTimer = null;
                    if (window.GadnetAdmin && typeof window.GadnetAdmin.loadDashboard === 'function') {
                        window.GadnetAdmin.loadDashboard(false);
                    }
                }, 150);
            };

            const patches = (typeof window.registerDashboardPatches === 'function')
                ? window.registerDashboardPatches(window.adminEventBus, window.GadnetAdmin)
                : null;

            if (window.gadnetStoryline
                && typeof window.gadnetStoryline.destroy === 'function') {
                window.gadnetStoryline.destroy();
                window.gadnetStoryline = null;
            }
            const storyline = (typeof window.createStorylineStrip === 'function')
                ? window.createStorylineStrip({
                    containerSelector: '#storyline-ticks',
                    recentActivitySelector: '#recent-activity',
                })
                : null;
            if (storyline) {
                window.gadnetStoryline = storyline;
                let _renderTimer = null;
                const debouncedRender = () => {
                    if (_renderTimer) return;
                    _renderTimer = setTimeout(() => {
                        _renderTimer = null;
                        const m = window.GadnetAdmin && window.GadnetAdmin.dashboardModule;
                        if (!m || !window.GadnetAdmin.dashboardData) return;
                        try {
                            if (typeof m.renderVerdict === 'function') m.renderVerdict();
                            if (typeof m.renderNextAction === 'function') m.renderNextAction();
                        } catch (e) {
                            if (window.GadnetLogger) {
                                window.GadnetLogger.warn('storyline.rerender.failed', e);
                            }
                        }
                    }, 250);
                };
                storyline.subscribe(debouncedRender);
            }

            const patchableEvents = [
                'device_added', 'device_removed', 'device_updated',
                'device_authorized', 'device_blocked',
                'firewall_rule_added', 'firewall_rule_removed',
                'cert_revoked', 'cert_issued',
            ];
            patchableEvents.forEach(name => {
                _onBus(name, (payload) => {
                    if (storyline) storyline.onSseEvent(name, payload);
                    const handled = patches && patches.tryPatch(name, payload);
                    window.GadnetHomeDashboard?.update(window.GadnetAdmin.dashboardData);
                    if (name.startsWith('device_')) window.GadnetHomeDashboard?.refresh();
                    if (!handled) debouncedReload();
                });
            });

            ['zone_changed', 'device_owner_changed', 'audit_event'].forEach(name => {
                _onBus(name, (payload) => {
                    if (storyline) storyline.onSseEvent(name, payload);
                    window.GadnetHomeDashboard?.refresh();
                    debouncedReload();
                });
            });

            _onBus('zone_change_progress', (payload) => {
                const stage = payload && payload.stage;
                if (stage !== 'done' && stage !== 'failed') return;
                window.GadnetHomeDashboard?.refresh();
                if (storyline) storyline.onSseEvent('zone_change_progress', payload);
                debouncedReload();
            });

            ['cert_expiring', 'snapshot_updated'].forEach(name => {
                _onBus(name, (payload) => {
                    if (storyline) storyline.onSseEvent(name, payload);
                });
            });

            const _stopPolling = () => {
                if (window.GadnetAdmin
                    && typeof window.GadnetAdmin.stopAutoRefresh === 'function'
                    && window.GadnetAdmin.refreshInterval) {
                    clearInterval(window.GadnetAdmin.refreshInterval);
                    window.GadnetAdmin.refreshInterval = null;
                }
            };
            const _resumePolling = () => {
                if (window.GadnetAdmin
                    && typeof window.GadnetAdmin.startAutoRefresh === 'function') {
                    window.GadnetAdmin.startAutoRefresh(
                        window.GadnetAdmin._refreshIntervalSeconds || 30
                    );
                }
            };
            _onBus('connection_open', () => { _stopPolling(); setLiveState('live'); debouncedReload(); });
            _onBus('connection_restored', () => { _stopPolling(); setLiveState('live'); debouncedReload(); });
            _onBus('connection_lost', () => { _resumePolling(); setLiveState('polling'); debouncedReload(); });
            _onBus('connection_degraded', () => { _resumePolling(); setLiveState('polling'); debouncedReload(); });

            setLiveState('polling');
            const _staleAfterMs = 3 * 1000 *
                ((window.GadnetAdmin && window.GadnetAdmin._refreshIntervalSeconds) || 30);
            const _maxDataAgeMs = _staleAfterMs;
            const _busConnected = () => !!(window.adminEventBus
                && typeof window.adminEventBus.isConnected === 'function'
                && window.adminEventBus.isConnected());
            const _forceReconnect = () => {
                if (window.adminEventBus
                    && typeof window.adminEventBus.forceReconnect === 'function') {
                    window.adminEventBus.forceReconnect();
                }
            };
            const _liveWatchdog = setInterval(() => {
                if (_busConnected()) {
                    setLiveState('live');
                    const last = window.GadnetAdmin && window.GadnetAdmin._lastDataTs;
                    if (last && (Date.now() - last) > _maxDataAgeMs) {
                        debouncedReload();
                    }
                    return;
                }
                _forceReconnect();
                const last = window.GadnetAdmin && window.GadnetAdmin._lastDataTs;
                if (last && (Date.now() - last) > _staleAfterMs) {
                    setLiveState('stalled');
                    debouncedReload();
                } else {
                    setLiveState('polling');
                }
            }, 30000);

            const _dashVisibilityHandler = () => {
                if (document.hidden) { return; }
                const last = window.GadnetAdmin && window.GadnetAdmin._lastDataTs;
                if (!last || (Date.now() - last) > _staleAfterMs) {
                    if (!_busConnected()) { _forceReconnect(); }
                    debouncedReload();
                }
            };
            document.addEventListener('visibilitychange', _dashVisibilityHandler);

            _dashboardCleanup = () => {
                if (window.GadnetAdmin
                    && typeof window.GadnetAdmin.stopAutoRefresh === 'function') {
                    window.GadnetAdmin.stopAutoRefresh();
                }
                _stopDashboardModuleAutoRefresh();
                clearInterval(_liveWatchdog);
                document.removeEventListener('visibilitychange', _dashVisibilityHandler);
                if (Array.isArray(window._dashboardEventSubs)) {
                    window._dashboardEventSubs.forEach(({ name, handler }) => {
                        window.adminEventBus.off(name, handler);
                    });
                    window._dashboardEventSubs = [];
                }
                if (_reloadTimer) {
                    clearTimeout(_reloadTimer);
                    _reloadTimer = null;
                }
                if (window.gadnetStoryline
                    && typeof window.gadnetStoryline.destroy === 'function') {
                    window.gadnetStoryline.destroy();
                    window.gadnetStoryline = null;
                }
            };
        }
    } catch (error) {
        DebugLogger.error('Admin initialization failed:', error);
        const authSection = document.getElementById('auth-section');
        if (authSection) {
            authSection.textContent = '';
            const errorDiv = document.createElement('div');
            errorDiv.className = 'error';
            const initFailed = 'Failed to initialize admin interface. Please refresh the page.';
            errorDiv.textContent = window.t
                ? window.t('admin.dashboard.initFailed', initFailed)
                : initFailed;
            authSection.appendChild(errorDiv);
        }
    }
}, function teardownDashboard() {
    if (_dashboardCleanup) {
        _dashboardCleanup();
        _dashboardCleanup = null;
    }
});
