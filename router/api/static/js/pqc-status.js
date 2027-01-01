(function (global) {
    'use strict';

    const STATUS_ENDPOINT = '/pqc/status';
    const LISTENER_STATUS_ENDPOINT = '/pqc/listener/status';
    const LISTENER_TOGGLE_ENDPOINT = '/pqc/listener/toggle';
    const CACHE_KEY = 'pqc:status';
    const CACHE_OPTS = {};
    const REFRESH_MS = 30_000;

    let _refreshTimer = null;

    const mockOn = () => !!(global.MockDataService && global.MockDataService.useMockData);

    function _t(key, fallback) {
        if (global && typeof global.t === 'function') {
            const translated = global.t(key);
            if (translated && translated !== key) return translated;
        }
        return fallback;
    }

    function _formatTimestamp(value) {
        if (!value) return '-';
        if (global.GadnetFormat && typeof global.GadnetFormat.dateTime === 'function') {
            return global.GadnetFormat.dateTime(value);
        }
        try {
            return new Date(value).toLocaleString();
        } catch (_) {
            return String(value);
        }
    }

    function _formatPercent(ratio) {
        if (typeof ratio !== 'number' || Number.isNaN(ratio)) return '-';
        return (ratio * 100).toFixed(1) + '%';
    }

    function _setTextById(id, text) {
        const el = document.getElementById(id);
        if (el) el.textContent = text;
    }

    function _setBadgeById(id, value) {
        const el = document.getElementById(id);
        if (!el) return;
        if (value === true) {
            el.className = 'badge badge-green';
            el.textContent = _t('pqc.bool.yes', 'Yes');
        } else if (value === false) {
            el.className = 'badge badge-red';
            el.textContent = _t('pqc.bool.no', 'No');
        } else {
            el.className = 'badge badge-neutral';
            el.textContent = '-';
        }
    }

    function _renderVerdict(verdict, handshakes) {
        const card = document.getElementById('pqc-verdict-card');
        const dot = document.getElementById('pqc-verdict-dot');
        if (!card || !dot) return;
        card.setAttribute('data-verdict-state', String(verdict).toLowerCase());
        dot.className = 'verdict-dot';
        let headline = _t('pqc.verdict.unknown', 'Unknown');
        let secondary = '';
        if (verdict === 'ACTIVE') {
            dot.classList.add('verdict-dot--success');
            headline = _t('pqc.verdict.active', 'ACTIVE - hybrid PQC negotiated');
        } else if (verdict === 'PRISTINE') {
            dot.classList.add('verdict-dot--neutral');
            headline = _t(
                'pqc.verdict.pristine',
                'PRISTINE - chain healthy, no handshakes yet'
            );
        } else if (verdict === 'AWAITING_CLIENTS') {
            dot.classList.add('verdict-dot--neutral');
            headline = _t(
                'pqc.verdict.awaiting_clients',
                'AWAITING - server hybrid-ready, no hybrid clients yet'
            );
        } else if (verdict === 'DEGRADED') {
            dot.classList.add('verdict-dot--warning');
            headline = _t(
                'pqc.verdict.degraded',
                'DEGRADED - clients are not negotiating hybrid PQ'
            );
        } else if (verdict === 'INACTIVE') {
            dot.classList.add('verdict-dot--danger');
            headline = _t(
                'pqc.verdict.inactive',
                'INACTIVE - OpenSSL < 3.5, hybrid TLS groups unavailable'
            );
        } else if (verdict === 'FAILED') {
            dot.classList.add('verdict-dot--danger');
            headline = _t(
                'pqc.verdict.failed',
                'FAILED - PQ CA bring-up failed at boot'
            );
        }
        if (verdict === 'AWAITING_CLIENTS') {
            secondary = _t(
                'pqc.verdict.awaiting_hint',
                'Browsers ship hybrid-PQ KeyShare gradually - 0% is expected today.'
            );
        } else if (handshakes && typeof handshakes.hybrid_pqc_ratio === 'number'
            && handshakes.total > 0) {
            secondary = _t('pqc.verdict.ratio_24h', '{p} hybrid in the last 24 h')
                .replace('{p}', _formatPercent(handshakes.hybrid_pqc_ratio));
        } else if (verdict === 'PRISTINE') {
            secondary = _t(
                'pqc.verdict.pristine_hint',
                'Reload this page over TLS 1.3 to record your own handshake.'
            );
        } else if (handshakes === null) {
            secondary = _t(
                'pqc.verdict.no_telemetry',
                'Audit-log query unavailable - posture above is authoritative.'
            );
        }
        _setTextById('pqc-verdict-headline', headline);
        _setTextById('pqc-verdict-secondary', secondary);
    }

    function _renderHealthBanner(health) {
        const banner = document.getElementById('pqc-health-banner');
        const meta = document.getElementById('pqc-health-banner-meta');
        if (!banner) return;
        if (!health || health.ca_init_ok !== false) {
            banner.hidden = true;
            return;
        }
        banner.hidden = false;
        if (meta) {
            const parts = [];
            if (health.last_ca_init_failure_ts) {
                parts.push(
                    _t('pqc.health.last_ca_failure', 'Last CA failure:')
                    + ' ' + _formatTimestamp(health.last_ca_init_failure_ts)
                );
            }
            if (health.last_leaf_init_failure_ts) {
                parts.push(
                    _t('pqc.health.last_leaf_failure', 'Last leaf failure:')
                    + ' ' + _formatTimestamp(health.last_leaf_init_failure_ts)
                );
            }
            meta.textContent = parts.join(' • ');
        }
    }

    function _renderOpenssl(state) {
        if (!state) return;
        _setTextById('pqc-openssl-version', state.version || '-');
        _setBadgeById('pqc-openssl-pqc', state.pqc_available);
        _setBadgeById('pqc-openssl-pqc-detail', state.pqc_available);
        _setBadgeById('pqc-openssl-mldsa', state.cli_mldsa_available);
        _setBadgeById('pqc-openssl-mlkem', state.cli_mlkem_available);
    }

    function _renderGroupsList(state) {
        const list = document.getElementById('pqc-groups-list');
        if (!list) return;
        list.innerHTML = '';
        const advertised = Array.isArray(state && state.advertised)
            ? state.advertised
            : [];
        const hybridMembers = new Set(
            Array.isArray(state && state.hybrid_pqc_members)
                ? state.hybrid_pqc_members
                : []
        );
        if (advertised.length === 0) {
            const li = document.createElement('li');
            li.className = 'pqc-groups-placeholder';
            li.textContent = _t('pqc.groups.empty', 'No groups advertised.');
            list.appendChild(li);
            return;
        }
        advertised.forEach((groupName, idx) => {
            const li = document.createElement('li');
            li.className = 'pqc-groups-item';
            const isHybrid = hybridMembers.has(groupName);
            li.dataset.hybrid = isHybrid ? 'true' : 'false';
            const idxBadge = document.createElement('span');
            idxBadge.className = 'pqc-groups-index';
            idxBadge.textContent = String(idx + 1);
            const name = document.createElement('span');
            name.className = 'pqc-groups-name';
            name.textContent = groupName;
            const tag = document.createElement('span');
            tag.className = isHybrid ? 'pqc-tag pqc-tag--hybrid' : 'pqc-tag pqc-tag--classical';
            tag.textContent = isHybrid
                ? _t('pqc.tag.hybrid', 'hybrid PQ')
                : _t('pqc.tag.classical', 'classical fallback');
            li.appendChild(idxBadge);
            li.appendChild(name);
            li.appendChild(tag);
            list.appendChild(li);
        });
    }

    function _renderHandshakes(handshakes, hybridMembers) {
        const summary = document.getElementById('pqc-handshakes-summary');
        const empty = document.getElementById('pqc-handshakes-empty');
        const trunc = document.getElementById('pqc-handshakes-truncated');
        const table = document.getElementById('pqc-handshakes-table');
        const tbody = document.getElementById('pqc-handshakes-tbody');
        const statCount = document.getElementById('pqc-stat-hybrid-count');
        const statRatio = document.getElementById('pqc-stat-hybrid-ratio');
        if (!summary || !empty || !trunc || !table || !tbody) return;

        if (handshakes === null) {
            summary.textContent = _t(
                'pqc.handshakes.unavailable',
                'Audit-log query unavailable.'
            );
            empty.classList.add('hidden');
            trunc.classList.add('hidden');
            table.classList.add('hidden');
            if (statCount) statCount.textContent = '-';
            if (statRatio) statRatio.textContent = _t('pqc.stat.no_telemetry', 'No telemetry');
            return;
        }

        const total = handshakes.total | 0;
        const hybridCount = handshakes.hybrid_pqc_count | 0;
        const ratio = total > 0 ? handshakes.hybrid_pqc_ratio : 0;
        if (statCount) statCount.textContent = String(hybridCount);
        if (statRatio) {
            statRatio.textContent = total > 0
                ? _t('pqc.stat.of_total', 'of {n} total ({p})')
                    .replace('{n}', String(total))
                    .replace('{p}', _formatPercent(ratio))
                : _t('pqc.stat.no_handshakes', 'no handshakes yet');
        }

        if (total === 0) {
            summary.textContent = _t('pqc.handshakes.none_24h', '0 handshakes in 24 h.');
            empty.classList.remove('hidden');
            trunc.classList.add('hidden');
            table.classList.add('hidden');
            return;
        }

        const newest = handshakes.newest_handshake_ts;
        const oldest = handshakes.oldest_handshake_ts;
        const range = newest && oldest
            ? `${_formatTimestamp(oldest)} → ${_formatTimestamp(newest)}`
            : '';
        summary.textContent = _t('pqc.handshakes.summary', '{n} handshakes • {range}')
            .replace('{n}', String(total))
            .replace('{range}', range);

        if (handshakes.truncated) {
            trunc.classList.remove('hidden');
        } else {
            trunc.classList.add('hidden');
        }

        empty.classList.add('hidden');
        table.classList.remove('hidden');
        tbody.innerHTML = '';

        const byGroup = handshakes.by_group || {};
        const rows = Object.entries(byGroup).sort((a, b) => b[1] - a[1]);
        const hybridSet = new Set(hybridMembers || []);
        rows.forEach(([groupName, count]) => {
            const tr = document.createElement('tr');
            const share = total > 0 ? count / total : 0;
            const isHybrid = hybridSet.has(groupName);
            const tdName = document.createElement('td');
            tdName.textContent = groupName;
            const tdCount = document.createElement('td');
            tdCount.className = 'num';
            tdCount.textContent = String(count);
            const tdShare = document.createElement('td');
            tdShare.className = 'num';
            tdShare.textContent = _formatPercent(share);
            const tdHybrid = document.createElement('td');
            const hybridBadge = document.createElement('span');
            hybridBadge.className = isHybrid ? 'badge badge-green' : 'badge badge-neutral';
            hybridBadge.textContent = isHybrid
                ? _t('pqc.bool.yes', 'Yes')
                : _t('pqc.bool.no', 'No');
            tdHybrid.appendChild(hybridBadge);
            tr.appendChild(tdName);
            tr.appendChild(tdCount);
            tr.appendChild(tdShare);
            tr.appendChild(tdHybrid);
            tbody.appendChild(tr);
        });
    }

    function _renderPqLeaf(state) {
        if (!state) return;
        _setTextById('pqc-leaf-hostname', state.hostname || '-');
        _setTextById('pqc-leaf-hostname-detail', state.hostname || '-');
        _setBadgeById('pqc-leaf-cert', state.leaf_cert_present);
        _setBadgeById('pqc-stat-leaf-cert-badge', state.leaf_cert_present);
        _setBadgeById('pqc-stat-leaf-enabled-badge', state.enabled);
        const misconfig = document.getElementById('pqc-leaf-misconfig-banner');
        if (misconfig) misconfig.hidden = state.misconfigured !== true;
        const misconfigTitle = document.getElementById('pqc-leaf-misconfig-title');
        if (misconfigTitle) {
            misconfigTitle.textContent = state.leaf_cert_present
                ? _t('pqc.listener.misconfig.not_loaded', 'PQ listener enabled but the leaf certificate could not be loaded.')
                : _t('pqc.listener.misconfig.missing', 'PQ listener enabled but leaf certificate is missing on disk.');
        }
        const misconfigReason = document.getElementById('pqc-leaf-misconfig-reason');
        if (misconfigReason) {
            misconfigReason.textContent = state.misconfig_reason || '';
            misconfigReason.hidden = !state.misconfig_reason;
        }

        const toggle = document.getElementById('pq-listener-toggle');
        if (toggle) toggle.checked = !!state.enabled;
        const modeLabel = document.getElementById('pq-listener-mode-label');
        if (modeLabel) {
            modeLabel.textContent = state.enabled
                ? _t('pqc.listener.enabled', 'Enabled')
                : _t('pqc.listener.disabled', 'Disabled');
        }
    }

    function _renderListenerSource(source) {
        const badge = document.getElementById('pqc-listener-source-badge');
        if (!badge) return;
        if (source === 'override') {
            badge.className = 'badge badge-blue';
            badge.textContent = _t('pqc.listener.source.override', 'Admin override');
        } else if (source === 'system.conf') {
            badge.className = 'badge badge-neutral';
            badge.textContent = _t('pqc.listener.source.system_conf', 'system.conf default');
        } else {
            badge.className = 'badge badge-neutral';
            badge.textContent = _t('pqc.listener.source.default', 'Default (false)');
        }
    }

    function _renderLastUpdated(meta) {
        if (global.PageFreshness) global.PageFreshness.markFrom(meta);
    }

    function _renderError(err) {
        const card = document.getElementById('pqc-verdict-card');
        if (card) card.setAttribute('data-verdict-state', 'error');
        _setTextById(
            'pqc-verdict-headline',
            _t('pqc.error.fetch_failed', 'Could not load PQC status.')
        );
        const detail = err && err.message ? err.message : String(err);
        _setTextById('pqc-verdict-secondary', detail);
    }

    async function _fetchOnce(endpoint) {
        if (global.MockDataService && global.MockDataService.useMockData) {
            if (endpoint === STATUS_ENDPOINT) {
                return global.MockDataService.fetch('pqc-status', endpoint);
            }
            if (endpoint === LISTENER_STATUS_ENDPOINT) {
                return global.MockDataService.fetch('pqc-listener-status', endpoint);
            }
        }
        if (!global.APIClient || typeof global.APIClient.get !== 'function') {
            throw new Error('APIClient not loaded - check script order in pqc_status.html');
        }
        const opts = { silentError: true };
        if (endpoint === STATUS_ENDPOINT) {
            opts.swrKey = 'pqc:status';
            opts.swrMaxAgeSeconds = 15;
        }
        return global.APIClient.get(endpoint, opts);
    }

    function _renderPayload(data, meta) {
        const hybridMembers = (data.tls_groups && data.tls_groups.hybrid_pqc_members)
            || [];
        _renderHealthBanner(data.health);
        _renderVerdict(data.verdict, data.handshakes_24h);
        _renderOpenssl(data.openssl);
        _renderGroupsList(data.tls_groups);
        _renderHandshakes(
            data.handshakes_24h === undefined ? null : data.handshakes_24h,
            hybridMembers
        );
        _renderPqLeaf(data.pq_listener);
        _renderLastUpdated(meta);
    }

    async function _refreshListenerSource() {
        try {
            const data = await _fetchOnce(LISTENER_STATUS_ENDPOINT);
            if (data && typeof data === 'object') {
                _renderListenerSource(data.source);
            }
        } catch (_err) {
            _renderListenerSource(null);
        }
    }

    async function refresh() {
        const listenerSourcePromise = _refreshListenerSource();
        if (!mockOn() && global.InstantCache) {
            global.InstantCache.hydrate(CACHE_KEY, _renderPayload, CACHE_OPTS);
        }
        try {
            const data = await _fetchOnce(STATUS_ENDPOINT);
            if (!data || typeof data !== 'object') {
                throw new Error('Empty response from ' + STATUS_ENDPOINT);
            }
            _renderPayload(data);
            if (!mockOn() && global.InstantCache) {
                global.InstantCache.store(CACHE_KEY, data, CACHE_OPTS);
            }
        } catch (err) {
            // eslint-disable-next-line no-console
            console.error('[pqc-status] refresh failed:', err);
            _renderError(err);
        } finally {
            _hideInitialLoader();
        }
        await listenerSourcePromise;
    }

    function _readInitial() {
        const el = document.getElementById('pqc-initial');
        if (!el || !el.textContent) return null;
        const text = el.textContent.trim();
        if (!text || text === 'null') return null;
        try {
            const parsed = JSON.parse(text);
            return parsed && typeof parsed === 'object' ? parsed : null;
        } catch (_) {
            return null;
        }
    }

    let toggleWired = false;

    function wireListenerToggle() {
        if (toggleWired) return;
        const toggle = document.getElementById('pq-listener-toggle');
        const dialog = document.getElementById('pq-listener-dialog');
        const dialogTitle = document.getElementById('pq-listener-dialog-title');
        const dialogMessage = document.getElementById('pq-listener-dialog-message');
        const cancelBtn = document.getElementById('pq-listener-cancel');
        const confirmBtn = document.getElementById('pq-listener-confirm');
        if (!toggle || !dialog || !dialogTitle || !dialogMessage || !cancelBtn || !confirmBtn) {
            return;
        }

        function revertToggleState() {
            toggle.checked = !toggle.checked;
        }

        toggle.addEventListener('change', () => {
            revertToggleState();
            const willEnable = !toggle.checked;
            dialogTitle.textContent = willEnable
                ? _t('pqc.listener.dialog.title_enable', 'Enable PQ listener')
                : _t('pqc.listener.dialog.title_disable', 'Disable PQ listener');
            dialogMessage.textContent = willEnable
                ? _t('pqc.listener.dialog.enable_warning',
                    'admin-pq.gadnet will start serving the ML-DSA-65 leaf chain to clients that hit the PQ hostname. Requires a valid leaf cert on disk.')
                : _t('pqc.listener.dialog.disable_warning',
                    'admin-pq.gadnet will stop serving the ML-DSA-65 chain. Classical TLS on admin.gadnet is unaffected.');
            if (typeof dialog.showModal === 'function') {
                dialog.showModal();
                cancelBtn.focus();
                return;
            }
            if (global.confirm(dialogMessage.textContent)) {
                confirmBtn.click();
            }
        });

        cancelBtn.addEventListener('click', () => {
            if (typeof dialog.close === 'function') dialog.close();
        });

        confirmBtn.addEventListener('click', async () => {
            if (typeof dialog.close === 'function') dialog.close();
            try {
                const mock = global.MockDataService && global.MockDataService.useMockData;
                if (!mock && (!global.APIClient || typeof global.APIClient.post !== 'function')) {
                    throw new Error('APIClient not loaded');
                }
                const result = mock
                    ? await global.MockDataService.togglePqListener()
                    : await global.APIClient.post(LISTENER_TOGGLE_ENDPOINT, {});
                const data = result && result.data;
                if (data && (data.restart_scheduled || data.restart_triggered)) {
                    global.GadnetRestartOverlay.show(data.restart_status_url);
                } else {
                    refresh();
                }
            } catch (err) {
                // eslint-disable-next-line no-console
                console.error('[pqc-status] listener toggle failed:', err);
                if (global.GadnetToast && typeof global.GadnetToast.error === 'function') {
                    global.GadnetToast.error(
                        _t('pqc.listener.toggle_failed', 'Failed to toggle PQ listener: ')
                        + (err && err.message ? err.message : String(err))
                    );
                } else {
                    global.alert(
                        _t('pqc.listener.toggle_failed', 'Failed to toggle PQ listener: ')
                        + (err && err.message ? err.message : String(err))
                    );
                }
            }
        });

        toggleWired = true;
    }

    function wireReissueButton() {
        const btn = document.getElementById('pq-leaf-reissue-btn');
        const dialog = document.getElementById('pq-leaf-reissue-dialog');
        const cancelBtn = document.getElementById('pq-leaf-reissue-cancel');
        const confirmBtn = document.getElementById('pq-leaf-reissue-confirm');
        const resultBox = document.getElementById('pq-leaf-reissue-result');
        if (!btn || !dialog || !cancelBtn || !confirmBtn) return;

        btn.addEventListener('click', () => {
            if (resultBox) resultBox.textContent = '';
            if (typeof dialog.showModal === 'function') {
                dialog.showModal();
                cancelBtn.focus();
            } else if (global.confirm(_t('pqc.leaf.reissue_confirm',
                'Re-issue the PQ admin leaf now?'))) {
                confirmBtn.click();
            }
        });

        cancelBtn.addEventListener('click', () => {
            if (typeof dialog.close === 'function') dialog.close();
        });

        confirmBtn.addEventListener('click', async () => {
            if (typeof dialog.close === 'function') dialog.close();
            btn.disabled = true;
            try {
                const mock = global.MockDataService && global.MockDataService.useMockData;
                if (!mock && (!global.APIClient || typeof global.APIClient.post !== 'function')) {
                    throw new Error('APIClient not loaded');
                }
                const result = mock
                    ? await global.MockDataService.reissuePqLeaf()
                    : await global.APIClient.post('/pqc/leaf/reissue', {});
                const data = (result && result.data) || {};
                if (resultBox) {
                    resultBox.textContent = _t(
                        'pqc.leaf.reissue_ok',
                        'PQ leaf re-issued - fingerprint: ',
                    ) + (data.fingerprint_sha256 || '?');
                }
                if (global.GadnetToast && typeof global.GadnetToast.success === 'function') {
                    global.GadnetToast.success(
                        _t('pqc.leaf.reissue_toast', 'PQ admin leaf re-issued'),
                    );
                }
                refresh();
            } catch (err) {
                // eslint-disable-next-line no-console
                console.error('[pqc-status] PQ leaf re-issue failed:', err);
                const msg = _t('pqc.leaf.reissue_failed',
                    'Failed to re-issue PQ leaf: ')
                    + (err && err.message ? err.message : String(err));
                if (resultBox) resultBox.textContent = msg;
                if (global.GadnetToast && typeof global.GadnetToast.error === 'function') {
                    global.GadnetToast.error(msg);
                } else {
                    global.alert(msg);
                }
            } finally {
                btn.disabled = false;
            }
        });
    }

    function _showInitialLoader() {
        const loading = document.getElementById('pqc-loading');
        const content = document.getElementById('pqc-content');
        if (loading) loading.hidden = false;
        if (content) content.hidden = true;
    }

    function _hideInitialLoader() {
        const loading = document.getElementById('pqc-loading');
        const content = document.getElementById('pqc-content');
        if (loading) loading.hidden = true;
        if (content) content.hidden = false;
    }

    function start() {
        if (_refreshTimer !== null) {
            global.clearInterval(_refreshTimer);
            _refreshTimer = null;
        }
        wireListenerToggle();
        wireReissueButton();
        const initial = mockOn() ? null : _readInitial();
        if (initial) {
            _renderPayload(initial);
            _refreshListenerSource();
        } else {
            _showInitialLoader();
            refresh();
        }
        _refreshTimer = global.setInterval(refresh, REFRESH_MS);
    }

    function stop() {
        if (_refreshTimer !== null) {
            global.clearInterval(_refreshTimer);
            _refreshTimer = null;
        }
    }

    if (global.registerPageBootstrap) {
        global.registerPageBootstrap('pqc-status', start, stop);
    } else if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', start);
    } else {
        start();
    }

    global.PQCStatus = {
        refresh,
        STATUS_ENDPOINT,
        LISTENER_STATUS_ENDPOINT,
        LISTENER_TOGGLE_ENDPOINT,
        REFRESH_MS,
    };
})(window);
