'use strict';

(function() {
    function _(key, fallback, params) {
        if (typeof window.t === 'function') return window.t(key, fallback, params);
        return String(fallback).replace(/\{(\w+)\}/g, (m, n) => (params && n in params ? String(params[n]) : m));
    }
    const _h = (key, fallback, params) => HTMLSecurity.escapeHtml(_(key, fallback, params));

    const API_BASE = '/admin/api/session-policies';
    const CACHE_KEY = 'sessions:list';
    const CACHE_OPTS = { storage: 'session' };
    const CSV_FORMULA_INJECTION_RE = /^[=+\-@\t\r]/;
    let allSessions = [];
    let connectionRules = [];
    let dnsFilters = [];
    let refreshInterval = null;
    let autoRefreshEnabled = true;

    let sortColumn = 'login_time';
    let sortDirection = 'desc';

    let selectedSessions = new Set();

    let currentPreset = 'all';

    const REFRESH_INTERVAL_MS = typeof GADNET_CONFIG !== 'undefined'
        ? GADNET_CONFIG.TIMEOUTS.AUTO_REFRESH
        : 30000;

    const REFRESH_INTERVAL_SLOW_MS = REFRESH_INTERVAL_MS * 4;

    let searchDebounceTimer = null;
    const SEARCH_DEBOUNCE_MS = 300;

    let syncManager = null;
    let syncManagerListeners = [];

    let sessionsAbortController = null;
    let statsAbortController = null;

    let documentClickHandler = null;
    let documentKeydownHandler = null;
    let visibilityChangeHandler = null;
    let beforeUnloadHandler = null;
    let sseSessionHandler = null;
    let sseRefreshDebounce = null;
    let sseConnHandlers = null;
    let sseLive = false;

    function cleanupDocumentListeners() {
        if (documentClickHandler) {
            document.removeEventListener('click', documentClickHandler);
            documentClickHandler = null;
        }
        if (documentKeydownHandler) {
            document.removeEventListener('keydown', documentKeydownHandler);
            documentKeydownHandler = null;
        }
        if (visibilityChangeHandler) {
            document.removeEventListener('visibilitychange', visibilityChangeHandler);
            visibilityChangeHandler = null;
        }
        if (beforeUnloadHandler) {
            window.removeEventListener('beforeunload', beforeUnloadHandler);
            beforeUnloadHandler = null;
        }
    }

    let rulesLoaded = false;
    let rulesLoad;

    function formatRelativeTime(timestamp) {
        if (!timestamp) return '-';
        const diff = Date.now() - new Date(timestamp).getTime();
        const seconds = Math.floor(diff / 1000);
        const minutes = Math.floor(seconds / 60);
        const hours = Math.floor(minutes / 60);
        const days = Math.floor(hours / 24);

        if (seconds < 60) return _('common.time.justNow', 'just now');
        if (minutes < 60) return _('common.time.minutesAgo', '{n}m ago', { n: minutes });
        if (hours < 24) return _('common.time.hoursAgo', '{n}h ago', { n: hours });
        if (days < 7) return _('common.time.daysAgo', '{n}d ago', { n: days });
        return new Date(timestamp).toLocaleDateString();
    }

    function formatFullDate(timestamp) {
        if (!timestamp) return '-';
        return new Date(timestamp).toLocaleString();
    }

    async function initializeZoneFilter() {
        if (typeof ConfigOptions !== 'undefined') {
            await ConfigOptions.populateSelect('filter-zone', 'zones', {
                includeAll: true,
                allLabel: _('common.allZones', 'All Zones')
            });
        } else {
            console.warn('[Sessions] ConfigOptions not available, using static options');
        }
    }

    async function loadStats() {
        try {
            if (statsAbortController) statsAbortController.abort();
            statsAbortController = new AbortController();

            let data;
            if (window.MockDataService && window.MockDataService.useMockData) {
                const mockResponse = await window.MockDataService.fetch('active-sessions', `${API_BASE}/stats`);
                if (mockResponse && mockResponse.stats) {
                    data = {
                        active_sessions: mockResponse.stats.active,
                        idle_sessions: mockResponse.stats.idle,
                        inactive_sessions: mockResponse.stats.inactive,
                        last_24h_sessions: mockResponse.stats.last_24h
                    };
                } else {
                    data = mockResponse || {};
                }
            } else {
                data = await window.APIClient.get('/session-policies/stats', {
                    signal: statsAbortController.signal,
                    silentError: true,
                    swrKey: 'sessions:stats',
                    swrMaxAgeSeconds: 15
                });
            }

            const activeSessions = document.getElementById('active-sessions');
            const idleSessions = document.getElementById('idle-sessions');
            const inactiveSessions = document.getElementById('inactive-sessions');
            const sessions24h = document.getElementById('sessions-24h');

            if (activeSessions) activeSessions.textContent = data.active_sessions || 0;
            if (idleSessions) idleSessions.textContent = data.idle_sessions || 0;
            if (inactiveSessions) inactiveSessions.textContent = data.inactive_sessions || 0;
            if (sessions24h) sessions24h.textContent = data.last_24h_sessions || 0;
        } catch (err) {
            if (err.name !== 'AbortError') {
                DebugLogger.error('Error loading stats:', err);
            }
        }
    }

    async function loadRulesAndFilters() {
        try {
            if (window.MockDataService && window.MockDataService.useMockData) {
                const [rulesData, dnsData] = await Promise.all([
                    window.MockDataService.fetch('connections', '/admin/api/network-map/connections'),
                    window.MockDataService.fetch('dns-filter', '/admin/api/dns-filter/devices/overrides')
                ]);
                connectionRules = Array.isArray(rulesData) ? rulesData : [];
                dnsFilters = dnsData?.device_filters || [];
            } else {
                const [rulesData, dnsData] = await Promise.all([
                    window.APIClient.get('/network-map/connections', {
                        silentError: true,
                        swrKey: 'sessions:enrich:connection-rules',
                        swrMaxAgeSeconds: 25,
                        swrStorage: 'session'
                    }),
                    window.APIClient.get('/dns-filter/devices/overrides', {
                        silentError: true,
                        swrKey: 'sessions:enrich:dns-overrides',
                        swrMaxAgeSeconds: 25,
                        swrStorage: 'session'
                    })
                ]);
                connectionRules = Array.isArray(rulesData) ? rulesData : [];
                dnsFilters = dnsData?.device_filters || [];
            }
        } catch (err) {
            console.warn('Error loading rules/filters:', err);
            connectionRules = [];
            dnsFilters = [];
        }
    }

    function getRulesCount(deviceMac) {
        if (!deviceMac || !connectionRules.length) return 0;
        const mac = String(deviceMac).toLowerCase();
        return connectionRules.filter(r =>
            String(r.from_device || '').toLowerCase() === mac
            || String(r.to_device || '').toLowerCase() === mac
        ).length;
    }

    function getDnsListsCount(deviceMac) {
        if (!deviceMac || !dnsFilters.length) return 0;
        const deviceFilter = dnsFilters.find(f => f.device_mac === deviceMac);
        return deviceFilter?.lists?.length || 0;
    }

    function handleSort(column) {
        if (sortColumn === column) {
            sortDirection = sortDirection === 'asc' ? 'desc' : 'asc';
        } else {
            sortColumn = column;
            sortDirection = 'asc';
        }
        announceToScreenReader(sortDirection === 'asc'
            ? _('common.sort.ascending', 'Sorted by {column} ascending', { column })
            : _('common.sort.descending', 'Sorted by {column} descending', { column }));
        filterSessions();
    }

    function getSortIndicator(column) {
        if (sortColumn !== column) return '<span class="sort-indicator" aria-hidden="true"></span>';
        return sortDirection === 'asc'
            ? '<span class="sort-indicator active" aria-hidden="true">↑</span>'
            : '<span class="sort-indicator active" aria-hidden="true">↓</span>';
    }

    function sortSessions(sessions) {
        return [...sessions].sort((a, b) => {
            let aVal, bVal;

            switch (sortColumn) {
                case 'session_type':
                    aVal = (a.session_type || '').toLowerCase();
                    bVal = (b.session_type || '').toLowerCase();
                    break;
                case 'username':
                    aVal = (a.username || '').toLowerCase();
                    bVal = (b.username || '').toLowerCase();
                    break;
                case 'device':
                    aVal = (a.device_mac || a.device_name || '').toLowerCase();
                    bVal = (b.device_mac || b.device_name || '').toLowerCase();
                    break;
                case 'ip_address':
                    aVal = ipToNumber(a.ip_address);
                    bVal = ipToNumber(b.ip_address);
                    break;
                case 'zone':
                    aVal = (a.zone || '').toLowerCase();
                    bVal = (b.zone || '').toLowerCase();
                    break;
                case 'login_time':
                    aVal = a.login_time ? new Date(a.login_time).getTime() : 0;
                    bVal = b.login_time ? new Date(b.login_time).getTime() : 0;
                    break;
                case 'last_heartbeat':
                    aVal = a.last_heartbeat ? new Date(a.last_heartbeat).getTime() : 0;
                    bVal = b.last_heartbeat ? new Date(b.last_heartbeat).getTime() : 0;
                    break;
                case 'status':
                    aVal = (a.status || '').toLowerCase();
                    bVal = (b.status || '').toLowerCase();
                    break;
                default:
                    aVal = '';
                    bVal = '';
            }

            let comparison;
            if (typeof aVal === 'number' && typeof bVal === 'number') {
                comparison = aVal - bVal;
            } else {
                comparison = String(aVal).localeCompare(String(bVal));
            }

            return sortDirection === 'asc' ? comparison : -comparison;
        });
    }

    function ipToNumber(ip) {
        if (!ip) return 0;
        const parts = ip.split('.');
        if (parts.length !== 4) return 0;
        return parts.reduce((acc, octet) => (acc << 8) + parseInt(octet, 10), 0) >>> 0;
    }

    function mockOn() {
        return !!(window.MockDataService && window.MockDataService.useMockData);
    }

    function applySessions(data, meta) {
        allSessions = (data && data.active_sessions) || [];
        updateLastRefreshTime(meta);
        filterSessions();
    }

    async function loadSessions() {
        const _perf = (typeof window !== 'undefined') ? window.perfTracer : null;
        if (_perf) _perf.mark('sessions_fetch_start');

        const painted = !mockOn() && window.InstantCache?.hydrate(CACHE_KEY, applySessions, CACHE_OPTS);

        let signal;
        try {
            if (sessionsAbortController) sessionsAbortController.abort();
            sessionsAbortController = new AbortController();
            signal = sessionsAbortController.signal;

            const dataPromise = (window.MockDataService && window.MockDataService.useMockData)
                ? window.MockDataService.fetch('active-sessions', `${API_BASE}/active-sessions`)
                : window.APIClient.get('/session-policies/active-sessions', {
                    signal,
                    silentError: true
                });
            if (!rulesLoaded && !rulesLoad) {
                rulesLoad = loadRulesAndFilters().then(() => { rulesLoaded = true; });
            }

            const data = await dataPromise;
            if (signal.aborted) return;

            if (_perf) {
                _perf.mark('sessions_fetch_end');
                _perf.measure('time_to_data_ready', 'sessions_fetch_start', 'sessions_fetch_end');
            }

            applySessions(data);
            if (!rulesLoaded) {
                rulesLoad.then(() => {
                    if (!signal.aborted) filterSessions();
                });
            }

            if (!mockOn() && window.InstantCache) {
                window.InstantCache.store(
                    CACHE_KEY,
                    { active_sessions: allSessions },
                    CACHE_OPTS
                );
            }

            if (_perf) {
                _perf.mark('sessions_dom_ready');
                _perf.measure('time_to_interactive', 'sessions_fetch_start', 'sessions_dom_ready');
            }
        } catch (err) {
            if (signal?.aborted || err.name === 'AbortError') return;
            DebugLogger.error('Error loading sessions:', err);
            if (window.PageFreshness) window.PageFreshness.markFailed();
            const content = document.getElementById('sessions-content');
            if (content && !painted) {
                content.textContent = '';
                const errorDiv = document.createElement('div');
                errorDiv.className = 'empty';
                errorDiv.textContent = _('admin.sessions.error.load', 'Error loading sessions');
                content.appendChild(errorDiv);
            }
        }
    }

    function updateLastRefreshTime(meta) {
        if (window.PageFreshness) window.PageFreshness.markFrom(meta);
    }

    function announceToScreenReader(message) {
        const liveRegion = document.getElementById('sessions-live-region');
        if (liveRegion) {
            liveRegion.textContent = message;
        }
    }

    function updateSelectionCount() {
        const countEl = document.getElementById('selection-count');
        const bulkBar = document.getElementById('bulk-action-bar');
        const count = selectedSessions.size;

        if (countEl) {
            countEl.textContent = _('common.selectedCount', '{n} selected', { n: count });
        }

        if (bulkBar) {
            if (count > 0) {
                bulkBar.classList.remove('hidden');
            } else {
                bulkBar.classList.add('hidden');
            }
        }
    }

    function toggleSessionSelection(sessionId) {
        if (selectedSessions.has(sessionId)) {
            selectedSessions.delete(sessionId);
        } else {
            selectedSessions.add(sessionId);
        }
        updateSelectionCount();
        updateCheckboxStates();
    }

    function toggleAllSessions(selectAll) {
        const checkboxes = document.querySelectorAll('.session-select');

        if (selectAll) {
            checkboxes.forEach(cb => {
                selectedSessions.add(cb.dataset.id);
                cb.checked = true;
            });
        } else {
            selectedSessions.clear();
            checkboxes.forEach(cb => {
                cb.checked = false;
            });
        }

        updateSelectionCount();
    }

    function updateCheckboxStates() {
        const checkboxes = document.querySelectorAll('.session-select');
        const selectAll = document.getElementById('select-all');

        checkboxes.forEach(cb => {
            cb.checked = selectedSessions.has(cb.dataset.id);
        });

        if (selectAll) {
            const allChecked = checkboxes.length > 0 &&
                Array.from(checkboxes).every(cb => cb.checked);
            const someChecked = Array.from(checkboxes).some(cb => cb.checked);
            selectAll.checked = allChecked;
            selectAll.indeterminate = someChecked && !allChecked;
        }
    }

    function displaySessions(sessions) {
        const content = document.getElementById('sessions-content');
        const cardsContainer = document.getElementById('sessions-cards');
        if (!content) return;

        const currentIds = new Set(sessions.map(s => s.session_id));
        for (const id of selectedSessions) {
            if (!currentIds.has(id)) {
                selectedSessions.delete(id);
            }
        }
        updateSelectionCount();

        if (sessions.length === 0) {
            content.textContent = '';
            const emptyDiv = document.createElement('div');
            emptyDiv.className = 'empty';
            emptyDiv.textContent = _('admin.sessions.empty', 'No active sessions');
            content.appendChild(emptyDiv);

            if (cardsContainer) {
                cardsContainer.innerHTML = '';
            }

            announceToScreenReader(_('admin.sessions.emptyFound', 'No active sessions found'));
            return;
        }

        const table = `
            <div class="table-responsive">
            <table class="admin-table sortable-table" role="grid" aria-label="${_h('admin.sessions.tableAria', 'Active sessions table')}">
                <caption class="sr-only">${_h('admin.sessions.tableCaption', 'List of currently active user sessions with login details and management actions')}</caption>
                <thead>
                    <tr>
                        <th scope="col" class="col-checkbox">
                            <input type="checkbox" id="select-all" aria-label="${_h('admin.sessions.selectAll', 'Select all sessions')}">
                        </th>
                        <th scope="col" class="sortable" data-sort-column="session_type" aria-sort="${sortColumn === 'session_type' ? sortDirection + 'ending' : 'none'}" tabindex="0">
                            ${_h('admin.sessions.col.type', 'Type')} ${getSortIndicator('session_type')}
                        </th>
                        <th scope="col" class="sortable" data-sort-column="username" aria-sort="${sortColumn === 'username' ? sortDirection + 'ending' : 'none'}" tabindex="0">
                            ${_h('admin.sessions.col.username', 'Username')} ${getSortIndicator('username')}
                        </th>
                        <th scope="col" class="sortable" data-sort-column="device" aria-sort="${sortColumn === 'device' ? sortDirection + 'ending' : 'none'}" tabindex="0">
                            ${_h('admin.sessions.col.device', 'Device')} ${getSortIndicator('device')}
                        </th>
                        <th scope="col" class="sortable" data-sort-column="ip_address" aria-sort="${sortColumn === 'ip_address' ? sortDirection + 'ending' : 'none'}" tabindex="0">
                            ${_h('admin.sessions.col.ip', 'IP Address')} ${getSortIndicator('ip_address')}
                        </th>
                        <th scope="col" class="sortable" data-sort-column="zone" aria-sort="${sortColumn === 'zone' ? sortDirection + 'ending' : 'none'}" tabindex="0">
                            ${_h('admin.sessions.col.zone', 'Zone')} ${getSortIndicator('zone')}
                        </th>
                        <th scope="col">${_h('admin.sessions.col.rules', 'Rules')}</th>
                        <th scope="col">DNS</th>
                        <th scope="col" class="sortable" data-sort-column="login_time" aria-sort="${sortColumn === 'login_time' ? sortDirection + 'ending' : 'none'}" tabindex="0">
                            ${_h('admin.sessions.col.loginTime', 'Login Time')} ${getSortIndicator('login_time')}
                        </th>
                        <th scope="col" class="sortable" data-sort-column="last_heartbeat" aria-sort="${sortColumn === 'last_heartbeat' ? sortDirection + 'ending' : 'none'}" tabindex="0">
                            ${_h('admin.sessions.col.lastHeartbeat', 'Last Heartbeat')} ${getSortIndicator('last_heartbeat')}
                        </th>
                        <th scope="col" class="sortable" data-sort-column="status" aria-sort="${sortColumn === 'status' ? sortDirection + 'ending' : 'none'}" tabindex="0">
                            ${_h('admin.sessions.col.status', 'Status')} ${getSortIndicator('status')}
                        </th>
                        <th scope="col">${_h('admin.sessions.col.actions', 'Actions')}</th>
                    </tr>
                </thead>
                <tbody>
                    ${sessions.map(s => {
                        const rulesCount = getRulesCount(s.device_mac);
                        const dnsCount = getDnsListsCount(s.device_mac);
                        const escapedMac = HTMLSecurity.escapeHtml(s.device_mac || '');
                        const escapedSessionId = HTMLSecurity.escapeHtml(s.session_id);
                        const isChecked = selectedSessions.has(s.session_id) ? 'checked' : '';
                        const isActive = s.status === 'active';
                        return `
                        <tr data-session-id="${escapedSessionId}">
                            <td class="col-checkbox">
                                <input type="checkbox" class="session-select" data-id="${escapedSessionId}" ${isChecked} aria-label="${_h('admin.sessions.selectFor', 'Select session for {user}', { user: s.username })}">
                            </td>
                            <td><span class="badge badge-${s.session_type === 'admin' ? 'blue' : 'purple'}">${HTMLSecurity.escapeHtml(s.session_type || 'device')}</span></td>
                            <td><strong>${HTMLSecurity.escapeHtml(s.username)}</strong><br><small>${HTMLSecurity.escapeHtml(s.windows_username || '') || '-'}</small></td>
                            <td>${s.session_type === 'admin'
                                ? (HTMLSecurity.escapeHtml(s.device_name) || _h('admin.sessions.browser', 'Browser'))
                                : (HTMLSecurity.escapeHtml(window.GadnetDeviceLabel ? window.GadnetDeviceLabel.label(s) : (s.device_name || s.device_mac || '')) || escapedMac || '-')}</td>
                            <td class="font-mono">${HTMLSecurity.escapeHtml(s.ip_address)}</td>
                            <td><span class="badge badge-${s.zone === 'trusted' || s.zone === 'admin' ? 'green' : 'yellow'}">${HTMLSecurity.escapeHtml(s.zone)}</span></td>
                            <td><a href="/admin/connection-rules?device=${encodeURIComponent(s.device_mac || '')}" class="link-primary">${!rulesLoaded ? '—' : rulesCount === 1 ? _h('admin.sessions.ruleOne', '1 rule') : _h('admin.sessions.ruleMany', '{n} rules', { n: rulesCount })}</a></td>
                            <td><a href="/admin/dns-filter?device=${encodeURIComponent(s.device_mac || '')}" class="link-primary">${!rulesLoaded ? '—' : dnsCount === 1 ? _h('admin.sessions.listOne', '1 list') : _h('admin.sessions.listMany', '{n} lists', { n: dnsCount })}</a></td>
                            <td title="${formatFullDate(s.login_time)}">${formatRelativeTime(s.login_time)}</td>
                            <td title="${formatFullDate(s.last_heartbeat)}">${formatRelativeTime(s.last_heartbeat)}</td>
                            <td><span class="badge badge-${isActive ? 'green' : 'red'} ${isActive ? 'badge-active' : ''}">${HTMLSecurity.escapeHtml(s.status)}</span></td>
                            <td class="actions-cell">
                                <button class="btn-icon kebab-menu" aria-haspopup="menu" aria-expanded="false" aria-label="${_('admin.sessions.actionsFor', 'Actions for {user}').replace('{user}', HTMLSecurity.escapeHtml(s.username))}">
                                    <img src="/static/images/icons/18/more-vertical.png" alt="" class="icon-png icon-sm">
                                </button>
                                <div class="dropdown-menu hidden" role="menu">
                                    <button class="dropdown-item" role="menuitem" data-action="details" data-session-id="${escapedSessionId}">
                                        <img src="/static/images/icons/18/info.png" alt="" class="icon-png icon-sm"> ${_('admin.sessions.viewDetails', 'View Details')}
                                    </button>
                                    <button class="dropdown-item" role="menuitem" data-action="copy-ip" data-ip="${HTMLSecurity.escapeHtml(s.ip_address)}">
                                        <img src="/static/images/icons/18/copy.png" alt="" class="icon-png icon-sm"> ${_('admin.sessions.copyIp', 'Copy IP')}
                                    </button>
                                    <hr class="dropdown-divider">
                                    <button class="dropdown-item text-danger" role="menuitem" data-action="terminate" data-session-id="${escapedSessionId}">
                                        <img src="/static/images/icons/18/trash.png" alt="" class="icon-png icon-sm"> ${_('admin.sessions.terminate', 'Terminate')}
                                    </button>
                                </div>
                            </td>
                        </tr>
                    `;}).join('')}
                </tbody>
            </table>
            </div>
        `;

        content.innerHTML = table;

        if (cardsContainer) {
            cardsContainer.innerHTML = sessions.map(s => {
                const rulesCount = getRulesCount(s.device_mac);
                const dnsCount = getDnsListsCount(s.device_mac);
                const escapedSessionId = HTMLSecurity.escapeHtml(s.session_id);
                const isActive = s.status === 'active';
                return `
                    <div class="session-card" role="listitem" data-session-id="${escapedSessionId}">
                        <div class="session-card-header">
                            <input type="checkbox" class="session-select-card" data-id="${escapedSessionId}" aria-label="${_('admin.sessions.selectSession', 'Select session')}">
                            <span class="badge badge-${s.session_type === 'admin' ? 'blue' : 'purple'}">${HTMLSecurity.escapeHtml(s.session_type || 'device')}</span>
                            <span class="badge badge-${isActive ? 'green' : 'red'} ${isActive ? 'badge-active' : ''}">${HTMLSecurity.escapeHtml(s.status)}</span>
                        </div>
                        <div class="session-card-body">
                            <div class="session-card-user"><strong>${HTMLSecurity.escapeHtml(s.username)}</strong></div>
                            <div class="session-card-details">
                                <span class="font-mono">${HTMLSecurity.escapeHtml(s.ip_address)}</span>
                                <span class="badge badge-sm badge-${s.zone === 'trusted' || s.zone === 'admin' ? 'green' : 'yellow'}">${HTMLSecurity.escapeHtml(s.zone)}</span>
                            </div>
                            <div class="session-card-meta">
                                <span title="${formatFullDate(s.login_time)}">${_('admin.sessions.login', 'Login:')} ${formatRelativeTime(s.login_time)}</span>
                                <span>${rulesLoaded ? _('admin.sessions.rulesDnsCount', '{rules} rules, {dns} DNS lists').replace('{rules}', rulesCount).replace('{dns}', dnsCount) : '—'}</span>
                            </div>
                        </div>
                        <div class="session-card-actions">
                            <button class="btn btn-sm btn-secondary" data-action="details" data-session-id="${escapedSessionId}">${_('admin.sessions.detailsShort', 'Details')}</button>
                            <button class="btn btn-sm btn-danger" data-action="terminate" data-session-id="${escapedSessionId}">${_('admin.sessions.terminate', 'Terminate')}</button>
                        </div>
                    </div>
                `;
            }).join('');
        }

        attachEventListeners(content);
        if (cardsContainer) {
            attachCardEventListeners(cardsContainer);
        }

        announceToScreenReader(_('admin.sessions.showingN', 'Showing {n} session(s)').replace('{n}', sessions.length));
    }

    function attachEventListeners(container) {
        const selectAll = container.querySelector('#select-all');
        if (selectAll) {
            selectAll.addEventListener('change', (e) => {
                toggleAllSessions(e.target.checked);
            });
        }

        container.querySelectorAll('.session-select').forEach(cb => {
            cb.addEventListener('change', () => {
                toggleSessionSelection(cb.dataset.id);
            });
        });

        container.querySelectorAll('.sortable').forEach(header => {
            header.style.cursor = 'pointer';
            header.addEventListener('click', () => {
                const column = header.dataset.sortColumn;
                handleSort(column);
            });
            header.addEventListener('keydown', (e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    const column = header.dataset.sortColumn;
                    handleSort(column);
                }
            });
        });

        container.querySelectorAll('.kebab-menu').forEach(btn => {
            btn.addEventListener('click', (e) => {
                e.stopPropagation();
                const menu = btn.nextElementSibling;
                const isOpen = !menu.classList.contains('hidden');

                container.querySelectorAll('.dropdown-menu').forEach(m => {
                    m.classList.add('hidden');
                    m.previousElementSibling?.setAttribute('aria-expanded', 'false');
                });

                if (!isOpen) {
                    menu.classList.remove('hidden');
                    btn.setAttribute('aria-expanded', 'true');
                    if (typeof positionTableDropdown === 'function') {
                        positionTableDropdown(btn, menu);
                    }
                }
            });
        });

        if (container.dataset.delegatedClickBound) {
            return;
        }
        container.dataset.delegatedClickBound = 'true';
        container.addEventListener('click', (e) => {
            const item = e.target.closest('.dropdown-item');
            if (item) {
                e.stopPropagation();
                const action = item.dataset.action;
                const sessionId = item.dataset.sessionId;
                const ip = item.dataset.ip;

                if (action === 'terminate') {
                    terminateSession(sessionId);
                } else if (action === 'details') {
                    showSessionDetails(sessionId);
                } else if (action === 'copy-ip') {
                    copyToClipboard(ip);
                }

                item.closest('.dropdown-menu').classList.add('hidden');
            }
        });
    }

    function attachCardEventListeners(container) {
        container.querySelectorAll('.session-select-card').forEach(cb => {
            cb.addEventListener('change', () => {
                toggleSessionSelection(cb.dataset.id);
                const tableCheckbox = document.querySelector(`.session-select[data-id="${cb.dataset.id}"]`);
                if (tableCheckbox) {
                    tableCheckbox.checked = cb.checked;
                }
            });
        });

        container.querySelectorAll('[data-action]').forEach(btn => {
            btn.addEventListener('click', () => {
                const action = btn.dataset.action;
                const sessionId = btn.dataset.sessionId;

                if (action === 'terminate') {
                    terminateSession(sessionId);
                } else if (action === 'details') {
                    showSessionDetails(sessionId);
                }
            });
        });
    }

    async function copyToClipboard(text) {
        try {
            await navigator.clipboard.writeText(text);
            if (window.Toast) {
                window.Toast.success(_('common.copiedToClipboard', 'Copied to clipboard'));
            }
        } catch (err) {
            DebugLogger.error('Failed to copy:', err);
            if (window.Toast) {
                window.Toast.error(_('common.copyToClipboardFailed', 'Failed to copy to clipboard'));
            }
        }
    }

    async function showSessionDetails(sessionId) {
        const session = allSessions.find(s => s.session_id === sessionId);
        if (!session) {
            if (window.Toast) {
                window.Toast.error(_('admin.sessions.notFound', 'Session not found'));
            }
            return;
        }

        const rows = [
            [_('admin.sessions.detail.sessionId', 'Session ID'), session.session_id, true],
            [_('admin.sessions.col.type', 'Type'), session.session_type || 'device', false],
            [_('admin.sessions.col.username', 'Username'), session.username, false],
            [_('admin.sessions.detail.windowsUser', 'Windows User'), session.windows_username || '-', false],
            [_('admin.sessions.detail.deviceMac', 'Device MAC'), session.device_mac || '-', true],
            [_('admin.sessions.detail.deviceName', 'Device Name'), session.device_name || '-', false],
            [_('admin.sessions.col.ip', 'IP Address'), session.ip_address, true],
            [_('admin.sessions.col.zone', 'Zone'), session.zone, false],
            [_('admin.sessions.col.status', 'Status'), session.status, false],
            [_('admin.sessions.col.loginTime', 'Login Time'), formatFullDate(session.login_time), false],
            [_('admin.sessions.col.lastHeartbeat', 'Last Heartbeat'), formatFullDate(session.last_heartbeat), false],
        ];

        const overlay = document.createElement('div');
        overlay.className = 'confirm-dialog-overlay';
        overlay.setAttribute('role', 'dialog');
        overlay.setAttribute('aria-modal', 'true');
        overlay.setAttribute('aria-labelledby', 'session-details-title');

        const dialog = document.createElement('div');
        dialog.className = 'confirm-dialog session-details-dialog';

        const header = document.createElement('div');
        header.className = 'confirm-header';
        const h3 = document.createElement('h3');
        h3.id = 'session-details-title';
        h3.textContent = _('admin.sessions.detail.title', 'Session Details');
        header.appendChild(h3);

        const body = document.createElement('div');
        body.className = 'confirm-body session-details';

        const table = document.createElement('table');
        table.className = 'details-table';
        rows.forEach(([label, value, mono]) => {
            const tr = document.createElement('tr');
            const th = document.createElement('th');
            th.textContent = `${label}:`;
            const td = document.createElement('td');
            if (mono) td.className = 'font-mono';
            td.textContent = value;
            tr.appendChild(th);
            tr.appendChild(td);
            table.appendChild(tr);
        });
        body.appendChild(table);

        const actions = document.createElement('div');
        actions.className = 'confirm-actions';
        const closeBtn = document.createElement('button');
        closeBtn.type = 'button';
        closeBtn.className = 'btn btn-primary confirm-ok';
        closeBtn.textContent = _('common.close', 'Close');
        actions.appendChild(closeBtn);

        dialog.appendChild(header);
        dialog.appendChild(body);
        dialog.appendChild(actions);
        overlay.appendChild(dialog);
        document.body.appendChild(overlay);

        const close = () => {
            overlay.classList.add('closing');
            setTimeout(() => overlay.remove(), 150);
            document.removeEventListener('keydown', keyHandler);
        };
        const keyHandler = (event) => {
            if (event.key === 'Escape') close();
        };
        closeBtn.addEventListener('click', close);
        overlay.addEventListener('click', (e) => {
            if (e.target === overlay) close();
        });
        document.addEventListener('keydown', keyHandler);
        setTimeout(() => closeBtn.focus(), 50);
    }

    function updateFilterChips() {
        const chipsContainer = document.getElementById('active-filters');
        if (!chipsContainer) return;

        const userFilter = document.getElementById('filter-user')?.value || '';
        const deviceFilter = document.getElementById('filter-device')?.value || '';
        const zoneFilter = document.getElementById('filter-zone')?.value || '';

        while (chipsContainer.firstChild) {
            chipsContainer.removeChild(chipsContainer.firstChild);
        }

        const createChip = (filterKey, label, clearKey) => {
            const chip = document.createElement('span');
            chip.className = 'filter-chip';
            chip.dataset.filter = filterKey;
            chip.textContent = label;

            const removeBtn = document.createElement('button');
            removeBtn.className = 'chip-remove';
            removeBtn.dataset.clear = clearKey;
            removeBtn.setAttribute('aria-label', _('common.removeFilter', 'Remove {name} filter', { name: filterKey }));
            removeBtn.textContent = '\u00d7';
            removeBtn.addEventListener('click', () => {
                if (clearKey === 'preset') {
                    setPreset('all');
                } else {
                    const input = document.getElementById(clearKey);
                    if (input) {
                        input.value = '';
                        filterSessions();
                    }
                }
            });

            chip.appendChild(removeBtn);
            chipsContainer.appendChild(chip);
        };

        if (userFilter) {
            createChip('user', _('admin.sessions.chip.user', 'User: {value}', { value: userFilter }), 'filter-user');
        }

        if (deviceFilter) {
            createChip('device', _('admin.sessions.chip.device', 'Device: {value}', { value: deviceFilter }), 'filter-device');
        }

        if (zoneFilter) {
            const zoneSelect = document.getElementById('filter-zone');
            const zoneLabel = (zoneSelect ? Array.from(zoneSelect.options).find(o => o.value === zoneFilter)?.textContent : null) || zoneFilter;
            createChip('zone', _('admin.sessions.chip.zone', 'Zone: {value}', { value: zoneLabel }), 'filter-zone');
        }

        if (currentPreset !== 'all') {
            createChip('preset', _('admin.sessions.chip.status', 'Status: {value}', { value: currentPreset }), 'preset');
        }
    }

    function setPreset(preset) {
        currentPreset = preset;

        document.querySelectorAll('.preset-btn').forEach(btn => {
            const isActive = btn.dataset.preset === preset;
            btn.classList.toggle('active', isActive);
            btn.setAttribute('aria-pressed', isActive.toString());
        });

        filterSessions();
    }

    function clearAllFilters() {
        const filterUser = document.getElementById('filter-user');
        const filterDevice = document.getElementById('filter-device');
        const filterZone = document.getElementById('filter-zone');

        if (filterUser) filterUser.value = '';
        if (filterDevice) filterDevice.value = '';
        if (filterZone) filterZone.value = '';

        setPreset('all');
        announceToScreenReader(_('common.filtersCleared', 'All filters cleared'));
    }

    function filterSessions() {
        const userFilterEl = document.getElementById('filter-user');
        const deviceFilterEl = document.getElementById('filter-device');
        const zoneFilterEl = document.getElementById('filter-zone');

        const userFilter = userFilterEl ? userFilterEl.value.toLowerCase() : '';
        const exactUser = userFilter && userFilter === userFilterEl.dataset.linkedUser;
        const deviceFilter = deviceFilterEl ? deviceFilterEl.value.toLowerCase() : '';
        const zoneFilter = zoneFilterEl ? zoneFilterEl.value : '';

        let filtered = allSessions.filter(s => {
            if (!s) return false;
            const username = s.username?.toLowerCase() || '';
            const matchUser = exactUser ? username === userFilter : username.includes(userFilter);
            const matchDevice = !deviceFilter || (s.device_mac && s.device_mac.toLowerCase().includes(deviceFilter));
            const matchZone = !zoneFilter || s.zone === zoneFilter;

            let matchPreset = true;
            if (currentPreset === 'active') {
                matchPreset = s.status === 'active';
            } else if (currentPreset === 'idle') {
                matchPreset = s.status === 'idle' || s.status === 'inactive';
            }

            return matchUser && matchDevice && matchZone && matchPreset;
        });

        filtered = sortSessions(filtered);

        updateFilterChips();

        displaySessions(filtered);
    }

    function invalidateSessionCaches() {
        if (!window.InstantCache || !window.InstantCache.invalidate) return;
        window.InstantCache.invalidate(CACHE_KEY, CACHE_OPTS);
        window.InstantCache.invalidate('sessions:stats');
    }

    async function terminateSession(sessionId) {
        const confirmed = await DOMBuilder.confirm(
            _('admin.sessions.confirmTerminate.title', 'Terminate Session'),
            _('admin.sessions.confirmTerminate.body', 'Are you sure you want to terminate this session?'),
            { confirmText: _('admin.sessions.terminate', 'Terminate'), type: 'danger', dangerous: true }
        );
        if (!confirmed) return;

        try {
            await window.APIClient.post(
                `/session-policies/active-sessions/${sessionId}/terminate`,
                undefined,
                { silentError: true }
            );
            if (window.Toast) {
                window.Toast.success(_('admin.sessions.toast.terminated', 'Session terminated successfully'));
            }
            selectedSessions.delete(sessionId);
            invalidateSessionCaches();
            loadSessions();
            loadStats();
        } catch (err) {
            DebugLogger.error('Error terminating session:', err);
            if (window.Toast) {
                const detail = (err && err.body && err.body.detail) || err.message;
                window.Toast.error(_('common.errorPrefix', 'Error: {message}', { message: detail || _('admin.sessions.error.terminate', 'Failed to terminate session') }));
            }
        }
    }

    async function bulkTerminate() {
        if (selectedSessions.size === 0) return;

        const confirmed = await DOMBuilder.confirm(
            _('admin.sessions.confirmBulk.title', 'Terminate Sessions'),
            _('admin.sessions.confirmBulk.body', 'Are you sure you want to terminate {n} selected session(s)?', { n: selectedSessions.size }),
            { confirmText: _('admin.sessions.terminateAll', 'Terminate All'), type: 'danger', dangerous: true }
        );
        if (!confirmed) return;

        const results = await Promise.allSettled(
            Array.from(selectedSessions).map(sessionId =>
                window.APIClient.post(
                    `/session-policies/active-sessions/${sessionId}/terminate`,
                    undefined,
                    { silentError: true, allowDuplicate: true }
                )
            )
        );

        const succeeded = results.filter(r => r.status === 'fulfilled').length;
        const failed = results.length - succeeded;

        if (window.Toast) {
            if (failed === 0) {
                window.Toast.success(_('admin.sessions.toast.bulkTerminated', '{n} session(s) terminated successfully', { n: succeeded }));
            } else {
                window.Toast.warning(_('admin.sessions.toast.bulkPartial', '{ok} terminated, {failed} failed', { ok: succeeded, failed }));
            }
        }

        selectedSessions.clear();
        updateSelectionCount();
        invalidateSessionCaches();
        loadSessions();
        loadStats();
    }

    function exportToCSV() {
        const sessionsToExport = selectedSessions.size > 0
            ? allSessions.filter(s => selectedSessions.has(s.session_id))
            : allSessions;

        if (sessionsToExport.length === 0) {
            if (window.Toast) {
                window.Toast.warning(_('admin.sessions.exportEmpty', 'No sessions to export'));
            }
            return;
        }

        const headers = ['Session ID', 'Type', 'Username', 'Windows Username', 'Device MAC', 'IP Address', 'Zone', 'Login Time', 'Last Heartbeat', 'Status'];
        const rows = sessionsToExport.map(s => [
            s.session_id,
            s.session_type || 'device',
            s.username,
            s.windows_username || '',
            s.device_mac || '',
            s.ip_address,
            s.zone,
            s.login_time,
            s.last_heartbeat,
            s.status
        ]);

        const escapeCSV = (val) => {
            if (val === null || val === undefined) return '';
            let str = String(val);
            if (CSV_FORMULA_INJECTION_RE.test(str)) {
                str = "'" + str;
            }
            if (str.includes(',') || str.includes('"') || str.includes('\n') || str.includes("'")) {
                return `"${str.replace(/"/g, '""')}"`;
            }
            return str;
        };

        const csv = [
            headers.join(','),
            ...rows.map(row => row.map(escapeCSV).join(','))
        ].join('\n');

        const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `sessions_${new Date().toISOString().slice(0, 10)}.csv`;
        a.click();
        URL.revokeObjectURL(url);

        if (window.Toast) {
            window.Toast.success(_('admin.sessions.exported', 'Exported {n} session(s) to CSV', { n: sessionsToExport.length }));
        }
    }

    const AUTO_REFRESH_LS_KEY = 'admin.sessions.autoRefresh';
    function _persistAutoRefreshState() {
        try {
            localStorage.setItem(AUTO_REFRESH_LS_KEY, autoRefreshEnabled ? '1' : '0');
        } catch (_) { }
    }
    function _restoreAutoRefreshState() {
        try {
            const v = localStorage.getItem(AUTO_REFRESH_LS_KEY);
            if (v === '0') autoRefreshEnabled = false;
            else if (v === '1') autoRefreshEnabled = true;
        } catch (_) { }
    }
    _restoreAutoRefreshState();

    function toggleAutoRefresh() {
        autoRefreshEnabled = !autoRefreshEnabled;
        _persistAutoRefreshState();

        const toggleBtn = document.getElementById('toggle-refresh');
        const icon = document.getElementById('refresh-icon');

        if (toggleBtn) {
            toggleBtn.setAttribute('aria-pressed', autoRefreshEnabled.toString());
            toggleBtn.title = autoRefreshEnabled
                ? _('admin.sessions.autoRefreshOn', 'Auto-refresh is ON')
                : _('admin.sessions.autoRefreshOff', 'Auto-refresh is OFF');
        }

        if (icon) {
            icon.src = autoRefreshEnabled
                ? '/static/images/icons/18/pause.png'
                : '/static/images/icons/18/play.png';
        }

        if (autoRefreshEnabled) {
            startAutoRefresh();
            announceToScreenReader(_('admin.sessions.autoRefreshEnabled', 'Auto-refresh enabled'));
        } else {
            stopAutoRefresh();
            announceToScreenReader(_('admin.sessions.autoRefreshDisabled', 'Auto-refresh disabled'));
        }
    }

    function startAutoRefresh() {
        if (refreshInterval || !autoRefreshEnabled) return;
        const intervalMs = sseLive ? REFRESH_INTERVAL_SLOW_MS : REFRESH_INTERVAL_MS;
        refreshInterval = setInterval(() => {
            loadSessions();
            loadStats();
        }, intervalMs);
    }

    function stopAutoRefresh() {
        if (refreshInterval) {
            clearInterval(refreshInterval);
            refreshInterval = null;
        }
    }

    function restartAutoRefresh() {
        if (document.hidden || !autoRefreshEnabled) return;
        stopAutoRefresh();
        startAutoRefresh();
    }

    function wireSessionsSSE(onCadenceChange) {
        const bus = window.adminEventBus;
        if (!bus || typeof bus.on !== 'function') return;
        unwireSessionsSSE();

        sseSessionHandler = () => {
            if (sseRefreshDebounce) clearTimeout(sseRefreshDebounce);
            sseRefreshDebounce = setTimeout(() => {
                sseRefreshDebounce = null;
                loadSessions();
                loadStats();
            }, 300);
        };
        bus.on('session_changed', sseSessionHandler);

        const onOpen = () => {
            sseLive = true;
            if (typeof onCadenceChange === 'function') onCadenceChange();
        };
        const onLost = () => {
            sseLive = false;
            if (typeof onCadenceChange === 'function') onCadenceChange();
        };
        sseConnHandlers = { open: onOpen, restored: onOpen, lost: onLost };
        bus.on('connection_open', onOpen);
        bus.on('connection_restored', onOpen);
        bus.on('connection_lost', onLost);

        if (typeof bus.ensureChannels === 'function') {
            bus.ensureChannels(['sessions']);
        }
        if (typeof bus.isConnected === 'function' && bus.isConnected()) {
            onOpen();
        }
    }

    function unwireSessionsSSE() {
        const bus = window.adminEventBus;
        if (sseRefreshDebounce) {
            clearTimeout(sseRefreshDebounce);
            sseRefreshDebounce = null;
        }
        if (bus && typeof bus.off === 'function') {
            if (sseSessionHandler) bus.off('session_changed', sseSessionHandler);
            if (sseConnHandlers) {
                bus.off('connection_open', sseConnHandlers.open);
                bus.off('connection_restored', sseConnHandlers.restored);
                bus.off('connection_lost', sseConnHandlers.lost);
            }
        }
        sseSessionHandler = null;
        sseConnHandlers = null;
        sseLive = false;
    }

    function initSyncManager() {
        if (typeof DataSyncManager === 'undefined') return;

        syncManager = DataSyncManager.getInstance();

        const onZoneChange = () => {
            DebugLogger.log('[Sessions] Zone change detected, refreshing zone filter');
            initializeZoneFilter();
        };
        syncManager.on('zones:*', onZoneChange);
        syncManagerListeners.push({ event: 'zones:*', handler: onZoneChange });

        const onRulesChange = () => {
            DebugLogger.log('[Sessions] Connection rules changed, refreshing');
            loadRulesAndFilters();
        };
        syncManager.on('rules:*', onRulesChange);
        syncManagerListeners.push({ event: 'rules:*', handler: onRulesChange });

        DebugLogger.log('[Sessions] DataSyncManager initialized');
    }

    function cleanupSyncManager() {
        if (syncManager) {
            syncManagerListeners.forEach(({ event, handler }) => {
                syncManager.off(event, handler);
            });
            syncManagerListeners = [];
        }
    }

    function init() {
        cleanupDocumentListeners();

        initSyncManager();

        initializeZoneFilter();

        const btnRefresh = document.getElementById('btn-refresh');
        const btnBack = document.getElementById('btn-back');
        const filterUser = document.getElementById('filter-user');
        const filterDevice = document.getElementById('filter-device');
        const filterZone = document.getElementById('filter-zone');
        const toggleRefreshBtn = document.getElementById('toggle-refresh');
        const clearFiltersBtn = document.getElementById('clear-filters');
        const bulkTerminateBtn = document.getElementById('bulk-terminate');
        const bulkExportBtn = document.getElementById('bulk-export');

        const linkedUser = new URLSearchParams(window.location.search).get('user');
        if (btnRefresh) {
            btnRefresh.addEventListener('click', () => {
                loadSessions();
                loadStats();
            });
        }

        if (btnBack) {
            btnBack.addEventListener('click', () => window.location.href = '/admin');
        }

        if (filterUser) {
            if (linkedUser) {
                filterUser.value = linkedUser;
                filterUser.dataset.linkedUser = linkedUser.toLowerCase();
            }
            filterUser.addEventListener('input', () => {
                delete filterUser.dataset.linkedUser;
                if (searchDebounceTimer) {
                    clearTimeout(searchDebounceTimer);
                }
                searchDebounceTimer = setTimeout(filterSessions, SEARCH_DEBOUNCE_MS);
            });
        }

        if (filterDevice) {
            filterDevice.addEventListener('keyup', () => {
                if (searchDebounceTimer) {
                    clearTimeout(searchDebounceTimer);
                }
                searchDebounceTimer = setTimeout(filterSessions, SEARCH_DEBOUNCE_MS);
            });
        }

        if (filterZone) {
            filterZone.addEventListener('change', filterSessions);
        }

        if (toggleRefreshBtn) {
            toggleRefreshBtn.addEventListener('click', toggleAutoRefresh);
        }

        if (clearFiltersBtn) {
            clearFiltersBtn.addEventListener('click', clearAllFilters);
        }

        document.querySelectorAll('.preset-btn').forEach(btn => {
            btn.addEventListener('click', () => {
                setPreset(btn.dataset.preset);
            });
        });

        if (bulkTerminateBtn) {
            bulkTerminateBtn.addEventListener('click', bulkTerminate);
        }

        if (bulkExportBtn) {
            bulkExportBtn.addEventListener('click', exportToCSV);
        }

        documentClickHandler = () => {
            document.querySelectorAll('.dropdown-menu').forEach(m => {
                m.classList.add('hidden');
                m.previousElementSibling?.setAttribute('aria-expanded', 'false');
            });
        };
        document.addEventListener('click', documentClickHandler);

        documentKeydownHandler = (e) => {
            if (e.key === 'Escape') {
                document.querySelectorAll('.dropdown-menu:not(.hidden)').forEach(m => {
                    m.classList.add('hidden');
                    const trigger = m.previousElementSibling;
                    if (trigger) {
                        trigger.setAttribute('aria-expanded', 'false');
                        trigger.focus();
                    }
                });
            }
        };
        document.addEventListener('keydown', documentKeydownHandler);

        loadSessions();
        loadStats();

        visibilityChangeHandler = () => {
            if (document.hidden) {
                stopAutoRefresh();
            } else {
                loadSessions();
                loadStats();
                if (autoRefreshEnabled) {
                    startAutoRefresh();
                }
            }
        };
        document.addEventListener('visibilitychange', visibilityChangeHandler);

        wireSessionsSSE(restartAutoRefresh);

        if (!document.hidden && autoRefreshEnabled) {
            startAutoRefresh();
        }

        beforeUnloadHandler = () => {
            stopAutoRefresh();
            if (searchDebounceTimer) {
                clearTimeout(searchDebounceTimer);
            }
            cleanupSyncManager();
        };
        window.addEventListener('beforeunload', beforeUnloadHandler);
    }

    function spaTeardown() {
        sessionsAbortController?.abort();
        stopAutoRefresh();
        unwireSessionsSSE();
        if (searchDebounceTimer) {
            clearTimeout(searchDebounceTimer);
            searchDebounceTimer = null;
        }
        cleanupSyncManager();
        if (documentClickHandler) {
            document.removeEventListener('click', documentClickHandler);
            documentClickHandler = null;
        }
        if (documentKeydownHandler) {
            document.removeEventListener('keydown', documentKeydownHandler);
            documentKeydownHandler = null;
        }
        if (visibilityChangeHandler) {
            document.removeEventListener('visibilitychange', visibilityChangeHandler);
            visibilityChangeHandler = null;
        }
        if (beforeUnloadHandler) {
            window.removeEventListener('beforeunload', beforeUnloadHandler);
            beforeUnloadHandler = null;
        }
    }

    if (window.registerPageBootstrap) {
        window.registerPageBootstrap('sessions', init, spaTeardown);
    } else if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }

    if (typeof window !== 'undefined') {
        window.GadnetActiveSessions = {
            loadStats: loadStats,
            loadSessions: loadSessions,
            filterSessions: filterSessions,
            terminateSession: terminateSession,
            bulkTerminate: bulkTerminate,
            exportToCSV: exportToCSV,
            toggleAutoRefresh: toggleAutoRefresh
        };
    }
})();
