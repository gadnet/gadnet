'use strict';

(function() {
    function _(key, fallback, params) {
        if (typeof window.t === 'function') {
            const translated = window.t(key, fallback, params);
            if (translated != null) return translated;
        }
        if (params) {
            return String(fallback).replace(
                /\{(\w+)\}/g,
                (whole, name) => (name in params ? String(params[name]) : whole)
            );
        }
        return fallback;
    }

    const API_BASE = '/admin/api';
    const DEVICE_LIST_CACHE = { storage: 'session' };
    let allDevices = [];
    let deviceListRendered = false;
    let refreshInterval = null;
    let tableManager = null;

    const _domCache = new Map();
    function $id(id) {
        let el = _domCache.get(id);
        if (el && el.isConnected) return el;
        el = document.getElementById(id);
        if (el) _domCache.set(id, el);
        return el;
    }
    function _resetDomCache() { _domCache.clear(); }

    let sortColumn = 'hostname';
    let sortDirection = 'asc';

    const VIRTUALIZATION_CONFIG = {
        enabled: true,
        pageSize: 50,
        loadMoreThreshold: 100,
        maxRenderedRows: 200
    };
    let currentDisplayedCount = 0;
    let filteredDevicesCache = [];
    let virtualizationObserver = null;

    let searchDebounceTimer = null;
    const SEARCH_DEBOUNCE_MS = 300;

    let _dataFlowCleanup = null;

    let loadDevicesController = null;

    let _pageSignal = null;

    let syncManager = null;
    let syncManagerListeners = [];

    let adminDeviceInfo = null;

    let browserOnlyMacs = new Set();
    let browserOnlyToggleBusy = false;

    async function apiCall(url, options = {}) {
        const endpoint = url.replace(/^\/admin\/api/, '');
        const method = (options.method || 'GET').toUpperCase();
        try {
            const data = await window.APIClient.request(method, endpoint, {
                body: options.body,
                headers: options.headers,
                signal: options.signal,
                allowDuplicate: options.allowDuplicate,
                timeout: options.timeout,
                silentError: true
            });
            return { ok: true, status: 200, json: async () => data };
        } catch (error) {
            if (error && error.name === 'AbortError') {
                throw error;
            }
            DebugLogger.error('[Devices] API call failed:', error);
            const status = (error && error.status) || 500;
            const detail = (error && error.body && error.body.detail) || error.message || _('devices.requestFailed', 'Request failed');
            return {
                ok: false,
                status,
                json: async () => ({ detail })
            };
        }
    }

    const REFRESH_INTERVAL_MS = typeof GADNET_CONFIG !== 'undefined'
        ? GADNET_CONFIG.TIMEOUTS.AUTO_REFRESH
        : 30000;

    const _actionsHost = {};

    async function _ensureDevicesActionsController() {
        if (typeof window.GadnetLazy === 'undefined') {
            DebugLogger.error('[DevicesManager] GadnetLazy not loaded - actions unavailable');
            if (window.Toast) {
                window.Toast.error(_('devices.actionsUnavailable', 'Device actions unavailable. Please reload the page.'));
            }
            throw new Error('GadnetLazy not loaded');
        }
        if (!_actionsHost.apiCall) {
            _actionsHost.apiCall = apiCall;
            _actionsHost.loadDevices = loadDevices;
            _actionsHost.loadStats = loadStats;
            _actionsHost.invalidateDeviceCaches = invalidateDeviceCaches;
            _actionsHost.updateDeviceTags = updateDeviceTags;
            _actionsHost.getDevice = (mac) => allDevices.find(d => d && d.mac_address === mac);
            _actionsHost.API_BASE = API_BASE;
            _actionsHost._authorizeDeviceToZone = _authorizeDeviceToZone;
            _actionsHost._getZoneOptions = _getZoneOptions;
            _actionsHost._suggestedZone = _suggestedZone;
            _actionsHost._markSuggestedZone = _markSuggestedZone;
            _actionsHost.getTableManager = () => tableManager;
            _actionsHost.pollScanStatus = pollScanStatus;
        }
        return await window.GadnetLazy.loadModule('devices-actions', _actionsHost);
    }

    async function _invokeDevicesAction(method, ...args) {
        try {
            const controller = await _ensureDevicesActionsController();
            return await controller[method](...args);
        } catch (err) {
            DebugLogger.error(`[DevicesManager] _invokeDevicesAction(${method}) failed:`, err);
        }
    }

    async function initializeZoneFilter() {
        if (typeof ConfigOptions !== 'undefined') {
            await ConfigOptions.populateSelect('filter-zone', 'zones', {
                includeAll: true,
                allLabel: _('devices.filter.allZones', 'All Zones')
            });
        } else {
            DebugLogger.warn('[Devices] ConfigOptions not available, using static options');
        }
    }

    function invalidateDeviceCaches() {
        if (!window.InstantCache || !window.InstantCache.invalidate) return;
        window.InstantCache.invalidate('devices:list', { storage: 'session' });
        window.InstantCache.invalidate('devices:list:resp', { storage: 'session' });
        window.InstantCache.invalidate('devices:stats');
    }

    function updateDeviceTags(mac, tags) {
        if (loadDevicesController) loadDevicesController.abort();
        invalidateDeviceCaches();
        const device = allDevices.find(d => d && d.mac_address === mac);
        if (device) device.tags = [...tags];
        filterDevices();
        if (window.InstantCache) {
            window.InstantCache.store('devices:list', allDevices, { storage: 'session' });
        }
    }

    async function loadStats(force = false) {
        const signal = _pageSignal;
        if (signal?.aborted) return;
        try {
            let data;
            if (window.MockDataService && window.MockDataService.useMockData) {
                data = await window.MockDataService.fetch('device-stats', `${API_BASE}/devices/stats`);
            } else {
                data = await window.APIClient.get('/devices/stats', {
                    signal,
                    silentError: true,
                    swrKey: 'devices:stats',
                    swrMaxAgeSeconds: 15,
                    swrForce: force
                });
            }

            if (!signal?.aborted) paintStats(data);
        } catch (err) {
            if (signal?.aborted || err?.name === 'AbortError') return;
            DebugLogger.error('Error loading stats:', err);
        }
    }

    function paintStats(data) {
        const totalDevices = $id('total-devices');
        const activeSessions = $id('active-sessions');
        const adminDevices = $id('admin-devices');

        if (totalDevices) totalDevices.textContent = data.total_devices || 0;
        if (activeSessions) activeSessions.textContent = data.active_sessions || 0;
        if (adminDevices) adminDevices.textContent = data.devices_by_zone?.admin || 0;
    }

    async function loadDevices(opts = {}) {
        const pageSignal = _pageSignal;
        if (pageSignal?.aborted) return;
        loadDevicesController?.abort();
        const controller = new AbortController();
        loadDevicesController = controller;
        const { signal } = controller;
        const abortOnLeave = () => controller.abort();
        pageSignal?.addEventListener('abort', abortOnLeave, { once: true });

        const _perf = (typeof window !== 'undefined') ? window.perfTracer : null;
        if (_perf) _perf.mark('devices_fetch_start');

        try {
            let data;
            let freshness;
            const mock = window.MockDataService?.useMockData;
            const cache = window.InstantCache;
            if (mock) {
                data = await window.MockDataService.fetch('devices-list', `${API_BASE}/devices`);
            } else {
                const cached = !opts.force && cache?.readEntry('devices:list:resp', {
                    ...DEVICE_LIST_CACHE,
                    maxAgeSeconds: cache.swrFloorSeconds('devices:list:resp')
                });
                if (cached && !cached.stale) {
                    data = cached.payload;
                    freshness = cached;
                } else {
                    data = await window.APIClient.get('/devices', {
                        signal,
                        silentError: true,
                        allowDuplicate: true
                    });
                }
            }
            if (signal.aborted) return;

            if (_perf) {
                _perf.mark('devices_fetch_end');
                _perf.measure('time_to_data_ready', 'devices_fetch_start', 'devices_fetch_end');
            }

            allDevices = data.devices || [];
            loadBrowserOnlyFlags();
            populateVendorFilter();
            filterDevices();
            deviceListRendered = true;
            window.PageFreshness?.markFrom(freshness);
            if (!mock && !freshness) {
                cache?.store('devices:list:resp', data, DEVICE_LIST_CACHE);
                cache?.invalidate('devices:list', DEVICE_LIST_CACHE);
            }

            if (_perf) {
                _perf.mark('devices_dom_ready');
                _perf.measure('time_to_interactive', 'devices_fetch_start', 'devices_dom_ready');
            }
            return true;
        } catch (err) {
            if (signal.aborted || err.name === 'AbortError') return;
            DebugLogger.error('Error loading devices:', err);
            const authError = err.status === 401 || err.status === 403 || err.message === 'SESSION_EXPIRED';
            const keepList = deviceListRendered && !authError;
            window.PageFreshness?.markFailed(undefined, keepList);
            if (keepList) {
                return false;
            }
            if (authError) {
                deviceListRendered = false;
                allDevices = [];
                displayDevices(allDevices);
            }
            const content = document.getElementById('devices-content');
            if (content) {
                content.textContent = '';
                const errorDiv = document.createElement('div');
                errorDiv.className = 'empty';
                if (authError) {
                    const loginUrl = '/admin/login';
                    const expiredText = _('admin.devices.sessionExpired', 'Session expired.');
                    const linkText = _('admin.devices.loginAgain', 'Log in again');
                    errorDiv.textContent = expiredText + ' ';
                    const link = document.createElement('a');
                    link.href = loginUrl;
                    link.textContent = linkText;
                    errorDiv.appendChild(link);
                } else {
                    errorDiv.textContent = _('admin.devices.loadError', 'Error loading devices:') + ' ' + err.message;
                    const retryBtn = document.createElement('button');
                    retryBtn.className = 'btn btn-primary';
                    retryBtn.style.marginTop = '12px';
                    retryBtn.textContent = _('action.retry', 'Retry');
                    retryBtn.addEventListener('click', () => loadDevices({ force: true }));
                    errorDiv.appendChild(document.createElement('br'));
                    errorDiv.appendChild(retryBtn);
                }
                content.appendChild(errorDiv);
            }
            return authError ? undefined : false;
        } finally {
            pageSignal?.removeEventListener('abort', abortOnLeave);
            if (loadDevicesController === controller) loadDevicesController = null;
        }
    }

    function displayDevices(devices) {
        const content = document.getElementById('devices-content');
        const cardsContainer = document.getElementById('devices-cards');
        if (!content) return;

        if (virtualizationObserver) {
            virtualizationObserver.disconnect();
            virtualizationObserver = null;
        }

        if (tableManager) {
            tableManager.clearStaleSelections(devices);
            tableManager.filteredData = devices;
        }

        if (devices.length === 0) {
            content.textContent = '';
            const emptyDiv = document.createElement('div');
            emptyDiv.className = 'empty';
            const emptyText = _('admin.devices.empty', 'No devices found');
            emptyDiv.textContent = emptyText;
            content.appendChild(emptyDiv);

            if (cardsContainer) {
                cardsContainer.innerHTML = '';
            }

            const liveRegion = document.getElementById('devices-live-region');
            if (liveRegion) {
                liveRegion.textContent = emptyText;
            }
            filteredDevicesCache = [];
            currentDisplayedCount = 0;
            return;
        }

        const MAX_CACHED_DEVICES = 1000;
        filteredDevicesCache = devices.length > MAX_CACHED_DEVICES
            ? devices.slice(0, MAX_CACHED_DEVICES)
            : devices;

        const liveRegion = document.getElementById('devices-live-region');
        if (liveRegion) {
            liveRegion.textContent = _('devices.live.showing', 'Showing {count, plural, one {# device} other {# devices}}', { count: devices.length });
        }

        const getSortIndicator = (column) => {
            if (tableManager) {
                return tableManager.getSortIndicator(column);
            }
            if (sortColumn !== column) return '<span class="sort-indicator">⇅</span>';
            return sortDirection === 'asc'
                ? '<span class="sort-indicator active">▲</span>'
                : '<span class="sort-indicator active">▼</span>';
        };

        const getAriaSort = (column) => {
            if (tableManager) {
                return tableManager.getAriaSort(column);
            }
            if (sortColumn !== column) return 'none';
            return sortDirection === 'asc' ? 'ascending' : 'descending';
        };

        const useVirtualization = VIRTUALIZATION_CONFIG.enabled && devices.length > VIRTUALIZATION_CONFIG.pageSize;
        const initialBatchSize = useVirtualization ? VIRTUALIZATION_CONFIG.pageSize : devices.length;
        const initialDevices = devices.slice(0, initialBatchSize);
        currentDisplayedCount = initialBatchSize;

        _renderDeviceTable(content, devices, initialDevices, useVirtualization, getSortIndicator, getAriaSort);

        _renderDeviceCards(cardsContainer, devices);

        if (useVirtualization) {
            setupVirtualizationObserver();
        }

        attachRowEventListeners(content);

        if (tableManager) {
            tableManager.attachSortListeners(content);
        } else {
            content.querySelectorAll('.sortable').forEach(header => {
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
        }
    }

    function _renderDeviceTable(content, devices, initialDevices, useVirtualization, getSortIndicator, getAriaSort) {
        const table = `
            <div class="table-responsive">
                <table role="grid" aria-label="${HTMLSecurity.escapeHtml(_('devices.table.ariaLabel', 'Network devices table'))}" class="sortable-table admin-table">
                    <caption class="sr-only">${HTMLSecurity.escapeHtml(_('devices.table.caption', 'List of network devices with their status, zone assignment, and management actions'))}</caption>
                    <thead>
                        <tr>
                            <th scope="col" class="col-checkbox">
                                <input type="checkbox" id="select-all" aria-label="${HTMLSecurity.escapeHtml(_('devices.table.selectAll', 'Select all devices'))}">
                            </th>
                            <th scope="col" class="col-icon"></th>
                            <th scope="col" class="sortable" data-sort-column="hostname" aria-sort="${getAriaSort('hostname')}" role="columnheader" tabindex="0">
                                ${HTMLSecurity.escapeHtml(_('devices.col.device', 'Device'))} ${getSortIndicator('hostname')}
                            </th>
                            <th scope="col" class="sortable" data-sort-column="mac_address" aria-sort="${getAriaSort('mac_address')}" role="columnheader" tabindex="0">
                                ${HTMLSecurity.escapeHtml(_('devices.col.mac', 'MAC Address'))} ${getSortIndicator('mac_address')}
                            </th>
                            <th scope="col" class="sortable" data-sort-column="ip_address" aria-sort="${getAriaSort('ip_address')}" role="columnheader" tabindex="0">
                                ${HTMLSecurity.escapeHtml(_('devices.col.ip', 'IP Address'))} ${getSortIndicator('ip_address')}
                            </th>
                            <th scope="col" class="sortable" data-sort-column="vendor" aria-sort="${getAriaSort('vendor')}" role="columnheader" tabindex="0">
                                ${HTMLSecurity.escapeHtml(_('devices.col.brand', 'Brand'))} ${getSortIndicator('vendor')}
                            </th>
                            <th scope="col">${HTMLSecurity.escapeHtml(_('devices.col.tags', 'Tags'))}</th>
                            <th scope="col" class="sortable" data-sort-column="zone" aria-sort="${getAriaSort('zone')}" role="columnheader" tabindex="0">
                                ${HTMLSecurity.escapeHtml(_('devices.col.zone', 'Zone'))} ${getSortIndicator('zone')}
                            </th>
                            <th scope="col" class="sortable" data-sort-column="first_seen" aria-sort="${getAriaSort('first_seen')}" role="columnheader" tabindex="0">
                                ${HTMLSecurity.escapeHtml(_('devices.col.firstSeen', 'First Seen'))} ${getSortIndicator('first_seen')}
                            </th>
                            <th scope="col" class="sortable" data-sort-column="last_seen" aria-sort="${getAriaSort('last_seen')}" role="columnheader" tabindex="0">
                                ${HTMLSecurity.escapeHtml(_('devices.col.lastSeen', 'Last Seen'))} ${getSortIndicator('last_seen')}
                            </th>
                            <th scope="col" class="sortable" data-sort-column="status" aria-sort="${getAriaSort('status')}" role="columnheader" tabindex="0">
                                ${HTMLSecurity.escapeHtml(_('devices.col.status', 'Status'))} ${getSortIndicator('status')}
                            </th>
                            <th scope="col">${HTMLSecurity.escapeHtml(_('devices.col.actions', 'Actions'))}</th>
                        </tr>
                    </thead>
                    <tbody id="devices-tbody">
                        ${renderDeviceRows(initialDevices)}
                    </tbody>
                </table>
            </div>
            ${useVirtualization ? `
                <div id="load-more-sentinel" class="load-more-sentinel" style="height: 1px; margin-top: -1px;"></div>
                <div id="load-more-status" class="load-more-status" style="text-align: center; padding: 12px; color: var(--text-muted, #888);">
                    ${HTMLSecurity.escapeHtml(_('devices.load_more.partial', 'Showing {shown} of {total} devices', { shown: currentDisplayedCount, total: devices.length }))}
                </div>
            ` : ''}
        `;

        content.innerHTML = table;
    }

    function _renderDeviceCards(cardsContainer, devices) {
        if (cardsContainer) {
            cardsContainer.innerHTML = devices
                .slice(0, currentDisplayedCount || devices.length)
                .map(_deviceCardHTML)
                .join('');

            attachCardEventListeners(cardsContainer);
        }
    }

    function _deviceCardHTML(d) {
        const isRegistered = isDeviceRegistered(d);
        const isIsolated = isIsolationZone(d.zone);
        const deviceTags = d.tags || [];
        const escapedMac = HTMLSecurity.escapeHtml(d.mac_address);
        const displayName = _deviceLabel(d);
        const escapedHostname = HTMLSecurity.escapeHtml(displayName);
        const escapedTagsJson = HTMLSecurity.escapeHtml(JSON.stringify(deviceTags));
        const isChecked = tableManager?.isSelected(d.mac_address) ? 'checked' : '';

        return `
                    <div class="session-card" role="listitem" data-mac="${escapedMac}">
                        <div class="session-card-header">
                            <input type="checkbox" class="item-select-card" data-id="${escapedMac}" ${isChecked} aria-label="${HTMLSecurity.escapeHtml(_('devices.table.selectDevice', 'Select device'))}">
                            ${zoneBadgeHTML(d.zone)}
                            ${getStatusBadgeHTML(d)}
                            ${browserOnlyBadgeHTML(d)}
                            ${ownerBadgeHTML(d)}
                            ${_deviceActionMenuHTML({
                                displayName,
                                escapedMac,
                                escapedHostname,
                                escapedTagsJson,
                                isRegistered,
                                isIsolated,
                                isAdminZone: d.zone === 'admin',
                                isBrowserOnly: isBrowserOnly(d)
                            })}
                        </div>
                        <div class="session-card-body">
                            <div class="session-card-user">
                                <img src="${getDeviceIcon(d.device_type || 'unknown')}" alt="" class="icon-png icon-md device-type-icon">
                                <strong>${escapedHostname}</strong>
                            </div>
                            <div class="session-card-details">
                                <span class="font-mono">${escapedMac}</span>
                                <span>${HTMLSecurity.escapeHtml(d.ip_address || '-')}</span>
                            </div>
                            <div class="session-card-meta">
                                <span>${getVendorMismatchIndicator(d.vendor_mismatch_status)}${HTMLSecurity.escapeHtml(d.vendor || '-')}${d.nic_vendor ? ` <span class="text-muted" style="font-size:0.85em">(NIC: ${HTMLSecurity.escapeHtml(d.nic_vendor)})</span>` : ''}</span>
                                <span>First: ${d.first_seen ? new Date(d.first_seen).toLocaleDateString() : '-'}</span>
                                <span>Last: ${d.last_seen ? new Date(d.last_seen).toLocaleDateString() : '-'}</span>
                            </div>
                        </div>
                        <div class="session-card-actions">
                            ${!isRegistered ?
                                `<button class="btn btn-sm btn-primary" data-device-mac="${escapedMac}" data-action="register">${_('devices.action.register', 'Register')}</button>` :
                                `<button class="btn btn-sm btn-secondary" data-device-mac="${escapedMac}" data-action="details">${_('devices.action.details', 'Details')}</button>`
                            }
                            <button class="btn btn-sm btn-secondary" data-device-mac="${escapedMac}" data-action="history">${_('devices.action.history', 'History')}</button>
                            ${isRegistered ? `<button class="btn btn-sm btn-danger" data-device-mac="${escapedMac}" data-action="revoke">${_('devices.action.revoke', 'Revoke')}</button>` : ''}
                            ${isRegistered && !isIsolated ? `<button class="btn btn-sm btn-warning" data-device-mac="${escapedMac}" data-device-name="${escapedHostname}" data-action="isolate">${_('devices.action.isolate', 'Isolate')}</button>` : ''}
                            <button class="btn btn-sm btn-danger" data-device-mac="${escapedMac}" data-device-name="${escapedHostname}" data-action="block">${_('devices.action.block', 'Block Device')}</button>
                        </div>
                    </div>
                `;
    }

    function attachCardEventListeners(container) {
        setupEventDelegation();
    }

    function handleSort(column) {
        if (tableManager) {
            tableManager.handleSort(column);
        } else {
            if (sortColumn === column) {
                sortDirection = sortDirection === 'asc' ? 'desc' : 'asc';
            } else {
                sortColumn = column;
                sortDirection = 'asc';
            }
            filterDevices();
        }
    }

    function updateFilterChips() {
        if (!tableManager) return;

        const searchFilter = $id('filter-search')?.value || '';
        const statusFilter = $id('filter-status')?.value || '';
        const zoneFilter = $id('filter-zone')?.value || '';
        const typeFilter = $id('filter-type')?.value || '';
        const vendorFilter = $id('filter-vendor')?.value || '';

        const filters = {};

        if (searchFilter) {
            filters.search = { label: _('devices.filter.search', 'Search'), value: searchFilter, displayValue: searchFilter };
        }

        if (statusFilter) {
            const statusLabel = document.querySelector(`#filter-status option[value="${statusFilter}"]`)?.textContent || statusFilter;
            filters.status = { label: _('devices.col.status', 'Status'), value: statusFilter, displayValue: statusLabel };
        }

        if (zoneFilter) {
            const zoneLabel = document.querySelector(`#filter-zone option[value="${zoneFilter}"]`)?.textContent || zoneFilter;
            filters.zone = { label: _('devices.col.zone', 'Zone'), value: zoneFilter, displayValue: zoneLabel };
        }

        if (typeFilter) {
            const typeLabel = document.querySelector(`#filter-type option[value="${typeFilter}"]`)?.textContent || typeFilter;
            filters.type = { label: _('devices.filter.type', 'Type'), value: typeFilter, displayValue: typeLabel };
        }

        if (vendorFilter) {
            filters.vendor = { label: _('devices.filter.vendor', 'Vendor'), value: vendorFilter, displayValue: vendorFilter };
        }

        tableManager.updateFilterChips(filters);
    }

    function handleChipRemove(filterKey) {
        const filterMap = {
            search: 'filter-search',
            status: 'filter-status',
            zone: 'filter-zone',
            type: 'filter-type',
            vendor: 'filter-vendor'
        };

        const inputId = filterMap[filterKey];
        if (inputId) {
            const input = document.getElementById(inputId);
            if (input) {
                input.value = '';
                filterDevices();
            }
        }
    }

    function clearAllFilterInputs() {
        const filterSearch = document.getElementById('filter-search');
        const filterStatus = document.getElementById('filter-status');
        const filterZone = document.getElementById('filter-zone');
        const filterType = document.getElementById('filter-type');
        const filterVendor = document.getElementById('filter-vendor');

        if (filterSearch) filterSearch.value = '';
        if (filterStatus) filterStatus.value = '';
        if (filterZone) filterZone.value = '';
        if (filterType) filterType.value = '';
        if (filterVendor) filterVendor.value = '';

        filterDevices();
    }

    function sortDevices(devices) {
        return [...devices].sort((a, b) => {
            let aVal, bVal;

            switch (sortColumn) {
                case 'hostname':
                    aVal = _deviceLabel(a).toLowerCase();
                    bVal = _deviceLabel(b).toLowerCase();
                    break;
                case 'mac_address':
                    aVal = (a.mac_address || '').toLowerCase();
                    bVal = (b.mac_address || '').toLowerCase();
                    break;
                case 'ip_address':
                    aVal = ipToNumber(a.ip_address);
                    bVal = ipToNumber(b.ip_address);
                    break;
                case 'vendor':
                    aVal = (a.vendor || '').toLowerCase();
                    bVal = (b.vendor || '').toLowerCase();
                    break;
                case 'zone':
                    aVal = getZoneLabel(a.zone).toLowerCase();
                    bVal = getZoneLabel(b.zone).toLowerCase();
                    break;
                case 'first_seen':
                    aVal = a.first_seen ? new Date(a.first_seen).getTime() : 0;
                    bVal = b.first_seen ? new Date(b.first_seen).getTime() : 0;
                    break;
                case 'last_seen':
                    aVal = a.last_seen ? new Date(a.last_seen).getTime() : 0;
                    bVal = b.last_seen ? new Date(b.last_seen).getTime() : 0;
                    break;
                case 'status':
                    aVal = isDeviceRegistered(a) ? 1 : 0;
                    bVal = isDeviceRegistered(b) ? 1 : 0;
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

    function _deviceActionMenuHTML(o) {
        const { displayName, escapedMac, escapedHostname, escapedTagsJson,
                isRegistered, isIsolated, isAdminZone, isBrowserOnly } = o;
        const menuLabel = HTMLSecurity.escapeHtml(
            _('devices.action.menu_label', 'Actions for {name}', { name: displayName })
        );
        const icon = (name) =>
            `<img src="/static/images/icons/18/${name}.png" alt="" class="icon-png icon-sm">`;

        return `
                        <button class="btn-icon kebab-menu" aria-haspopup="menu" aria-expanded="false" aria-label="${menuLabel}">
                            <img src="/static/images/icons/18/more-vertical.png" alt="" class="icon-png icon-sm">
                        </button>
                        <div class="dropdown-menu hidden" role="menu">
                            ${!isRegistered ? `
                                <button class="dropdown-item" role="menuitem" data-action="register" data-device-mac="${escapedMac}">
                                    ${icon('user-plus')} ${_('devices.action.register', 'Register')}
                                </button>
                            ` : `
                                <button class="dropdown-item" role="menuitem" data-action="details" data-device-mac="${escapedMac}">
                                    ${icon('info')} ${_('devices.action.details', 'Details')}
                                </button>
                            `}
                            <button class="dropdown-item" role="menuitem" data-action="history" data-device-mac="${escapedMac}">
                                ${icon('clock')} ${_('devices.action.history', 'History')}
                            </button>
                            <button class="dropdown-item" role="menuitem" data-action="manage-tags" data-device-mac="${escapedMac}" data-device-tags="${escapedTagsJson}">
                                ${icon('edit')} ${_('devices.action.manage_tags', 'Manage Tags')}
                            </button>
                            <button class="dropdown-item" role="menuitem" data-action="assign-owner" data-device-mac="${escapedMac}">
                                ${icon('user')} ${_('devices.action.assign_owner', 'Assign to person')}
                            </button>
                            ${isRegistered ? `
                                <button class="dropdown-item" role="menuitem" data-action="change-zone" data-device-mac="${escapedMac}" data-device-name="${escapedHostname}">
                                    ${icon('grid')} ${_('devices.action.change_zone', 'Change Zone')}
                                </button>
                            ` : ''}
                            ${isRegistered && !isAdminZone && !isIsolated ? `
                                <button class="dropdown-item" role="menuitem" data-action="static-ip" data-device-mac="${escapedMac}" data-device-name="${escapedHostname}">
                                    ${icon('lock')} ${_('devices.action.static_ip', 'Fixed IP address')}
                                </button>
                            ` : ''}
                            ${isRegistered && !isAdminZone ? `
                                <button class="dropdown-item" role="menuitem" data-action="assign-admin" data-device-mac="${escapedMac}" data-device-name="${escapedHostname}">
                                    ${icon('shield')} ${_('devices.action.assign_admin', 'Move to Admin Zone')}
                                </button>
                            ` : ''}
                            ${isRegistered && !isIsolated ? `
                                <button class="dropdown-item" role="menuitem" data-action="isolate" data-device-mac="${escapedMac}" data-device-name="${escapedHostname}">
                                    ${icon('shield-off')} ${_('devices.action.isolate', 'Isolate')}
                                </button>
                            ` : ''}
                            ${isRegistered ? `
                                <button class="dropdown-item" role="menuitem" data-action="browser-only" data-device-mac="${escapedMac}" data-device-name="${escapedHostname}">
                                    ${icon('globe')} ${isBrowserOnly
                                        ? _('devices.action.browserOnlyOff', 'Allow all apps again')
                                        : _('devices.action.browserOnlyOn', 'GADNET Browser only')}
                                </button>
                            ` : ''}
                            <hr class="dropdown-divider">
                            <button class="dropdown-item" role="menuitem" data-action="posture" data-device-mac="${escapedMac}" data-device-name="${escapedHostname}">
                                ${icon('shield')} ${_('posture.title', 'Device security requirements')}
                            </button>
                            <button class="dropdown-item text-danger" role="menuitem" data-action="block" data-device-mac="${escapedMac}" data-device-name="${escapedHostname}">
                                ${icon('shield-off')} ${_('devices.action.block', 'Block Device')}
                            </button>
                            ${isRegistered ? `
                                <button class="dropdown-item text-danger" role="menuitem" data-action="revoke" data-device-mac="${escapedMac}">
                                    ${icon('user-x')} ${_('devices.action.revoke', 'Revoke')}
                                </button>
                            ` : ''}
                            <hr class="dropdown-divider">
                            <button class="dropdown-item" role="menuitem" data-action="scan-device" data-device-mac="${escapedMac}" data-device-name="${escapedHostname}">
                                ${icon('refresh')} ${_('devices.action.scan_device', 'Scan Device')}
                            </button>
                        </div>`;
    }

    function renderDeviceRows(devices) {
        return devices.map(d => {
            const isRegistered = isDeviceRegistered(d);
            const isIsolated = isIsolationZone(d.zone);
            const deviceTags = d.tags || [];
            const escapedMac = HTMLSecurity.escapeHtml(d.mac_address);
            const displayName = _deviceLabel(d);
            const escapedHostname = HTMLSecurity.escapeHtml(displayName);
            const escapedTagsJson = HTMLSecurity.escapeHtml(JSON.stringify(deviceTags));
            const deviceType = d.device_type || 'unknown';
            const brand = d.vendor || '';
            const nicVendor = d.nic_vendor || '';
            const brandDisplay = brand || '-';
            const escapedBrand = HTMLSecurity.escapeHtml(brandDisplay);
            const escapedNicVendor = nicVendor ? HTMLSecurity.escapeHtml(nicVendor) : '';
            const mismatchIndicator = getVendorMismatchIndicator(d.vendor_mismatch_status);
            const isChecked = tableManager?.isSelected(d.mac_address) ? 'checked' : '';
            return `
                <tr data-mac="${escapedMac}">
                    <td class="col-checkbox">
                        <input type="checkbox" class="item-select" data-id="${escapedMac}" ${isChecked} aria-label="${HTMLSecurity.escapeHtml(_('devices.table.selectNamed', 'Select device {name}', { name: displayName }))}">
                    </td>
                    <td class="col-icon">
                        <img src="${getDeviceIcon(deviceType)}" alt="${HTMLSecurity.escapeHtml(deviceType)}" class="icon-png icon-md device-type-icon" title="${HTMLSecurity.escapeHtml(deviceType)}">
                    </td>
                    <td class="device-name-cell">
                        <strong class="editable-name" data-device-mac="${escapedMac}" data-device-name="${escapedHostname}" title="${HTMLSecurity.escapeHtml(_('devices.table.clickToEditName', 'Click to edit name'))}" style="cursor: pointer;">${escapedHostname}</strong>
                        <div class="device-name-meta">
                        ${isMyAdminDevice(d) ? '<span class="badge badge-sm badge-primary" style="margin-left: 6px;">' + HTMLSecurity.escapeHtml(_('devices.badge.you', 'You')) + '</span>' : ''}
                        ${browserOnlyBadgeHTML(d)}
                        ${ownerBadgeHTML(d)}
                        </div>
                    </td>
                    <td class="font-mono">${escapedMac}</td>
                    <td>${HTMLSecurity.escapeHtml(d.ip_address || '-')}</td>
                    <td>${mismatchIndicator}${escapedBrand}${escapedNicVendor ? ` <span class="text-muted" style="font-size:0.8em">(${HTMLSecurity.escapeHtml(_('devices.nicPrefix', 'NIC:'))} ${escapedNicVendor})</span>` : ''}</td>
                    <td>
                        <div class="device-tags">
                            ${deviceTags.map(tag => `<button type="button" class="badge badge-sm badge-tag tag-badge" data-device-mac="${escapedMac}" data-tag="${HTMLSecurity.escapeHtml(tag)}" aria-label="${HTMLSecurity.escapeHtml(_('devices.tags.removeNamed', 'Remove {tag}', { tag }))}" title="${HTMLSecurity.escapeHtml(tag)}"><span class="tag-text">${HTMLSecurity.escapeHtml(tag)}</span><span aria-hidden="true">&times;</span></button>`).join('')}
                            ${deviceTags.length === 0 ? '<span class="text-muted">-</span>' : ''}
                        </div>
                    </td>
                    <td>${zoneBadgeHTML(d.zone)}</td>
                    <td>${d.first_seen ? new Date(d.first_seen).toLocaleDateString() : '-'}</td>
                    <td>${d.last_seen ? new Date(d.last_seen).toLocaleString() : '-'}</td>
                    <td>${getStatusBadgeHTML(d)}</td>
                    <td class="actions-cell">${_deviceActionMenuHTML({
                        displayName,
                        escapedMac,
                        escapedHostname,
                        escapedTagsJson,
                        isRegistered,
                        isIsolated,
                        isAdminZone: d.zone === 'admin',
                        isBrowserOnly: isBrowserOnly(d)
                    })}
                    </td>
                </tr>
            `;
        }).join('');
    }

    function setupVirtualizationObserver() {
        const sentinel = document.getElementById('load-more-sentinel');
        if (!sentinel) return;

        virtualizationObserver = new IntersectionObserver((entries) => {
            entries.forEach(entry => {
                if (entry.isIntersecting && currentDisplayedCount < filteredDevicesCache.length) {
                    loadMoreDevices();
                }
            });
        }, {
            root: null,
            rootMargin: `${VIRTUALIZATION_CONFIG.loadMoreThreshold}px`,
            threshold: 0
        });

        virtualizationObserver.observe(sentinel);
    }

    function loadMoreDevices() {
        const tbody = document.getElementById('devices-tbody');
        const statusEl = document.getElementById('load-more-status');
        if (!tbody || currentDisplayedCount >= filteredDevicesCache.length) return;

        const nextBatchEnd = Math.min(
            currentDisplayedCount + VIRTUALIZATION_CONFIG.pageSize,
            filteredDevicesCache.length,
            VIRTUALIZATION_CONFIG.maxRenderedRows
        );
        const nextBatch = filteredDevicesCache.slice(currentDisplayedCount, nextBatchEnd);

        if (nextBatch.length === 0) return;

        const tempDiv = document.createElement('div');
        tempDiv.innerHTML = `<table><tbody>${renderDeviceRows(nextBatch)}</tbody></table>`;
        const newRows = tempDiv.querySelector('tbody').children;

        while (newRows.length > 0) {
            tbody.appendChild(newRows[0]);
        }

        const cardsContainer = document.getElementById('devices-cards');
        if (cardsContainer) {
            cardsContainer.insertAdjacentHTML('beforeend', nextBatch.map(_deviceCardHTML).join(''));
        }

        currentDisplayedCount = nextBatchEnd;

        if (statusEl) {
            if (currentDisplayedCount >= filteredDevicesCache.length) {
                statusEl.textContent = _('devices.load_more.all', 'Showing all {total} devices',
                    { total: filteredDevicesCache.length });
            } else {
                statusEl.textContent = _('devices.load_more.partial', 'Showing {shown} of {total} devices',
                    { shown: currentDisplayedCount, total: filteredDevicesCache.length });
            }
        }

        attachRowEventListeners(tbody);

        const liveRegion = document.getElementById('devices-live-region');
        if (liveRegion) {
            liveRegion.textContent = _('devices.load_more.announce', 'Loaded {shown} of {total} devices',
                { shown: currentDisplayedCount, total: filteredDevicesCache.length });
        }
    }

    let eventDelegationSetup = false;
    let docEscapeHandler = null;
    let docOutsideClickHandler = null;

    function handleDeviceAction(mac, action, deviceName, deviceTags) {
        if (action === 'register') {
            registerDevice(mac);
        } else if (action === 'authorize') {
            authorizeDevice(mac);
        } else if (action === 'details') {
            showDeviceDetails(mac);
        } else if (action === 'history') {
            _invokeDevicesAction('showDeviceHistory', mac);
        } else if (action === 'revoke') {
            revokeDevice(mac);
        } else if (action === 'isolate') {
            isolateDevice(mac, deviceName);
        } else if (action === 'block') {
            blockDevice(mac, deviceName);
        } else if (action === 'assign-admin') {
            _authorizeDeviceToZone(mac, 'admin', 'assign to admin');
        } else if (action === 'change-zone') {
            changeZone(mac);
        } else if (action === 'scan-device') {
            showDeviceDetails(mac);
        } else if (action === 'browser-only') {
            toggleBrowserOnly(mac, deviceName);
        } else if (action === 'posture') {
            window.GadnetPostureSettings?.open('device', mac, deviceName);
        } else if (action === 'assign-owner') {
            assignOwner(mac);
        } else if (action === 'static-ip') {
            setStaticIp(mac, deviceName);
        } else if (action === 'manage-tags') {
            let tags = [];
            if (deviceTags) {
                try {
                    tags = JSON.parse(deviceTags);
                } catch (parseError) {
                    DebugLogger.warn('[Devices] Failed to parse device tags:', parseError);
                    tags = [];
                }
            }
            manageTags(mac, tags);
        }
    }

    function setupEventDelegation() {
        if (eventDelegationSetup) return;

        const content = document.getElementById('devices-content');
        if (!content) return;
        const cards = document.getElementById('devices-cards');
        const containers = [content, cards].filter(Boolean);

        const closeDeviceMenus = () => {
            containers.forEach(c => c.querySelectorAll('.dropdown-menu').forEach(m => {
                m.classList.add('hidden');
                m.previousElementSibling?.setAttribute('aria-expanded', 'false');
            }));
        };

        const onContainerClick = (e) => {
            const kebabBtn = e.target.closest('.kebab-menu');
            if (kebabBtn) {
                e.stopPropagation();
                const menu = kebabBtn.nextElementSibling;
                const isOpen = !menu.classList.contains('hidden');

                closeDeviceMenus();

                if (!isOpen) {
                    menu.classList.remove('hidden');
                    kebabBtn.setAttribute('aria-expanded', 'true');
                    if (typeof positionTableDropdown === 'function') {
                        positionTableDropdown(kebabBtn, menu);
                    }
                }
                return;
            }

            const dropdownItem = e.target.closest('.dropdown-item');
            if (dropdownItem) {
                e.stopPropagation();
                const mac = dropdownItem.dataset.deviceMac;
                const action = dropdownItem.dataset.action;
                const deviceName = dropdownItem.dataset.deviceName;
                const deviceTags = dropdownItem.dataset.deviceTags;

                const menu = dropdownItem.closest('.dropdown-menu');
                if (menu) {
                    menu.classList.add('hidden');
                    menu.previousElementSibling?.setAttribute('aria-expanded', 'false');
                }

                handleDeviceAction(mac, action, deviceName, deviceTags);
                return;
            }

            const actionBtn = e.target.closest('[data-action]');
            if (actionBtn && !actionBtn.classList.contains('dropdown-item')) {
                e.stopPropagation();
                const mac = actionBtn.dataset.deviceMac;
                const action = actionBtn.dataset.action;
                const deviceName = actionBtn.dataset.deviceName;
                const deviceTags = actionBtn.dataset.deviceTags;

                handleDeviceAction(mac, action, deviceName, deviceTags);
                return;
            }

            const editableName = e.target.closest('.editable-name');
            if (editableName) {
                e.stopPropagation();
                const mac = editableName.dataset.deviceMac;
                const currentName = editableName.dataset.deviceName;
                editDeviceName(mac, currentName);
                return;
            }

            const tagBadge = e.target.closest('.tag-badge');
            if (tagBadge) {
                e.stopPropagation();
                const mac = tagBadge.dataset.deviceMac;
                const tag = tagBadge.dataset.tag;
                removeTag(mac, tag);
                return;
            }

            closeDeviceMenus();
        };

        containers.forEach(c => c.addEventListener('click', onContainerClick));

        if (cards) {
            cards.addEventListener('change', (e) => {
                const cb = e.target.closest('.item-select-card');
                if (!cb) return;
                if (tableManager) {
                    tableManager.toggleSelection(cb.dataset.id);
                }
                const tableCheckbox = document.querySelector(`.item-select[data-id="${cb.dataset.id}"]`);
                if (tableCheckbox) {
                    tableCheckbox.checked = cb.checked;
                }
            });
        }

        docEscapeHandler = (e) => {
            if (e.key === 'Escape') {
                closeDeviceMenus();
            }
        };
        document.addEventListener('keydown', docEscapeHandler);

        docOutsideClickHandler = (e) => {
            if (!containers.some(c => c.contains(e.target))) {
                closeDeviceMenus();
            }
        };
        document.addEventListener('click', docOutsideClickHandler);

        eventDelegationSetup = true;
        DebugLogger.debug('[Devices] Event delegation set up on devices-content + devices-cards');
    }

    function attachRowEventListeners(container) {
        setupEventDelegation();
    }

    function isBrowserOnly(d) {
        return !!(d && d.mac_address && browserOnlyMacs.has(String(d.mac_address).toLowerCase()));
    }

    function ownerBadgeHTML(d) {
        const escapedMac = HTMLSecurity.escapeHtml(d.mac_address || '');
        const owner = d.owner || '';
        const label = owner || _('devices.owner.none', 'Unassigned');
        const title = owner
            ? _('devices.owner.badgeTitle', 'Assigned to {user} - click to change', { user: owner })
            : _('devices.owner.noneTitle', 'Not assigned to anyone - click to assign');
        return `<button type="button" class="badge badge-sm ${owner ? 'badge-primary' : 'badge-gray'} device-owner-badge" data-action="assign-owner" data-device-mac="${escapedMac}" title="${HTMLSecurity.escapeHtml(title)}">
            <img src="/static/images/icons/18/user.png" alt="" class="icon-png icon-xs"> ${HTMLSecurity.escapeHtml(label)}</button>`;
    }

    function browserOnlyBadgeHTML(d) {
        if (!isBrowserOnly(d)) return '';
        const title = HTMLSecurity.escapeHtml(_('devices.browserOnly.badgeTitle',
            'Reaches the web only through the GADNET Browser while on this network'));
        return `<span class="badge badge-sm badge-teal" title="${title}">${HTMLSecurity.escapeHtml(_('devices.browserOnly.badge', 'Browser only'))}</span>`;
    }

    async function loadBrowserOnlyFlags() {
        if (window.MockDataService && window.MockDataService.useMockData) return;
        try {
            const data = await window.APIClient.get('/browser/devices', {
                silentError: true,
                signal: _pageSignal || undefined
            });
            const next = new Set(((data && data.devices) || [])
                .filter(e => e && e.browser_only && e.device_mac)
                .map(e => String(e.device_mac).toLowerCase()));
            const changed = next.size !== browserOnlyMacs.size
                || [...next].some(m => !browserOnlyMacs.has(m));
            browserOnlyMacs = next;
            if (changed && allDevices.length) filterDevices();
        } catch (err) {
            if (err && err.name === 'AbortError') return;
            DebugLogger.warn('[Devices] browser-only flags unavailable:', err);
        }
    }

    async function toggleBrowserOnly(mac, deviceName) {
        if (!mac || browserOnlyToggleBusy) return;
        browserOnlyToggleBusy = true;
        const name = deviceName || mac;
        try {
            let listing = null;
            let status = null;
            try {
                [listing, status] = await Promise.all([
                    window.APIClient.get('/browser/devices?candidates=true', { silentError: true }),
                    window.APIClient.get('/browser/status', { silentError: true })
                ]);
            } catch (err) {
                if (window.Toast) {
                    window.Toast.error(_('devices.browserOnly.loadFailed',
                        'Could not read the GADNET Browser settings. Try again.'));
                }
                return;
            }
            const entry = ((listing && listing.devices) || []).find(
                e => e && String(e.device_mac).toLowerCase() === String(mac).toLowerCase()
            );
            if (!entry) {
                if (window.Toast) {
                    window.Toast.warning(_('devices.browserOnly.noAssignment',
                        'This device cannot be limited to the GADNET Browser: it has no zone assignment with a MAC address. Authorise it into a zone first. A device that signs in only with a certificate cannot be limited this way.'));
                }
                return;
            }
            const enable = !entry.browser_only;
            let message;
            if (enable) {
                const parts = [
                    _('devices.browserOnly.confirmIntro',
                        '{name} will reach the web only through the GADNET Browser while it is on this network.',
                        { name }),
                    _('devices.browserOnly.confirmLoses',
                        'Every other app, browser and VPN on it loses internet access. Only the system services on the allowlist keep working (updates, clock, push notifications).')
                ];
                if (!entry.owner_username) {
                    parts.push(_('devices.browserOnly.noOwner',
                        'This device has no owner, so no paired GADNET Browser can be matched to it. Install and pair the GADNET Browser on it first.'));
                } else if (entry.owner_paired_browsers === 0) {
                    parts.push(_('devices.browserOnly.ownerNotPaired',
                        '{user} has not paired a GADNET Browser yet. Install and pair it on this device before you turn this on, or the device has no web at all.',
                        { user: entry.owner_username }));
                } else if (typeof entry.owner_paired_browsers === 'number') {
                    parts.push(_('devices.browserOnly.ownerPaired',
                        '{user} has {count, plural, one {# paired GADNET Browser} other {# paired GADNET Browsers}}. Make sure one of them is on this device.',
                        { user: entry.owner_username, count: entry.owner_paired_browsers }));
                } else {
                    parts.push(_('devices.browserOnly.installFirst',
                        'Install and pair the GADNET Browser on this device first.'));
                }
                if (status && status.gateway_enabled === false) {
                    parts.push(_('devices.browserOnly.gatewayOff',
                        'The GADNET Browser gateway is turned off, so this device will have no web at all until it is turned on.'));
                }
                if (status && status.ready === false) {
                    parts.push(_('devices.browserOnly.notReady',
                        'Enforcement is not ready yet: the setting is saved and applied after the next restart.'));
                }
                message = parts.join('\n\n');
            } else {
                message = _('devices.browserOnly.confirmOff',
                    'Let {name} use every app and browser again? The GADNET Browser keeps working.', { name });
            }
            const confirmed = await DOMBuilder.confirm(
                enable
                    ? _('devices.browserOnly.titleOn', 'Limit to the GADNET Browser')
                    : _('devices.browserOnly.titleOff', 'Allow all apps again'),
                message,
                enable
                    ? { confirmText: _('devices.browserOnly.confirmOnButton', 'Limit this device'), type: 'warning', dangerous: true }
                    : { confirmText: _('devices.browserOnly.confirmOffButton', 'Allow all apps') }
            );
            if (!confirmed) return;

            const response = await apiCall(
                `${API_BASE}/browser/devices/${encodeURIComponent(entry.device_mac)}/browser-only`,
                { method: 'PUT', body: JSON.stringify({ browser_only: enable }) }
            );
            const data = await response.json();
            if (!response.ok) {
                if (window.Toast) {
                    window.Toast.error(_('devices.browserOnly.saveFailed', 'Could not change the setting: {message}',
                        { message: (data && ((data.detail && data.detail.message) || (typeof data.detail === 'string' && data.detail) || data.message))
                            || _('devices.requestFailed', 'Request failed') }));
                }
                return;
            }
            if (window.Toast && data.message) {
                if (data.enforced === false) {
                    window.Toast.warning(data.message);
                } else {
                    window.Toast.success(data.message);
                }
            }
            const liveRegion = document.getElementById('devices-live-region');
            if (liveRegion && data.message) liveRegion.textContent = data.message;
            await loadBrowserOnlyFlags();
        } finally {
            browserOnlyToggleBusy = false;
        }
    }

    function zoneBadgeHTML(zone) {
        if (typeof ConfigOptions !== 'undefined' && ConfigOptions.zoneBadgeHTML) {
            return ConfigOptions.zoneBadgeHTML(zone);
        }
        const id = String(zone || 'isolation').trim().toLowerCase();
        const cssKey = ['isolated', 'isolation', 'quarantine'].includes(id) ? 'isolated'
            : (['trusted', 'admin', 'guest', 'iot'].includes(id) ? id : 'infrastructure');
        return `<span class="badge badge-zone" data-zone="${HTMLSecurity.escapeHtml(id)}" style="--badge-tone: var(--color-zone-${cssKey}, #6b7280)">${HTMLSecurity.escapeHtml(getZoneLabel(zone))}</span>`;
    }

    function connectionBadgeHTML(device) {
        const kind = device.connection_type;
        if (kind !== 'wifi' && kind !== 'ethernet') return '';
        const label = kind === 'wifi'
            ? _('devices.connection.wifi', 'Wi-Fi')
            : _('devices.connection.ethernet', 'Ethernet');
        const title = device.is_online
            ? _('devices.connection.nowTitle', 'Connected over {link}', { link: label })
            : _('devices.connection.lastTitle', 'Last seen over {link}', { link: label });
        const icon = kind === 'wifi' ? 'wifi' : 'network';
        return `<span class="badge badge-sm badge-outline badge-gray" title="${HTMLSecurity.escapeHtml(title)}"><img src="/static/images/icons/18/${icon}.png" alt="" class="icon-png icon-xs"> ${HTMLSecurity.escapeHtml(label)}</span>`;
    }

    function getZoneLabel(zone) {
        if (typeof ConfigOptions !== 'undefined' && ConfigOptions.zoneLabelSync) {
            return ConfigOptions.zoneLabelSync(zone);
        }
        return zone || 'isolation';
    }

    function isIsolationZone(zone) {
        if (typeof ConfigOptions !== 'undefined' && ConfigOptions.isIsolationZone) {
            return ConfigOptions.isIsolationZone(zone);
        }
        return !zone || ['isolation', 'isolated'].includes(zone);
    }

    function getDeviceIcon(deviceType) {
        if (window.GadnetDeviceLabel) {
            return window.GadnetDeviceLabel.iconSrc({ device_type: deviceType }, 18);
        }
        return '/static/images/icons/18/help-circle.png';
    }

    function _deviceLabel(d) {
        if (window.GadnetDeviceLabel) return window.GadnetDeviceLabel.label(d);
        return (d && (d.name || d.hostname || d.mac_address)) || _('devices.unknown', 'Unknown');
    }

    function getStatusBadgeHTML(device) {
        const status = device.status || (device.is_online ? 'connected' : 'discovered');
        const isRegistered = status === 'registered' || status === 'connected' || status === 'authorized';
        const isNew = device.first_seen && (Date.now() - new Date(device.first_seen).getTime()) < 86400000;
        const newBadge = isNew ? '<span class="badge badge-sm badge-primary">' + HTMLSecurity.escapeHtml(_('devices.badge.new', 'New')) + '</span> ' : '';

        const presence = device.is_online
            ? `<span class="badge badge-dot badge-online badge-green">${HTMLSecurity.escapeHtml(_('status.online', 'Online'))}</span>`
            : `<span class="badge badge-dot badge-offline badge-gray">${HTMLSecurity.escapeHtml(_('status.offline', 'Offline'))}</span>`;
        const approval = isRegistered ? _('devices.status.registered', 'Registered') : _('devices.status.discovered', 'Discovered');
        const approvalBadge = `<span class="badge badge-sm badge-outline ${isRegistered ? 'badge-blue' : 'badge-yellow'}">${HTMLSecurity.escapeHtml(approval)}</span>`;
        const link = connectionBadgeHTML(device);
        return `<span class="device-status-badges">${newBadge}${presence} ${approvalBadge}${link ? ' ' + link : ''}</span>`;
    }

    function getVendorMismatchIndicator(status) {
        if (!status) return '';
        if (status === 'suspicious') {
            return '<img src="/static/images/icons/18/alert-circle.png" alt="' + HTMLSecurity.escapeHtml(_('devices.vendor.warningAlt', 'Warning')) + '" class="icon-png" style="width:14px;height:14px;vertical-align:middle;margin-right:4px;" title="' + HTMLSecurity.escapeHtml(_('devices.vendor.suspicious', 'NIC vendor changed - possible MAC spoofing')) + '"> ';
        }
        if (status === 'normal') {
            return '<img src="/static/images/icons/18/link.png" alt="' + HTMLSecurity.escapeHtml(_('devices.vendor.externalAlt', 'External NIC')) + '" class="icon-png" style="width:14px;height:14px;vertical-align:middle;margin-right:4px;opacity:0.6;" title="' + HTMLSecurity.escapeHtml(_('devices.vendor.external', 'External NIC adapter detected')) + '"> ';
        }
        if (status === 'info') {
            return '<img src="/static/images/icons/18/info.png" alt="' + HTMLSecurity.escapeHtml(_('devices.vendor.infoAlt', 'Info')) + '" class="icon-png" style="width:14px;height:14px;vertical-align:middle;margin-right:4px;opacity:0.6;" title="' + HTMLSecurity.escapeHtml(_('devices.vendor.nicOnly', 'Only NIC vendor identified')) + '"> ';
        }
        return '';
    }

    function isDeviceRegistered(device) {
        const status = device.status || (device.is_online ? 'connected' : 'discovered');
        return status === 'registered' || status === 'connected' || status === 'authorized';
    }

    function populateVendorFilter() {
        const vendorSelect = document.getElementById('filter-vendor');
        if (!vendorSelect) return;

        const vendors = [...new Set(
            allDevices
                .filter(d => d && d.vendor)
                .map(d => d.vendor)
        )].sort();

        vendorSelect.innerHTML = '<option value="">' + HTMLSecurity.escapeHtml(_('devices.filter.allBrands', 'All Brands')) + '</option>';

        vendors.forEach(vendor => {
            const option = document.createElement('option');
            option.value = vendor;
            option.textContent = vendor;
            vendorSelect.appendChild(option);
        });
    }

    function filterDevices() {
        const searchFilter = $id('filter-search')?.value.toLowerCase() || '';
        const statusFilter = $id('filter-status')?.value || '';
        const zoneFilter = $id('filter-zone')?.value || '';
        const typeFilter = $id('filter-type')?.value || '';
        const vendorFilter = $id('filter-vendor')?.value || '';

        const filtered = allDevices.filter(d => {
            if (!d) return false;

            const matchSearch = !searchFilter ||
                (d.name && d.name.toLowerCase().includes(searchFilter)) ||
                (d.hostname && d.hostname.toLowerCase().includes(searchFilter)) ||
                (d.mac_address && d.mac_address.toLowerCase().includes(searchFilter)) ||
                (d.ip_address && d.ip_address.toLowerCase().includes(searchFilter)) ||
                (d.vendor && d.vendor.toLowerCase().includes(searchFilter)) ||
                (d.owner && d.owner.toLowerCase().includes(searchFilter)) ||
                (d.tags && d.tags.some(tag => tag.toLowerCase().includes(searchFilter)));

            let matchStatus = true;
            if (statusFilter === 'discovered') {
                matchStatus = !isDeviceRegistered(d);
            } else if (statusFilter === 'registered') {
                matchStatus = isDeviceRegistered(d);
            }

            let matchPreset = true;
            if (tableManager?.currentPreset === 'registered') {
                matchPreset = isDeviceRegistered(d);
            } else if (tableManager?.currentPreset === 'discovered') {
                matchPreset = !isDeviceRegistered(d);
            }

            const matchZone = !zoneFilter || d.zone === zoneFilter;

            const matchType = !typeFilter || d.device_type === typeFilter;

            const matchVendor = !vendorFilter ||
                (d.vendor && d.vendor.toLowerCase() === vendorFilter.toLowerCase());

            return matchSearch && matchStatus && matchZone && matchType && matchVendor && matchPreset;
        });

        updateFilterChips();

        const sorted = sortDevices(filtered);
        displayDevices(sorted);
    }

    async function discoverDevices() {
        const btn = document.getElementById('btn-discover');
        if (btn) {
            btn.disabled = true;
            btn.innerHTML = '<span class="lucide-icon icon-sm" aria-hidden="true"><img src="/static/images/icons/18/loader.png" alt="" class="icon-png icon-md spin"></span> ' + HTMLSecurity.escapeHtml(_('devices.discover.scanning', 'Scanning...'));
        }

        try {
            const response = await apiCall(`${API_BASE}/discover-devices`, {
                method: 'POST'
            });

            if (response.ok) {
                const data = await response.json();
                if (window.Toast) {
                    window.Toast.success(_('devices.discover.found', 'Found {count} device(s)', { count: data.count || 0 }));
                }
                invalidateDeviceCaches();
                loadDevices();
                loadStats(true);
            } else {
                const error = await response.json();
                if (window.Toast) {
                    window.Toast.error(_('devices.discover.failed', 'Discovery failed:') + ' ' + (window.extractError(error).message || _('toast.unknownError', 'Unknown error')));
                }
            }
        } catch (err) {
            DebugLogger.error('Error discovering devices:', err);
            if (window.Toast) {
                window.Toast.error(_('devices.discover.failed', 'Discovery failed:') + ' ' + err.message);
            }
        } finally {
            if (btn) {
                btn.disabled = false;
                btn.innerHTML = '<span class="lucide-icon icon-sm" aria-hidden="true"><img src="/static/images/icons/18/search.png" alt="" class="icon-png icon-md"></span> ' + HTMLSecurity.escapeHtml(_('devices.discover.button', 'Discover Devices'));
            }
        }
    }

    function _zoneChangeStageLabel(stage) {
        switch (stage) {
            case 'queued':
                return _('devices.zone_change.queued', 'Zone change queued…');
            case 'applying_firewall':
                return _('devices.zone_change.applying_firewall', 'Applying firewall rules…');
            case 'regenerating_dhcp':
                return _('devices.zone_change.regenerating_dhcp', 'Updating DHCP configuration…');
            case 'reconnecting_device':
                return _('devices.zone_change.reconnecting_device', 'Reconnecting device…');
            case 'verifying_internet':
                return _('devices.zone_change.verifying_internet', 'Verifying connectivity…');
            default:
                return null;
        }
    }

    async function _pollZoneChangeStatus(mac, opts = {}) {
        const { onStage } = opts;
        const deadline = Date.now() + 75000;
        let lastStage = null;
        while (Date.now() < deadline) {
            await new Promise(resolve => setTimeout(resolve, 2000));
            let data;
            try {
                const resp = await apiCall(`${API_BASE}/devices/${encodeURIComponent(mac)}/zone-change-status`);
                if (!resp.ok) continue;
                data = await resp.json();
            } catch (e) {
                continue;
            }
            const stage = data && data.stage;
            if (stage && stage !== lastStage) {
                lastStage = stage;
                if (typeof onStage === 'function') onStage(stage, data);
            }
            if (stage === 'done') return { ok: true, data };
            if (stage === 'failed') return { ok: false, data };
        }
        return { ok: null, data: null };
    }

    async function _authorizeDeviceToZone(mac, zone, actionLabel, owner) {
        const cap = s => s.charAt(0).toUpperCase() + s.slice(1);
        const actionNames = {
            registered: _('devices.actionLabel.registered', 'Registered'),
            moved: _('devices.actionLabel.moved', 'Moved'),
            authorized: _('devices.actionLabel.authorized', 'Authorized'),
            'assign to admin': _('devices.actionLabel.assignAdmin', 'Assign to admin'),
        };
        const failedMsg = (msg) => _('devices.zone_change.actionFailed', '{action} failed: {error}', {
            action: actionNames[actionLabel] || cap(actionLabel),
            error: msg,
        });
        const oldZone = (allDevices.find(d => d && d.mac_address === mac) || {}).zone;

        const progressTitle = _('devices.zone_change.title', 'Adding to zone');
        let toastId = null;
        const setProgress = (type, msg, opts = {}) => {
            if (!window.Toast) return;
            const o = { title: progressTitle, duration: 0, sticky: true, ...opts };
            if (toastId !== null && typeof window.Toast.update === 'function') {
                toastId = window.Toast.update(toastId, type, msg, o);
            } else {
                toastId = window.Toast.show(type, msg, o);
            }
        };

        setProgress('info', _('devices.zone_change.starting', `Adding device to ${zone} zone…`, { zone }));

        try {
            const device = allDevices.find(d => d && d.mac_address === mac);
            const requestBody = { mac_address: mac, zone: zone };
            if (owner !== undefined) {
                requestBody.owner_username = owner;
            }

            if (device && device.device_uuid) {
                requestBody.device_uuid = device.device_uuid;
            }

            const response = await apiCall(`${API_BASE}/devices/authorize`, {
                method: 'POST',
                body: JSON.stringify(requestBody),
                timeout: 45000
            });

            if (!response.ok) {
                const error = await response.json();
                const rawMsg = (window.extractError(error).message || '').trim();
                const shownMsg = /timeout/i.test(rawMsg)
                    ? _('error.timeout', 'Request timed out. Please try again.')
                    : (rawMsg || _('toast.unknownError', 'Unknown error'));
                setProgress(
                    'error',
                    failedMsg(shownMsg),
                    { duration: 0, sticky: false }
                );
                return false;
            }

            invalidateDeviceCaches();
            loadDevices({ preserveOnError: true });
            loadStats(true);

            const result = await _pollZoneChangeStatus(mac, {
                onStage: (stage) => {
                    const label = _zoneChangeStageLabel(stage);
                    if (label) setProgress('info', label);
                }
            });

            if (result.ok === true) {
                setProgress(
                    'success',
                    _('devices.zone_change.configured', 'Zone configuration applied. The device may need to renew DHCP; connectivity has not been verified.'),
                    { duration: 6000, sticky: false }
                );
                invalidateDeviceCaches();
                _notifyZoneChanged(mac, oldZone, zone);
                loadDevices();
                loadStats(true);
                return true;
            }
            if (result.ok === false) {
                const msg = (result.data && result.data.error) || _('devices.zone_change.failed', 'Zone change failed');
                setProgress('error', failedMsg(msg), { duration: 0, sticky: false });
                loadDevices({ preserveOnError: true });
                return false;
            }
            setProgress(
                'warning',
                _('devices.zone_change.slow', 'Zone change is taking longer than expected; it will finish in the background.'),
                { duration: 12000, sticky: false }
            );
            loadDevices({ preserveOnError: true });
            return true;
        } catch (err) {
            DebugLogger.error(`Error ${actionLabel} device:`, err);
            setProgress('error', failedMsg(err.message), { duration: 0, sticky: false });
            return false;
        }
    }

    async function _getZoneOptions() {
        const defaultZones = [
            { value: 'trusted', label: _('devices.zone.trusted', 'Trusted') },
            { value: 'guest', label: _('devices.zone.guest', 'Guest') },
            { value: 'iot', label: _('devices.zone.iot', 'IoT') }
        ];

        if (typeof ConfigOptions !== 'undefined') {
            try {
                const zones = await ConfigOptions.getZones();
                if (zones && zones.length > 0) {
                    return zones
                        .filter(z => z.value !== 'admin' && z.value !== 'isolation')
                        .map(z => ({ value: z.value, label: z.label }));
                }
            } catch (err) {
                DebugLogger.warn('[Devices] Failed to load zones from ConfigOptions:', err);
            }
        }
        return defaultZones;
    }

    function _suggestedZone(mac, zoneOptions) {
        const device = allDevices.find(d => d && d.mac_address === mac);
        const zone = device && device.suggested_zone;
        return zone && zoneOptions.some(z => z.value === zone) ? zone : null;
    }

    function _markSuggestedZone(zoneOptions, suggested) {
        if (!suggested) return zoneOptions;
        const tag = _('devices.zone.suggested', 'suggested for this device type');
        return zoneOptions.map(z => (z.value === suggested
            ? { value: z.value, label: `${z.label} (${tag})` }
            : z));
    }

    async function registerDevice(mac) {
        const zoneOptions = await _getZoneOptions();
        const suggested = _suggestedZone(mac, zoneOptions);

        const choice = await window.DeviceOwnerOptions.promptZoneAndOwner(
            _('devices.register.title', 'Register Device'),
            _markSuggestedZone(zoneOptions, suggested),
            suggested || 'guest'
        );
        if (!choice) return;

        await _authorizeDeviceToZone(mac, choice.zone, 'registered', choice.owner);
    }

    async function changeZone(mac) {
        const zoneOptions = await _getZoneOptions();
        const suggested = _suggestedZone(mac, zoneOptions);

        const zone = await DOMBuilder.prompt(
            _('devices.action.change_zone', 'Change Zone'),
            _('devices.changeZone.prompt', 'Select new zone for device:'),
            {
                type: 'select',
                options: _markSuggestedZone(zoneOptions, suggested),
                defaultValue: suggested || 'guest'
            }
        );

        if (!zone) return;

        await _authorizeDeviceToZone(mac, zone, 'moved');
    }

    const showDeviceDetails = (mac) =>
        _invokeDevicesAction('showDeviceDetails', mac);

    const authorizeDevice = (mac) =>
        _invokeDevicesAction('authorizeDevice', mac);

    const revokeDevice = (mac) =>
        _invokeDevicesAction('revokeDevice', mac);

    const isolateDevice = (mac, deviceName) =>
        _invokeDevicesAction('isolateDevice', mac, deviceName);

    const blockDevice = (mac, deviceName) =>
        _invokeDevicesAction('blockDevice', mac, deviceName);

    const assignOwner = (mac) =>
        _invokeDevicesAction('assignOwner', mac);

    const setStaticIp = (mac, deviceName) =>
        _invokeDevicesAction('setStaticIp', mac, deviceName);

    const editDeviceName = (mac, currentName) =>
        _invokeDevicesAction('editDeviceName', mac, currentName);

    const manageTags = (mac, currentTags) =>
        _invokeDevicesAction('manageTags', mac, currentTags);

    async function removeTag(mac, tag) {
        const confirmed = await DOMBuilder.confirm(
            _('devices.tags.removeTitle', 'Remove Tag'),
            _('devices.tags.removeConfirm', "Remove tag '{tag}' from this device?", { tag }),
            { confirmText: _('action.remove', 'Remove'), type: 'warning' }
        );

        if (!confirmed) return;

        try {
            const device = allDevices.find(d => d && d.mac_address === mac);
            const deviceId = device?.device_uuid || mac;
            const response = await apiCall(
                `${API_BASE}/devices/${encodeURIComponent(deviceId)}/tags/${encodeURIComponent(tag)}`,
                { method: 'DELETE' }
            );

            if (response.ok) {
                if (window.Toast) {
                    window.Toast.success(_('devices.tags.removed', "Tag '{tag}' removed", { tag }));
                }
                invalidateDeviceCaches();
                loadDevices();
            } else {
                const error = await response.json();
                if (window.Toast) {
                    window.Toast.error(_('devices.tags.removeFailed', 'Failed to remove tag:') + ' ' + (window.extractError(error).message || _('toast.unknownError', 'Unknown error')));
                }
            }
        } catch (err) {
            DebugLogger.error('Error removing tag:', err);
            if (window.Toast) {
                window.Toast.error(_('devices.tags.removeFailed', 'Failed to remove tag:') + ' ' + err.message);
            }
        }
    }

    const bulkRegister = () => _invokeDevicesAction('bulkRegister');
    const bulkDelete = () => _invokeDevicesAction('bulkDelete');

    function _notifyZoneChanged(mac, oldZone, newZone) {
        if (!syncManager || !mac) return;
        try {
            syncManager.notifyDeviceZoneChanged(mac, oldZone, newZone);
        } catch (err) {
            DebugLogger.warn('[Devices] zone-change notify failed:', err);
        }
    }

    function initSyncManager() {
        if (typeof DataSyncManager === 'undefined') return;

        syncManager = DataSyncManager.getInstance();

        const onZoneChange = () => {
            DebugLogger.log('[Devices] Zone change detected, refreshing zone filter');
            initializeZoneFilter();
        };
        syncManager.on('zones:*', onZoneChange);
        syncManagerListeners.push({ event: 'zones:*', handler: onZoneChange });

        const onDeviceZoneChange = ({ mac }) => {
            DebugLogger.log('[Devices] Device zone change detected:', mac);
            loadDevices();
        };
        syncManager.on('devices:zone-changed', onDeviceZoneChange);
        syncManagerListeners.push({ event: 'devices:zone-changed', handler: onDeviceZoneChange });

        const onDeviceTagsChange = ({ mac }) => {
            DebugLogger.log('[Devices] Device tags change detected:', mac);
            loadDevices();
        };
        syncManager.on('devices:tags-changed', onDeviceTagsChange);
        syncManagerListeners.push({ event: 'devices:tags-changed', handler: onDeviceTagsChange });

        const onTagChange = () => {
            DebugLogger.log('[Devices] Tag definition change detected');
            loadDevices();
        };
        syncManager.on('tags:*', onTagChange);
        syncManagerListeners.push({ event: 'tags:*', handler: onTagChange });

        DebugLogger.log('[Devices] DataSyncManager initialized');
    }

    function cleanupSyncManager() {
        if (syncManager) {
            syncManagerListeners.forEach(({ event, handler }) => {
                syncManager.off(event, handler);
            });
            syncManagerListeners = [];
        }
    }

    async function loadAdminDeviceInfo() {
        try {
            const response = await apiCall(`${API_BASE}/devices/admin-device-info`);
            if (response.ok) {
                const data = await response.json();
                adminDeviceInfo = data.admin_device;
                updateAdminDeviceWarning();
            }
        } catch (err) {
            DebugLogger.debug('[Devices] Failed to load admin device info:', err);
        }
    }

    function isMyAdminDevice(d) {
        if (!adminDeviceInfo) return false;
        if (adminDeviceInfo.mac && d.mac_address &&
            adminDeviceInfo.mac.toLowerCase() === d.mac_address.toLowerCase()) {
            return true;
        }
        if (adminDeviceInfo.ip && d.ip_address &&
            adminDeviceInfo.ip === d.ip_address) {
            return true;
        }
        return false;
    }

    function updateAdminDeviceWarning() {
        const container = document.getElementById('admin-device-warning');
        if (!container) return;

        if (adminDeviceInfo && adminDeviceInfo.is_isolated) {
            const mac = HTMLSecurity.escapeHtml(adminDeviceInfo.mac || '');
            container.innerHTML = `
                <div class="alert alert-warning" style="display: flex; align-items: center; gap: 12px; margin-bottom: 16px;">
                    <img src="/static/images/icons/18/alert-triangle.png" alt="" class="icon-png icon-sm">
                    <div style="flex: 1;">
                        <strong>${HTMLSecurity.escapeHtml(_('devices.adminWarning.title', 'Your device is isolated.'))}</strong>
                        ${HTMLSecurity.escapeHtml(_('devices.adminWarning.body', 'Internet access may be limited. Assign your device to the Admin zone.'))}
                    </div>
                    <button class="btn btn-sm btn-primary" id="btn-assign-admin-zone" data-mac="${mac}">
                        ${HTMLSecurity.escapeHtml(_('devices.adminWarning.assign', 'Assign to Admin'))}
                    </button>
                </div>
            `;
            const btn = document.getElementById('btn-assign-admin-zone');
            if (btn) {
                btn.addEventListener('click', async () => {
                    const result = await _authorizeDeviceToZone(btn.dataset.mac, 'admin', 'assign to admin');
                    if (result) {
                        await loadAdminDeviceInfo();
                        await loadDevices();
                    }
                });
            }
        } else {
            container.innerHTML = '';
        }
    }

    let activeScanId = null;
    let scanPollTimer = null;

    function _scanUiEnter() {
        const btnScan = document.getElementById('btn-scan-network');
        const indicator = document.getElementById('scan-status-indicator');
        if (btnScan) btnScan.classList.add('hidden');
        if (indicator) {
            indicator.classList.remove('hidden');
            indicator.style.display = 'inline-flex';
        }
    }

    function _scanUiExit() {
        const btnScan = document.getElementById('btn-scan-network');
        const indicator = document.getElementById('scan-status-indicator');
        if (indicator) {
            indicator.classList.add('hidden');
            indicator.style.display = 'none';
        }
        if (btnScan) {
            btnScan.classList.remove('hidden');
            btnScan.disabled = false;
        }
    }

    async function _refreshDevicesAfterScan() {
        const pageSignal = _pageSignal;
        for (let attempt = 0; attempt < 4; attempt++) {
            await new Promise((r) => setTimeout(r, attempt === 0 ? 800 : 3000));
            if (pageSignal?.aborted) return;
            const ok = await loadDevices({ force: true });
            if (ok !== false) break;
        }
        if (!pageSignal?.aborted) loadStats(true);
    }

    async function startNetworkScan(profile) {
        const statusText = document.getElementById('scan-status-text');

        if (activeScanId) {
            DebugLogger.warn('[Devices] Scan already in progress');
            return;
        }

        try {
            _scanUiEnter();
            if (statusText) statusText.textContent = _('admin.devices.scanStarting', 'Starting scan...');

            const response = await apiCall(`${API_BASE}/devices/scan`, {
                method: 'POST',
                body: JSON.stringify({ profile })
            });

            const data = await response.json();
            if (!response.ok || !data.success) {
                throw new Error(data.detail || data.message || _('admin.devices.scanFailed', 'Scan failed'));
            }

            activeScanId = data.scan_id;
            if (statusText) statusText.textContent = _('admin.devices.scanning', 'Scanning...');
            pollScanStatus(data.scan_id);
        } catch (err) {
            DebugLogger.error('[Devices] Scan start failed:', err);
            if (statusText) statusText.textContent = _('admin.devices.scanFailed', 'Scan failed');
            setTimeout(_scanUiExit, 3000);
            activeScanId = null;
        }
    }

    function pollScanStatus(scanId, onComplete) {
        if (scanPollTimer) clearInterval(scanPollTimer);
        scanPollTimer = setInterval(async () => {
            try {
                const response = await apiCall(`${API_BASE}/devices/scan/${scanId}`);
                if (!response.ok) return;
                const data = await response.json();

                const statusText = document.getElementById('scan-status-text');

                if (data.status === 'completed') {
                    clearInterval(scanPollTimer);
                    scanPollTimer = null;
                    activeScanId = null;
                    if (statusText) {
                        statusText.textContent = _('admin.devices.scanDone', 'Done') + ': '
                            + (data.devices_found || 0) + ' '
                            + _('admin.devices.devicesLabel', 'devices');
                    }
                    _refreshDevicesAfterScan();
                    setTimeout(_scanUiExit, 5000);
                    if (onComplete) onComplete(data);
                } else if (data.status === 'failed') {
                    clearInterval(scanPollTimer);
                    scanPollTimer = null;
                    activeScanId = null;
                    if (statusText) statusText.textContent = _('admin.devices.scanFailed', 'Scan failed');
                    setTimeout(_scanUiExit, 5000);
                    if (onComplete) onComplete(data);
                } else {
                    if (statusText) {
                        statusText.textContent = _('admin.devices.scanning', 'Scanning...')
                            + ' (' + (data.devices_found || 0) + ' '
                            + _('admin.devices.foundLabel', 'found') + ')';
                    }
                    if (onComplete && onComplete.onProgress) onComplete.onProgress(data);
                }
            } catch (err) {
                DebugLogger.error('[Devices] Scan poll error:', err);
            }
        }, 3000);
    }

    async function scanSingleDevice(mac) {
        try {
            const response = await apiCall(`${API_BASE}/devices/${encodeURIComponent(mac)}/scan`, {
                method: 'POST'
            });
            const data = await response.json();
            if (!response.ok || !data.success) {
                throw new Error(data.detail || 'Device scan failed');
            }
            DebugLogger.log(`[Devices] Device scan started: ${data.scan_id}`);
            pollScanStatus(data.scan_id);
        } catch (err) {
            DebugLogger.error('[Devices] Device scan failed:', err);
        }
    }

    const loadDeviceScanResults = (mac) =>
        _invokeDevicesAction('loadDeviceScanResults', mac);

    function _initState() {
        initSyncManager();

        tableManager = new AdminTableManager({
            tableId: 'devices-content',
            cardsId: 'devices-cards',
            liveRegionId: 'devices-live-region',
            filtersContainerId: 'active-filters',
            bulkActionBarId: 'bulk-action-bar',
            selectionCountId: 'selection-count',
            defaultSort: 'hostname',
            defaultSortDirection: 'asc',
            itemName: 'device',
            idField: 'mac_address',
            presets: {
                all: { label: _('devices.preset.all', 'All') },
                registered: { label: _('devices.status.registered', 'Registered') },
                discovered: { label: _('devices.status.discovered', 'Discovered') }
            }
        });

        sortColumn = tableManager.sortColumn;
        sortDirection = tableManager.sortDirection;

        tableManager.onFilter = filterDevices;
        tableManager.setOnChipRemove(handleChipRemove);
        tableManager.setOnClearFilters(clearAllFilterInputs);
        tableManager.init();

    }

    function _loadNetworkFilters() {
        initializeZoneFilter().then(() => {
            try {
                const zone = new URLSearchParams(window.location.search).get('zone');
                const select = document.getElementById('filter-zone');
                if (!zone || !select) return;
                if (Array.from(select.options).some(o => o.value === zone)) {
                    select.value = zone;
                    filterDevices();
                }
            } catch (e) {
                DebugLogger.warn('[Devices] ?zone= filter failed:', e);
            }
        });

        loadAdminDeviceInfo();
    }

    function _wireEvents() {
        const btnRefresh = document.getElementById('btn-refresh');
        const filterSearch = document.getElementById('filter-search');
        const filterStatus = document.getElementById('filter-status');
        const filterZone = document.getElementById('filter-zone');
        const filterType = document.getElementById('filter-type');
        const filterVendor = document.getElementById('filter-vendor');
        const bulkRegisterBtn = document.getElementById('bulk-register');
        const bulkDeleteBtn = document.getElementById('bulk-delete');

        if (filterSearch) filterSearch.value = new URLSearchParams(window.location.search).get('search') || '';

        if (btnRefresh) {
            btnRefresh.addEventListener('click', () => {
                loadDevices({ force: true });
                loadStats(true);
            });
        }

        const btnScan = document.getElementById('btn-scan-network');
        if (btnScan) {
            btnScan.addEventListener('click', () => {
                const profileSelect = document.getElementById('scan-profile');
                const profile = profileSelect ? profileSelect.value : 'quick';
                startNetworkScan(profile);
            });
        }

        [['devices-add-device', 'bottomBarAddDevice'],
         ['devices-block-device', 'bottomBarBlockDevice']].forEach(([toolbarId, sidebarId]) => {
            const btn = document.getElementById(toolbarId);
            if (!btn) return;
            const target = document.getElementById(sidebarId);
            if (!target) {
                btn.classList.add('hidden');
                return;
            }
            btn.addEventListener('click', () => target.click());
        });

        if (filterSearch) {
            filterSearch.addEventListener('keyup', () => {
                if (searchDebounceTimer) {
                    clearTimeout(searchDebounceTimer);
                }
                searchDebounceTimer = setTimeout(filterDevices, SEARCH_DEBOUNCE_MS);
            });
        }

        if (filterStatus) {
            filterStatus.addEventListener('change', filterDevices);
        }

        if (filterZone) {
            filterZone.addEventListener('change', filterDevices);
        }

        if (filterType) {
            filterType.addEventListener('change', filterDevices);
        }

        if (filterVendor) {
            filterVendor.addEventListener('change', filterDevices);
        }

        if (bulkRegisterBtn) {
            bulkRegisterBtn.addEventListener('click', bulkRegister);
        }

        if (bulkDeleteBtn) {
            bulkDeleteBtn.addEventListener('click', bulkDelete);
        }
    }

    function _startDataFlow() {
        const networkVisible = () => !document.getElementById('devices-panel-network')?.hidden;
        if (window.InstantCache && !(window.MockDataService && window.MockDataService.useMockData)) {
            try {
                const statsEntry = window.InstantCache.readEntry('devices:stats');
                if (statsEntry) paintStats(statsEntry.payload);
                if (window.InstantCache.invalidate) {
                    window.InstantCache.invalidate('devices:list');
                }
                let listEntry = window.InstantCache.readEntry('devices:list', DEVICE_LIST_CACHE);
                let cachedList = listEntry && listEntry.payload;
                const respEntry = window.InstantCache.readEntry('devices:list:resp', DEVICE_LIST_CACHE);
                const respList = respEntry?.payload?.devices;
                if (Array.isArray(respList) && (!Array.isArray(cachedList) || respEntry.ts >= listEntry.ts)) {
                    listEntry = respEntry;
                    cachedList = respList;
                }
                if (Array.isArray(cachedList)) {
                    allDevices = cachedList;
                    populateVendorFilter();
                    filterDevices();
                    deviceListRendered = true;
                    if (window.PageFreshness) window.PageFreshness.markFrom(listEntry);
                }
            } catch (e) {
                DebugLogger.warn('[Devices] instant-cache hydrate failed:', e);
            }
        }

        const pageSignal = _pageSignal;
        void loadStats();
        loadDevices().then(async (loaded) => {
            if (loaded === false) {
                await new Promise(resolve => setTimeout(resolve, 1000));
                if (!pageSignal?.aborted && !loadDevicesController) {
                    void loadStats(true);
                    await loadDevices({ force: true });
                }
            }
            const params = new URLSearchParams(window.location.search);
            const mac = params.get('mac');
            if (!deviceListRendered || !mac || pageSignal?.aborted || !document.getElementById('devices-content')) return;
            const actions = new Map([['owner', 'assign-owner'], ['zone', 'change-zone'], ['register', 'register']]);
            const action = actions.get(params.get('action'));
            if (!action) {
                _invokeDevicesAction('showDeviceDetails', mac);
                return;
            }
            const device = allDevices.find(item => item.mac_address?.toLowerCase() === mac.toLowerCase());
            if (device && (action !== 'register' || device.status === 'discovered')) {
                handleDeviceAction(device.mac_address, action);
            }
        }).catch(err => DebugLogger.error('[Devices] Initial load failed:', err));

        let sseConnected = false;
        let _busHandlers = null;
        let sseRefreshTimer = null;

        function startSSEConnection() {
            if (window.MockDataService && window.MockDataService.useMockData) {
                DebugLogger.log('[Devices] SSE skipped in mock mode');
                return;
            }

            const bus = window.adminEventBus;
            if (!bus || typeof bus.ensureChannels !== 'function') {
                startAutoRefresh();
                return;
            }
            if (_busHandlers) return;

            const onConnected = () => {
                sseConnected = true;
                DebugLogger.info('[Devices] SSE live via adminEventBus - polling paused');
                stopAutoRefresh();
            };
            const onLost = () => {
                sseConnected = false;
                DebugLogger.warn('[Devices] SSE lost - resuming poll fallback');
                startAutoRefresh();
            };
            const refreshListAndStats = () => {
                clearTimeout(sseRefreshTimer);
                sseRefreshTimer = setTimeout(() => {
                    sseRefreshTimer = null;
                    if (!networkVisible()) return;
                    loadDevices({ force: true });
                    loadStats(true);
                }, 300);
            };

            _busHandlers = {
                connection_open: onConnected,
                connection_restored: () => {
                    onConnected();
                    refreshListAndStats();
                },
                connection_lost: onLost,
                device_added: refreshListAndStats,
                device_updated: refreshListAndStats,
                device_removed: refreshListAndStats,
                device_authorized: refreshListAndStats,
                device_blocked: refreshListAndStats,
            };
            for (const evt of Object.keys(_busHandlers)) {
                bus.on(evt, _busHandlers[evt]);
            }
            bus.ensureChannels(['devices']);
            if (typeof bus.isConnected === 'function' && bus.isConnected()) {
                onConnected();
            }
        }

        function closeSSEConnection() {
            clearTimeout(sseRefreshTimer);
            const bus = window.adminEventBus;
            if (bus && _busHandlers && typeof bus.off === 'function') {
                for (const evt of Object.keys(_busHandlers)) {
                    bus.off(evt, _busHandlers[evt]);
                }
            }
            _busHandlers = null;
            sseConnected = false;
            DebugLogger.debug('[Devices] Detached from adminEventBus');
        }

        function startAutoRefresh() {
            if (refreshInterval || sseConnected) return;
            refreshInterval = setInterval(() => {
                if (!networkVisible()) return;
                if (!loadDevicesController) loadDevices();
                loadStats();
            }, REFRESH_INTERVAL_MS);
        }

        function stopAutoRefresh() {
            if (refreshInterval) {
                clearInterval(refreshInterval);
                refreshInterval = null;
            }
        }

        const visibilityChangeHandler = () => {
            if (document.hidden) {
                stopAutoRefresh();
            } else if (networkVisible()) {
                if (!loadDevicesController) loadDevices();
                loadStats();
                startSSEConnection();
                if (!sseConnected) {
                    startAutoRefresh();
                }
            }
        };
        document.addEventListener('visibilitychange', visibilityChangeHandler);
        window.addEventListener('online', visibilityChangeHandler);

        const cleanup = () => {
            closeSSEConnection();
            stopAutoRefresh();
            if (loadDevicesController) {
                loadDevicesController.abort();
                loadDevicesController = null;
            }
            if (searchDebounceTimer) {
                clearTimeout(searchDebounceTimer);
                searchDebounceTimer = null;
            }
            if (virtualizationObserver) {
                virtualizationObserver.disconnect();
                virtualizationObserver = null;
            }
            document.removeEventListener('visibilitychange', visibilityChangeHandler);
            window.removeEventListener('online', visibilityChangeHandler);
            window.removeEventListener('beforeunload', cleanup);
            cleanupSyncManager();
        };
        window.addEventListener('beforeunload', cleanup);
        _dataFlowCleanup = cleanup;

        if (!document.hidden) {
            startSSEConnection();
            if (!sseConnected) {
                startAutoRefresh();
            }
        }
    }

    function init(ctx) {
        _pageSignal = (ctx && ctx.signal) || null;
        allDevices = [];
        deviceListRendered = false;
        _initState();
        if (window.GadnetRemote) window.GadnetRemote.init();
        _wireEvents();
        const network = document.getElementById('devices-panel-network');
        const startNetwork = () => {
            _loadNetworkFilters();
            _startDataFlow();
            _prewarmCsrfToken();
            window.DeviceMergeProposals?.load(apiCall, (verb) => {
                if (verb === 'accept') loadDevices();
            });
        };
        if (network?.hidden) network.addEventListener('devices:tab-open', startNetwork, { once: true });
        else startNetwork();
    }

    function _prewarmCsrfToken() {
        if (window.MockDataService && window.MockDataService.useMockData) return;
        try {
            const auth = window.GadnetAuth
                || (window.SharedAuthService
                    && typeof window.SharedAuthService.getInstance === 'function'
                    && window.SharedAuthService.getInstance());
            if (auth && typeof auth.getCSRFToken === 'function') {
                auth.getCSRFToken().catch(() => { });
            }
        } catch (e) {
        }
    }

    function spaTeardown() {
        if (window.GadnetRemote) window.GadnetRemote.teardown();
        if (typeof _dataFlowCleanup === 'function') {
            _dataFlowCleanup();
            _dataFlowCleanup = null;
        }
        if (docEscapeHandler) {
            document.removeEventListener('keydown', docEscapeHandler);
            docEscapeHandler = null;
        }
        if (docOutsideClickHandler) {
            document.removeEventListener('click', docOutsideClickHandler);
            docOutsideClickHandler = null;
        }
        eventDelegationSetup = false;
    }

    if (window.registerPageBootstrap) {
        window.registerPageBootstrap('devices', init, spaTeardown);
    } else if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }

    window.loadDeviceStats = loadStats;
    window.loadDevices = loadDevices;

    if (typeof window !== 'undefined') {
        window.GadnetDevices = {
            loadStats: loadStats,
            loadDevices: loadDevices,
            filterDevices: filterDevices,
            registerDevice: registerDevice,
            authorizeDevice: authorizeDevice,
            showDeviceDetails: showDeviceDetails,
            revokeDevice: revokeDevice,
            isolateDevice: isolateDevice,
            blockDevice: blockDevice,
            assignOwner: assignOwner,
            editDeviceName: editDeviceName,
            manageTags: manageTags,
            removeTag: removeTag,
            startNetworkScan: startNetworkScan,
            scanSingleDevice: scanSingleDevice,
            loadDeviceScanResults: loadDeviceScanResults,
            _deviceActionMenuHTML: _deviceActionMenuHTML,
            _deviceCardHTML: _deviceCardHTML,
            renderDeviceRows: renderDeviceRows
        };
    }
})();
