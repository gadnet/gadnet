'use strict';

const ConnectionRulesManager = (() => {
    function _(key, fallback, params) {
        if (typeof window.t === 'function') {
            const translated = window.t(key, fallback, params);
            if (translated && translated !== key) return translated;
        }
        return String(fallback).replace(/\{(\w+)\}/g, (m, n) => (params && n in params ? String(params[n]) : m));
    }

    const API_BASE = '/admin/api/network-map';

    const CACHE_KEY_RULES = 'connrules:list';
    const CACHE_KEY_RULES_RESP = 'connrules:list:resp';
    const CACHE_KEY_DEVICES = 'connrules:devices';
    const CACHE_KEY_DEVICES_RESP = 'connrules:devices:resp';

    function mockOn() {
        return !!(window.MockDataService && window.MockDataService.useMockData);
    }

    let devices = [];
    let rules = [];
    let allRules = [];
    let connectionBuilder = null;
    let tableManager = null;

    let searchDebounceTimer = null;
    const SEARCH_DEBOUNCE_MS = 300;

    let syncManager = null;
    let syncManagerListeners = [];
    let busListeners = [];

    let deviceMap = new Map();

    function closeAllDropdownMenus() {
        document.querySelectorAll('#rules-content .dropdown-menu').forEach(m => {
            m.classList.add('hidden');
            m.previousElementSibling?.setAttribute('aria-expanded', 'false');
        });
    }

    function createModeSelectionModal() {
        document.getElementById('mode-selection-modal')?.remove();
        const modal = document.createElement('div');
        modal.id = 'mode-selection-modal';
        modal.className = 'modal-overlay';
        modal.setAttribute('role', 'dialog');
        modal.setAttribute('aria-modal', 'true');
        modal.setAttribute('aria-labelledby', 'mode-selection-title');
        modal.classList.add('hidden');
        modal.innerHTML = `
            <div class="modal-content mode-selection-modal">
                <h3 id="mode-selection-title">${_('admin.connectionRules.modeTitle', 'Select Connection Mode')}</h3>
                <div class="mode-options">
                    <button type="button" class="mode-option" data-mode="one-to-one">
                        <span class="mode-icon" aria-hidden="true">1:1</span>
                        <span class="mode-label">${_('admin.connectionRules.modeOneToOne', 'One to One')}</span>
                        <span class="mode-desc">${_('admin.connectionRules.modeOneToOneDesc', 'Connect single device to single device')}</span>
                    </button>
                    <button type="button" class="mode-option" data-mode="one-to-many">
                        <span class="mode-icon" aria-hidden="true">1:N</span>
                        <span class="mode-label">${_('admin.connectionRules.modeOneToMany', 'One to Many')}</span>
                        <span class="mode-desc">${_('admin.connectionRules.modeOneToManyDesc', 'Connect one device to multiple devices')}</span>
                    </button>
                    <button type="button" class="mode-option" data-mode="many-to-one">
                        <span class="mode-icon" aria-hidden="true">N:1</span>
                        <span class="mode-label">${_('admin.connectionRules.modeManyToOne', 'Many to One')}</span>
                        <span class="mode-desc">${_('admin.connectionRules.modeManyToOneDesc', 'Connect multiple devices to one device')}</span>
                    </button>
                </div>
                <button type="button" class="btn btn-secondary" id="mode-cancel-btn">${_('action.cancel', 'Cancel')}</button>
            </div>
        `;
        document.body.appendChild(modal);
        return modal;
    }

    const ACTION_FALLBACK = { allow_communication: 'allow', log_only: 'log' };

    function ruleAction(rule) {
        return rule.effective_action || ACTION_FALLBACK[rule.rule_type] || 'block';
    }

    function passesTraffic(rule) {
        return ruleAction(rule) === 'allow';
    }

    function isFallbackType(type) {
        const implemented = typeof IMPLEMENTED_TYPES !== 'undefined'
            ? IMPLEMENTED_TYPES
            : ['allow_communication', 'block_communication', 'log_only', 'quarantine'];
        return !implemented.includes(type);
    }

    function ruleStatus(rule) {
        if (rule.active === false) {
            return { key: 'disabled', tone: 'gray', label: _('admin.connectionRules.status.disabled', 'Disabled'), reason: '' };
        }
        if (rule.enforced === false) {
            return {
                key: 'unenforced',
                tone: 'red',
                label: _('admin.connectionRules.status.notEnforced', 'Not enforced'),
                reason: _('admin.connectionRules.status.notEnforcedReason', 'Saved, but the firewall is not applying it.'),
            };
        }
        const unresolved = Array.isArray(rule.unresolved_peers) ? rule.unresolved_peers : [];
        if (unresolved.length > 0) {
            return {
                key: 'partial',
                tone: 'yellow',
                label: _('admin.connectionRules.status.partial', 'Partly enforced'),
                reason: ruleAction(rule) === 'block'
                    ? _('admin.connectionRules.status.partialReason', 'No address known for {devices} yet. Traffic towards it is not blocked until it gets a lease.', {
                        devices: unresolved.map(getDeviceName).join(', '),
                    })
                    : _('admin.connectionRules.status.partialReasonAllow', 'No address known for {devices} yet. Traffic towards it is not allowed or logged by this rule until it gets a lease.', {
                        devices: unresolved.map(getDeviceName).join(', '),
                    }),
            };
        }
        return { key: 'enforced', tone: 'green', label: _('admin.connectionRules.status.enforced', 'Enforced'), reason: '' };
    }

    function ruleActionDisplay(rule) {
        const action = ruleAction(rule);
        const tone = { allow: 'green', log: 'gray', block: 'red' }[action];
        const label = {
            allow: _('admin.connectionRules.action.allow', 'Allow'),
            log: _('admin.connectionRules.action.logOnly', 'Log only'),
            block: _('admin.connectionRules.action.block', 'Block'),
        }[action];
        return { tone, label };
    }

    function actionBadge(rule) {
        const { tone, label } = ruleActionDisplay(rule);
        return `<span class="badge badge-${tone}">${HTMLSecurity.escapeHtml(label)}</span>`;
    }

    function statusBadge(rule) {
        const st = ruleStatus(rule);
        const title = st.reason ? ` title="${HTMLSecurity.escapeHtml(st.reason)}"` : '';
        return `<span class="badge badge-${st.tone}"${title}>${HTMLSecurity.escapeHtml(st.label)}</span>`;
    }

    function formatPorts(rule) {
        const ports = Array.isArray(rule.ports) ? rule.ports : [];
        const protocols = (Array.isArray(rule.protocols) ? rule.protocols : []).map(p => String(p).toUpperCase());
        const portText = ports.length ? ports.join(', ') : _('admin.connectionRules.allPorts', 'All ports');
        return protocols.length ? `${portText} (${protocols.join('/')})` : portText;
    }

    function typeCell(rule) {
        const escapedTypeLabel = HTMLSecurity.escapeHtml(formatRuleType(rule.rule_type));
        if (!isFallbackType(rule.rule_type)) return escapedTypeLabel;
        const note = _('admin.connectionRules.fallbackNote', 'Not implemented, enforced as block');
        return `${escapedTypeLabel}<br><small class="text-muted">${HTMLSecurity.escapeHtml(note)}</small>`;
    }

    function getSortValue(rule, column) {
        switch (column) {
            case 'type':
                return (rule.rule_type || '').toLowerCase();
            case 'source':
                return (getDeviceName(rule.from_device) || '').toLowerCase();
            case 'target':
                return (getDeviceName(rule.to_device) || '').toLowerCase();
            case 'action':
                return ruleAction(rule);
            case 'priority':
                return rule.priority || 100;
            default:
                return '';
        }
    }

    function initSyncManager() {
        if (typeof DataSyncManager === 'undefined') return;

        syncManager = DataSyncManager.getInstance();

        const onDeviceChange = () => {
            GadnetLogger.log('[ConnectionRulesManager] Device change detected, refreshing devices');
            invalidateDevicesCache();
            loadDevices(true);
        };
        syncManager.on('devices:created', onDeviceChange);
        syncManager.on('devices:deleted', onDeviceChange);
        syncManagerListeners.push({ event: 'devices:created', handler: onDeviceChange });
        syncManagerListeners.push({ event: 'devices:deleted', handler: onDeviceChange });

        const onRuleChange = () => {
            GadnetLogger.log('[ConnectionRulesManager] Rule change detected, refreshing rules');
            invalidateRulesCache();
            loadRules(true);
        };
        syncManager.on('rules:*', onRuleChange);
        syncManagerListeners.push({ event: 'rules:*', handler: onRuleChange });

        GadnetLogger.log('[ConnectionRulesManager] DataSyncManager initialized');
    }

    function _notifyRuleChanged(kind, ruleId) {
        if (!syncManager) return;
        try {
            if (kind === 'deleted') syncManager.notifyRuleDeleted(ruleId);
            else if (kind === 'updated') syncManager.notifyRuleUpdated(ruleId, {});
            else syncManager.notifyRuleCreated({ rule_id: ruleId });
        } catch (err) {
            GadnetLogger.warn('[ConnectionRulesManager] rule notify failed:', err);
        }
    }

    function initEventBus() {
        const bus = window.adminEventBus;
        if (!bus || typeof bus.ensureChannels !== 'function') return;
        try {
            bus.ensureChannels(['connections', 'devices']);
        } catch (err) {
            GadnetLogger.warn('[ConnectionRulesManager] SSE subscribe failed:', err);
            return;
        }
        const onRemoteRuleChange = () => {
            GadnetLogger.log('[ConnectionRulesManager] Remote rule change, refreshing');
            invalidateRulesCache();
            loadRules(true);
        };
        ['rule_added', 'rule_removed', 'rule_reordered'].forEach((name) => {
            bus.on(name, onRemoteRuleChange);
            busListeners.push({ name, handler: onRemoteRuleChange });
        });
        const onRemoteDeviceChange = () => {
            GadnetLogger.log('[ConnectionRulesManager] Remote device change, refreshing');
            invalidateDevicesCache();
            loadDevices(true);
        };
        ['device_added', 'device_removed', 'device_authorized'].forEach((name) => {
            bus.on(name, onRemoteDeviceChange);
            busListeners.push({ name, handler: onRemoteDeviceChange });
        });
    }

    function cleanupEventBus() {
        const bus = window.adminEventBus;
        if (bus && typeof bus.off === 'function') {
            busListeners.forEach(({ name, handler }) => bus.off(name, handler));
        }
        busListeners = [];
    }

    function cleanupSyncManager() {
        if (syncManager) {
            syncManagerListeners.forEach(({ event, handler }) => {
                syncManager.off(event, handler);
            });
            syncManagerListeners = [];
        }
    }

    async function init() {
        initSyncManager();
        initEventBus();

        tableManager = new AdminTableManager({
            tableId: 'rules-content',
            cardsId: 'rules-cards',
            liveRegionId: 'rules-live-region',
            filtersContainerId: 'active-filters',
            bulkActionBarId: 'bulk-action-bar',
            selectionCountId: 'selection-count',
            defaultSort: 'priority',
            defaultSortDirection: 'asc',
            itemName: 'rule',
            idField: 'rule_id',
            presets: {
                all: { label: _('admin.connectionRules.preset.all', 'All') },
                allow: { label: _('admin.connectionRules.preset.allow', 'Allow') },
                block: { label: _('admin.connectionRules.preset.block', 'Block') }
            }
        });

        tableManager.onFilter = filterRules;
        tableManager.setOnChipRemove(handleChipRemove);
        tableManager.setOnClearFilters(clearAllFilterInputs);
        tableManager.init();

        connectionBuilder?.destroy();
        connectionBuilder = new ConnectionBuilder();
        await connectionBuilder.init();

        const modeModal = createModeSelectionModal();

        document.getElementById('add-rule-btn')?.addEventListener('click', () => {
            modeModal.classList.remove('hidden');
            const firstOption = modeModal.querySelector('.mode-option');
            if (firstOption) firstOption.focus();
        });

        modeModal.querySelectorAll('.mode-option').forEach(btn => {
            btn.addEventListener('click', () => {
                const mode = btn.dataset.mode;
                modeModal.classList.add('hidden');
                connectionBuilder.open(null, null, mode);
            });
        });

        document.getElementById('mode-cancel-btn')?.addEventListener('click', () => {
            modeModal.classList.add('hidden');
        });

        modeModal.addEventListener('click', (e) => {
            if (e.target === modeModal) {
                modeModal.classList.add('hidden');
            }
        });

        modeModal.addEventListener('keydown', (e) => {
            if (e.key === 'Escape') {
                modeModal.classList.add('hidden');
                document.getElementById('add-rule-btn')?.focus();
                return;
            }
            if (e.key === 'Tab') {
                const focusable = modeModal.querySelectorAll('button:not([disabled])');
                if (focusable.length === 0) return;
                const first = focusable[0];
                const last = focusable[focusable.length - 1];
                if (e.shiftKey && document.activeElement === first) {
                    e.preventDefault();
                    last.focus();
                } else if (!e.shiftKey && document.activeElement === last) {
                    e.preventDefault();
                    first.focus();
                }
            }
        });

        document.removeEventListener('click', closeAllDropdownMenus);
        document.addEventListener('click', closeAllDropdownMenus);

        connectionBuilder.on('ruleCreated', () => {
            invalidateRulesCache();
            loadRules(true);
        });

        document.getElementById('btn-refresh')?.addEventListener('click', () => loadRules(true));

        const filterSearch = document.getElementById('filter-search');
        const filterType = document.getElementById('filter-type');
        const bulkDeleteBtn = document.getElementById('bulk-delete');

        if (filterSearch) {
            filterSearch.addEventListener('keyup', () => {
                if (searchDebounceTimer) {
                    clearTimeout(searchDebounceTimer);
                }
                searchDebounceTimer = setTimeout(filterRules, SEARCH_DEBOUNCE_MS);
            });
        }

        if (filterType) {
            filterType.addEventListener('change', filterRules);
        }

        if (bulkDeleteBtn) {
            bulkDeleteBtn.addEventListener('click', bulkDelete);
        }

        const deviceParam = new URLSearchParams(window.location.search).get('device');
        if (deviceParam && filterSearch) {
            filterSearch.value = deviceParam;
        }

        await loadDevices();
        await loadRules();
    }

    function applyDevices(deviceList) {
        devices = deviceList || [];
        deviceMap = new Map(devices.map(d => [d.mac_address, d]));
    }

    function invalidateRulesCache() {
        if (!window.InstantCache || !window.InstantCache.invalidate) return;
        window.InstantCache.invalidate(CACHE_KEY_RULES);
        window.InstantCache.invalidate(CACHE_KEY_RULES_RESP);
    }

    function invalidateDevicesCache() {
        if (!window.InstantCache || !window.InstantCache.invalidate) return;
        window.InstantCache.invalidate(CACHE_KEY_DEVICES);
        window.InstantCache.invalidate(CACHE_KEY_DEVICES_RESP);
    }

    async function loadDevices(force = false) {
        if (!mockOn() && window.InstantCache) {
            window.InstantCache.hydrate(CACHE_KEY_DEVICES, applyDevices);
        }
        try {
            let response;
            if (mockOn()) {
                response = await apiCall('/devices');
            } else {
                response = await window.APIClient.get('/network-map/devices', {
                    silentError: true,
                    swrKey: CACHE_KEY_DEVICES_RESP,
                    swrForce: force,
                });
            }
            applyDevices(response || []);
            if (!mockOn() && window.InstantCache) {
                window.InstantCache.store(CACHE_KEY_DEVICES, devices);
            }
        } catch (error) {
            GadnetLogger.error('[ConnectionRulesManager] Failed to load devices:', error);
            if (window.PageFreshness) window.PageFreshness.markFailed();
        }
    }

    function applyRules(rulesData, meta) {
        if (window.PageFreshness) window.PageFreshness.markFrom(meta);
        const loadingEl = document.getElementById('rules-loading');
        allRules = rulesData || [];
        rules = allRules;
        if (loadingEl) loadingEl.hidden = true;
        filterRules();
        updateStats();
    }

    async function loadRules(force = false) {
        if (!mockOn() && window.InstantCache) {
            window.InstantCache.hydrate(CACHE_KEY_RULES, applyRules);
        }
        const loadingEl = document.getElementById('rules-loading');

        try {
            let response;
            if (mockOn()) {
                response = await apiCall('/connections');
            } else {
                response = await window.APIClient.get('/network-map/connections', {
                    silentError: true,
                    swrKey: CACHE_KEY_RULES_RESP,
                    swrForce: force,
                });
            }

            applyRules(response || []);
            if (!mockOn() && window.InstantCache) {
                window.InstantCache.store(CACHE_KEY_RULES, allRules);
            }
        } catch (error) {
            GadnetLogger.error('[ConnectionRulesManager] Failed to load rules:', error);
            if (loadingEl) loadingEl.textContent = _('admin.connectionRules.loadFailedShort', 'Failed to load rules');
            showMessage(_('admin.connectionRules.loadFailed', 'Failed to load connection rules'), 'error');
        }
    }

    function updateStats() {
        const total = allRules.length;
        const allow = allRules.filter(passesTraffic).length;
        const block = allRules.filter(r => ruleAction(r) === 'block').length;
        const unenforced = allRules.filter(r => ruleStatus(r).key !== 'enforced').length;

        const totalEl = document.getElementById('total-rules');
        const allowEl = document.getElementById('allow-rules');
        const blockEl = document.getElementById('block-rules');
        const unenforcedEl = document.getElementById('unenforced-rules');

        if (totalEl) totalEl.textContent = total;
        if (allowEl) allowEl.textContent = allow;
        if (blockEl) blockEl.textContent = block;
        if (unenforcedEl) {
            unenforcedEl.textContent = unenforced;
            unenforcedEl.closest('.stat-card')?.classList.toggle('stat-card-attention', unenforced > 0);
        }
    }

    function updateFilterChips() {
        if (!tableManager) return;

        const searchFilter = document.getElementById('filter-search')?.value || '';
        const typeFilter = document.getElementById('filter-type')?.value || '';

        const filters = {};

        if (searchFilter) {
            filters.search = { label: _('admin.connectionRules.filter.search', 'Search'), value: searchFilter, displayValue: searchFilter };
        }

        if (typeFilter) {
            const typeLabel = document.querySelector(`#filter-type option[value="${typeFilter}"]`)?.textContent || typeFilter;
            filters.type = { label: _('admin.connectionRules.filter.type', 'Type'), value: typeFilter, displayValue: typeLabel };
        }

        tableManager.updateFilterChips(filters);
    }

    function filterRules() {
        const searchFilter = document.getElementById('filter-search')?.value.toLowerCase() || '';
        const typeFilter = document.getElementById('filter-type')?.value || '';

        let filtered = allRules.filter(r => {
            if (!r) return false;

            const haystack = [
                getDeviceName(r.from_device),
                getDeviceName(r.to_device),
                r.from_device,
                r.to_device,
                ...(r.from_aliases || []),
                ...(r.to_aliases || []),
                formatRuleType(r.rule_type),
            ].filter(Boolean).join(' ').toLowerCase().replace(/-/g, ':');

            const matchSearch = !searchFilter || haystack.includes(searchFilter.replace(/-/g, ':'));

            const matchesAction = (wanted) => {
                if (wanted === 'allow') return passesTraffic(r);
                if (wanted === 'block') return ruleAction(r) === 'block';
                if (wanted === 'log') return ruleAction(r) === 'log';
                if (wanted === 'unenforced') return ruleStatus(r).key !== 'enforced';
                return true;
            };
            const matchType = matchesAction(typeFilter);
            const matchPreset = matchesAction(tableManager?.currentPreset);

            return matchSearch && matchType && matchPreset;
        });

        if (tableManager) {
            filtered = tableManager.sortData(filtered, getSortValue);
        }

        updateFilterChips();

        rules = filtered;
        renderRulesTable(filtered);
    }

    function clearAllFilterInputs() {
        const filterSearch = document.getElementById('filter-search');
        const filterType = document.getElementById('filter-type');

        if (filterSearch) filterSearch.value = '';
        if (filterType) filterType.value = '';

        filterRules();
    }

    function handleChipRemove(filterKey) {
        const filterMap = {
            search: 'filter-search',
            type: 'filter-type'
        };

        const inputId = filterMap[filterKey];
        if (inputId) {
            const input = document.getElementById(inputId);
            if (input) {
                input.value = '';
                filterRules();
            }
        }
    }

    function announceToScreenReader(message) {
        const liveRegion = document.getElementById('rules-live-region');
        if (liveRegion) {
            liveRegion.textContent = message;
        }
    }

    function renderRulesTable(rulesToRender) {
        const content = document.getElementById('rules-content');
        const cardsContainer = document.getElementById('rules-cards');
        if (!content) return;

        if (tableManager) {
            tableManager.clearStaleSelections(rulesToRender);
            tableManager.filteredData = rulesToRender;
        }

        if (!rulesToRender || rulesToRender.length === 0) {
            content.innerHTML = `<div class="empty">${HTMLSecurity.escapeHtml(_('admin.connectionRules.empty', 'No connection rules configured'))}</div>`;
            if (cardsContainer) {
                cardsContainer.innerHTML = '';
            }
            announceToScreenReader(_('admin.connectionRules.empty', 'No connection rules configured'));
            return;
        }

        const table = `
            <div class="table-responsive">
                <table class="admin-table sortable-table" role="grid" aria-label="${HTMLSecurity.escapeHtml(_('admin.connectionRules.tableLabel', 'Connection rules table'))}">
                    <thead>
                        <tr>
                            <th scope="col" class="col-checkbox">
                                <input type="checkbox" id="select-all" aria-label="${HTMLSecurity.escapeHtml(_('admin.connectionRules.selectAll', 'Select all rules'))}">
                            </th>
                            <th scope="col" class="sortable" data-sort-column="type" aria-sort="${tableManager?.getAriaSort('type') || 'none'}" tabindex="0">
                                ${_('admin.connectionRules.col.type', 'Type')} ${tableManager?.getSortIndicator('type') || '<span class="sort-indicator"></span>'}
                            </th>
                            <th scope="col" class="sortable" data-sort-column="source" aria-sort="${tableManager?.getAriaSort('source') || 'none'}" tabindex="0">
                                ${_('admin.connectionRules.col.source', 'Source')} ${tableManager?.getSortIndicator('source') || '<span class="sort-indicator"></span>'}
                            </th>
                            <th scope="col" class="sortable" data-sort-column="target" aria-sort="${tableManager?.getAriaSort('target') || 'none'}" tabindex="0">
                                ${_('admin.connectionRules.col.target', 'Target')} ${tableManager?.getSortIndicator('target') || '<span class="sort-indicator"></span>'}
                            </th>
                            <th scope="col" class="sortable" data-sort-column="action" aria-sort="${tableManager?.getAriaSort('action') || 'none'}" tabindex="0">
                                ${_('admin.connectionRules.col.action', 'Action')} ${tableManager?.getSortIndicator('action') || '<span class="sort-indicator"></span>'}
                            </th>
                            <th scope="col">${_('admin.connectionRules.col.ports', 'Ports')}</th>
                            <th scope="col" class="sortable" data-sort-column="priority" aria-sort="${tableManager?.getAriaSort('priority') || 'none'}" tabindex="0">
                                ${_('admin.connectionRules.col.priority', 'Priority')} ${tableManager?.getSortIndicator('priority') || '<span class="sort-indicator"></span>'}
                            </th>
                            <th scope="col">${_('admin.connectionRules.col.status', 'Status')}</th>
                            <th scope="col">${_('admin.connectionRules.col.actions', 'Actions')}</th>
                        </tr>
                    </thead>
                    <tbody>
                        ${rulesToRender.map(rule => {
                            const escapedRuleId = HTMLSecurity.escapeHtml(rule.rule_id || '');
                            const sourceName = getDeviceName(rule.from_device);
                            const targetName = getDeviceName(rule.to_device);
                            const direction = formatDirection(rule.direction);
                            const isChecked = tableManager?.isSelected(rule.rule_id) ? 'checked' : '';

                            return `
                            <tr data-rule-id="${escapedRuleId}">
                                <td class="col-checkbox">
                                    <input type="checkbox" class="item-select" data-id="${escapedRuleId}" ${isChecked} aria-label="${HTMLSecurity.escapeHtml(_('admin.connectionRules.selectRule', 'Select rule'))}">
                                </td>
                                <td>${typeCell(rule)}</td>
                                <td>${HTMLSecurity.escapeHtml(sourceName)}</td>
                                <td>
                                    <span class="rule-direction" aria-hidden="true">${direction}</span>
                                    ${HTMLSecurity.escapeHtml(targetName)}
                                </td>
                                <td>${actionBadge(rule)}</td>
                                <td class="font-mono">${HTMLSecurity.escapeHtml(formatPorts(rule))}</td>
                                <td>#${rule.priority || 100}</td>
                                <td>${statusBadge(rule)}</td>
                                <td class="actions-cell">
                                    <button class="btn-icon" type="button" data-action="reorder-up" data-rule-id="${escapedRuleId}" aria-label="${HTMLSecurity.escapeHtml(_('admin.connectionRules.moveUp', 'Move rule up'))}" title="${HTMLSecurity.escapeHtml(_('admin.connectionRules.moveUp', 'Move rule up'))}">
                                        <img src="/static/images/icons/18/chevron-up.png" alt="" class="icon-png icon-sm">
                                    </button>
                                    <button class="btn-icon" type="button" data-action="reorder-down" data-rule-id="${escapedRuleId}" aria-label="${HTMLSecurity.escapeHtml(_('admin.connectionRules.moveDown', 'Move rule down'))}" title="${HTMLSecurity.escapeHtml(_('admin.connectionRules.moveDown', 'Move rule down'))}">
                                        <img src="/static/images/icons/18/chevron-down.png" alt="" class="icon-png icon-sm">
                                    </button>
                                    <button class="btn-icon kebab-menu" type="button" aria-haspopup="menu" aria-expanded="false" aria-label="${HTMLSecurity.escapeHtml(_('admin.connectionRules.actionsFor', 'Actions for rule: {source} → {target}', { source: sourceName, target: targetName }))}">
                                        <img src="/static/images/icons/18/more-vertical.png" alt="" class="icon-png icon-sm">
                                    </button>
                                    <div class="dropdown-menu hidden" role="menu">
                                        <button class="dropdown-item" type="button" role="menuitem" data-action="details" data-rule-id="${escapedRuleId}">
                                            <img src="/static/images/icons/18/info.png" alt="" class="icon-png icon-sm">
                                            <span>${HTMLSecurity.escapeHtml(_('admin.connectionRules.details', 'Details'))}</span>
                                        </button>
                                        <button class="dropdown-item text-danger" type="button" role="menuitem" data-action="delete" data-rule-id="${escapedRuleId}">
                                            <img src="/static/images/icons/18/trash.png" alt="" class="icon-png icon-sm">
                                            <span>${HTMLSecurity.escapeHtml(_('action.delete', 'Delete'))}</span>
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
            cardsContainer.innerHTML = rulesToRender.map(rule => {
                const escapedRuleId = HTMLSecurity.escapeHtml(rule.rule_id || '');
                const sourceName = getDeviceName(rule.from_device);
                const targetName = getDeviceName(rule.to_device);
                const direction = formatDirection(rule.direction);
                const isChecked = tableManager?.isSelected(rule.rule_id) ? 'checked' : '';

                return `
                    <div class="session-card" role="listitem" data-rule-id="${escapedRuleId}">
                        <div class="session-card-header">
                            <input type="checkbox" class="item-select-card" data-id="${escapedRuleId}" ${isChecked} aria-label="${HTMLSecurity.escapeHtml(_('admin.connectionRules.selectRule', 'Select rule'))}">
                            ${actionBadge(rule)}
                            ${statusBadge(rule)}
                        </div>
                        <div class="session-card-body">
                            <div class="session-card-user">
                                ${HTMLSecurity.escapeHtml(sourceName)} <span aria-hidden="true">${direction}</span> ${HTMLSecurity.escapeHtml(targetName)}
                            </div>
                            <div class="session-card-meta">
                                <span>${typeCell(rule)}</span>
                                <span>${HTMLSecurity.escapeHtml(formatPorts(rule))}</span>
                                <span>${HTMLSecurity.escapeHtml(_('admin.connectionRules.priorityN', 'Priority: #{n}', { n: rule.priority || 100 }))}</span>
                            </div>
                        </div>
                        <div class="session-card-actions">
                            <button class="btn btn-sm btn-secondary" type="button" data-action="details" data-rule-id="${escapedRuleId}">${_('admin.connectionRules.details', 'Details')}</button>
                            <button class="btn btn-sm btn-danger" type="button" data-action="delete" data-rule-id="${escapedRuleId}">${_('action.delete', 'Delete')}</button>
                        </div>
                    </div>
                `;
            }).join('');

            attachCardEventListeners(cardsContainer);
        }

        attachEventListeners(content);

        announceToScreenReader(_('admin.connectionRules.showing', 'Showing {count, plural, one {# rule} other {# rules}}', { count: rulesToRender.length }));
    }

    function attachEventListeners(container) {
        if (tableManager) {
            tableManager.attachSortListeners(container);
        }

        container.querySelectorAll('.kebab-menu').forEach(btn => {
            const menu = btn.nextElementSibling;
            const items = [...menu.querySelectorAll('.dropdown-item')];
            btn.addEventListener('click', (e) => {
                e.stopPropagation();
                const isOpen = !menu.classList.contains('hidden');
                closeAllDropdownMenus();

                if (!isOpen) {
                    menu.classList.remove('hidden');
                    btn.setAttribute('aria-expanded', 'true');
                    if (typeof positionTableDropdown === 'function') {
                        positionTableDropdown(btn, menu);
                    }
                    items[0]?.focus({ preventScroll: true });
                }
            });
            menu.addEventListener('keydown', (event) => {
                if (event.key === 'Escape') {
                    event.preventDefault();
                    closeAllDropdownMenus();
                    btn.focus({ preventScroll: true });
                } else if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
                    event.preventDefault();
                    const step = event.key === 'ArrowDown' ? 1 : -1;
                    const current = items.indexOf(document.activeElement);
                    items[(current + step + items.length) % items.length]?.focus({ preventScroll: true });
                }
            });
        });

        container.querySelectorAll('.dropdown-item').forEach(item => {
            item.addEventListener('click', (e) => {
                e.stopPropagation();
                const action = item.dataset.action;
                const ruleId = item.dataset.ruleId;
                const trigger = item.closest('.dropdown-menu')?.previousElementSibling;
                closeAllDropdownMenus();
                trigger?.focus({ preventScroll: true });

                if (action === 'delete') {
                    deleteRule(ruleId);
                } else if (action === 'details') {
                    showRuleDetails(ruleId);
                }
            });
        });

        container.querySelectorAll('button[data-action="reorder-up"], button[data-action="reorder-down"]').forEach(btn => {
            btn.addEventListener('click', (e) => {
                e.stopPropagation();
                const action = btn.dataset.action;
                const ruleId = btn.dataset.ruleId;
                if (!ruleId) return;
                reorderRule(ruleId, action === 'reorder-up' ? 'up' : 'down');
            });
        });
    }

    function attachCardEventListeners(container) {
        container.querySelectorAll('.item-select-card').forEach(cb => {
            cb.addEventListener('change', () => {
                if (tableManager) {
                    tableManager.toggleSelection(cb.dataset.id);
                }
                const tableCheckbox = document.querySelector(`.item-select[data-id="${cb.dataset.id}"]`);
                if (tableCheckbox) {
                    tableCheckbox.checked = cb.checked;
                }
            });
        });

        container.querySelectorAll('[data-action]').forEach(btn => {
            btn.addEventListener('click', () => {
                const action = btn.dataset.action;
                const ruleId = btn.dataset.ruleId;

                if (action === 'delete') {
                    deleteRule(ruleId);
                } else if (action === 'details') {
                    showRuleDetails(ruleId);
                }
            });
        });
    }

    function getDeviceName(mac) {
        if (!mac) return _('admin.connectionRules.unknownDevice', 'Unknown');
        const device = deviceMap.get(mac);
        if (!device) return mac;
        return window.GadnetDeviceLabel
            ? window.GadnetDeviceLabel.label(device)
            : (device.name || device.hostname || mac);
    }

    function formatRuleType(type) {
        const types = {
            'allow_communication': _('admin.connectionRules.typeName.allow_communication', 'Allow communication'),
            'block_communication': _('admin.connectionRules.typeName.block_communication', 'Block communication'),
            'log_only': _('admin.connectionRules.typeName.log_only', 'Log only'),
            'quarantine': _('admin.connectionRules.typeName.quarantine', 'Quarantine'),
            'see_network': _('admin.connectionRules.typeName.see_network', 'See network'),
            'priority_traffic': _('admin.connectionRules.typeName.priority_traffic', 'Priority traffic'),
            'rate_limited': _('admin.connectionRules.typeName.rate_limited', 'Rate limited'),
            'scheduled_access': _('admin.connectionRules.typeName.scheduled_access', 'Scheduled access'),
            'internet_only': _('admin.connectionRules.typeName.internet_only', 'Internet only'),
            'hub_only': _('admin.connectionRules.typeName.hub_only', 'Hub only')
        };
        return types[type] || String(type || '');
    }

    function formatDate(value) {
        if (!value) return '-';
        const d = new Date(value);
        return Number.isNaN(d.getTime()) ? String(value) : d.toLocaleString(document.documentElement.lang || undefined);
    }

    async function showRuleDetails(ruleId) {
        const rule = allRules.find(r => r.rule_id === ruleId);
        if (!rule) return;
        const opener = document.activeElement;

        if (document.getElementById('rule-details-modal')) return;
        const dialog = document.createElement('dialog');
        dialog.id = 'rule-details-modal';
        dialog.setAttribute('data-config-sheet', '');
        dialog.setAttribute('aria-labelledby', 'rule-details-title');

        const box = document.createElement('div');
        box.className = 'modal-content';
        const header = document.createElement('header');
        header.className = 'modal-header';
        const title = document.createElement('h2');
        title.id = 'rule-details-title';
        title.textContent = _('admin.connectionRules.detailsTitle', 'Rule details');
        const closeBtn = document.createElement('button');
        closeBtn.type = 'button';
        closeBtn.className = 'btn btn-secondary rule-details-close';
        closeBtn.textContent = _('action.close', 'Close');
        header.append(title, closeBtn);
        const body = document.createElement('div');
        body.className = 'modal-body';
        box.append(header, body);

        const status = ruleStatus(rule);
        const badges = document.createElement('div');
        badges.className = 'rule-details-badges';
        for (const { tone, label } of [ruleActionDisplay(rule), status]) {
            const badge = document.createElement('span');
            badge.className = `badge badge-${tone}`;
            badge.textContent = label;
            badges.appendChild(badge);
        }
        body.appendChild(badges);
        if (status.reason) {
            const reason = document.createElement('p');
            reason.className = 'rule-details-note';
            reason.textContent = status.reason;
            body.appendChild(reason);
        }

        const endpoint = (label, mac) => {
            const card = document.createElement('dl');
            const key = document.createElement('dt');
            key.textContent = label;
            const value = document.createElement('dd');
            const name = document.createElement('strong');
            name.textContent = getDeviceName(mac);
            value.appendChild(name);
            if (mac && name.textContent !== mac) {
                const address = document.createElement('code');
                address.textContent = mac;
                value.appendChild(address);
            }
            card.append(key, value);
            return card;
        };
        const endpoints = document.createElement('div');
        endpoints.className = 'rule-details-endpoints';
        const arrow = document.createElement('span');
        arrow.className = 'rule-details-direction';
        arrow.setAttribute('role', 'img');
        const direction = ['from_to', 'to_from'].includes(rule.direction) ? rule.direction : 'bidirectional';
        const directionLabel = {
            from_to: _('connectionBuilder.direction.from_to.label', 'Source to target'),
            to_from: _('connectionBuilder.direction.to_from.label', 'Target to source'),
            bidirectional: _('connectionBuilder.direction.bidirectional.label', 'Bidirectional'),
        }[direction];
        arrow.setAttribute('aria-label', directionLabel);
        arrow.textContent = formatDirection(direction);
        endpoints.append(
            endpoint(_('admin.connectionRules.col.source', 'Source'), rule.from_device),
            arrow,
            endpoint(_('admin.connectionRules.col.target', 'Target'), rule.to_device),
        );
        body.appendChild(endpoints);

        const typeText = isFallbackType(rule.rule_type)
            ? `${formatRuleType(rule.rule_type)} (${_('admin.connectionRules.fallbackNote', 'Not implemented, enforced as block')})`
            : formatRuleType(rule.rule_type);
        const rows = [
            [_('admin.connectionRules.col.ports', 'Ports'), formatPorts(rule)],
            [_('admin.connectionRules.col.type', 'Type'), typeText],
            [_('admin.connectionRules.col.priority', 'Priority'), `#${rule.priority || 100}`],
            [_('admin.connectionRules.expires', 'Expires'), rule.temporary ? formatDate(rule.expires_at) : _('admin.connectionRules.never', 'Never')],
            [_('admin.connectionRules.createdBy', 'Created by'), `${rule.created_by || '-'}, ${formatDate(rule.created_at)}`],
        ];
        const dl = document.createElement('dl');
        dl.className = 'rule-details-list';
        rows.forEach(([k, v]) => {
            const row = document.createElement('div');
            const dt = document.createElement('dt');
            dt.textContent = k;
            const dd = document.createElement('dd');
            dd.textContent = v;
            row.append(dt, dd);
            dl.appendChild(row);
        });
        body.appendChild(dl);

        const historyTitle = document.createElement('h3');
        historyTitle.textContent = _('admin.connectionRules.history', 'History');
        body.appendChild(historyTitle);
        const history = document.createElement('ul');
        history.className = 'rule-history';
        history.setAttribute('aria-live', 'polite');
        const loading = document.createElement('li');
        loading.className = 'text-muted';
        loading.textContent = _('admin.connectionRules.historyLoading', 'Loading history...');
        history.appendChild(loading);
        body.appendChild(history);

        dialog.appendChild(box);
        document.body.appendChild(dialog);
        closeBtn.addEventListener('click', () => dialog.close());
        dialog.addEventListener('click', (event) => {
            if (event.target === dialog) dialog.close();
        });
        dialog.addEventListener('close', () => {
            dialog.remove();
            opener?.focus?.();
        }, {once: true});
        dialog.showModal();
        closeBtn.focus();

        const actionLabels = {
            create: _('admin.connectionRules.audit.create', 'Created'),
            update: _('admin.connectionRules.audit.update', 'Changed'),
            delete: _('admin.connectionRules.audit.delete', 'Deleted'),
            expire: _('admin.connectionRules.audit.expire', 'Expired'),
        };
        try {
            const entries = await apiCall(`/connection-rules/${encodeURIComponent(ruleId)}/audit`);
            if (!dialog.open) return;
            history.replaceChildren();
            const list = Array.isArray(entries) ? entries : [];
            if (list.length === 0) {
                const li = document.createElement('li');
                li.className = 'text-muted';
                li.textContent = _('admin.connectionRules.historyEmpty', 'No recorded changes.');
                history.appendChild(li);
            }
            list.forEach(entry => {
                const li = document.createElement('li');
                const action = document.createElement('strong');
                action.textContent = actionLabels[entry.action] || String(entry.action || '');
                const actor = document.createElement('span');
                actor.textContent = entry.performed_by || '-';
                const timestamp = document.createElement('time');
                if (entry.timestamp) timestamp.dateTime = entry.timestamp;
                timestamp.textContent = formatDate(entry.timestamp);
                li.append(action, actor, timestamp);
                history.appendChild(li);
            });
        } catch (error) {
            if (!dialog.open) return;
            GadnetLogger.warn('[ConnectionRulesManager] Failed to load rule history:', error);
            history.replaceChildren();
            const li = document.createElement('li');
            li.className = 'text-danger';
            li.textContent = _('admin.connectionRules.historyFailed', 'Could not load the history.');
            history.appendChild(li);
        }
    }

    function formatDirection(direction) {
        const directions = {
            'bidirectional': '\u2194',
            'from_to': '\u2192',
            'to_from': '\u2190'
        };
        return directions[direction] || '\u2194';
    }

    async function reorderRule(ruleId, direction) {
        if (!ruleId) return;
        try {
            await apiCall(`/connection-rules/${ruleId}/reorder`, {
                method: 'PATCH',
                body: JSON.stringify({ direction }),
                headers: { 'Content-Type': 'application/json' }
            });
            invalidateRulesCache();
            _notifyRuleChanged('updated', ruleId);
            await loadRules(true);
        } catch (error) {
            GadnetLogger.error('[ConnectionRulesManager] Failed to reorder rule:', error);
            showMessage(
                window.extractError(error).message
                    || _('admin.connectionRules.reorderFailed', 'Failed to reorder rule'),
                'error'
            );
        }
    }

    async function deleteRule(ruleId) {
        if (!ruleId) return;

        const confirmed = await DOMBuilder.confirm(
            _('admin.connectionRules.deleteTitle', 'Delete Rule'),
            _('admin.connectionRules.deleteConfirm', 'Are you sure you want to delete this connection rule?'),
            { confirmText: _('action.delete', 'Delete'), type: 'danger', dangerous: true }
        );

        if (!confirmed) return;

        try {
            await apiCall(`/connection-rules/${ruleId}`, {
                method: 'DELETE'
            });

            if (tableManager) {
                tableManager.selectedItems.delete(ruleId);
            }

            showMessage(_('admin.connectionRules.deleted', 'Rule deleted successfully'), 'success');
            invalidateRulesCache();
            _notifyRuleChanged('deleted', ruleId);
            await loadRules(true);
        } catch (error) {
            GadnetLogger.error('[ConnectionRulesManager] Failed to delete rule:', error);
            showMessage(window.extractError(error).message || _('admin.connectionRules.deleteFailed', 'Failed to delete rule'), 'error');
        }
    }

    async function bulkDelete() {
        if (!tableManager || tableManager.selectedItems.size === 0) return;

        const confirmed = await DOMBuilder.confirm(
            _('admin.connectionRules.bulkDeleteTitle', 'Delete Rules'),
            _('admin.connectionRules.bulkDeleteConfirm', 'Are you sure you want to delete {n} selected rule(s)? This action cannot be undone.', { n: tableManager.selectedItems.size }),
            { confirmText: _('admin.connectionRules.deleteAll', 'Delete All'), type: 'danger', dangerous: true }
        );

        if (!confirmed) return;

        const results = await Promise.allSettled(
            tableManager.getSelectedIds().map(ruleId =>
                apiCall(`/connection-rules/${ruleId}`, {
                    method: 'DELETE'
                })
            )
        );

        const succeeded = results.filter(r => r.status === 'fulfilled').length;
        const failed = results.length - succeeded;

        if (window.Toast) {
            if (failed === 0) {
                window.Toast.success(_('admin.connectionRules.bulkDeleted', '{n} rule(s) deleted successfully', { n: succeeded }));
            } else {
                window.Toast.warning(_('admin.connectionRules.bulkPartial', '{ok} deleted, {failed} failed', { ok: succeeded, failed }));
            }
        }

        tableManager.clearSelection();
        invalidateRulesCache();
        if (succeeded > 0) _notifyRuleChanged('deleted');
        loadRules(true);
    }

    function showMessage(text, type = 'info') {
        if (window.Toast) {
            window.Toast[type]?.(text) || window.Toast.info(text);
        }
    }

    async function apiCall(endpoint, options = {}) {
        const NM_SUBPATH = API_BASE.replace('/admin/api', '');
        let rel = endpoint.startsWith(API_BASE)
            ? endpoint.slice(API_BASE.length)
            : endpoint;
        if (!rel.startsWith('/')) { rel = '/' + rel; }
        const path = NM_SUBPATH + rel;
        const method = (options.method || 'GET').toUpperCase();

        if (window.MockDataService && window.MockDataService.useMockData) {
            const m = window.MockDataService;
            if (method === 'GET' && path === '/network-map/devices') {
                const r = await m.fetch('devices-list', path);
                return (r && r.devices) || [];
            }
            if (method === 'GET' && path === '/network-map/connections') {
                return await m.fetch('connections', path);
            }
            const reorderMatch = rel.match(/^\/connection-rules\/(.+)\/reorder$/);
            if (method === 'PATCH' && reorderMatch) {
                let dir = 'up';
                try { dir = JSON.parse(options.body || '{}').direction || 'up'; } catch (_e) { }
                return await m.reorderConnectionRule(decodeURIComponent(reorderMatch[1]), dir);
            }
            if (method === 'GET' && /^\/connection-rules\/.+\/audit$/.test(rel)) {
                return [];
            }
            const delMatch = rel.match(/^\/connection-rules\/(.+)$/);
            if (method === 'DELETE' && delMatch) {
                return await m.deleteConnectionRule(decodeURIComponent(delMatch[1]));
            }
        }

        const apiOptions = {
            silentError: true,
            headers: options.headers,
            signal: options.signal,
        };
        if (options.body !== undefined) {
            try {
                apiOptions.body = typeof options.body === 'string'
                    ? JSON.parse(options.body)
                    : options.body;
            } catch (_parseErr) {
                apiOptions.body = options.body;
            }
        }
        return window.APIClient.request(method, path, apiOptions);
    }

    if (window.registerPageBootstrap) {
        window.registerPageBootstrap('connection-rules', init);
    } else if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }

    window.addEventListener('beforeunload', () => {
        cleanupSyncManager();
        cleanupEventBus();
        document.removeEventListener('click', closeAllDropdownMenus);
        if (searchDebounceTimer) {
            clearTimeout(searchDebounceTimer);
        }
    });

    return {
        init,
        loadRules,
        loadDevices,
        filterRules,
        bulkDelete
    };
})();
