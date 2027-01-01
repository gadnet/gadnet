'use strict';

(function() {
    function _(key, fallback, params) {
        if (typeof window.t === 'function') return window.t(key, fallback, params);
        return String(fallback).replace(/\{(\w+)\}/g, (m, n) => (params && n in params ? String(params[n]) : m));
    }
    const _h = (key, fallback, params) => HTMLSecurity.escapeHtml(_(key, fallback, params));

    const API_BASE = '/admin/session-policies';
    const CACHE_KEY = 'policies:list';
    let allPolicies = [];
    let editingPolicy = null;
    let submitting = false;
    let pageController = null;
    let loadSequence = 0;
    let tableManager = null;

    let searchDebounceTimer = null;
    const SEARCH_DEBOUNCE_MS = 300;

    let documentMenuCloserRegistered = false;

    function _mockOn() {
        return !!(window.MockDataService && window.MockDataService.useMockData);
    }

    async function apiCallDirect(endpoint, options = {}) {
        const method = (options.method || 'GET').toUpperCase();
        const headers = { 'Content-Type': 'application/json' };

        if (_mockOn()) {
            const payload = method === 'GET'
                ? await window.MockDataService.fetch('session-policies', endpoint)
                : { success: true };
            return new Response(JSON.stringify(payload), {
                status: 200,
                headers: { 'Content-Type': 'application/json' },
            });
        }

        if (['POST', 'PUT', 'DELETE'].includes(method)) {
            const cookie = document.cookie.match(/(?:^|;\s*)__Host-csrf_token=([^;]+)/)
                || document.cookie.match(/(?:^|;\s*)csrf_token=([^;]+)/);
            const csrfToken = (cookie && decodeURIComponent(cookie[1])) ||
                              document.getElementById('csrf-token')?.value ||
                              document.querySelector('meta[name="csrf-token"]')?.content;
            if (csrfToken) {
                headers['X-CSRF-Token'] = csrfToken;
            }
        }

        return fetch(endpoint, {
            signal: pageController?.signal,
            ...options,
            headers: { ...headers, ...(options.headers || {}) },
            credentials: 'include'
        });
    }

    async function initializeFormOptions() {
        if (typeof ConfigOptions === 'undefined') {
            DebugLogger.error('[PolicyManager] ConfigOptions not available');
            return;
        }

        try {
            const defaults = await ConfigOptions.getDefaults();

            if (defaults._fallback) {
                DebugLogger.warn('[PolicyManager] Using fallback defaults - API may be unavailable');
            }

            await Promise.all([
                ConfigOptions.populateSelect('session-mode', 'session_modes', {
                    selectedValue: defaults.session_mode || 'per_user_with_schedule'
                }),
                ConfigOptions.populateSelect('timeout-minutes', 'timeout_options', {
                    selectedValue: String(defaults.timeout_minutes ?? 480)
                }),
                ConfigOptions.populateSelect('unauthorized-action', 'unauthorized_actions', {
                    selectedValue: defaults.unauthorized_action || 'quarantine'
                }),
                ConfigOptions.populateSelect('timezone', 'timezones', {
                    selectedValue: defaults.timezone || 'UTC'
                }),
                ConfigOptions.populateSelect('holiday-calendar', 'holiday_calendars', {
                    selectedValue: defaults.holiday_calendar || 'US'
                }),
                ConfigOptions.populateCheckboxGroup('zones-checkbox-group', 'zones', {
                    name: 'zones',
                    excludeValues: ['admin'],
                    checkedValues: defaults.allowed_zones || ['trusted']
                })
            ]);

            document.getElementById('require-reauthentication').checked = defaults.require_reauthentication ?? true;
            renderSchedule();
            updateScheduleVisibility();
            DebugLogger.log('[PolicyManager] Form options loaded successfully with dynamic defaults');
        } catch (error) {
            DebugLogger.error('[PolicyManager] Error loading form options:', error);
        }
    }

    const DAYS = ['monday', 'tuesday', 'wednesday', 'thursday', 'friday', 'saturday', 'sunday'];
    function renderSchedule(schedule) {
        const host = document.getElementById('schedule-days');
        if (!host) return;
        const main = document.querySelector('.people-session-policy-manager');
        DAYS.forEach((day, index) => {
            const input = document.getElementById(`schedule-${day}`);
            if (!input) return;
            const ranges = schedule ? (schedule[day] || []) : (index < 5
                ? [{ start: main?.dataset.defaultWorkStart || '08:00', end: main?.dataset.defaultWorkEnd || '18:00' }] : []);
            input.value = ranges.map(r => `${r.start}-${r.end}`).join(', ');
            input.setCustomValidity('');
        });
    }

    function readSchedule() {
        const schedule = { timezone: document.getElementById('timezone').value };
        for (const day of DAYS) {
            const input = document.getElementById(`schedule-${day}`);
            const value = input.value.trim();
            const ranges = value ? value.split(',').map(part => part.trim().split('-')) : [];
            const time = /^(?:[01]\d|2[0-3]):[0-5]\d$/;
            const valid = ranges.every(r => r.length === 2 && time.test(r[0]) && time.test(r[1]) && r[0] < r[1])
                && ranges.every((r, i) => !i || ranges[i - 1][1] <= r[0]);
            input.setCustomValidity(valid ? '' : _('sessionPolicies.schedule.invalid', 'Use ordered, non-overlapping ranges such as 08:00-12:00, 14:00-18:00.'));
            if (!valid) { input.reportValidity(); return null; }
            schedule[day] = ranges.map(([start, end]) => ({ start, end }));
        }
        return schedule;
    }

    function updateScheduleVisibility() {
        document.getElementById('schedule-section').hidden = document.getElementById('session-mode').value !== 'per_user_with_schedule';
    }

    async function resetEditor() {
        editingPolicy = null;
        document.getElementById('policy-form').reset();
        document.getElementById('username').readOnly = false;
        document.getElementById('policy-submit').textContent = _('sessionPolicies.create', 'Create Policy');
        await initializeFormOptions();
    }

    function editPolicy(policyId) {
        const policy = allPolicies.find(p => p.policy_id === policyId);
        if (!policy) return;
        editingPolicy = policy;
        const fields = { username: policy.username, 'device-mac': policy.device_mac || '',
            'device-name': policy.device_name, 'session-mode': policy.session_mode,
            'timeout-minutes': String(policy.timeout_minutes), 'unauthorized-action': policy.unauthorized_action,
            timezone: policy.schedule?.timezone || document.getElementById('timezone').value,
            'holiday-calendar': policy.calendar_restrictions?.holiday_calendar || document.getElementById('holiday-calendar').value };
        Object.entries(fields).forEach(([id, value]) => {
            const el = document.getElementById(id);
            if (el.tagName === 'SELECT' && !Array.from(el.options).some(o => o.value === value)) {
                el.add(new Option(value, value));
            }
            el.value = value;
        });
        document.getElementById('username').readOnly = true;
        document.getElementById('require-reauthentication').checked = policy.require_reauthentication ?? true;
        document.getElementById('respect-holidays').checked = !!policy.calendar_restrictions?.respect_holidays;
        document.querySelectorAll('input[name="zones"]').forEach(cb => { cb.checked = (policy.allowed_zones || []).includes(cb.value); });
        renderSchedule(policy.schedule);
        updateScheduleVisibility();
        document.getElementById('policy-submit').textContent = _('common.save', 'Save');
        document.getElementById('policy-form').scrollIntoView?.({ behavior: 'smooth', block: 'start' });
        document.getElementById('device-name').focus();
    }

    async function handleSubmit(e) {
        e.preventDefault();
        if (submitting) return;

        if (document.getElementById('session-mode').disabled || !document.getElementById('session-mode').value) return;
        const zones = Array.from(document.querySelectorAll('input[name="zones"]:checked'))
            .map(cb => cb.value);

        const deviceMac = document.getElementById('device-mac').value.trim();

        const policy = {
            username: document.getElementById('username').value.trim(),
            device_mac: deviceMac || null,
            device_name: document.getElementById('device-name').value.trim(),
            session_mode: document.getElementById('session-mode').value,
            timeout_minutes: parseInt(document.getElementById('timeout-minutes').value, 10),
            require_reauthentication: document.getElementById('require-reauthentication').checked,
            unauthorized_action: document.getElementById('unauthorized-action').value,
            allowed_zones: zones
        };

        if (policy.session_mode === 'per_user_with_schedule') {
            policy.schedule = readSchedule();
            if (!policy.schedule) return;
        }
        policy.calendar_restrictions = editingPolicy?.calendar_restrictions
            ? { ...editingPolicy.calendar_restrictions, respect_holidays: false } : null;

        const respectHolidays = document.getElementById('respect-holidays');
        if (respectHolidays && respectHolidays.checked) {
            policy.calendar_restrictions = {
                ...policy.calendar_restrictions,
                respect_holidays: true,
                holiday_calendar: document.getElementById('holiday-calendar').value
            };
        }

        submitting = true;
        const submit = document.getElementById('policy-submit');
        submit.disabled = true;
        try {
            const response = await apiCallDirect(editingPolicy ? `${API_BASE}/${encodeURIComponent(editingPolicy.policy_id)}` : API_BASE, {
                method: editingPolicy ? 'PUT' : 'POST',
                body: JSON.stringify(policy)
            });

            if (response.ok) {
                showMessage(editingPolicy ? _('sessionPolicies.toast.saved', 'Policy saved successfully') : _('sessionPolicies.toast.created', 'Policy created successfully!'), 'success');
                await resetEditor();
                invalidatePoliciesCache();
                await loadPolicies(true);
            } else {
                const error = await response.json();
                showMessage(_('common.errorPrefix', 'Error: {message}', { message: window.extractError(error).message || _('sessionPolicies.error.create', 'Failed to create policy') }), 'error');
            }
        } catch (err) {
            if (err.name !== 'AbortError') showMessage(_('common.errorPrefix', 'Error: {message}', { message: err.message }), 'error');
        } finally {
            submitting = false;
            if (submit.isConnected) submit.disabled = false;
        }
    }

    function getSortValue(policy, column) {
        switch (column) {
            case 'username':
                return (policy.username || '').toLowerCase();
            case 'device':
                return (policy.device_name || '').toLowerCase();
            case 'mode':
                return (policy.session_mode || '').toLowerCase();
            case 'zones':
                return (policy.allowed_zones || []).join(',').toLowerCase();
            case 'timeout':
                return policy.timeout_minutes || 0;
            default:
                return '';
        }
    }

    function applyPolicies(policies, meta) {
        allPolicies = Array.isArray(policies) ? policies : (policies && Array.isArray(policies.policies) ? policies.policies : []);
        filterPolicies();
        if (window.PageFreshness) window.PageFreshness.markFrom(meta);
    }

    function invalidatePoliciesCache() {
        if (window.InstantCache && window.InstantCache.invalidate) {
            window.InstantCache.invalidate(CACHE_KEY);
        }
    }

    async function loadPolicies(force = false) {
        const sequence = ++loadSequence;
        if (!_mockOn() && window.InstantCache) {
            const painted = window.InstantCache.hydrate(CACHE_KEY, applyPolicies);
            if (painted && !force) {
                const floorSec = window.InstantCache.swrFloorSeconds();
                const fresh = window.InstantCache.read(CACHE_KEY, { maxAgeSeconds: floorSec });
                if (fresh) {
                    if (window.PageFreshness) window.PageFreshness.mark();
                    return;
                }
            }
        }
        try {
            const response = await apiCallDirect(`${API_BASE}/list`, { method: 'GET' });
            if (!response.ok) throw new Error(`HTTP ${response.status}`);
            const data = await response.json();
            if (!Array.isArray(data.policies)) throw new Error(_('sessionPolicies.error.load', 'Error loading policies'));
            if (sequence !== loadSequence || pageController?.signal.aborted) return;
            document.getElementById('policies-error')?.classList.add('hidden');
            applyPolicies(data.policies);
            if (window.PageFreshness) window.PageFreshness.mark();
            if (!_mockOn() && window.InstantCache) {
                window.InstantCache.store(CACHE_KEY, allPolicies);
            }

        } catch (err) {
            if (err.name === 'AbortError' || sequence !== loadSequence) return;
            DebugLogger.error('Error loading policies:', err);
            window.PageFreshness?.markFailed?.();
            document.getElementById('policies-error')?.classList.remove('hidden');
            const detail = document.getElementById('policies-error-detail');
            if (detail) detail.textContent = err.message;
            if (!allPolicies.length) {
                document.getElementById('policies-content')?.replaceChildren();
                document.getElementById('policies-cards')?.replaceChildren();
            }
        }
    }

    function displayPolicies(policies) {
        const content = document.getElementById('policies-content');
        const cardsContainer = document.getElementById('policies-cards');
        if (!content) return;

        if (tableManager) {
            tableManager.clearStaleSelections(policies);
            tableManager.filteredData = policies;
        }

        if (!policies || policies.length === 0) {
            content.textContent = '';
            const emptyDiv = document.createElement('div');
            emptyDiv.className = 'empty';
            emptyDiv.textContent = _('sessionPolicies.empty', 'No policies configured');
            content.appendChild(emptyDiv);

            if (cardsContainer) {
                cardsContainer.innerHTML = '';
            }

            announceToScreenReader(_('sessionPolicies.empty', 'No policies configured'));
            return;
        }

        const table = `
            <div class="table-responsive">
                <table class="admin-table sortable-table" role="grid" aria-label="${_h('sessionPolicies.tableAria', 'Session policies table')}">
                    <thead>
                        <tr>
                            <th scope="col" class="col-checkbox">
                                <input type="checkbox" id="select-all" aria-label="${_h('sessionPolicies.selectAll', 'Select all policies')}">
                            </th>
                            <th scope="col" class="sortable" data-sort-column="username" aria-sort="${tableManager?.getAriaSort('username') || 'none'}" tabindex="0">
                                ${_h('sessionPolicies.col.username', 'Username')} ${tableManager?.getSortIndicator('username') || '<span class="sort-indicator"></span>'}
                            </th>
                            <th scope="col" class="sortable" data-sort-column="device" aria-sort="${tableManager?.getAriaSort('device') || 'none'}" tabindex="0">
                                ${_h('sessionPolicies.col.device', 'Device')} ${tableManager?.getSortIndicator('device') || '<span class="sort-indicator"></span>'}
                            </th>
                            <th scope="col" class="sortable" data-sort-column="mode" aria-sort="${tableManager?.getAriaSort('mode') || 'none'}" tabindex="0">
                                ${_h('sessionPolicies.col.mode', 'Mode')} ${tableManager?.getSortIndicator('mode') || '<span class="sort-indicator"></span>'}
                            </th>
                            <th scope="col">${_h('sessionPolicies.col.zones', 'Zones')}</th>
                            <th scope="col" class="sortable" data-sort-column="timeout" aria-sort="${tableManager?.getAriaSort('timeout') || 'none'}" tabindex="0">
                                ${_h('sessionPolicies.col.timeout', 'Timeout')} ${tableManager?.getSortIndicator('timeout') || '<span class="sort-indicator"></span>'}
                            </th>
                            <th scope="col">${_h('sessionPolicies.col.actions', 'Actions')}</th>
                        </tr>
                    </thead>
                    <tbody>
                        ${policies.map(p => {
                            const escapedPolicyId = HTMLSecurity.escapeHtml(p.policy_id || '');
                            const escapedUsername = HTMLSecurity.escapeHtml(p.username || '');
                            const escapedDeviceName = HTMLSecurity.escapeHtml(p.device_name || '');
                            const escapedDeviceMac = HTMLSecurity.escapeHtml(p.device_mac || '');
                            const isScheduled = p.session_mode && p.session_mode.includes('schedule');
                            const isChecked = tableManager?.isSelected(p.policy_id) ? 'checked' : '';
                            const zones = (p.allowed_zones || []).map(z => `<span class="badge badge-sm badge-blue">${HTMLSecurity.escapeHtml(z)}</span>`).join(' ');
                            const timeout = p.timeout_minutes ? `${p.timeout_minutes}m` : '-';

                            return `
                            <tr data-policy-id="${escapedPolicyId}">
                                <td class="col-checkbox">
                                    <input type="checkbox" class="item-select" data-id="${escapedPolicyId}" ${isChecked} aria-label="${_h('sessionPolicies.selectFor', 'Select policy for {user}', { user: p.username || '' })}">
                                </td>
                                <td><strong>${escapedUsername}</strong></td>
                                <td>
                                    ${escapedDeviceName}
                                    ${escapedDeviceMac ? `<br><small class="font-mono">${escapedDeviceMac}</small>` : ''}
                                </td>
                                <td><span class="badge badge-${isScheduled ? 'green' : 'yellow'}">${HTMLSecurity.escapeHtml(p.session_mode || '')}</span></td>
                                <td>${zones || '-'}</td>
                                <td>${timeout}</td>
                                <td class="actions-cell">
                                    <button class="btn-icon kebab-menu" aria-haspopup="menu" aria-expanded="false" aria-label="${_h('admin.sessions.actionsFor', 'Actions for {user}', { user: p.username || '' })}">
                                        <img src="/static/images/icons/18/more-vertical.png" alt="" class="icon-png icon-sm">
                                    </button>
                                    <div class="dropdown-menu hidden" role="menu">
                                        <button class="dropdown-item" role="menuitem" data-action="edit" data-policy-id="${escapedPolicyId}">${_h('common.edit', 'Edit')}</button>
                                        <button class="dropdown-item text-danger" role="menuitem" data-action="delete" data-policy-id="${escapedPolicyId}">
                                            <img src="/static/images/icons/18/trash.png" alt="" class="icon-png icon-sm"> ${_h('common.delete', 'Delete')}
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
            cardsContainer.innerHTML = policies.map(p => {
                const escapedPolicyId = HTMLSecurity.escapeHtml(p.policy_id || '');
                const escapedUsername = HTMLSecurity.escapeHtml(p.username || '');
                const escapedDeviceName = HTMLSecurity.escapeHtml(p.device_name || '');
                const isScheduled = p.session_mode && p.session_mode.includes('schedule');
                const isChecked = tableManager?.isSelected(p.policy_id) ? 'checked' : '';
                const timeout = p.timeout_minutes ? `${p.timeout_minutes}m` : '-';

                return `
                    <div class="session-card" role="listitem" data-policy-id="${escapedPolicyId}">
                        <div class="session-card-header">
                            <input type="checkbox" class="item-select-card" data-id="${escapedPolicyId}" ${isChecked} aria-label="${_h('sessionPolicies.select', 'Select policy')}">
                            <span class="badge badge-${isScheduled ? 'green' : 'yellow'}">${HTMLSecurity.escapeHtml(p.session_mode || '')}</span>
                        </div>
                        <div class="session-card-body">
                            <div class="session-card-user"><strong>${escapedUsername}</strong></div>
                            <div class="session-card-details">
                                <span>${escapedDeviceName}</span>
                            </div>
                            <div class="session-card-meta">
                                <span>${_h('sessionPolicies.card.timeout', 'Timeout: {value}', { value: timeout })}</span>
                                <span>${_h('sessionPolicies.card.zoneCount', '{n} zone(s)', { n: (p.allowed_zones || []).length })}</span>
                            </div>
                        </div>
                        <div class="session-card-actions">
                            <button class="btn btn-sm btn-secondary" data-action="edit" data-policy-id="${escapedPolicyId}">${_h('common.edit', 'Edit')}</button>
                            <button class="btn btn-sm btn-danger" data-action="delete" data-policy-id="${escapedPolicyId}">${_h('common.delete', 'Delete')}</button>
                        </div>
                    </div>
                `;
            }).join('');

            attachCardEventListeners(cardsContainer);
        }

        attachEventListeners(content);

        announceToScreenReader(policies.length === 1
            ? _('sessionPolicies.showingOne', 'Showing 1 policy')
            : _('sessionPolicies.showingMany', 'Showing {n} policies', { n: policies.length }));
    }

    function attachEventListeners(container) {
        if (tableManager) {
            tableManager.attachSortListeners(container);
        }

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

        container.querySelectorAll('.dropdown-item').forEach(item => {
            item.addEventListener('click', (e) => {
                e.stopPropagation();
                const action = item.dataset.action;
                const policyId = item.dataset.policyId;

                if (action === 'edit') editPolicy(policyId);
                if (action === 'delete') {
                    deletePolicy(policyId);
                }

                item.closest('.dropdown-menu').classList.add('hidden');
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
                const policyId = btn.dataset.policyId;

                if (action === 'edit') editPolicy(policyId);
                if (action === 'delete') {
                    deletePolicy(policyId);
                }
            });
        });
    }

    function announceToScreenReader(message) {
        const liveRegion = document.getElementById('policies-live-region');
        if (liveRegion) {
            liveRegion.textContent = message;
        }
    }

    function updateFilterChips() {
        if (!tableManager) return;

        const searchFilter = document.getElementById('filter-search')?.value || '';

        const filters = {};

        if (searchFilter) {
            filters.search = { label: _('common.search', 'Search'), value: searchFilter, displayValue: searchFilter };
        }

        tableManager.updateFilterChips(filters);
    }

    function filterPolicies() {
        const input = document.getElementById('filter-search');
        const searchFilter = input?.value.toLowerCase() || '';
        const linkedField = searchFilter && searchFilter === input.dataset.linkedTarget
            ? input.dataset.linkedField : '';

        let filtered = allPolicies.filter(p => {
            if (!p) return false;
            const matchSearch = linkedField ? p[linkedField]?.toLowerCase() === searchFilter : !searchFilter ||
                (p.username && p.username.toLowerCase().includes(searchFilter)) ||
                (p.device_name && p.device_name.toLowerCase().includes(searchFilter)) ||
                (p.device_mac && p.device_mac.toLowerCase().includes(searchFilter));

            let matchPreset = true;
            if (tableManager?.currentPreset === 'scheduled') {
                matchPreset = p.session_mode && p.session_mode.includes('schedule');
            } else if (tableManager?.currentPreset === 'active') {
                matchPreset = p.is_active !== false;
            }

            return matchSearch && matchPreset;
        });

        if (tableManager) {
            filtered = tableManager.sortData(filtered, getSortValue);
        }

        updateFilterChips();

        displayPolicies(filtered);
    }

    function clearAllFilterInputs() {
        const filterSearch = document.getElementById('filter-search');

        if (filterSearch) filterSearch.value = '';

        filterPolicies();
    }

    function handleChipRemove(filterKey) {
        const filterMap = {
            search: 'filter-search'
        };

        const inputId = filterMap[filterKey];
        if (inputId) {
            const input = document.getElementById(inputId);
            if (input) {
                input.value = '';
                filterPolicies();
            }
        }
    }

    async function deletePolicy(policyId) {
        const confirmed = await DOMBuilder.confirm(
            _('sessionPolicies.confirmDelete.title', 'Delete Policy'),
            _('sessionPolicies.confirmDelete.body', 'Delete this policy? This action cannot be undone.'),
            { confirmText: _('common.delete', 'Delete'), type: 'danger', dangerous: true }
        );
        if (!confirmed) return;

        try {
            const response = await apiCallDirect(`${API_BASE}/${encodeURIComponent(policyId)}`, {
                method: 'DELETE'
            });
            if (!response.ok) throw new Error(`HTTP ${response.status}`);

            if (tableManager) {
                tableManager.selectedItems.delete(policyId);
            }

            invalidatePoliciesCache();
            await loadPolicies(true);
            if (window.Toast) {
                window.Toast.success(_('sessionPolicies.toast.deleted', 'Policy deleted successfully'));
            }
        } catch (err) {
            if (window.Toast) {
                window.Toast.error(_('sessionPolicies.error.delete', 'Error deleting policy: {message}', { message: err.message }));
            }
        }
    }

    async function bulkDelete() {
        if (!tableManager || tableManager.selectedItems.size === 0) return;

        const confirmed = await DOMBuilder.confirm(
            _('sessionPolicies.confirmBulk.title', 'Delete Policies'),
            tableManager.selectedItems.size === 1
                ? _('sessionPolicies.confirmBulk.bodyOne', 'Are you sure you want to delete 1 selected policy? This action cannot be undone.')
                : _('sessionPolicies.confirmBulk.bodyMany', 'Are you sure you want to delete {n} selected policies? This action cannot be undone.', { n: tableManager.selectedItems.size }),
            { confirmText: _('common.deleteAll', 'Delete All'), type: 'danger', dangerous: true }
        );

        if (!confirmed) return;

        const results = await Promise.allSettled(
            tableManager.getSelectedIds().map(policyId =>
                apiCallDirect(`${API_BASE}/${encodeURIComponent(policyId)}`, {
                    method: 'DELETE'
                })
            )
        );

        const succeeded = results.filter(r => r.status === 'fulfilled' && r.value.ok).length;
        const failed = results.length - succeeded;

        if (window.Toast) {
            if (failed === 0) {
                window.Toast.success(succeeded === 1
                    ? _('sessionPolicies.toast.bulkDeletedOne', '1 policy deleted successfully')
                    : _('sessionPolicies.toast.bulkDeletedMany', '{n} policies deleted successfully', { n: succeeded }));
            } else {
                window.Toast.warning(_('common.bulkPartial', '{ok} deleted, {failed} failed', { ok: succeeded, failed }));
            }
        }

        tableManager.clearSelection();
        invalidatePoliciesCache();
        loadPolicies(true);
    }

    function showMessage(msg, type) {
        if (window.Toast) {
            const handler = window.Toast[type] || window.Toast.info;
            handler?.call(window.Toast, msg);
        }
    }

    async function init() {
        pageController?.abort();
        const controller = pageController = new AbortController();
        allPolicies = [];
        editingPolicy = null;
        tableManager = new AdminTableManager({
            tableId: 'policies-content',
            cardsId: 'policies-cards',
            liveRegionId: 'policies-live-region',
            filtersContainerId: 'active-filters',
            bulkActionBarId: 'bulk-action-bar',
            selectionCountId: 'selection-count',
            defaultSort: 'username',
            defaultSortDirection: 'asc',
            itemName: 'policy',
            idField: 'policy_id',
            presets: {
                all: { label: _('common.filter.all', 'All') },
                scheduled: { label: _('sessionPolicies.preset.scheduled', 'Scheduled') },
                active: { label: _('sessionPolicies.preset.active', 'Active') }
            }
        });

        tableManager.onFilter = filterPolicies;
        tableManager.setOnChipRemove(handleChipRemove);
        tableManager.setOnClearFilters(clearAllFilterInputs);
        tableManager.init();

        const filterSearch = document.getElementById('filter-search');
        const params = new URLSearchParams(window.location.search);
        const linkedUser = params.get('user');
        const linkedTarget = linkedUser || params.get('device');
        if (filterSearch && linkedTarget) {
            filterSearch.value = linkedTarget;
            filterSearch.dataset.linkedTarget = linkedTarget.toLowerCase();
            filterSearch.dataset.linkedField = linkedUser ? 'username' : 'device_mac';
        }

        await initializeFormOptions();
        if (controller.signal.aborted) return;
        await loadPolicies();
        if (controller.signal.aborted) return;

        if (!documentMenuCloserRegistered) {
            documentMenuCloserRegistered = true;
            document.addEventListener('click', () => {
                document.querySelectorAll('.dropdown-menu').forEach(m => {
                    m.classList.add('hidden');
                    m.previousElementSibling?.setAttribute('aria-expanded', 'false');
                });
            });
        }

        const form = document.getElementById('policy-form');
        const btnCancel = document.getElementById('btn-cancel');
        const bulkDeleteBtn = document.getElementById('bulk-delete');

        if (form) {
            form.addEventListener('submit', handleSubmit);
        }

        if (btnCancel) btnCancel.addEventListener('click', resetEditor);
        document.getElementById('session-mode')?.addEventListener('change', updateScheduleVisibility);
        document.getElementById('schedule-days')?.addEventListener('input', e => e.target.setCustomValidity?.(''));
        document.getElementById('policy-refresh')?.addEventListener('click', () => loadPolicies(true));

        if (filterSearch) {
            filterSearch.addEventListener('input', () => {
                delete filterSearch.dataset.linkedTarget;
                if (searchDebounceTimer) {
                    clearTimeout(searchDebounceTimer);
                }
                searchDebounceTimer = setTimeout(filterPolicies, SEARCH_DEBOUNCE_MS);
            });
        }

        if (bulkDeleteBtn) {
            bulkDeleteBtn.addEventListener('click', bulkDelete);
        }
    }

    if (window.registerPageBootstrap) {
        window.registerPageBootstrap('session-policies', init, () => {
            pageController?.abort();
            ++loadSequence;
            clearTimeout(searchDebounceTimer);
            editingPolicy = null;
            allPolicies = [];
        });
    } else if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }

    if (typeof window !== 'undefined') {
        window.GadnetSessionPolicyManager = {
            initializeFormOptions: initializeFormOptions,
            loadPolicies: loadPolicies,
            deletePolicy: deletePolicy,
            bulkDelete: bulkDelete,
            showMessage: showMessage,
            editPolicy, readSchedule, handleSubmit
        };
    }
})();
