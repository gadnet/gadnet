'use strict';

(function() {
    function _(key, fallback, params) {
        if (typeof window.t === 'function') return window.t(key, fallback, params);
        return String(fallback).replace(/\{(\w+)\}/g, (m, n) => (params && n in params ? String(params[n]) : m));
    }
    const _h = (key, fallback, params) => HTMLSecurity.escapeHtml(_(key, fallback, params));

    if (typeof HTMLSecurity === 'undefined' || typeof HTMLSecurity.escapeHtml !== 'function') {
        console.error('[Users] HTMLSecurity is not loaded. User management page cannot render safely.');
        const content = document.getElementById('users-content');
        if (content) {
            content.textContent = _('common.securityModuleMissing', 'Error: Security module not loaded. Please refresh the page.');
        }
        return;
    }

    const API_BASE = '/admin/api';
    const CACHE_KEY = 'users:list';
    const CACHE_OPTS = { storage: 'session' };
    let allUsers = [];
    let policyRoles = null;
    let policyRolesRequest = null;
    let refreshInterval = null;
    let tableManager = null;
    let previousUsersJson = null;

    let currentFetchController = null;

    let outsideClickHandlerRegistered = false;

    let initDocListenersRegistered = false;
    let pageActive = false;

    let sseUserHandler = null;
    let sseRefreshDebounce = null;
    let sseConnHandlers = null;
    let sseLive = false;

    let syncManager = null;
    let syncManagerListeners = [];

    const GUARDIAN_REFRESH_MS = 30000;
    let guardianInterval = null;
    let guardianRenderedKey = null;

    function showToast(type, message) {
        if (window.Toast && typeof window.Toast[type] === 'function') {
            window.Toast[type](message);
        } else {
            console[type === 'error' ? 'error' : type === 'warning' ? 'warn' : 'log'](`[Users] ${message}`);
        }
    }

    async function apiCall(url, options = {}) {
        const endpoint = url.replace(/^\/admin\/api/, '');
        const method = options.method || 'GET';
        const surfaceErrors = options.surfaceErrors !== false;
        try {
            const data = await window.APIClient.request(method, endpoint, {
                ...options,
                silentError: true
            });
            return { ok: true, status: 200, json: async () => data };
        } catch (error) {
            if (error?.name === 'AbortError') throw error;
            const status = error && error.status ? error.status : 500;
            const body = error && error.body;
            if (surfaceErrors && window.Toast && status >= 400) {
                try {
                    window.Toast.apiError(error, _('common.requestFailed', 'Request failed'));
                } catch (_) {
                    window.Toast.error((error && error.message) || _('common.requestFailed', 'Request failed'));
                }
            }
            return {
                ok: false,
                status,
                json: async () =>
                    body && typeof body === 'object'
                        ? body
                        : { detail: (error && error.message) || _('common.requestFailed', 'Request failed') }
            };
        }
    }

    const REFRESH_INTERVAL_MS = typeof GADNET_CONFIG !== 'undefined'
        ? GADNET_CONFIG.TIMEOUTS.AUTO_REFRESH
        : 30000;

    const REFRESH_INTERVAL_SLOW_MS = REFRESH_INTERVAL_MS * 4;

    function invalidateUserCaches() {
        if (!window.InstantCache || !window.InstantCache.invalidate) return;
        window.InstantCache.invalidate(CACHE_KEY, CACHE_OPTS);
        window.InstantCache.invalidate('users:stats');
    }

    async function loadStats() {
        if (document.getElementById('users-accounts-panel')?.hidden) return;
        try {
            let data;
            if (window.MockDataService && window.MockDataService.useMockData) {
                data = await window.MockDataService.fetch('user-stats', `${API_BASE}/users/stats`);
            } else {
                data = await window.APIClient.get('/users/stats', {
                    silentError: true,
                    swrKey: 'users:stats',
                    swrMaxAgeSeconds: 15
                });
            }

            const totalUsers = document.getElementById('total-users');
            const activeUsers = document.getElementById('active-users');
            const adminUsers = document.getElementById('admin-users');

            if (totalUsers) totalUsers.textContent = data.total_users || 0;
            if (activeUsers) activeUsers.textContent = data.active_users || 0;
            if (adminUsers) adminUsers.textContent = data.admin_count || 0;
        } catch (err) {
            console.error('Error loading stats:', err);
        }
    }

    function mockOn() {
        return !!(window.MockDataService && window.MockDataService.useMockData);
    }

    function applyUsers(data, meta) {
        allUsers = (data && data.users) || [];
        window.UsersAccess?.setUsers(allUsers);
        filterUsers();
        if (window.PageFreshness) window.PageFreshness.markFrom(meta);
    }

    async function fetchUsers(signal) {
        const users = [];
        let hasMore;
        do {
            if (signal.aborted) return;
            const query = users.length ? `?offset=${users.length}` : '';
            const response = await apiCall(`${API_BASE}/users${query}`, { signal, allowDuplicate: true });
            if (signal.aborted) return;
            if (!response.ok) throw new Error(_('users.error.load', 'Failed to load users'));
            const page = await response.json();
            if (page.has_more && page.users.length === 0) {
                throw new Error(_('users.error.load', 'Failed to load users'));
            }
            users.push(...page.users);
            hasMore = page.has_more;
        } while (hasMore);
        return { users };
    }

    async function loadUsers() {
        if (previousUsersJson === null && !mockOn() && window.InstantCache) {
            window.InstantCache.hydrate(CACHE_KEY, applyUsers, CACHE_OPTS);
        }

        if (currentFetchController) {
            currentFetchController.abort();
        }
        currentFetchController = new AbortController();
        const { signal } = currentFetchController;

        try {
            let data;
            if (mockOn()) {
                data = await window.MockDataService.fetch('users-list', `${API_BASE}/users`);
            } else {
                if (!document.getElementById('users-accounts-panel')?.hidden) void loadPolicyRoles();
                data = await fetchUsers(signal);
            }

            if (signal.aborted) return;
            applyUsers(data);
            if (!mockOn() && window.InstantCache) {
                window.InstantCache.store(CACHE_KEY, { users: allUsers }, CACHE_OPTS);
            }
        } catch (err) {
            if (signal.aborted || err.name === 'AbortError') return;
            window.PageFreshness?.markFailed(undefined, previousUsersJson !== null);
            console.error('Error loading users:', err);
            const content = document.getElementById('users-content');
            if (content && previousUsersJson === null) {
                content.textContent = '';
                const errorDiv = document.createElement('div');
                errorDiv.className = 'empty';
                errorDiv.textContent = _('users.error.loading', 'Error loading users');
                content.appendChild(errorDiv);
            }
        }
    }

    function getSortValue(user, column) {
        switch (column) {
            case 'username':
                return (user.username || '').toLowerCase();
            case 'display_name':
                return (user.display_name || '').toLowerCase();
            case 'roles':
                return (user.roles || []).join(',').toLowerCase();
            case 'credentials':
                return user.credential_count || 0;
            case 'created':
                return user.created_at ? new Date(user.created_at).getTime() : 0;
            case 'last_login':
                return user.last_login ? new Date(user.last_login).getTime() : 0;
            case 'status':
                return user.is_active ? 1 : 0;
            default:
                return '';
        }
    }

    function _renderUserTable(users) {
        return `
            <div class="table-responsive">
                <table class="admin-table sortable-table" role="grid" aria-label="${_h('users.tableAria', 'User accounts table')}">
                    <thead>
                        <tr>
                            <th scope="col" class="col-checkbox">
                                <input type="checkbox" id="select-all" aria-label="${_h('users.selectAll', 'Select all users')}">
                            </th>
                            <th scope="col" class="sortable" data-sort-column="username" aria-sort="${tableManager?.getAriaSort('username') || 'none'}" tabindex="0">
                                ${_h('users.col.username', 'Username')} ${tableManager?.getSortIndicator('username') || '<span class="sort-indicator"></span>'}
                            </th>
                            <th scope="col" class="sortable" data-sort-column="display_name" aria-sort="${tableManager?.getAriaSort('display_name') || 'none'}" tabindex="0">
                                ${_h('users.col.displayName', 'Display Name')} ${tableManager?.getSortIndicator('display_name') || '<span class="sort-indicator"></span>'}
                            </th>
                            <th scope="col" class="sortable" data-sort-column="roles" aria-sort="${tableManager?.getAriaSort('roles') || 'none'}" tabindex="0">
                                ${_h('users.col.roles', 'Roles')} ${tableManager?.getSortIndicator('roles') || '<span class="sort-indicator"></span>'}
                            </th>
                            <th scope="col" class="sortable" data-sort-column="credentials" aria-sort="${tableManager?.getAriaSort('credentials') || 'none'}" tabindex="0">
                                ${_h('users.col.credentials', 'Credentials')} ${tableManager?.getSortIndicator('credentials') || '<span class="sort-indicator"></span>'}
                            </th>
                            <th scope="col" class="sortable" data-sort-column="created" aria-sort="${tableManager?.getAriaSort('created') || 'none'}" tabindex="0">
                                ${_h('users.col.created', 'Created')} ${tableManager?.getSortIndicator('created') || '<span class="sort-indicator"></span>'}
                            </th>
                            <th scope="col" class="sortable" data-sort-column="last_login" aria-sort="${tableManager?.getAriaSort('last_login') || 'none'}" tabindex="0">
                                ${_h('users.col.lastLogin', 'Last Login')} ${tableManager?.getSortIndicator('last_login') || '<span class="sort-indicator"></span>'}
                            </th>
                            <th scope="col" class="sortable" data-sort-column="status" aria-sort="${tableManager?.getAriaSort('status') || 'none'}" tabindex="0">
                                ${_h('users.col.status', 'Status')} ${tableManager?.getSortIndicator('status') || '<span class="sort-indicator"></span>'}
                            </th>
                            <th scope="col">${_h('users.col.actions', 'Actions')}</th>
                        </tr>
                    </thead>
                    <tbody>
                        ${users.map(u => {
                            const escapedUsername = HTMLSecurity.escapeHtml(u.username);
                            const isChecked = tableManager?.isSelected(u.username) ? 'checked' : '';
                            const lastLogin = u.last_login ? new Date(u.last_login).toLocaleString() : _('users.never', 'Never');
                            const createdAt = u.created_at ? new Date(u.created_at).toLocaleDateString() : '-';
                            return `
                            <tr data-username="${escapedUsername}">
                                <td class="col-checkbox">
                                    <input type="checkbox" class="item-select" data-id="${escapedUsername}" ${isChecked} aria-label="${_h('users.selectUserNamed', 'Select user {user}', { user: u.username })}">
                                </td>
                                <td><strong>${escapedUsername}</strong></td>
                                <td>${HTMLSecurity.escapeHtml(u.display_name || '-')}</td>
                                <td>${_roleBadges(u)}</td>
                                <td>${_h('users.passkeyCount', '{n} passkey(s)', { n: u.credential_count || 0 })}</td>
                                <td>${createdAt}</td>
                                <td>${lastLogin}</td>
                                <td><span class="badge badge-${u.is_active ? 'green' : 'red'}">${u.is_active ? _h('users.status.active', 'Active') : _h('users.status.inactive', 'Inactive')}</span></td>
                                <td class="actions-cell">
                                    ${_renderActionMenu(u, escapedUsername)}
                                </td>
                            </tr>
                        `;}).join('')}
                    </tbody>
                </table>
            </div>
        `;
    }

    function _roleBadges(u) {
        const access = (u.roles || []).map(r =>
            `<span class="badge badge-${r === 'admin' ? 'purple' : 'blue'}">${HTMLSecurity.escapeHtml(r)}</span>`);
        const policy = (u.policy_roles || []).map(slug => {
            const label = policyRoles?.get(slug) || slug;
            return `<span class="badge badge-teal" title="${HTMLSecurity.escapeHtml(slug)}">${HTMLSecurity.escapeHtml(label)}</span>`;
        });
        return [...access, ...policy].join(' ');
    }

    function _renderActionMenu(u, escapedUsername) {
        const dnsQuery = HTMLSecurity.escapeHtml(new URLSearchParams({
            tab: 'categories', username: u.username
        }).toString());
        const previewLabel = document.getElementById('btn-user-browser-policy')?.textContent.trim();
        return `
                    <button class="btn-icon kebab-menu" aria-haspopup="menu" aria-expanded="false" aria-label="${_h('admin.sessions.actionsFor', 'Actions for {user}', { user: u.username })}">
                        <img src="/static/images/icons/18/more-vertical.png" alt="" class="icon-png icon-sm">
                    </button>
                    <div class="dropdown-menu hidden" role="menu">
                        <button class="dropdown-item" role="menuitem" data-action="edit" data-username="${escapedUsername}">
                            <img src="/static/images/icons/18/edit.png" alt="" class="icon-png icon-sm"> ${_h('common.edit', 'Edit')}
                        </button>
                        <button class="dropdown-item" role="menuitem" data-action="devices" data-username="${escapedUsername}">
                            <img src="/static/images/icons/18/smartphone.png" alt="" class="icon-png icon-sm"> ${_h('users.action.devices', 'Devices')}
                        </button>
                        <button class="dropdown-item" role="menuitem" data-action="history" data-username="${escapedUsername}">
                            <img src="/static/images/icons/18/clock.png" alt="" class="icon-png icon-sm"> ${_h('users.action.history', 'History')}
                        </button>
                        <a class="dropdown-item" role="menuitem" href="/admin/dns-filter?${dnsQuery}">
                            <img src="/static/images/icons/18/shield.png" alt="" class="icon-png icon-sm"> ${_h('users.action.dnsPolicy', 'DNS policy')}
                        </a>
                        <button class="dropdown-item" role="menuitem" data-action="browser-settings" data-username="${escapedUsername}">
                            <img src="/static/images/icons/18/edit.png" alt="" class="icon-png icon-sm"> ${_h('users.action.browserPolicy', 'GADNET Browser policy')}
                        </button>
                        ${(u.roles || []).includes('admin') ? `
                        <button class="dropdown-item" role="menuitem" data-action="admin-credentials" data-username="${escapedUsername}">
                            <img src="/static/images/icons/18/key.png" alt="" class="icon-png icon-sm"> ${_h('users.action.adminPasskey', 'Add a passkey (Credentials page)')}
                        </button>` : `
                        <button class="dropdown-item" role="menuitem" data-action="enrol-link" data-username="${escapedUsername}" ${!u.is_active ? 'disabled' : ''}>
                            <img src="/static/images/icons/18/key.png" alt="" class="icon-png icon-sm"> ${_h('users.action.enrolLink', 'Passkey setup link')}
                        </button>`}
                        <button class="dropdown-item" role="menuitem" data-action="browser-code" data-username="${escapedUsername}" ${!u.is_active ? 'disabled' : ''}>
                            <img src="/static/images/icons/18/smartphone.png" alt="" class="icon-png icon-sm"> ${_h('users.action.browserCode', 'GADNET Browser pairing code')}
                        </button>
                        <button class="dropdown-item" role="menuitem" data-action="browser-profile-code" data-username="${escapedUsername}" ${!u.is_active ? 'disabled' : ''}>
                            <img src="/static/images/icons/18/key.png" alt="" class="icon-png icon-sm"> ${_h('users.action.browserProfileCode', 'Temporary GADNET code')}
                        </button>
                        <button class="dropdown-item" role="menuitem" data-action="member-cert" data-username="${escapedUsername}" ${(u.roles || []).includes('admin') || !u.is_active ? 'disabled' : ''}>
                            <img src="/static/images/icons/18/key.png" alt="" class="icon-png icon-sm"> ${_h('users.action.memberCert', 'Certificate + PIN (GADNET Browser)')}
                        </button>
                        <button class="dropdown-item" role="menuitem" data-action="browser-policy" data-username="${escapedUsername}">
                            <img src="/static/images/icons/18/eye.png" alt="" class="icon-png icon-sm"> ${HTMLSecurity.escapeHtml(previewLabel || 'Preview browser policy')}
                        </button>
                        <button class="dropdown-item" role="menuitem" data-action="reset-passkey" data-username="${escapedUsername}" ${u.username === 'admin' ? 'disabled' : ''}>
                            <img src="/static/images/icons/18/refresh.png" alt="" class="icon-png icon-sm"> ${_h('users.action.resetPasskey', 'Reset passkey')}
                        </button>
                        <button class="dropdown-item" role="menuitem" data-action="unlock" data-username="${escapedUsername}">
                            <img src="/static/images/icons/18/check.png" alt="" class="icon-png icon-sm"> ${_h('users.action.unlock', 'Unlock account')}
                        </button>
                        <button class="dropdown-item" role="menuitem" data-action="force-logout" data-username="${escapedUsername}" ${u.username === 'admin' ? 'disabled' : ''}>
                            <img src="/static/images/icons/18/log-out.png" alt="" class="icon-png icon-sm"> ${_h('users.action.forceLogout', 'Force logout')}
                        </button>
                        <hr class="dropdown-divider">
                        ${u.is_active ? `
                        <button class="dropdown-item text-danger" role="menuitem" data-action="disable" data-username="${escapedUsername}" ${u.username === 'admin' ? 'disabled' : ''}>
                            <img src="/static/images/icons/18/user-x.png" alt="" class="icon-png icon-sm"> ${_h('users.action.disable', 'Disable')}
                        </button>` : `
                        <button class="dropdown-item" role="menuitem" data-action="enable" data-username="${escapedUsername}">
                            <img src="/static/images/icons/18/user-check.png" alt="" class="icon-png icon-sm"> ${_h('users.action.enable', 'Enable')}
                        </button>`}
                        <button class="dropdown-item text-danger" role="menuitem" data-action="delete" data-username="${escapedUsername}" ${u.username === 'admin' ? 'disabled' : ''}>
                            <img src="/static/images/icons/18/trash.png" alt="" class="icon-png icon-sm"> ${_h('users.action.delete', 'Delete user')}
                        </button>
                    </div>
        `;
    }

    function _renderUserCards(users) {
        return users.map(u => {
            const escapedUsername = HTMLSecurity.escapeHtml(u.username);
            const isChecked = tableManager?.isSelected(u.username) ? 'checked' : '';
            return `
                    <div class="session-card" role="listitem" data-username="${escapedUsername}">
                        <div class="session-card-header">
                            <input type="checkbox" class="item-select-card" data-id="${escapedUsername}" ${isChecked} aria-label="${_h('users.selectUser', 'Select user')}">
                            ${_roleBadges(u)}
                            <span class="badge badge-${u.is_active ? 'green' : 'red'}">${u.is_active ? _h('users.status.active', 'Active') : _h('users.status.inactive', 'Inactive')}</span>
                            ${_renderActionMenu(u, escapedUsername)}
                        </div>
                        <div class="session-card-body">
                            <div class="session-card-user"><strong>${escapedUsername}</strong></div>
                            <div class="session-card-details">
                                <span>${HTMLSecurity.escapeHtml(u.display_name || '-')}</span>
                            </div>
                            <div class="session-card-meta">
                                <span>${_h('users.passkeyCount', '{n} passkey(s)', { n: u.credential_count || 0 })}</span>
                                <span>${_h('users.lastShort', 'Last: {value}', { value: u.last_login ? new Date(u.last_login).toLocaleDateString() : _('users.never', 'Never') })}</span>
                            </div>
                        </div>
                        <div class="session-card-actions">
                            <button class="btn btn-sm btn-secondary" data-action="edit" data-username="${escapedUsername}">${_h('common.edit', 'Edit')}</button>
                            <button class="btn btn-sm btn-secondary" data-action="devices" data-username="${escapedUsername}">${_h('users.action.devices', 'Devices')}</button>
                            <button class="btn btn-sm btn-secondary" data-action="history" data-username="${escapedUsername}">${_h('users.action.history', 'History')}</button>
                            ${u.is_active
                                ? `<button class="btn btn-sm btn-danger" data-action="disable" data-username="${escapedUsername}" ${u.username === 'admin' ? 'disabled' : ''}>${_h('users.action.disable', 'Disable')}</button>`
                                : `<button class="btn btn-sm btn-secondary" data-action="enable" data-username="${escapedUsername}">${_h('users.action.enable', 'Enable')}</button>`}
                        </div>
                    </div>
                `;
        }).join('');
    }

    function displayUsers(users) {
        const content = document.getElementById('users-content');
        const cardsContainer = document.getElementById('users-cards');
        if (!content) return;

        const currentJson = JSON.stringify([
            tableManager?.sortColumn, tableManager?.sortDirection, policyRoles !== null, users
        ]);
        if (currentJson === previousUsersJson) return;

        if (tableManager) {
            tableManager.clearStaleSelections(users);
            tableManager.filteredData = users;
        }

        if (users.length === 0) {
            content.textContent = '';
            const emptyDiv = document.createElement('div');
            emptyDiv.className = 'empty';
            emptyDiv.textContent = _('users.empty', 'No users found');
            content.appendChild(emptyDiv);

            if (cardsContainer) {
                cardsContainer.innerHTML = '';
            }

            previousUsersJson = currentJson;
            announceToScreenReader(_('users.empty', 'No users found'));
            return;
        }

        const activeElement = document.activeElement;
        const focusedSortColumn = activeElement?.dataset?.sortColumn;
        const restoreSortFocus = focusedSortColumn && content.contains(activeElement);
        content.innerHTML = _renderUserTable(users);
        if (restoreSortFocus) {
            const header = [...content.querySelectorAll('.sortable')]
                .find(element => element.dataset.sortColumn === focusedSortColumn);
            header?.focus({ preventScroll: true });
        }

        if (cardsContainer) {
            cardsContainer.innerHTML = _renderUserCards(users);

            attachCardEventListeners(cardsContainer);
        }

        attachEventListeners(content);
        previousUsersJson = currentJson;

        announceToScreenReader(users.length === 1
            ? _('users.showingOne', 'Showing 1 user')
            : _('users.showingMany', 'Showing {n} users', { n: users.length }));
    }

    function attachEventListeners(container) {
        if (tableManager) {
            tableManager.attachSortListeners(container);
        }

        attachActionMenuListeners(container);
    }

    function attachActionMenuListeners(container) {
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
                    setupDropdownKeyboardNav(menu);
                }
            });
        });

        if (!outsideClickHandlerRegistered) {
            outsideClickHandlerRegistered = true;
            document.addEventListener('click', () => {
                ['users-content', 'users-cards'].forEach(id => {
                    const cont = document.getElementById(id);
                    if (!cont) return;
                    cont.querySelectorAll('.dropdown-menu').forEach(m => {
                        m.classList.add('hidden');
                        m.previousElementSibling?.setAttribute('aria-expanded', 'false');
                    });
                });
            });
        }

        container.querySelectorAll('.dropdown-item[data-action]').forEach(item => {
            item.addEventListener('click', (e) => {
                e.stopPropagation();
                const action = item.dataset.action;
                const username = item.dataset.username;

                if (action === 'edit') {
                    editUser(username);
                } else if (action === 'devices') {
                    showUserDevices(username);
                } else if (action === 'history') {
                    showUserHistory(username);
                } else if (action === 'browser-settings') {
                    showUserBrowserSettings(username);
                } else if (action === 'disable') {
                    disableUser(username);
                } else if (action === 'enable') {
                    enableUser(username);
                } else if (action === 'delete') {
                    deleteUser(username);
                } else if (action === 'reset-passkey') {
                    resetPasskey(username);
                } else if (action === 'enrol-link') {
                    issueEnrolLink(username);
                } else if (action === 'admin-credentials') {
                    window.location.assign('/admin/credentials');
                } else if (action === 'browser-code') {
                    issueBrowserCode(username);
                } else if (action === 'browser-profile-code') {
                    showBrowserProfileCode(username);
                } else if (action === 'member-cert') {
                    showMemberCertificate(username);
                } else if (action === 'browser-policy') {
                    showBrowserPolicy(username);
                } else if (action === 'unlock') {
                    unlockAccount(username);
                } else if (action === 'force-logout') {
                    forceLogout(username);
                }

                const menu = item.closest('.dropdown-menu');
                menu.classList.add('hidden');
                menu.previousElementSibling?.setAttribute('aria-expanded', 'false');
            });
        });
    }

    function setupDropdownKeyboardNav(menu) {
        const items = menu.querySelectorAll('.dropdown-item:not([disabled])');
        if (items.length === 0) return;

        items[0].focus();

        function handleKeydown(e) {
            const currentIndex = Array.from(items).indexOf(document.activeElement);

            switch (e.key) {
                case 'ArrowDown':
                    e.preventDefault();
                    items[Math.min(currentIndex + 1, items.length - 1)].focus();
                    break;
                case 'ArrowUp':
                    e.preventDefault();
                    items[Math.max(currentIndex - 1, 0)].focus();
                    break;
                case 'Home':
                    e.preventDefault();
                    items[0].focus();
                    break;
                case 'End':
                    e.preventDefault();
                    items[items.length - 1].focus();
                    break;
                case 'Escape':
                    e.preventDefault();
                    menu.classList.add('hidden');
                    menu.previousElementSibling?.setAttribute('aria-expanded', 'false');
                    menu.previousElementSibling?.focus();
                    menu.removeEventListener('keydown', handleKeydown);
                    break;
            }
        }

        menu.addEventListener('keydown', handleKeydown);
    }

    function setupFocusTrap(modal) {
        const focusableSelector = 'button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

        function trapHandler(e) {
            if (e.key !== 'Tab') return;

            const focusableElements = modal.querySelectorAll(focusableSelector);
            if (focusableElements.length === 0) return;

            const firstFocusable = focusableElements[0];
            const lastFocusable = focusableElements[focusableElements.length - 1];

            if (e.shiftKey) {
                if (document.activeElement === firstFocusable) {
                    e.preventDefault();
                    lastFocusable.focus();
                }
            } else {
                if (document.activeElement === lastFocusable) {
                    e.preventDefault();
                    firstFocusable.focus();
                }
            }
        }

        modal.addEventListener('keydown', trapHandler);

        const firstFocusable = modal.querySelector(focusableSelector);
        if (firstFocusable) firstFocusable.focus();

        return () => modal.removeEventListener('keydown', trapHandler);
    }

    function openDialog(modal, onClose) {
        let opener = document.activeElement instanceof HTMLElement ? document.activeElement : null;
        const menu = opener ? opener.closest('.dropdown-menu') : null;
        if (menu && menu.previousElementSibling instanceof HTMLElement) {
            opener = menu.previousElementSibling;
        }
        let releaseTrap = null;
        modal.onclose = () => {
            modal.onclose = null;
            if (releaseTrap) releaseTrap();
            if (typeof onClose === 'function') {
                try {
                    onClose();
                } catch (err) {
                    console.error('[Users] dialog cleanup failed:', err);
                }
            }
            if (opener && opener.isConnected && typeof opener.focus === 'function') {
                opener.focus();
            }
        };
        if (!modal.open) modal.showModal();
        releaseTrap = setupFocusTrap(modal);
    }

    function bindCloseButtons(modal, ids) {
        ids.forEach((id) => {
            const btn = document.getElementById(id);
            if (btn) btn.onclick = () => modal.close();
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

        attachActionMenuListeners(container);

        container.querySelectorAll('.session-card-actions [data-action]').forEach(btn => {
            btn.addEventListener('click', () => {
                const action = btn.dataset.action;
                const username = btn.dataset.username;

                if (action === 'edit') {
                    editUser(username);
                } else if (action === 'devices') {
                    showUserDevices(username);
                } else if (action === 'history') {
                    showUserHistory(username);
                } else if (action === 'disable') {
                    disableUser(username);
                } else if (action === 'enable') {
                    enableUser(username);
                }
            });
        });
    }

    function announceToScreenReader(message) {
        const liveRegion = document.getElementById('users-live-region');
        if (liveRegion) {
            liveRegion.textContent = message;
        }
    }

    function updateFilterChips() {
        if (!tableManager) return;

        const searchFilter = document.getElementById('filter-search')?.value || '';
        const roleFilter = document.getElementById('filter-role')?.value || '';
        const statusFilter = document.getElementById('filter-status')?.value || '';

        const filters = {};

        if (searchFilter) {
            filters.search = { label: _('common.search', 'Search'), value: searchFilter, displayValue: searchFilter };
        }

        if (roleFilter) {
            const roleLabel = document.querySelector(`#filter-role option[value="${roleFilter}"]`)?.textContent || roleFilter;
            filters.role = { label: _('users.filter.role', 'Role'), value: roleFilter, displayValue: roleLabel };
        }

        if (statusFilter) {
            const statusLabel = document.querySelector(`#filter-status option[value="${statusFilter}"]`)?.textContent || statusFilter;
            filters.status = { label: _('users.col.status', 'Status'), value: statusFilter, displayValue: statusLabel };
        }

        tableManager.updateFilterChips(filters);
    }

    function filterUsers() {
        const searchFilter = document.getElementById('filter-search')?.value.toLowerCase() || '';
        const roleFilter = document.getElementById('filter-role')?.value || '';
        const statusFilter = document.getElementById('filter-status')?.value || '';

        let filtered = allUsers.filter(u => {
            if (!u) return false;
            const matchSearch = !searchFilter ||
                (u.username && u.username.toLowerCase().includes(searchFilter)) ||
                (u.display_name && u.display_name.toLowerCase().includes(searchFilter));
            const matchRole = !roleFilter || (u.roles && u.roles.includes(roleFilter));
            const matchStatus = !statusFilter ||
                (statusFilter === 'active' && u.is_active) ||
                (statusFilter === 'inactive' && !u.is_active);

            let matchPreset = true;
            if (tableManager?.currentPreset === 'admins') {
                matchPreset = u.roles && u.roles.includes('admin');
            } else if (tableManager?.currentPreset === 'active') {
                matchPreset = u.is_active;
            }

            return matchSearch && matchRole && matchStatus && matchPreset;
        });

        if (tableManager) {
            filtered = tableManager.sortData(filtered, getSortValue);
        }

        updateFilterChips();

        displayUsers(filtered);
    }

    function clearAllFilterInputs() {
        const filterSearch = document.getElementById('filter-search');
        const filterRole = document.getElementById('filter-role');
        const filterStatus = document.getElementById('filter-status');

        if (filterSearch) filterSearch.value = '';
        if (filterRole) filterRole.value = '';
        if (filterStatus) filterStatus.value = '';

        filterUsers();
    }

    function handleChipRemove(filterKey) {
        const filterMap = {
            search: 'filter-search',
            role: 'filter-role',
            status: 'filter-status'
        };

        const inputId = filterMap[filterKey];
        if (inputId) {
            const input = document.getElementById(inputId);
            if (input) {
                input.value = '';
                filterUsers();
            }
        }
    }

    function showUserBrowserSettings(username) {
        const modal = document.getElementById('user-policy-modal');
        if (!modal) return;
        modal.querySelector('#user-policy-name').textContent = username;
        const creatorsHost = document.getElementById('user-policy-creators');
        if (creatorsHost && window.CreatorLists) {
            window.CreatorLists.mount(creatorsHost, { scope: 'user', target: username });
        }
        const wordsHost = document.getElementById('user-policy-words');
        if (wordsHost && window.BlockedWords) {
            window.BlockedWords.mount(wordsHost, { scope: 'user', target: username });
        }
        mountDevtoolsToggle(username);
        bindCloseButtons(modal, ['btn-close-user-policy', 'btn-user-policy-close']);
        openDialog(modal);
    }

    async function mountDevtoolsToggle(username) {
        const old = document.getElementById('user-devtools-toggle');
        const status = document.getElementById('user-devtools-status');
        if (!old) return;
        const toggle = old.cloneNode(false);
        old.replaceWith(toggle);
        toggle.checked = false;
        toggle.disabled = true;
        if (status) status.textContent = '';
        const url = `${API_BASE}/users/${encodeURIComponent(username)}/browser-devtools`;
        try {
            const response = await apiCall(url, { surfaceErrors: false });
            const data = response.ok ? await response.json() : null;
            if (!document.contains(toggle)) return;
            if (!data) throw new Error(String(response.status));
            toggle.checked = !!data.enabled;
            toggle.disabled = false;
        } catch (_err) {
            if (status) status.textContent = _('users.devtools.loadFailed', 'Could not read the developer tools setting.');
            return;
        }
        toggle.addEventListener('change', async () => {
            const want = toggle.checked;
            toggle.disabled = true;
            try {
                const response = await apiCall(url, { method: 'PUT', body: JSON.stringify({ enabled: want }), surfaceErrors: false });
                if (!response.ok) throw new Error(String(response.status));
                if (status) {
                    status.textContent = want
                        ? _('users.devtools.on', 'Allowed. The person\'s GADNET Browsers get it at once; on Windows, in tabs opened from now on.')
                        : _('users.devtools.off', 'Not allowed. Open developer tools are closed.');
                }
            } catch (_err) {
                toggle.checked = !want;
                if (status) status.textContent = _('users.devtools.saveFailed', 'Could not save the developer tools setting.');
            } finally {
                toggle.disabled = false;
            }
        });
    }

    async function loadPolicyRoles() {
        if (policyRoles !== null) return;
        policyRolesRequest ??= apiCall(`${API_BASE}/roles`, { surfaceErrors: false })
            .then(async response => {
                if (!response.ok) return;
                const data = await response.json();
                if (Array.isArray(data.roles)) {
                    policyRoles = new Map(data.roles.map(role => [role.slug, role.name]));
                    if (policyRoles.size && pageActive && previousUsersJson !== null) filterUsers();
                }
            })
            .catch(err => console.warn('[Users] Could not load roles:', err))
            .finally(() => { policyRolesRequest = null; });
        await policyRolesRequest;
    }

    function fillPolicyRoleSelect(select, selected = []) {
        if (!select) return;
        const chosen = new Set(selected);
        const fragment = document.createDocumentFragment();
        policyRoles?.forEach((name, slug) => {
            const option = document.createElement('option');
            option.value = slug;
            option.textContent = name && name !== slug ? `${name} (${slug})` : slug;
            option.selected = chosen.has(slug);
            fragment.appendChild(option);
        });
        selected.filter(slug => !policyRoles?.has(slug)).forEach(slug => {
            const option = document.createElement('option');
            option.value = slug;
            option.textContent = _('users.roleMissing', '{slug} (missing)', { slug });
            option.selected = true;
            fragment.appendChild(option);
        });
        select.replaceChildren(fragment);
    }

    function selectedValues(select) {
        return select ? Array.from(select.selectedOptions).map(o => o.value).filter(Boolean) : [];
    }

    const USERNAME_RE = /^[a-z][a-z0-9_-]{2,49}$/;

    function toUsername(text) {
        return String(text || '')
            .replace(/[łŁ]/g, 'l')
            .normalize('NFD')
            .replace(/\p{M}/gu, '')
            .toLowerCase()
            .replace(/[\s.]+/g, '-')
            .replace(/[^a-z0-9_-]/g, '')
            .replace(/-{2,}/g, '-')
            .replace(/^[^a-z]+/, '')
            .slice(0, 50);
    }

    function setUsernameNote(text) {
        const note = document.getElementById('new-username-note');
        if (note) note.textContent = text || '';
    }

    function bindUsernameField(form) {
        const input = form?.querySelector('#new-username');
        const display = form?.querySelector('#new-display-name');
        if (!input) return;
        input.addEventListener('input', () => {
            input.dataset.touched = input.value ? '1' : '';
            const clean = toUsername(input.value);
            if (clean !== input.value) {
                input.value = clean;
                input.setSelectionRange(clean.length, clean.length);
                setUsernameNote(_('users.usernameAdjusted', 'Polish letters, spaces and special characters are replaced automatically.'));
            }
        });
        display?.addEventListener('input', () => {
            if (input.dataset.touched) return;
            input.value = toUsername(display.value).replace(/[-_]+$/, '');
        });
        form.addEventListener('reset', () => {
            input.dataset.touched = '';
            setUsernameNote('');
        });
    }

    async function showAddUserModal() {
        const modal = document.getElementById('add-user-modal');
        if (modal) {
            await loadPolicyRoles();
            if (!modal.isConnected) return;
            fillPolicyRoleSelect(document.getElementById('new-policy-roles'), []);
            openDialog(modal, () => document.getElementById('add-user-form')?.reset());
        }
    }

    function hideAddUserModal() {
        const modal = document.getElementById('add-user-modal');
        if (modal && modal.open) modal.close();
    }

    async function addUser(e) {
        e.preventDefault();

        const form = e.target;
        const username = toUsername(form.querySelector('#new-username')?.value).replace(/[-_]+$/, '');
        const displayName = (form.querySelector('#new-display-name')?.value || '').trim() || null;
        const role = form.querySelector('#new-role')?.value;
        const policy_roles = selectedValues(form.querySelector('#new-policy-roles'));

        if (!username) {
            showToast('error', _('users.error.usernameRequired', 'Username is required'));
            return;
        }
        if (!USERNAME_RE.test(username)) {
            showToast('error', _('users.error.usernameFormat', 'Username must be 3-50 characters: Latin letters a-z, digits, _ or -, starting with a letter. No spaces or Polish letters.'));
            form.querySelector('#new-username')?.focus();
            return;
        }

        try {
            const response = await apiCall(`${API_BASE}/users`, {
                method: 'POST',
                body: JSON.stringify({
                    username: username,
                    display_name: displayName,
                    roles: [role],
                    policy_roles
                })
            });

            if (response.ok) {
                const data = await response.json();
                showToast('success', _('users.toast.created', 'User "{user}" created successfully', { user: username }));

                if (syncManager) {
                    syncManager.notifyUserCreated(data.user || { username, display_name: displayName, roles: [role], policy_roles });
                }

                hideAddUserModal();
                invalidateUserCaches();
                loadUsers();
                loadStats();

                if (data.enrol_url) {
                    showEnrolLink(username, data.enrol_url, data.enrol_expires_at, data.enrol_guided_url);
                }
            } else {
                const error = await response.json();
                showToast('error', _('users.error.create', 'Failed to create user: {message}', { message: (window.extractError(error).message || _('common.unknownError', 'Unknown error')) }));
            }
        } catch (err) {
            console.error('Error creating user:', err);
            showToast('error', _('users.error.create', 'Failed to create user: {message}', { message: err.message }));
        }
    }

    async function editUser(username) {
        const user = allUsers.find(u => u.username === username);
        if (!user) {
            showToast('error', _('users.error.notFound', 'User not found'));
            return;
        }

        const modal = document.getElementById('edit-user-modal');
        const form = document.getElementById('edit-user-form');
        if (!modal || !form) return;

        await loadPolicyRoles();
        const fresh = form.cloneNode(true);
        form.replaceWith(fresh);
        const title = document.getElementById('edit-user-title');
        if (title) title.textContent = _('users.editTitle', 'Edit user: {user}', { user: username });
        const nameInput = fresh.querySelector('#edit-display-name');
        if (nameInput) nameInput.value = user.display_name || '';
        fillPolicyRoleSelect(fresh.querySelector('#edit-policy-roles'), user.policy_roles || []);

        const close = () => modal.close();
        const onSubmit = async (e) => {
            e.preventDefault();
            const payload = {
                display_name: nameInput ? nameInput.value : user.display_name,
                policy_roles: selectedValues(fresh.querySelector('#edit-policy-roles'))
            };
            try {
                const response = await apiCall(`${API_BASE}/users/${encodeURIComponent(username)}`, {
                    method: 'PATCH',
                    body: JSON.stringify(payload)
                });

                if (response.ok) {
                    showToast('success', _('users.toast.updated', 'User updated successfully'));
                    close();
                    invalidateUserCaches();
                    loadUsers();
                } else {
                    const error = await response.json();
                    showToast('error', _('users.error.update', 'Failed to update user: {message}', { message: (window.extractError(error).message || _('common.unknownError', 'Unknown error')) }));
                }
            } catch (err) {
                console.error('Error updating user:', err);
                showToast('error', _('users.error.update', 'Failed to update user: {message}', { message: err.message }));
            }
        };

        fresh.addEventListener('submit', onSubmit);
        fresh.querySelector('#btn-cancel-edit-user')?.addEventListener('click', close);
        bindCloseButtons(modal, ['btn-close-edit-user']);
        fresh.querySelector('#btn-user-browser-policy')?.addEventListener('click', () => showBrowserPolicy(username));
        fresh.querySelector('#btn-user-posture')?.addEventListener('click', () => window.GadnetPostureSettings?.open('user', username, username));
        fresh.querySelector('#btn-user-browsers-revoke-all')?.addEventListener('click', () => revokeAllBrowsers(username));

        openDialog(modal);
        loadUserBrowsers(username);
    }

    async function disableUser(username) {
        const confirmed = await DOMBuilder.confirm(
            _('users.confirmDisable.title', 'Disable User'),
            _('users.confirmDisable.body', 'Are you sure you want to disable user "{user}"? They will no longer be able to log in.', { user: username })
                + '\n\n' + _('users.confirm.browsersToo', 'Their paired GADNET Browsers are disconnected as well.'),
            { confirmText: _('users.action.disable', 'Disable'), type: 'danger', dangerous: true }
        );

        if (!confirmed) return;

        try {
            const response = await apiCall(`${API_BASE}/users/${encodeURIComponent(username)}/disable`, {
                method: 'POST'
            });

            if (response.ok) {
                showToast('success', _('users.toast.disabled', 'User disabled successfully'));

                if (syncManager) {
                    syncManager.notifyUserDisabled(username);
                }

                if (tableManager) {
                    tableManager.selectedItems.delete(username);
                }
                invalidateUserCaches();
                loadUsers();
                loadStats();
            } else {
                const error = await response.json();
                showToast('error', _('users.error.disable', 'Failed to disable user: {message}', { message: (window.extractError(error).message || _('common.unknownError', 'Unknown error')) }));
            }
        } catch (err) {
            console.error('Error disabling user:', err);
            showToast('error', _('users.error.disable', 'Failed to disable user: {message}', { message: err.message }));
        }
    }

    async function enableUser(username) {
        try {
            const response = await apiCall(`${API_BASE}/users/${encodeURIComponent(username)}/enable`, {
                method: 'POST'
            });

            if (response.ok) {
                showToast('success', _('users.toast.enabled', 'User enabled'));
                invalidateUserCaches();
                loadUsers();
                loadStats();
            } else {
                const error = await response.json();
                showToast('error', _('users.error.enable', 'Failed to enable user: {message}', { message: (window.extractError(error).message || _('common.unknownError', 'Unknown error')) }));
            }
        } catch (err) {
            console.error('Error enabling user:', err);
            showToast('error', _('users.error.enable', 'Failed to enable user: {message}', { message: err.message }));
        }
    }

    async function deleteUser(username) {
        const confirmed = await DOMBuilder.confirm(
            _('users.confirmDelete.title', 'Delete User'),
            _('users.confirmDelete.body', 'This permanently erases user "{user}", all credentials, and all sessions. This cannot be undone.\n\nContinue?', { user: username })
                + '\n\n' + _('users.confirm.browsersToo', 'Their paired GADNET Browsers are disconnected as well.'),
            { confirmText: _('users.confirmDelete.confirm', 'Delete permanently'), type: 'danger', dangerous: true }
        );
        if (!confirmed) return;

        try {
            const response = await apiCall(`${API_BASE}/users/${encodeURIComponent(username)}`, {
                method: 'DELETE'
            });
            if (response.ok) {
                showToast('success', _('users.toast.deleted', 'User "{user}" deleted', { user: username }));
                if (tableManager) tableManager.selectedItems.delete(username);
                invalidateUserCaches();
                loadUsers();
                loadStats();
            } else {
                const error = await response.json();
                showToast('error', _('users.error.delete', 'Failed to delete user: {message}', { message: (window.extractError(error).message || _('common.unknownError', 'Unknown error')) }));
            }
        } catch (err) {
            console.error('Error deleting user:', err);
            showToast('error', _('users.error.delete', 'Failed to delete user: {message}', { message: err.message }));
        }
    }

    function showEnrolLink(username, url, expiresAt, guidedUrl) {
        const modal = document.getElementById('enrol-link-modal');
        if (!modal) return;
        const title = document.getElementById('enrol-link-title');
        if (title) title.textContent = _('users.enrolTitle', 'Passkey setup link: {user}', { user: username });
        const shareUrl = guidedUrl || url;
        const input = document.getElementById('enrol-link-url');
        if (input) input.value = shareUrl;
        const secureField = document.getElementById('enrol-link-secure-field');
        const secureInput = document.getElementById('enrol-link-secure-url');
        const secureCopy = document.getElementById('btn-copy-enrol-link-secure');
        const secureUrl = guidedUrl && url?.startsWith('https://') ? url : '';
        if (secureField) secureField.hidden = !secureUrl;
        if (secureInput) secureInput.value = secureUrl;
        const cert = document.getElementById('enrol-link-cert');
        if (cert) {
            let host = '';
            try {
                host = new URL(url).hostname;
            } catch (_) {
                host = '';
            }
            cert.textContent = guidedUrl
                ? _('users.enrolGuidedHint', 'The code opens the setup page on the phone: it installs the router certificate first, then creates the passkey.')
                    + ' ' + _('users.enrolApproveFirst', 'Approve the device on the network first: a device waiting for approval cannot open that page. A computer scans the code with the Scan a QR code button on the secure onboarding address.')
                : (host
                    ? _('users.enrolCertHint', 'The phone must trust this router first: on that phone open {url}, install the router certificate, then scan this code.', { url: `http://onboarding.${host}` })
                    : '');
        }
        const expiry = document.getElementById('enrol-link-expiry');
        if (expiry) {
            expiry.textContent = expiresAt
                ? _('users.enrolValidUntil', 'Valid until {time}.', { time: new Date(expiresAt).toLocaleTimeString() })
                : '';
        }
        const qr = document.getElementById('enrol-link-qr');
        if (qr) {
            qr.replaceChildren();
            if (typeof QRCode !== 'undefined') {
                new QRCode(qr, {
                    text: shareUrl,
                    width: 220,
                    height: 220,
                    colorDark: '#000000',
                    colorLight: '#ffffff',
                    correctLevel: QRCode.CorrectLevel.M
                });
            }
        }
        bindCloseButtons(modal, ['btn-enrol-link-done', 'btn-close-enrol-link']);
        const copyBtn = document.getElementById('btn-copy-enrol-link');
        function bindCopy(button, field, value) {
            if (!button) return;
            button.onclick = value ? async () => {
                try {
                    await navigator.clipboard.writeText(value);
                    showToast('success', _('users.toast.linkCopied', 'Link copied'));
                } catch (_) {
                    field?.select();
                }
            } : null;
        }
        bindCopy(copyBtn, input, shareUrl);
        bindCopy(secureCopy, secureInput, secureUrl);
        openDialog(modal, () => {
            if (input) input.value = '';
            if (secureInput) secureInput.value = '';
            if (qr) qr.replaceChildren();
            if (copyBtn) copyBtn.onclick = null;
            if (secureCopy) secureCopy.onclick = null;
        });
    }

    async function showBrowserInstall(pairing) {
        const modal = document.getElementById('browser-install-modal');
        if (!modal) return;
        const input = document.getElementById('browser-install-url');
        const qr = document.getElementById('browser-install-qr');
        const statusEl = document.getElementById('browser-install-status');
        const codeSection = document.getElementById('browser-code-section');
        const codeInput = document.getElementById('browser-code-value');

        let data = null;
        try {
            const response = await fetch('/browser-install/apps/latest.json', { credentials: 'same-origin' });
            if (response.ok) data = await response.json();
        } catch (_) {
            data = null;
        }
        const host = data?.setup?.onboarding_host || '';
        const url = host ? `http://${host}/` : '';
        if (input) input.value = url;
        const openLink = document.getElementById('browser-install-open');
        if (openLink) {
            const port = data?.setup?.api_port;
            const secureUrl = host && port ? `https://${host}:${port}/` : '';
            openLink.hidden = !secureUrl;
            openLink.href = secureUrl || '#';
            openLink.textContent = secureUrl;
        }
        if (qr) {
            qr.replaceChildren();
            if (url && typeof QRCode !== 'undefined') {
                new QRCode(qr, {
                    text: url,
                    width: 220,
                    height: 220,
                    colorDark: '#000000',
                    colorLight: '#ffffff',
                    correctLevel: QRCode.CorrectLevel.M
                });
            }
        }
        if (statusEl) {
            const platforms = Object.keys(data?.apps || {});
            statusEl.textContent = platforms.length
                ? _('users.browserInstallers', 'Installers on this router: {list}.', {
                    list: platforms.map((p) => `${p} ${data.apps[p].version}`).join(', ')
                })
                : _('users.browserNoInstallers', 'This router has no installer yet. Check for updates in Settings > System updates: the installers arrive with the router updates.');
        }
        const anchorSection = document.getElementById('browser-anchor-section');
        const setupQr = document.getElementById('browser-setup-qr');
        const caInput = document.getElementById('browser-ca-fingerprint');
        const caHex = String(data?.setup?.ca_sha256 || '').toUpperCase();
        const setupUri = data?.setup_uri || '';
        if (anchorSection) anchorSection.hidden = !caHex && !setupUri;
        if (caInput) caInput.value = (caHex.match(/.{1,4}/g) || []).join(' ');
        if (setupQr) {
            setupQr.replaceChildren();
            if (setupUri && typeof QRCode !== 'undefined') {
                new QRCode(setupQr, {
                    text: setupUri,
                    width: 220,
                    height: 220,
                    colorDark: '#000000',
                    colorLight: '#ffffff',
                    correctLevel: QRCode.CorrectLevel.M
                });
            }
        }
        if (codeSection) codeSection.hidden = !pairing;
        if (pairing) {
            const intro = document.getElementById('browser-code-intro');
            if (intro) {
                intro.textContent = _('users.browserCodeIntro', 'For {user}: enter this code in the GADNET Browser instead of signing in with a passkey.', { user: pairing.username });
            }
            if (codeInput) codeInput.value = pairing.code;
            const vaultNote = document.getElementById('browser-code-vault-note');
            if (vaultNote) {
                vaultNote.hidden = pairing.vault_opens_with_code !== false;
                vaultNote.textContent = vaultNote.hidden
                    ? ''
                    : _('users.browserCodeVaultNote', 'This code connects the browser. Their saved passwords and history stay locked until they sign in with their own passkey.');
            }
            const expiry = document.getElementById('browser-code-expiry');
            if (expiry) {
                expiry.textContent = pairing.expires_at
                    ? _('users.enrolValidUntil', 'Valid until {time}.', { time: new Date(pairing.expires_at).toLocaleTimeString() })
                    : '';
            }
        }
        bindCloseButtons(modal, ['btn-browser-install-done', 'btn-close-browser-install']);
        openDialog(modal, () => {
            if (codeInput) codeInput.value = '';
            if (codeSection) codeSection.hidden = true;
            if (qr) qr.replaceChildren();
            if (setupQr) setupQr.replaceChildren();
        });
    }

    async function issueBrowserCode(username) {
        const confirmed = await DOMBuilder.confirm(
            _('users.browserCode.confirmTitle', 'New GADNET Browser pairing code'),
            _('users.browserCode.confirmBody', 'Show a new one-time pairing code for "{user}"? A code shown earlier stops working.', { user: username }),
            { confirmText: _('users.browserCode.confirmButton', 'Show new code') }
        );
        if (!confirmed) return;
        const response = await apiCall(`${API_BASE}/users/${encodeURIComponent(username)}/browser-code`, {
            method: 'POST',
            body: {}
        });
        if (!response.ok) return;
        const data = await response.json();
        if (data.code) {
            showBrowserInstall({
                username,
                code: data.code,
                expires_at: data.expires_at,
                vault_opens_with_code: data.vault_opens_with_code
            });
        }
    }

    function showBrowserProfileCode(username) {
        const modal = document.getElementById('browser-profile-code-modal');
        const code = document.getElementById('browser-profile-code-value');
        const repeated = document.getElementById('browser-profile-code-repeat');
        const save = document.getElementById('browser-profile-code-save');
        const clear = document.getElementById('browser-profile-code-clear');
        if (!modal || !code || !repeated || !save) return;
        const invocation = {};
        modal.profileCodeInvocation = invocation;
        document.getElementById('browser-profile-code-user').textContent = username;
        code.value = repeated.value = '';
        save.disabled = false;
        save.onclick = async () => {
            if (!/^[0-9]{8,12}$/.test(code.value)) {
                showToast('error', _('users.profileCode.format', 'Use 8 to 12 digits, different from the Windows PIN.')); return;
            }
            if (code.value !== repeated.value) {
                showToast('error', _('users.profileCode.mismatch', 'The two codes do not match.')); return;
            }
            save.disabled = true;
            try {
                const response = await apiCall(`${API_BASE}/users/${encodeURIComponent(username)}/browser-profile-code`, {method:'PUT',body:JSON.stringify({code:code.value})});
                if (modal.profileCodeInvocation !== invocation) return;
                code.value = repeated.value = '';
                if (response.ok) {
                    modal.close();
                    showToast('success', _('users.profileCode.saved', 'Temporary GADNET code saved. This person must replace it with their own code at next sign-in.'));
                }
            } finally { if (modal.profileCodeInvocation === invocation) save.disabled = false; }
        };
        if (clear) {
            clear.disabled = false;
            clear.onclick = async () => {
                clear.disabled = save.disabled = true;
                try {
                    const response = await apiCall(`${API_BASE}/users/${encodeURIComponent(username)}/browser-profile-code`, {method:'DELETE'});
                    if (modal.profileCodeInvocation !== invocation) return;
                    if (response.ok) {
                        code.value = repeated.value = '';
                        modal.close();
                        showToast('success', _('users.profileCode.cleared', 'GADNET code removed. This person sets a new one at their next passkey sign-in.'));
                    }
                } finally { if (modal.profileCodeInvocation === invocation) clear.disabled = save.disabled = false; }
            };
        }
        bindCloseButtons(modal, ['browser-profile-code-close']);
        openDialog(modal, () => { if (modal.profileCodeInvocation === invocation) { modal.profileCodeInvocation = null; code.value = repeated.value = ''; save.onclick = null; if (clear) clear.onclick = null; } });
    }

    function showMemberCertificate(username) {
        const modal = document.getElementById('member-cert-modal');
        if (!modal) return;
        const form = document.getElementById('member-cert-form');
        const pin = document.getElementById('member-cert-pin');
        const confirmPin = document.getElementById('member-cert-pin-confirm');
        const result = document.getElementById('member-cert-result');
        const passphrase = document.getElementById('member-cert-passphrase');
        const expiry = document.getElementById('member-cert-expiry');
        const generate = document.getElementById('btn-member-cert-generate');
        const copyBtn = document.getElementById('btn-copy-member-cert-passphrase');
        const intro = document.getElementById('member-cert-intro');

        const reset = () => {
            if (pin) pin.value = '';
            if (confirmPin) confirmPin.value = '';
            if (passphrase) passphrase.value = '';
            if (expiry) expiry.textContent = '';
            if (result) result.hidden = true;
            if (form) form.hidden = false;
            if (generate) {
                generate.hidden = false;
                generate.disabled = false;
                generate.onclick = null;
            }
            if (copyBtn) copyBtn.onclick = null;
        };
        reset();
        if (intro) {
            intro.textContent = _('users.memberCert.intro', 'For {user}: a certificate file for their device and a PIN. Together they sign in to the GADNET Browser without a passkey.', { user: username });
        }

        if (generate) {
            generate.onclick = async () => {
                const value = (pin?.value || '').trim();
                if (!/^[0-9]{6,12}$/.test(value)) {
                    showToast('error', _('users.memberCert.pinFormat', 'The PIN must be 6 to 12 digits.'));
                    pin?.focus();
                    return;
                }
                if (value !== (confirmPin?.value || '').trim()) {
                    showToast('error', _('users.memberCert.pinMismatch', 'The two PINs do not match.'));
                    confirmPin?.focus();
                    return;
                }
                generate.disabled = true;
                const response = await apiCall(`${API_BASE}/users/${encodeURIComponent(username)}/member-certificate`, {
                    method: 'POST',
                    body: JSON.stringify({ pin: value })
                });
                if (pin) pin.value = '';
                if (confirmPin) confirmPin.value = '';
                if (!response.ok) {
                    generate.disabled = false;
                    return;
                }
                const data = await response.json();
                if (!data || !data.p12_b64) {
                    generate.disabled = false;
                    return;
                }
                _downloadP12(data.p12_b64, data.filename || 'gadnet-member.p12');
                if (form) form.hidden = true;
                generate.hidden = true;
                if (passphrase) passphrase.value = data.passphrase || '';
                if (expiry) {
                    expiry.textContent = data.expires_at
                        ? _('users.memberCert.validUntil', 'The certificate is valid until {date}.', { date: new Date(data.expires_at).toLocaleDateString() })
                        : '';
                }
                if (result) result.hidden = false;
                if (copyBtn) {
                    copyBtn.onclick = async () => {
                        try {
                            await navigator.clipboard.writeText(passphrase?.value || '');
                            showToast('success', _('users.memberCert.copied', 'Passphrase copied'));
                        } catch (_) {
                            passphrase?.select();
                        }
                    };
                }
                loadUsers();
            };
        }
        bindCloseButtons(modal, ['btn-member-cert-cancel', 'btn-close-member-cert']);
        openDialog(modal, reset);
    }

    function _downloadP12(b64, filename) {
        const raw = atob(b64);
        const bytes = new Uint8Array(raw.length);
        for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
        if (window.GadnetP12Export && typeof window.GadnetP12Export.triggerDownload === 'function') {
            window.GadnetP12Export.triggerDownload(bytes, filename, 'application/x-pkcs12');
            return;
        }
        const url = URL.createObjectURL(new Blob([bytes], { type: 'application/x-pkcs12' }));
        const a = document.createElement('a');
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        setTimeout(() => { URL.revokeObjectURL(url); }, 60000);
    }

    async function issueEnrolLink(username) {
        const response = await apiCall(`${API_BASE}/users/${encodeURIComponent(username)}/enrol-link`, {
            method: 'POST'
        });
        if (!response.ok) return;
        const data = await response.json();
        if (data.enrol_url) showEnrolLink(username, data.enrol_url, data.enrol_expires_at, data.enrol_guided_url);
    }

    async function loadGuardianRequests() {
        const list = document.getElementById('guardian-requests');
        if (!list) return;
        const response = await apiCall(`${API_BASE}/guardian/requests`, { surfaceErrors: false });
        if (!list.isConnected) return;
        const status = document.getElementById('guardian-load-status');
        if (!response.ok) {
            status.textContent = status.dataset.error;
            status.hidden = false;
            return;
        }
        const data = await response.json();
        const requests = data.requests || [];
        status.hidden = true;
        window.UsersAccess?.setPendingCount(requests.length);
        const maxMinutes = data.max_grant_minutes || 1440;
        const key = JSON.stringify([maxMinutes, requests.map(r => r.request_id)]);
        if (key === guardianRenderedKey) return;
        const wasEmpty = !list.childElementCount;
        guardianRenderedKey = key;
        list.replaceChildren();
        const choices = [15, 30, 60, 120, 240, 1440].filter(m => m <= maxMinutes);
        if (!choices.length) choices.push(maxMinutes);
        requests.forEach(req => list.appendChild(guardianItem(req, choices, list)));
        if (wasEmpty && requests.length) {
            announceGuardian(_('users.guardian.newRequests',
                '{count, plural, one {# unlock request is waiting} other {# unlock requests are waiting}}',
                { count: requests.length }));
        }
    }

    function guardianDurationLabel(minutes) {
        return minutes >= 60 && minutes % 60 === 0
            ? _('users.guardian.hours', '{count, plural, one {# hour} other {# hours}}', { count: minutes / 60 })
            : _('users.guardian.minutes', '{count, plural, one {# minute} other {# minutes}}', { count: minutes });
    }

    function guardianSubject(req) {
        if (!req.target || !req.target_type || req.target_type === 'domain') return req.domain;
        const kinds = {
            youtube_channel: _('users.guardian.kind.channel', 'channel'),
            youtube_video: _('users.guardian.kind.video', 'video'),
            social_handle: _('users.guardian.kind.profile', 'profile'),
        };
        return _('users.guardian.entrySubject', '{kind} {item} on {domain}',
            { kind: kinds[req.target_type] || req.target_type, item: req.target, domain: req.domain });
    }

    function guardianItem(req, choices, list) {
        const li = document.createElement('li');
        li.className = 'guardian-request';
        const title = document.createElement('h3');
        title.textContent = guardianSubject(req);
        const details = document.createElement('dl');
        details.className = 'guardian-request__details';
        const submitted = document.createElement('time');
        const date = req.created_at ? new Date(req.created_at) : null;
        if (date && Number.isFinite(date.getTime())) {
            submitted.dateTime = date.toISOString();
            submitted.textContent = window.GadnetFormat.dateTime(date, { dateStyle: 'medium', timeStyle: 'medium' });
        }
        for (const [label, value, className] of [
            [list.dataset.msgRequester, req.username, ''],
            [list.dataset.msgSubmitted, submitted.dateTime ? submitted : '—', ''],
            [list.dataset.msgReason, req.reason?.trim() || list.dataset.msgNoReason, 'guardian-request__reason'],
        ]) {
            const field = document.createElement('div');
            field.className = className;
            const term = document.createElement('dt');
            term.textContent = label;
            const description = document.createElement('dd');
            description.append(value);
            field.append(term, description);
            details.append(field);
        }

        const selectId = `guardian-minutes-${req.request_id}`;
        const label = document.createElement('label');
        label.className = 'guardian-item__label';
        label.htmlFor = selectId;
        label.textContent = list.dataset.msgDuration || _('users.guardian.duration', 'Open for');
        const minutes = document.createElement('select');
        minutes.id = selectId;
        choices.forEach(m => {
            const o = document.createElement('option');
            o.value = String(m);
            o.textContent = guardianDurationLabel(m);
            if (m === 60) o.selected = true;
            minutes.appendChild(o);
        });

        const approve = document.createElement('button');
        approve.type = 'button';
        approve.className = 'btn btn-sm btn-primary';
        approve.textContent = list.dataset.msgApprove || _('users.guardian.approve', 'Approve');
        approve.setAttribute('aria-label', _('users.guardian.approveNamed', 'Approve {domain} for {user}',
            { domain: guardianSubject(req), user: req.username }));
        const deny = document.createElement('button');
        deny.type = 'button';
        deny.className = 'btn btn-sm btn-secondary';
        deny.textContent = list.dataset.msgDeny || _('users.guardian.deny', 'Deny');
        deny.setAttribute('aria-label', _('users.guardian.denyNamed', 'Deny {domain} for {user}',
            { domain: guardianSubject(req), user: req.username }));

        const controls = [minutes, approve, deny];
        approve.addEventListener('click', () => decideGuardianRequest(req, true, minutes.value, controls));
        deny.addEventListener('click', () => decideGuardianRequest(req, false, null, controls));
        const duration = document.createElement('div');
        duration.className = 'guardian-request__duration';
        duration.append(label, minutes);
        const actions = document.createElement('div');
        actions.className = 'guardian-request__actions';
        actions.append(duration, approve, deny);
        const body = document.createElement('div');
        body.className = 'guardian-request__body';
        body.append(details, actions);
        li.append(title, body);
        return li;
    }

    function announceGuardian(message) {
        const region = document.getElementById('guardian-status');
        if (region) region.textContent = message;
    }

    async function decideGuardianRequest(req, approve, minutes, controls) {
        if (approve) {
            const mins = parseInt(minutes, 10);
            const entry = req.target && req.target_type && req.target_type !== 'domain';
            const confirmed = await DOMBuilder.confirm(
                entry
                    ? _('users.guardian.confirmEntryTitle', 'Open one blocked item')
                    : _('users.guardian.confirmTitle', 'Open a blocked site'),
                entry
                    ? _('users.guardian.confirmEntryBody',
                        'Unblocks {item} for {user} for {duration}, in their GADNET Browser only. Every other filter on {domain} keeps working for them.',
                        { item: guardianSubject(req), user: req.username, domain: req.domain, duration: guardianDurationLabel(mins) })
                    : _('users.guardian.confirmBody',
                        'Unblocks {domain} for {user} for {duration}. For that time every GADNET Browser filter on this site is lifted for this person (blocked words and creators too), and the router stops blocking it for them. It never opens on a device they share with someone else.',
                        { domain: req.domain, user: req.username, duration: guardianDurationLabel(mins) }),
                { confirmText: _('users.guardian.approve', 'Approve') }
            );
            if (!confirmed) return;
        }
        controls.forEach(el => { el.disabled = true; });
        const path = `${API_BASE}/guardian/requests/${encodeURIComponent(req.request_id)}/${approve ? 'approve' : 'deny'}`;
        let ok = false;
        try {
            const response = await apiCall(path, {
                method: 'POST',
                body: JSON.stringify(approve ? { minutes: parseInt(minutes, 10) } : {})
            });
            ok = response.ok;
        } finally {
            if (!ok) controls.forEach(el => { if (el.isConnected) el.disabled = false; });
        }
        if (!ok) return;
        const message = approve
            ? _('users.guardian.approved', 'Request approved')
            : _('users.guardian.denied', 'Request denied');
        showToast('success', message);
        announceGuardian(message);
        guardianRenderedKey = null;
        loadGuardianRequests();
        window.UsersAccess?.refreshMessages();
    }

    function startGuardianRefresh() {
        if (guardianInterval) return;
        guardianInterval = setInterval(() => {
            if (pageActive && !document.hidden) loadGuardianRequests();
        }, GUARDIAN_REFRESH_MS);
    }

    function stopGuardianRefresh() {
        if (guardianInterval) {
            clearInterval(guardianInterval);
            guardianInterval = null;
        }
    }

    let browsersSeq = 0;
    let previewSeq = 0;

    function formatWhen(iso, fallback) {
        if (!iso) return fallback;
        const d = new Date(iso);
        return Number.isNaN(d.getTime()) ? fallback : d.toLocaleString();
    }

    function setBrowsersStatus(message) {
        const el = document.getElementById('edit-user-browsers-status');
        if (el) el.textContent = message;
    }

    async function loadUserBrowsers(username) {
        const list = document.getElementById('edit-user-browsers');
        const revokeAll = document.getElementById('btn-user-browsers-revoke-all');
        if (!list) return;
        const seq = ++browsersSeq;
        list.setAttribute('aria-busy', 'true');
        list.replaceChildren();
        if (revokeAll) revokeAll.hidden = true;
        setBrowsersStatus(_('users.browsers.loading', 'Loading paired browsers...'));
        const response = await apiCall(`${API_BASE}/users/${encodeURIComponent(username)}/browsers`, { surfaceErrors: false });
        if (seq !== browsersSeq || !list.isConnected) return;
        list.removeAttribute('aria-busy');
        if (!response.ok) {
            const error = await response.json();
            setBrowsersStatus(_('users.browsers.loadFailed', 'Could not load the paired browsers: {message}',
                { message: (window.extractError ? window.extractError(error).message : error.detail) || _('common.unknownError', 'Unknown error') }));
            return;
        }
        const data = await response.json();
        const sessions = Array.isArray(data.sessions) ? data.sessions : [];
        if (!sessions.length) {
            setBrowsersStatus(_('users.browsers.none', 'No GADNET Browser is paired for this person.'));
            return;
        }
        setBrowsersStatus(_('users.browsers.count', '{count, plural, one {# paired browser} other {# paired browsers}}', { count: sessions.length }));
        if (revokeAll) revokeAll.hidden = false;
        sessions.forEach(session => {
            const label = session.device_label || _('users.browsers.unnamed', 'Unnamed device');
            const li = document.createElement('li');
            li.className = 'guardian-item user-browser-item';
            const text = document.createElement('div');
            text.className = 'user-browser-item__text';
            const name = document.createElement('strong');
            name.textContent = label;
            const meta = document.createElement('span');
            meta.className = 'form-hint';
            meta.textContent = _('users.browsers.meta', 'Paired {paired} · last seen {seen} · {ip}', {
                paired: formatWhen(session.created_at, '-'),
                seen: formatWhen(session.last_seen_at, _('users.never', 'Never')),
                ip: session.last_seen_ip || '-'
            });
            text.append(name, meta);
            const health = document.createElement('span'); health.className = 'form-hint';
            const healthLabels = {
                compliant: _('posture.compliant', 'Device security: requirements met'),
                noncompliant: _('posture.noncompliant', 'Device security: requirements not met'),
                stale: _('posture.stale', 'Device security: report expired'),
                unknown: _('posture.unknown', 'Device security: no current report')
            };
            health.textContent = healthLabels[session.posture?.status] || healthLabels.unknown;
            text.appendChild(health);
            const call = session.call_protection;
            if (call) {
                const callLine = document.createElement('span');
                callLine.className = 'form-hint';
                callLine.textContent = call.status === 'active'
                    ? _('users.browsers.callProtectionActive', 'Call protection: on')
                    : _('users.browsers.callProtectionStale',
                        'Call protection: not reporting for {minutes} min - the phone may have closed the app',
                        { minutes: Math.round((call.last_report_seconds || 0) / 60) });
                text.appendChild(callLine);
            }
            const revoke = document.createElement('button');
            revoke.type = 'button';
            revoke.className = 'btn btn-sm btn-danger';
            revoke.textContent = _('users.browsers.disconnect', 'Disconnect');
            revoke.setAttribute('aria-label', _('users.browsers.disconnectNamed', 'Disconnect {device}', { device: label }));
            revoke.addEventListener('click', () => revokeBrowser(username, session.session_id, label, revoke));
            li.append(text, revoke);
            list.appendChild(li);
        });
    }

    async function revokeBrowser(username, sessionId, label, button) {
        const confirmed = await DOMBuilder.confirm(
            _('users.browsers.confirmOneTitle', 'Disconnect this GADNET Browser'),
            _('users.browsers.confirmOneBody',
                'Disconnect "{device}" of {user}? It signs out at once. On a device limited to the GADNET Browser that means no web until the browser is paired again with a passkey or a new pairing code.',
                { device: label, user: username }),
            { confirmText: _('users.browsers.disconnect', 'Disconnect'), type: 'danger', dangerous: true }
        );
        if (!confirmed) return;
        if (button) button.disabled = true;
        const response = await apiCall(
            `${API_BASE}/users/${encodeURIComponent(username)}/browsers/${encodeURIComponent(sessionId)}`,
            { method: 'DELETE' }
        );
        if (!response.ok) {
            if (button && button.isConnected) button.disabled = false;
            return;
        }
        showToast('success', _('users.browsers.disconnected', 'GADNET Browser disconnected'));
        loadUserBrowsers(username);
    }

    async function revokeAllBrowsers(username) {
        const confirmed = await DOMBuilder.confirm(
            _('users.browsers.confirmAllTitle', 'Disconnect all GADNET Browsers'),
            _('users.browsers.confirmAllBody',
                'Disconnect every GADNET Browser of {user}? They all sign out at once. On devices limited to the GADNET Browser that means no web until a browser is paired again.',
                { user: username }),
            { confirmText: _('users.browsers.disconnectAll', 'Disconnect all'), type: 'danger', dangerous: true }
        );
        if (!confirmed) return;
        const button = document.getElementById('btn-user-browsers-revoke-all');
        if (button) button.disabled = true;
        const response = await apiCall(`${API_BASE}/users/${encodeURIComponent(username)}/browsers`, { method: 'DELETE' });
        if (button && button.isConnected) button.disabled = false;
        if (!response.ok) return;
        const data = await response.json();
        showToast('success', _('users.browsers.disconnectedAll',
            '{count, plural, =0 {No GADNET Browser was paired} one {# GADNET Browser disconnected} other {# GADNET Browsers disconnected}}',
            { count: data.revoked || 0 }));
        loadUserBrowsers(username);
    }

    const PREVIEW_LIST_LIMIT = 50;

    function previewSection(host, title) {
        const section = document.createElement('section');
        section.className = 'browser-policy__section';
        const h = document.createElement('h3');
        h.className = 'form-section-title';
        h.textContent = title;
        section.appendChild(h);
        host.appendChild(section);
        return section;
    }

    function previewFacts(section, rows) {
        const dl = document.createElement('dl');
        dl.className = 'browser-policy__facts';
        rows.forEach(([term, value]) => {
            const fact = document.createElement('div');
            const dt = document.createElement('dt');
            dt.textContent = term;
            const dd = document.createElement('dd');
            dd.textContent = value;
            fact.append(dt, dd);
            dl.appendChild(fact);
        });
        section.appendChild(dl);
    }

    function previewEntries(section, title, entries, describe, showEntries = false) {
        const items = Array.isArray(entries) ? entries : [];
        const collapsible = items.length > 0 && !showEntries;
        const group = document.createElement(collapsible ? 'details' : 'div');
        group.className = 'browser-policy__group';
        const label = document.createElement(collapsible ? 'summary' : 'div');
        label.className = 'browser-policy__label';
        const name = document.createElement('span');
        name.textContent = title;
        const count = document.createElement('span');
        count.className = 'browser-policy__count';
        count.textContent = String(items.length);
        label.append(name, count);
        group.appendChild(label);
        section.appendChild(group);
        if (!items.length) return;
        const ul = document.createElement('ul');
        ul.className = 'browser-policy__entries';
        items.slice(0, PREVIEW_LIST_LIMIT).forEach(entry => {
            const li = document.createElement('li');
            li.textContent = describe ? describe(entry) : String(entry);
            ul.appendChild(li);
        });
        group.appendChild(ul);
        if (items.length > PREVIEW_LIST_LIMIT) {
            const more = document.createElement('p');
            more.className = 'form-hint';
            more.textContent = _('users.preview.more', 'and {count} more', { count: items.length - PREVIEW_LIST_LIMIT });
            group.appendChild(more);
        }
    }

    const yesNo = (v) => (v ? _('common.yes', 'Yes') : _('common.no', 'No'));

    const BROWSER_MODE_LABELS = {
        router_only: () => _('roles.mode.routerOnly', 'Router only'),
        browser: () => _('roles.mode.browser', 'GADNET Browser'),
        guard: () => _('roles.mode.guard', 'Guard mode')
    };

    const MATCH_LABELS = {
        url: () => _('users.preview.match.url', 'URL'),
        metadata: () => _('users.preview.match.metadata', 'page metadata'),
        text: () => _('users.preview.match.text', 'page content')
    };

    function renderBrowserPolicy(host, snap, grants, blocks) {
        host.replaceChildren();
        const roleName = slug => policyRoles?.get(slug) || slug;
        const defaults = snap.role_defaults || {};
        const matchList = (arr) => (Array.isArray(arr) && arr.length
            ? arr.map(m => (MATCH_LABELS[m] ? MATCH_LABELS[m]() : m)).join(', ')
            : '-');

        const general = previewSection(host, _('users.preview.general', 'General'));
        const gateway = snap.gateway || null;
        previewFacts(general, [
            [_('users.preview.roles', 'Roles'), (snap.roles || []).map(roleName).join(', ') || _('users.preview.noRoles', 'None (unrestricted adult)')],
            [_('users.preview.mode', 'Browser mode'), BROWSER_MODE_LABELS[defaults.browser_mode] ? BROWSER_MODE_LABELS[defaults.browser_mode]() : (defaults.browser_mode || '-')],
            [_('users.preview.browserOnlyDefault', 'New devices limited to the GADNET Browser'), yesNo(defaults.browser_only_default)],
            [_('users.preview.keywordMatch', 'Keyword rules match'), matchList(defaults.keyword_match_default)],
            [_('users.preview.blockPage', 'Block page'), defaults.block_page_style === 'large'
                ? _('users.preview.blockPageLarge', 'Large type') : _('users.preview.blockPageStandard', 'Standard')],
            [_('users.preview.guardianAsk', '"Ask a guardian" on block pages'), yesNo(defaults.guardian_ask !== false)],
            [_('users.preview.safeSearch', 'SafeSearch'), yesNo(snap.safe_search)],
            [_('users.preview.gateway', 'Browser gateway'), gateway
                ? (gateway.enabled
                    ? _('users.preview.gatewayOn', 'On ({host}:{port})', { host: gateway.host || '-', port: gateway.port || '-' })
                    : _('users.preview.gatewayOff', 'Off'))
                : '-'],
            ...(snap.language ? [[_('users.preview.language', 'Language'), String(snap.language)]] : []),
            [_('users.preview.version', 'Policy version'), `${snap.version || '-'} (${formatWhen(snap.generated_at, '-')})`]
        ]);

        const blocking = previewSection(host, _('users.preview.blocking', 'Blocking rules'));
        previewEntries(blocking, _('users.preview.categories', 'DNS categories set to block'), snap.blocked_categories,
            category => String(category).replace(/_/g, ' '), true);
        previewEntries(blocking, _('users.preview.keywords', 'Blocked words'), snap.keywords, (k) => {
            const where = matchList(k.match);
            const list = k.source && k.source.list ? ` · ${k.source.list}` : '';
            return `${k.term} (${where})${list}`;
        });
        previewEntries(blocking, _('users.preview.urlPatterns', 'Blocked addresses (URL patterns)'), snap.url_patterns);
        previewEntries(blocking, _('users.preview.ytChannels', 'Blocked YouTube channels'), snap.youtube_channels);
        previewEntries(blocking, _('users.preview.ytVideos', 'Blocked YouTube videos'), snap.youtube_videos);
        previewEntries(blocking, _('users.preview.social', 'Blocked social media accounts'), snap.social_handles);

        const allowLists = [snap.youtube_channels_allow, snap.youtube_videos_allow, snap.social_handles_allow];
        if (allowLists.some(a => Array.isArray(a) && a.length)) {
            const only = previewSection(host, _('users.preview.onlyThese', 'Only these (everything else on the site is blocked)'));
            previewEntries(only, _('users.preview.allowChannels', 'YouTube channels'), snap.youtube_channels_allow);
            previewEntries(only, _('users.preview.allowVideos', 'YouTube videos'), snap.youtube_videos_allow);
            previewEntries(only, _('users.preview.allowSocial', 'Social media accounts'), snap.social_handles_allow);
        }

        const domains = previewSection(host, _('users.preview.domains', 'Sites'));
        const rules = snap.domain_rules || {};
        if (Array.isArray(snap.domain_lists) && snap.domain_lists.length) {
            const hint = document.createElement('p');
            hint.className = 'form-hint';
            hint.textContent = _('users.preview.listsOrder', 'Checked in this order; the first list that names a site decides.');
            domains.appendChild(hint);
            previewEntries(domains, _('users.preview.lists', 'Lists'), snap.domain_lists, (l) => {
                const allow = Array.isArray(l.allow) ? l.allow.length : 0;
                const block = Array.isArray(l.block) ? l.block.length : 0;
                return _('users.preview.listLine', '{name} ({scope}): {block} blocked, {allow} allowed',
                    { name: l.name || '-', scope: l.scope || '-', block, allow });
            });
        } else {
            previewEntries(domains, _('users.preview.blockedSites', 'Blocked sites'), rules.block);
            previewEntries(domains, _('users.preview.allowedSites', 'Allowed sites'), rules.allow);
        }

        const grantsSection = previewSection(host, _('users.preview.grants', 'Opened by a guardian'));
        previewEntries(grantsSection, _('users.preview.grantsActive', 'Active'), snap.exceptions, (domain) => {
            const until = grants.get(domain);
            return until
                ? _('users.preview.grantUntil', '{domain} until {time}', { domain, time: formatWhen(until, '-') })
                : domain;
        });
        const entryGrants = [...new Map((snap.entry_grants || [])
            .filter(g => grants.has(g.value))
            .map(g => [g.value, g])).values()];
        previewEntries(grantsSection, _('users.preview.grantsEntries', 'Single channels, videos and profiles'),
            entryGrants, (g) => _('users.preview.grantUntil', '{domain} until {time}',
                { domain: g.value, time: formatWhen(grants.get(g.value), '-') }));

        if (blocks && Array.isArray(blocks.entries)) {
            const applied = previewSection(host, _('users.preview.applied', 'Applied by the GADNET Browser'));
            const hint = document.createElement('p');
            hint.className = 'form-hint';
            hint.textContent = _('users.preview.appliedHint',
                'How often each of your entries blocked a page or hid a card or comment, over the last {days} days. Only the entry is counted, never the page.',
                { days: blocks.days || '-' });
            applied.appendChild(hint);
            const kinds = {
                youtube_channel: _('users.guardian.kind.channel', 'channel'),
                youtube_video: _('users.guardian.kind.video', 'video'),
                social_handle: _('users.guardian.kind.profile', 'profile'),
                url_pattern: _('users.preview.kind.page', 'page'),
                keyword: _('users.preview.kind.word', 'word'),
            };
            previewEntries(applied, _('users.preview.appliedEntries', 'Entries'), blocks.entries,
                (e) => (e.kind === 'allow_only'
                    ? _('users.preview.appliedOnly', 'Held back by "only these" on {platform}: {count}',
                        { platform: e.entry, count: e.total })
                    : _('users.preview.appliedLine', '{entry} ({kind}): {count}',
                        { entry: e.entry, kind: kinds[e.kind] || e.kind, count: e.total })));
        }

        const raw = document.createElement('details');
        raw.className = 'browser-policy__raw admin-disclosure';
        const summary = document.createElement('summary');
        summary.textContent = _('users.preview.raw', 'Raw data');
        const pre = document.createElement('pre');
        const RAW_LIST_MAX = 200;
        raw.addEventListener('toggle', () => {
            if (!raw.open || pre.textContent) return;
            pre.textContent = JSON.stringify(snap, (key, value) => (
                Array.isArray(value) && value.length > RAW_LIST_MAX
                    ? [...value.slice(0, RAW_LIST_MAX),
                        _('users.preview.more', 'and {count} more', { count: value.length - RAW_LIST_MAX })]
                    : value
            ), 2);
        });
        raw.append(summary, pre);
        host.appendChild(raw);
    }

    let devicesSeq = 0;

    function _deviceLabel(d) {
        return d.name || d.hostname || d.mac_address || _('common.unknown', 'Unknown');
    }

    function showUserHistory(username) {
        if (!window.GadnetTimeline) return;
        window.GadnetTimeline.openModal({ kind: 'user', id: username, title: username });
    }

    async function showUserDevices(username) {
        const modal = document.getElementById('user-devices-modal');
        const list = document.getElementById('user-devices-list');
        const select = document.getElementById('user-devices-select');
        const assignBtn = document.getElementById('btn-user-devices-assign');
        if (!modal || !list || !select || !assignBtn) return;
        const title = document.getElementById('user-devices-title');
        if (title) title.textContent = _('users.devices.title', 'Devices of {user}', { user: username });
        bindCloseButtons(modal, ['btn-close-user-devices', 'btn-user-devices-close']);
        if (!modal.open) openDialog(modal, () => list.replaceChildren());

        let render;
        const setOwner = async (device, owner, button) => {
            if (button) button.disabled = true;
            const response = await apiCall(
                `${API_BASE}/devices/${encodeURIComponent(device.device_uuid || device.mac_address)}/owner`,
                { method: 'PUT', body: JSON.stringify({ username: owner }) }
            );
            if (response.ok) {
                const data = await response.json();
                const message = data.message || _('users.devices.updated', 'Device updated');
                showToast('success', message);
                announceToScreenReader(message);
                await render();
            } else if (button) {
                button.disabled = false;
            }
        };

        render = async () => {
            const seq = ++devicesSeq;
            list.setAttribute('aria-busy', 'true');
            const response = await apiCall(`${API_BASE}/devices?limit=1000`, { surfaceErrors: false });
            if (seq !== devicesSeq || !modal.open) return;
            list.removeAttribute('aria-busy');
            list.replaceChildren();
            select.replaceChildren();
            if (!response.ok) {
                const li = document.createElement('li');
                li.className = 'info-box info-box-danger';
                li.setAttribute('role', 'alert');
                li.textContent = _('users.devices.loadFailed', 'Could not load the devices.');
                list.appendChild(li);
                select.disabled = true;
                assignBtn.disabled = true;
                return;
            }
            const devices = ((await response.json()).devices || [])
                .filter(d => d && d.mac_address)
                .sort((a, b) => _deviceLabel(a).localeCompare(_deviceLabel(b)));
            const own = devices.filter(d => d.owner === username);
            const others = devices.filter(d => d.owner !== username);

            if (!own.length) {
                const li = document.createElement('li');
                li.className = 'form-hint';
                li.textContent = _('users.devices.none', 'No devices assigned yet.');
                list.appendChild(li);
            }
            own.forEach(d => {
                const li = document.createElement('li');
                li.className = 'user-devices-item';
                const text = document.createElement('span');
                const name = document.createElement('strong');
                name.textContent = _deviceLabel(d);
                const meta = document.createElement('span');
                meta.className = 'text-muted';
                meta.textContent = ' ' + [d.ip_address, d.mac_address].filter(Boolean).join(' - ');
                text.append(name, meta);
                const remove = document.createElement('button');
                remove.type = 'button';
                remove.className = 'btn btn-sm btn-secondary';
                remove.textContent = _('users.devices.remove', 'Remove');
                remove.setAttribute('aria-label', _('users.devices.removeNamed', 'Remove {device} from {user}',
                    { device: _deviceLabel(d), user: username }));
                remove.addEventListener('click', () => setOwner(d, null, remove));
                li.append(text, remove);
                list.appendChild(li);
            });

            others.forEach(d => {
                const option = document.createElement('option');
                option.value = d.mac_address;
                const where = [d.ip_address, d.mac_address].filter(Boolean).join(', ');
                option.textContent = d.owner
                    ? _('users.devices.optionOwned', '{device} ({where}) - belongs to {owner}',
                        { device: _deviceLabel(d), where, owner: d.owner })
                    : `${_deviceLabel(d)} (${where})`;
                select.appendChild(option);
            });
            if (!others.length) {
                const option = document.createElement('option');
                option.value = '';
                option.textContent = _('users.devices.noneLeft', 'No other devices on the network');
                select.appendChild(option);
            }
            select.disabled = !others.length;
            assignBtn.disabled = !others.length;
            assignBtn.onclick = async () => {
                const device = others.find(d => d.mac_address === select.value);
                if (!device) return;
                if (device.owner) {
                    const confirmed = await DOMBuilder.confirm(
                        _('users.devices.moveTitle', 'Move device'),
                        _('users.devices.moveConfirm', '{device} belongs to {owner}. Assign it to {user} instead?',
                            { device: _deviceLabel(device), owner: device.owner, user: username }),
                        { confirmText: _('users.devices.assign', 'Assign') }
                    );
                    if (!confirmed) return;
                }
                await setOwner(device, username, assignBtn);
            };
        };

        await render();
    }

    async function showBrowserPolicy(username) {
        const modal = document.getElementById('browser-policy-modal');
        const host = document.getElementById('browser-policy-body');
        if (!modal || !host) return;
        const person = document.getElementById('browser-policy-person');
        if (person) person.textContent = username;
        host.replaceChildren();
        const seq = ++previewSeq;
        host.setAttribute('aria-busy', 'true');
        const loading = document.createElement('p');
        loading.className = 'form-hint';
        loading.textContent = _('users.preview.loading', 'Loading...');
        host.appendChild(loading);
        bindCloseButtons(modal, ['btn-close-browser-policy', 'btn-browser-policy-close']);
        if (!modal.open) openDialog(modal, () => host.replaceChildren());

        await loadPolicyRoles();
        const [snapResponse, grantsResponse, blocksResponse] = await Promise.all([
            apiCall(`${API_BASE}/browser/policy/${encodeURIComponent(username)}`, { surfaceErrors: false }),
            apiCall(`${API_BASE}/guardian/requests?status=approved`, { surfaceErrors: false }),
            apiCall(`${API_BASE}/browser/blocks/${encodeURIComponent(username)}`, { surfaceErrors: false })
        ]);
        if (seq !== previewSeq || !modal.open) return;
        host.removeAttribute('aria-busy');
        if (!snapResponse.ok) {
            const error = await snapResponse.json();
            host.replaceChildren();
            const p = document.createElement('p');
            p.className = 'info-box info-box-danger';
            p.setAttribute('role', 'alert');
            p.textContent = _('users.preview.loadFailed', 'Could not load the browser policy: {message}',
                { message: (window.extractError ? window.extractError(error).message : error.detail) || _('common.unknownError', 'Unknown error') });
            host.appendChild(p);
            return;
        }
        const snap = await snapResponse.json();
        const grants = new Map();
        if (grantsResponse.ok) {
            const now = Date.now();
            ((await grantsResponse.json()).requests || [])
                .filter(r => r.username === username && r.granted_until && new Date(r.granted_until).getTime() > now)
                .forEach(r => {
                    const key = r.target && r.target_type && r.target_type !== 'domain' ? r.target : r.domain;
                    const prev = grants.get(key);
                    if (!prev || new Date(prev) < new Date(r.granted_until)) grants.set(key, r.granted_until);
                });
        }
        const blocks = blocksResponse && blocksResponse.ok ? await blocksResponse.json().catch(() => null) : null;
        renderBrowserPolicy(host, snap, grants, blocks);
    }

    async function resetPasskey(username) {
        const confirmed = await DOMBuilder.confirm(
            _('users.confirmReset.title', 'Reset Passkey'),
            _('users.confirmReset.body', 'This removes every passkey for "{user}" and ends all their active sessions. They will need to register a new passkey via a setup link.\n\nContinue?', { user: username })
                + '\n\n' + _('users.confirm.browsersToo', 'Their paired GADNET Browsers are disconnected as well.'),
            { confirmText: _('users.action.resetPasskey', 'Reset passkey'), type: 'danger', dangerous: true }
        );
        if (!confirmed) return;

        try {
            const response = await apiCall(`${API_BASE}/users/${encodeURIComponent(username)}/reset-passkey`, {
                method: 'POST'
            });
            if (response.ok) {
                const data = await response.json();
                showToast('success', _('users.toast.passkeyReset', 'Passkey reset for "{user}"', { user: username }));
                if (data.enrol_url) {
                    showEnrolLink(username, data.enrol_url, data.enrol_expires_at, data.enrol_guided_url);
                }
                invalidateUserCaches();
                loadUsers();
            } else {
                const error = await response.json();
                showToast('error', _('users.error.resetPasskey', 'Failed to reset passkey: {message}', { message: (window.extractError(error).message || _('common.unknownError', 'Unknown error')) }));
            }
        } catch (err) {
            console.error('Error resetting passkey:', err);
            showToast('error', _('users.error.resetPasskey', 'Failed to reset passkey: {message}', { message: err.message }));
        }
    }

    async function unlockAccount(username) {
        try {
            const response = await apiCall(`${API_BASE}/users/${encodeURIComponent(username)}/unlock`, {
                method: 'POST'
            });
            if (response.ok) {
                showToast('success', _('users.toast.unlocked', 'Account "{user}" unlocked', { user: username }));
                invalidateUserCaches();
                loadUsers();
            } else {
                const error = await response.json();
                showToast('error', _('users.error.unlock', 'Failed to unlock account: {message}', { message: (window.extractError(error).message || _('common.unknownError', 'Unknown error')) }));
            }
        } catch (err) {
            console.error('Error unlocking account:', err);
            showToast('error', _('users.error.unlock', 'Failed to unlock account: {message}', { message: err.message }));
        }
    }

    async function forceLogout(username) {
        const confirmed = await DOMBuilder.confirm(
            _('users.confirmLogout.title', 'Force Logout'),
            _('users.confirmLogout.body', 'Revoke all active sessions for "{user}"? Their open tabs will be logged out on the next API call.', { user: username }),
            { confirmText: _('users.action.forceLogout', 'Force logout'), type: 'danger', dangerous: true }
        );
        if (!confirmed) return;

        try {
            const response = await apiCall(`${API_BASE}/users/${encodeURIComponent(username)}/sessions/invalidate`, {
                method: 'POST'
            });
            if (response.ok) {
                const data = await response.json();
                showToast('success', data.message || _('users.toast.sessionsRevoked', 'Sessions revoked for "{user}"', { user: username }));
            } else {
                const error = await response.json();
                showToast('error', _('users.error.forceLogout', 'Failed to force logout: {message}', { message: (window.extractError(error).message || _('common.unknownError', 'Unknown error')) }));
            }
        } catch (err) {
            console.error('Error in force logout:', err);
            showToast('error', _('users.error.forceLogout', 'Failed to force logout: {message}', { message: err.message }));
        }
    }

    async function bulkDisable() {
        if (!tableManager || tableManager.selectedItems.size === 0) return;

        const usernames = tableManager.getSelectedIds()
            .filter(username => username !== 'admin');
        if (usernames.length === 0) {
            showToast('warning', _('users.error.disableAdmin', 'Cannot disable the built-in admin account.'));
            return;
        }

        const previewLimit = 10;
        const previewList = usernames.slice(0, previewLimit).join(', ');
        const overflow = usernames.length > previewLimit
            ? _('users.bulkMore', ', +{n} more', { n: usernames.length - previewLimit })
            : '';
        const confirmed = await DOMBuilder.confirm(
            _('users.confirmBulk.title', 'Disable Users'),
            _('users.confirmBulk.body', 'Disable {n} user(s)? They will no longer be able to log in.\n\nUsers: {list}', { n: usernames.length, list: previewList + overflow })
                + '\n\n' + _('users.confirm.browsersToo', 'Their paired GADNET Browsers are disconnected as well.'),
            { confirmText: _('users.confirmBulk.confirm', 'Disable All'), type: 'danger', dangerous: true }
        );

        if (!confirmed) return;

        const results = await Promise.allSettled(
            usernames.map(username =>
                apiCall(`${API_BASE}/users/${encodeURIComponent(username)}/disable`, {
                    method: 'POST'
                })
            )
        );

        const succeeded = results.filter(r => r.status === 'fulfilled' && r.value.ok).length;
        const failed = results.length - succeeded;

        if (failed === 0) {
            showToast('success', _('users.toast.bulkDisabled', '{n} user(s) disabled successfully', { n: succeeded }));
        } else {
            showToast('warning', _('users.toast.bulkPartial', '{ok} disabled, {failed} failed', { ok: succeeded, failed }));
        }

        tableManager.clearSelection();
        invalidateUserCaches();
        loadUsers();
        loadStats();
    }

    function initSyncManager() {
        if (typeof DataSyncManager === 'undefined') return;

        syncManager = DataSyncManager.getInstance();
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
        previousUsersJson = null;
        policyRoles = null;
        initSyncManager();

        tableManager = new AdminTableManager({
            tableId: 'users-content',
            cardsId: 'users-cards',
            liveRegionId: 'users-live-region',
            filtersContainerId: 'active-filters',
            bulkActionBarId: 'bulk-action-bar',
            selectionCountId: 'selection-count',
            defaultSort: 'username',
            defaultSortDirection: 'asc',
            itemName: 'user',
            idField: 'username',
            presets: {
                all: { label: _('common.filter.all', 'All') },
                admins: { label: _('users.preset.admins', 'Admins') },
                active: { label: _('users.status.active', 'Active') }
            }
        });

        tableManager.onFilter = filterUsers;
        tableManager.setOnChipRemove(handleChipRemove);
        tableManager.setOnClearFilters(clearAllFilterInputs);
        tableManager.init();

        const btnAddUser = document.getElementById('btn-add-user');
        const btnRefresh = document.getElementById('btn-refresh');
        const btnCloseModal = document.getElementById('btn-close-modal');
        const btnCancelAdd = document.getElementById('btn-cancel-add');
        const addUserForm = document.getElementById('add-user-form');
        const filterSearch = document.getElementById('filter-search');
        if (filterSearch) {
            filterSearch.value = new URLSearchParams(window.location.search).get('search') || '';
        }
        const filterRole = document.getElementById('filter-role');
        const filterStatus = document.getElementById('filter-status');
        const bulkDisableBtn = document.getElementById('bulk-disable');

        if (btnAddUser) {
            btnAddUser.addEventListener('click', showAddUserModal);
        }

        document.getElementById('btn-install-browser')?.addEventListener('click', () => {
            showBrowserInstall(null);
        });

        if (btnRefresh) {
            btnRefresh.addEventListener('click', () => {
                loadUsers();
                loadStats();
                loadGuardianRequests();
            });
        }

        if (btnCloseModal) {
            btnCloseModal.addEventListener('click', hideAddUserModal);
        }

        if (btnCancelAdd) {
            btnCancelAdd.addEventListener('click', hideAddUserModal);
        }

        if (addUserForm) {
            addUserForm.addEventListener('submit', addUser);
            bindUsernameField(addUserForm);
        }

        if (filterSearch) {
            const debouncedFilter = (typeof debounce === 'function')
                ? debounce(filterUsers, 300)
                : (() => {
                    let timer = null;
                    return () => {
                        if (timer) clearTimeout(timer);
                        timer = setTimeout(filterUsers, 300);
                    };
                })();
            filterSearch.addEventListener('input', debouncedFilter);
        }

        if (filterRole) {
            filterRole.addEventListener('change', filterUsers);
        }

        if (filterStatus) {
            filterStatus.addEventListener('change', filterUsers);
        }

        if (bulkDisableBtn) {
            bulkDisableBtn.addEventListener('click', bulkDisable);
        }

        pageActive = true;
        guardianRenderedKey = null;

        loadGuardianRequests();
        document.getElementById('users-accounts-panel')?.addEventListener('users:accounts-open', () => {
            loadPolicyRoles();
            loadStats();
        });
        window.UsersAccess?.init();
        if (!window.UsersAccess) loadStats();
        const profileParams = new URLSearchParams(window.location.search);
        const profileUser = profileParams.get('search');
        if (profileParams.get('action') === 'add') btnAddUser?.click();
        loadUsers().then(() => {
            if (pageActive && profileParams.get('action') === 'edit' && allUsers.some(user => user.username === profileUser)) {
                editUser(profileUser);
            }
        });

        function startAutoRefresh() {
            if (refreshInterval) return;
            const intervalMs = sseLive ? REFRESH_INTERVAL_SLOW_MS : REFRESH_INTERVAL_MS;
            refreshInterval = setInterval(() => {
                loadUsers();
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
            if (document.hidden) return;
            stopAutoRefresh();
            startAutoRefresh();
        }

        if (!initDocListenersRegistered) {
            document.addEventListener('visibilitychange', () => {
                if (!pageActive) return;
                if (document.hidden) {
                    stopAutoRefresh();
                    stopGuardianRefresh();
                } else {
                    loadUsers();
                    loadStats();
                    startAutoRefresh();
                    loadGuardianRequests();
                    startGuardianRefresh();
                }
            });
        }

        wireUsersSSE(restartAutoRefresh);

        if (!document.hidden) {
            startAutoRefresh();
            startGuardianRefresh();
        }

        if (!initDocListenersRegistered) {
            initDocListenersRegistered = true;
            window.addEventListener('beforeunload', () => {
                stopAutoRefresh();
                stopGuardianRefresh();
                if (currentFetchController) {
                    currentFetchController.abort();
                }
                cleanupSyncManager();
            });
        }
    }

    function wireUsersSSE(onCadenceChange) {
        const bus = window.adminEventBus;
        if (!bus || typeof bus.on !== 'function') return;
        unwireUsersSSE();

        sseUserHandler = () => {
            if (sseRefreshDebounce) clearTimeout(sseRefreshDebounce);
            sseRefreshDebounce = setTimeout(() => {
                sseRefreshDebounce = null;
                loadUsers();
                loadStats();
            }, 300);
        };
        bus.on('user_changed', sseUserHandler);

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
            bus.ensureChannels(['users']);
        }
        if (typeof bus.isConnected === 'function' && bus.isConnected()) {
            onOpen();
        }
    }

    function unwireUsersSSE() {
        const bus = window.adminEventBus;
        if (sseRefreshDebounce) {
            clearTimeout(sseRefreshDebounce);
            sseRefreshDebounce = null;
        }
        if (bus && typeof bus.off === 'function') {
            if (sseUserHandler) bus.off('user_changed', sseUserHandler);
            if (sseConnHandlers) {
                bus.off('connection_open', sseConnHandlers.open);
                bus.off('connection_restored', sseConnHandlers.restored);
                bus.off('connection_lost', sseConnHandlers.lost);
            }
        }
        sseUserHandler = null;
        sseConnHandlers = null;
        sseLive = false;
    }

    function spaTeardown() {
        window.UsersAccess?.destroy();
        pageActive = false;
        if (refreshInterval) {
            clearInterval(refreshInterval);
            refreshInterval = null;
        }
        stopGuardianRefresh();
        guardianRenderedKey = null;
        if (currentFetchController) {
            currentFetchController.abort();
        }
        unwireUsersSSE();
        cleanupSyncManager();
    }

    if (window.registerPageBootstrap) {
        window.registerPageBootstrap('users', init, spaTeardown);
    } else if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }

    window.GadnetUsers = {
        loadStats: loadStats,
        loadUsers: loadUsers,
        filterUsers: filterUsers,
        addUser: addUser,
        editUser: editUser,
        disableUser: disableUser,
        deleteUser: deleteUser,
        resetPasskey: resetPasskey,
        unlockAccount: unlockAccount,
        forceLogout: forceLogout,
        bulkDisable: bulkDisable
    };

    window.loadUserStats = loadStats;
    window.loadUsers = loadUsers;
})();
