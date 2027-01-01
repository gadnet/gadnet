'use strict';

(function () {
    const t = (key, fallback, params) => {
        if (window.i18n && typeof window.i18n.t === 'function') return window.i18n.t(key, fallback, params);
        return String(fallback).replace(/\{(\w+)\}/g, (m, n) => (params && n in params ? String(params[n]) : m));
    };

    if (typeof HTMLSecurity === 'undefined' || typeof HTMLSecurity.escapeHtml !== 'function') {
        console.error('[Roles] HTMLSecurity is not loaded. Roles page cannot render safely.');
        const content = document.getElementById('roles-content');
        if (content) content.textContent = t('common.securityModuleMissing', 'Error: Security module not loaded. Please refresh the page.');
        return;
    }

    const API_BASE = '/admin/api';
    const CACHE_KEY = 'roles:list';
    const DETAIL_CACHE_MS = 10_000;
    const esc = (v) => HTMLSecurity.escapeHtml(v == null ? '' : String(v));
    const detailCache = new Map();

    let roles = [];
    let pageActive = false;
    let loadVersion = 0;
    let detailVersion = 0;
    let editingSessionPolicy = null;

    function showToast(type, message) {
        if (window.Toast && typeof window.Toast[type] === 'function') {
            window.Toast[type](message);
        } else {
            console[type === 'error' ? 'error' : 'log'](`[Roles] ${message}`);
        }
    }

    async function apiCall(url, options = {}) {
        const endpoint = url.replace(/^\/admin\/api/, '');
        const method = options.method || 'GET';
        try {
            const data = await window.APIClient.request(method, endpoint, { ...options, silentError: true });
            return { ok: true, status: 200, json: async () => data };
        } catch (error) {
            const status = error && error.status ? error.status : 500;
            const body = error && error.body;
            return {
                ok: false,
                status,
                json: async () => (body && typeof body === 'object' ? body : { detail: (error && error.message) || t('common.requestFailed', 'Request failed') })
            };
        }
    }

    async function errorMessage(response, fallback) {
        try {
            const body = await response.json();
            return (window.extractError ? window.extractError(body).message : body.detail) || fallback;
        } catch (_) {
            return fallback;
        }
    }

    function browserModeLabel(mode) {
        switch (mode) {
            case 'browser': return t('roles.mode.browser', 'GADNET Browser');
            case 'guard': return t('roles.mode.guard', 'Guard mode');
            default: return t('roles.mode.routerOnly', 'Router only');
        }
    }

    function renderRoles() {
        const grid = document.getElementById('roles-grid');
        const content = document.getElementById('roles-content');
        if (!grid) return;
        if (content) content.replaceChildren();

        const live = document.getElementById('roles-live-region');
        if (live) live.textContent = t('roles.loadedCount', '{n} roles loaded', { n: roles.length });

        if (!roles.length) {
            grid.innerHTML = `<div class="empty" role="listitem">${esc(t('roles.empty', 'No roles yet. Add one, or restart the router with an admin configured to seed the built-in templates.'))}</div>`;
            return;
        }

        const { detailsLabel, editLabel, cloneLabel, membersLabel, modeLabel } = grid.dataset;
        grid.innerHTML = roles.map(r => {
            const slug = esc(r.slug);
            return `
                <div class="session-card" role="listitem" data-slug="${slug}">
                    <h2 class="role-card-title">${esc(r.name)}</h2>
                    <p class="role-card-id">${slug}${r.builtin ? ` · ${esc(t('roles.builtin', 'built-in'))}` : ''}</p>
                    <dl class="role-facts">
                        <div><dt>${esc(membersLabel)}</dt><dd>${esc(r.member_count ?? 0)}</dd></div>
                        <div><dt>${esc(modeLabel)}</dt><dd>${esc(browserModeLabel(r.defaults?.browser_mode))}</dd></div>
                    </dl>
                    <div class="session-card-actions">
                        <button type="button" class="btn btn-sm btn-primary" data-action="detail" aria-haspopup="dialog">${esc(detailsLabel)}</button>
                        <button type="button" class="btn btn-sm btn-secondary" data-action="edit" aria-haspopup="dialog">${esc(editLabel)}</button>
                        <button type="button" class="btn btn-sm btn-secondary" data-action="clone" aria-haspopup="dialog">${esc(cloneLabel)}</button>
                        ${r.builtin
                            ? `<button type="button" class="btn btn-sm btn-warning" data-action="reset" aria-haspopup="dialog">${esc(t('roles.action.reset', 'Reset template'))}</button>`
                            : `<button type="button" class="btn btn-sm btn-danger" data-action="delete" aria-haspopup="dialog">${esc(t('roles.action.delete', 'Delete'))}</button>`}
                    </div>
                </div>`;
        }).join('');
    }

    function applyRoles(data, meta) {
        if (!data) return;
        roles = Array.isArray(data.roles) ? data.roles : (Array.isArray(data) ? data : []);
        const errorBox = document.getElementById('roles-error');
        errorBox?.classList.add('hidden');
        renderRoles();
        if (window.PageFreshness) window.PageFreshness.markFrom(meta);
    }

    function invalidateRolesCache() {
        if (window.InstantCache && window.InstantCache.invalidate) {
            window.InstantCache.invalidate(CACHE_KEY);
        }
    }

    async function loadRoles(force = true) {
        if (!pageActive) return;
        const version = ++loadVersion;
        const errorBox = document.getElementById('roles-error');
        const refresh = document.getElementById('btn-refresh-roles');
        let paintedAt;
        if (force) {
            detailCache.clear();
        } else {
            window.InstantCache?.hydrate(CACHE_KEY, (data, meta) => {
                paintedAt = meta.ts;
                applyRoles(data, meta);
            });
        }
        refresh?.setAttribute('aria-busy', 'true');
        try {
            const data = await window.APIClient.get('/roles', {
                swrKey: CACHE_KEY,
                swrForce: force,
                silentError: true
            });
            if (!pageActive || version !== loadVersion) return;
            const meta = window.InstantCache?.readEntry(CACHE_KEY);
            if (!meta || meta.ts !== paintedAt) applyRoles(data, meta);
        } catch (err) {
            if (!pageActive || version !== loadVersion) return;
            document.getElementById('roles-content')?.replaceChildren();
            console.error('[Roles] load failed:', err);
            if (window.PageFreshness) window.PageFreshness.markFailed?.();
            if (errorBox) {
                errorBox.classList.remove('hidden');
                const detail = document.getElementById('roles-error-detail');
                if (detail) detail.textContent = (err.body && window.extractError?.(err.body).message)
                    || err.message || t('roles.error.load', 'Failed to load roles');
            }
        } finally {
            if (version === loadVersion) refresh?.removeAttribute('aria-busy');
        }
    }

    function readDefaultsForm() {
        const match = Array.from(document.querySelectorAll('.role-keyword-match'))
            .filter(cb => cb.checked).map(cb => cb.value);
        const defaults = {
            browser_mode: document.getElementById('role-browser-mode').value,
            browser_only_default: document.getElementById('role-browser-only').checked,
            keyword_match_default: match.length ? match : ['url', 'metadata'],
            block_page_style: document.getElementById('role-block-page').value,
            guardian_ask: document.getElementById('role-guardian-ask').checked,
            session_policy: null
        };
        if (document.getElementById('role-session-enabled').checked) {
            defaults.session_policy = {
                ...editingSessionPolicy,
                session_mode: document.getElementById('role-session-mode').value,
                timeout_minutes: parseInt(document.getElementById('role-session-timeout').value, 10) || 0,
                require_reauthentication: document.getElementById('role-session-reauth').checked,
                allowed_zones: document.getElementById('role-session-zones').value
                    .split(',').map(s => s.trim()).filter(Boolean),
                unauthorized_action: document.getElementById('role-session-unauthorized').value
            };
            if (!defaults.session_policy.allowed_zones.length) defaults.session_policy.allowed_zones = ['guest'];
        }
        return defaults;
    }

    function fillDefaultsForm(d) {
        d = d || {};
        document.getElementById('role-browser-mode').value = d.browser_mode || 'router_only';
        document.getElementById('role-browser-only').checked = !!d.browser_only_default;
        const match = new Set(d.keyword_match_default || ['url', 'metadata']);
        document.querySelectorAll('.role-keyword-match').forEach(cb => { cb.checked = match.has(cb.value); });
        document.getElementById('role-block-page').value = d.block_page_style || 'standard';
        document.getElementById('role-guardian-ask').checked = d.guardian_ask !== false;
        const sp = d.session_policy || null;
        editingSessionPolicy = sp;
        document.getElementById('role-session-enabled').checked = !!sp;
        setSessionFieldsEnabled(!!sp);
        document.getElementById('role-session-mode').value = sp?.session_mode || 'per_user';
        document.getElementById('role-session-timeout').value = sp ? sp.timeout_minutes : 480;
        document.getElementById('role-session-reauth').checked = sp?.require_reauthentication ?? true;
        document.getElementById('role-session-zones').value = (sp?.allowed_zones || ['guest']).join(', ');
        document.getElementById('role-session-unauthorized').value = sp?.unauthorized_action || 'quarantine';
    }

    function setSessionFieldsEnabled(enabled) {
        document.getElementById('role-session-fields').hidden = !enabled;
        document.getElementById('role-session-timeout').disabled = !enabled;
    }

    function openEditor(role) {
        const modal = document.getElementById('role-modal');
        const form = document.getElementById('role-form');
        if (!modal || !form || document.getElementById('btn-save-role').disabled) return;
        form.reset();
        const editing = !!role;
        document.getElementById('role-mode').value = editing ? 'edit' : 'create';
        document.getElementById('role-modal-title').textContent = editing
            ? t('roles.editTitleNamed', 'Edit role: {name}', { name: role.name })
            : t('roles.addTitle', 'Add Role');
        const slugInput = document.getElementById('role-slug');
        slugInput.value = editing ? role.slug : '';
        slugInput.readOnly = editing;
        document.getElementById('role-name').value = editing ? role.name : '';
        document.getElementById('role-description').value = editing ? (role.description || '') : '';
        fillDefaultsForm(editing ? role.defaults : null);
        modal.showModal();
    }

    async function submitEditor(e) {
        e.preventDefault();
        const form = e.currentTarget;
        const btn = document.getElementById('btn-save-role');
        if (btn.disabled) return;
        const mode = document.getElementById('role-mode').value;
        const slug = document.getElementById('role-slug').value.trim().toLowerCase();
        const body = {
            name: document.getElementById('role-name').value.trim(),
            description: document.getElementById('role-description').value.trim(),
            defaults: readDefaultsForm()
        };
        btn.disabled = true;
        try {
            const response = mode === 'edit'
                ? await apiCall(`${API_BASE}/roles/${encodeURIComponent(slug)}`, { method: 'PATCH', body: JSON.stringify(body) })
                : await apiCall(`${API_BASE}/roles`, { method: 'POST', body: JSON.stringify({ slug, ...body }) });
            if (!response.ok) throw new Error(await errorMessage(response, t('roles.error.save', 'Failed to save role')));
            showToast('success', mode === 'edit' ? t('roles.toast.updated', 'Role updated') : t('roles.toast.created', 'Role created'));
            invalidateRolesCache();
            form.closest('dialog').close();
            await loadRoles();
        } catch (err) {
            showToast('error', err.message);
        } finally {
            btn.disabled = false;
        }
    }

    function openClone(role) {
        const modal = document.getElementById('role-clone-modal');
        if (!modal || modal.querySelector('[type="submit"]').disabled) return;
        document.getElementById('role-clone-source').value = role.slug;
        document.getElementById('role-clone-info').textContent =
            t('roles.cloneInfoNamed', 'The new role starts with the defaults and DNS assignments of “{name}”.', { name: role.name });
        document.getElementById('role-clone-slug').value = '';
        document.getElementById('role-clone-name').value = t('roles.copyName', '{name} (copy)', { name: role.name });
        modal.showModal();
    }

    async function submitClone(e) {
        e.preventDefault();
        const form = e.currentTarget;
        const btn = form.querySelector('[type="submit"]');
        if (btn.disabled) return;
        const source = document.getElementById('role-clone-source').value;
        const body = {
            slug: document.getElementById('role-clone-slug').value.trim().toLowerCase(),
            name: document.getElementById('role-clone-name').value.trim()
        };
        btn.disabled = true;
        try {
            const response = await apiCall(`${API_BASE}/roles/${encodeURIComponent(source)}/clone`, {
                method: 'POST', body: JSON.stringify(body)
            });
            if (!response.ok) throw new Error(await errorMessage(response, t('roles.error.clone', 'Failed to clone role')));
            showToast('success', t('roles.toast.cloned', 'Role cloned'));
            invalidateRolesCache();
            form.closest('dialog').close();
            await loadRoles();
        } catch (err) {
            showToast('error', err.message);
        } finally {
            btn.disabled = false;
        }
    }

    async function confirmAction(title, message) {
        if (window.DOMBuilder && typeof window.DOMBuilder.confirm === 'function') {
            return window.DOMBuilder.confirm(title, message);
        }
        return window.confirm(`${title}\n\n${message}`);
    }

    async function confirmBrowserOnlyDefault(e) {
        const box = e.target;
        if (!box.checked) return;
        const ok = await confirmAction(
            t('roles.browserOnly.confirmTitle', 'Limit new devices to the GADNET Browser'),
            [
                t('roles.browserOnly.confirmIntro', 'Every device a member of this role authorises from now on reaches the web only through the GADNET Browser while it is on this network.'),
                t('roles.browserOnly.confirmLoses', 'Every other app, browser and VPN on it loses internet access. Only the system services on the allowlist keep working (updates, clock, push notifications).'),
                t('roles.browserOnly.confirmPair', 'The member needs the GADNET Browser installed and paired on each device, or that device has no web at all. Devices already authorised keep their current setting; change them one by one on the Devices page.')
            ].join('\n\n')
        );
        if (!ok && box.isConnected) box.checked = false;
    }

    async function resetRole(role) {
        const ok = await confirmAction(
            t('roles.resetTitle', 'Reset built-in role'),
            `${t('roles.resetMessageNamed', 'Restore the shipped template for “{name}”?', { name: role.name })} ${t('roles.resetKeeps', 'Members and extra assignments are kept.')}`
        );
        if (!ok) return;
        const response = await apiCall(`${API_BASE}/roles/${encodeURIComponent(role.slug)}/reset`, { method: 'POST' });
        if (!response.ok) {
            showToast('error', await errorMessage(response, t('roles.error.reset', 'Failed to reset role')));
            return;
        }
        showToast('success', t('roles.toast.reset', 'Role reset to its template'));
        invalidateRolesCache();
        await loadRoles();
    }

    async function deleteRole(role) {
        const members = role.member_count || 0;
        const ok = await confirmAction(
            t('roles.deleteTitle', 'Delete role'),
            members
                ? `${t('roles.deleteWithMemberCount', 'This role is held by {n} member(s).', { n: members })} ${t('roles.deleteCascade', 'They lose it and its DNS assignments are removed.')} ${t('roles.continue', 'Continue?')}`
                : t('roles.deleteMessageNamed', 'Delete “{name}”?', { name: role.name })
        );
        if (!ok) return;
        const query = members ? '?force=1' : '';
        const response = await apiCall(`${API_BASE}/roles/${encodeURIComponent(role.slug)}${query}`, { method: 'DELETE' });
        if (!response.ok) {
            showToast('error', await errorMessage(response, t('roles.error.delete', 'Failed to delete role')));
            return;
        }
        showToast('success', t('roles.toast.deleted', 'Role deleted'));
        invalidateRolesCache();
        await loadRoles();
    }

    function renderDetailDefaults(defaults = {}) {
        const overview = document.getElementById('role-detail-defaults');
        const { enabled, disabled, standard, large, url, metadata, text, none } = overview.dataset;
        const state = value => value ? enabled : disabled;
        const keywords = { url, metadata, text };
        const values = {
            mode: browserModeLabel(defaults.browser_mode),
            'browser-only': state(defaults.browser_only_default),
            'block-page': defaults.block_page_style === 'large' ? large : standard,
            keywords: (defaults.keyword_match_default ?? ['url', 'metadata']).map(key => keywords[key]).join(', ') || none,
            guardian: state(defaults.guardian_ask !== false),
            session: state(defaults.session_policy)
        };
        for (const field of overview.querySelectorAll('[data-setting]')) {
            field.textContent = values[field.dataset.setting];
        }
    }

    function renderDetailRole(role) {
        document.getElementById('role-detail-title').textContent = `${role.name} (${role.slug})`;
        const description = document.getElementById('role-detail-description');
        description.textContent = role.description?.trim() || '';
        description.hidden = !description.textContent;
        renderDetailDefaults(role.defaults ?? {});
    }

    function renderDetailOverview(data) {
        const membersHost = document.getElementById('role-detail-members');
        const members = data.members || [];
        if (members.length) {
            const list = document.createElement('ul');
            list.className = 'role-detail-member-list';
            list.setAttribute('role', 'list');
            for (const username of members) {
                const item = document.createElement('li');
                const link = document.createElement('a');
                link.href = `/admin/users?search=${encodeURIComponent(username)}`;
                link.textContent = username;
                item.appendChild(link);
                list.appendChild(item);
            }
            membersHost.replaceChildren(list);
        } else {
            membersHost.textContent = t('roles.noMembers', 'No members yet — assign the role in the user editor.');
        }
        const labels = document.getElementById('role-detail-assignments').dataset;
        document.getElementById('role-policy-count').textContent = (data.policy_assignment_ids || []).length;
        document.getElementById('role-list-count').textContent = (data.list_assignment_ids || []).length;
        document.getElementById('role-safe-search').textContent = data.safe_search ? labels.on : labels.off;
    }

    function prepareDetailSections(modal, context) {
        const mount = {
            policy: (host, role) => window.PolicySummary?.mount(host, { role: role.slug }),
            creators: (host, role) => window.CreatorLists?.mount(host, {
                scope: 'role', target: role.slug, label: role.name
            }),
            words: (host, role) => window.BlockedWords?.mount(host, {
                scope: 'role', target: role.slug, label: role.name,
                defaultMatch: role.defaults?.keyword_match_default
            })
        };
        for (const section of modal.querySelectorAll('[data-role-section]')) {
            section.open = false;
            const previousHost = section.querySelector('.admin-disclosure__body');
            const host = previousHost.cloneNode(false);
            previousHost.replaceWith(host);
            const kind = section.dataset.roleSection;
            let mounted = false;
            section.ontoggle = () => {
                if (!section.open || !modal.open || mounted) return;
                mounted = true;
                if (kind !== 'policy') {
                    context.editorOpened = true;
                    detailCache.delete(context.role.slug);
                }
                mount[kind](host, context.role);
            };
        }
    }

    function openDetail(role) {
        const modal = document.getElementById('role-detail-modal');
        if (!modal || modal.open) return;
        const version = ++detailVersion;
        const context = { role, editorOpened: false };
        renderDetailRole(role);
        document.getElementById('role-detail-members').replaceChildren();
        for (const id of ['role-policy-count', 'role-list-count', 'role-safe-search']) {
            document.getElementById(id).textContent = '—';
        }
        const status = document.getElementById('role-detail-status');
        const retry = document.getElementById('btn-retry-role-detail');
        status.textContent = '';
        retry.hidden = true;
        prepareDetailSections(modal, context);

        function paint(data) {
            context.role = data.role ?? role;
            renderDetailRole(context.role);
            renderDetailOverview(data);
        }

        async function loadOverview() {
            retry.hidden = true;
            status.textContent = status.dataset.loading;
            const listVersion = loadVersion;
            const response = await apiCall(`${API_BASE}/roles/${encodeURIComponent(role.slug)}`);
            const data = await response.json();
            if (!pageActive || version !== detailVersion || !modal.open) return;
            if (!response.ok) {
                status.textContent = status.dataset.error;
                retry.hidden = false;
                return;
            }
            status.textContent = '';
            if (!context.editorOpened && listVersion === loadVersion) {
                detailCache.set(role.slug, { data, expiresAt: Date.now() + DETAIL_CACHE_MS });
            }
            paint(data);
        }

        retry.onclick = loadOverview;
        const cached = detailCache.get(role.slug);
        if (cached?.expiresAt > Date.now()) {
            paint(cached.data);
            modal.showModal();
        } else {
            detailCache.delete(role.slug);
            modal.showModal();
            loadOverview();
        }
    }

    function onAction(action, slug) {
        const role = roles.find(r => r.slug === slug);
        if (!role) return;
        if (action === 'edit') openEditor(role);
        else if (action === 'clone') openClone(role);
        else if (action === 'reset') resetRole(role);
        else if (action === 'delete') deleteRole(role);
        else if (action === 'detail') openDetail(role);
    }

    function bind() {
        document.getElementById('btn-add-role')?.addEventListener('click', () => openEditor(null));
        document.getElementById('btn-role-info')?.addEventListener('click', () => {
            document.getElementById('role-info-modal')?.showModal();
        });
        document.getElementById('btn-refresh-roles')?.addEventListener('click', e => {
            if (!e.currentTarget.hasAttribute('aria-busy')) loadRoles();
        });
        document.getElementById('roles-grid')?.addEventListener('click', e => {
            const button = e.target.closest('button[data-action]');
            if (button) onAction(button.dataset.action, button.closest('[data-slug]').dataset.slug);
        });
        document.getElementById('role-form')?.addEventListener('submit', submitEditor);
        document.getElementById('role-clone-form')?.addEventListener('submit', submitClone);
        document.getElementById('role-session-enabled')?.addEventListener('change', (e) => {
            setSessionFieldsEnabled(e.target.checked);
        });
        document.getElementById('role-browser-only')?.addEventListener('change', confirmBrowserOnlyDefault);
        const closers = [
            ['btn-close-role-modal', 'role-modal'], ['btn-cancel-role', 'role-modal'],
            ['btn-close-role-clone', 'role-clone-modal'], ['btn-cancel-role-clone', 'role-clone-modal'],
            ['btn-close-role-detail', 'role-detail-modal'], ['btn-role-detail-close', 'role-detail-modal'],
            ['btn-close-role-info', 'role-info-modal'], ['btn-role-info-close', 'role-info-modal']
        ];
        closers.forEach(([btnId, modalId]) => {
            document.getElementById(btnId)?.addEventListener('click', () => document.getElementById(modalId)?.close());
        });
    }

    function init() {
        pageActive = true;
        bind();
        loadRoles(false);
    }

    function spaTeardown() {
        pageActive = false;
        ++loadVersion;
        ++detailVersion;
        detailCache.clear();
        roles = [];
    }

    if (window.registerPageBootstrap) {
        window.registerPageBootstrap('roles', init, spaTeardown);
    } else if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init, { once: true });
    } else {
        init();
    }

    window.GadnetRolesPage = { reload: loadRoles, isActive: () => pageActive };
})();
