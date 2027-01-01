'use strict';

class TLSFingerprintManager {
    constructor() {
        this.API_BASE = '/admin/api/tls-fingerprint';
        this._activeSubTab = 'tls-fp-overview';
        this._monitoringInterval = null;
        this._monitoringActive = false;
        this._visibilityHandler = null;
        this._entriesPage = 1;
        this._entriesPerPage = 25;
        this._editingEntryId = null;
        this._editingFeedId = null;

        this._bindEvents();
    }

    _t(key, fallback, params) {
        if (typeof window.t === 'function') return window.t(key, fallback, params);
        return String(fallback).replace(/\{(\w+)\}/g, (m, n) => (params && n in params ? String(params[n]) : m));
    }

    _bindEvents() {
        const subNav = document.getElementById('tls-fp-sub-nav');
        if (subNav) {
            subNav.addEventListener('click', (e) => {
                const btn = e.target.closest('.sub-tab-btn');
                if (btn) this._switchSubTab(btn.dataset.subtab);
            });
        }

        document.getElementById('btn-tls-fp-capture-start')
            ?.addEventListener('click', () => this._captureStart());
        document.getElementById('btn-tls-fp-capture-stop')
            ?.addEventListener('click', () => this._captureStop());

        document.getElementById('btn-tls-fp-add-entry')
            ?.addEventListener('click', () => this._openEntryModal());
        document.getElementById('btn-tls-fp-entry-save')
            ?.addEventListener('click', () => this._saveEntry());
        document.getElementById('btn-tls-fp-entry-cancel')
            ?.addEventListener('click', () => this._closeModal('tls-fp-entry-modal'));

        document.getElementById('btn-tls-fp-bulk-import')
            ?.addEventListener('click', () => this._openBulkModal());
        document.getElementById('btn-tls-fp-bulk-save')
            ?.addEventListener('click', () => this._saveBulk());
        document.getElementById('btn-tls-fp-bulk-cancel')
            ?.addEventListener('click', () => this._closeModal('tls-fp-bulk-modal'));

        document.getElementById('btn-tls-fp-add-feed')
            ?.addEventListener('click', () => this._openFeedModal());
        document.getElementById('btn-tls-fp-feed-save')
            ?.addEventListener('click', () => this._saveFeed());
        document.getElementById('btn-tls-fp-feed-cancel')
            ?.addEventListener('click', () => this._closeModal('tls-fp-feed-modal'));

        for (const id of ['tls-fp-entry-modal', 'tls-fp-bulk-modal', 'tls-fp-feed-modal']) {
            const dialog = document.getElementById(id);
            dialog?.querySelector('.modal-close')
                ?.addEventListener('click', () => this._closeModal(id));
        }

        document.getElementById('tls-fp-entry-search')
            ?.addEventListener('input', this._debounce(() => this._loadEntries(), 300));
        document.getElementById('tls-fp-filter-action')
            ?.addEventListener('change', () => { this._entriesPage = 1; this._loadEntries(); });
        document.getElementById('tls-fp-filter-type')
            ?.addEventListener('change', () => { this._entriesPage = 1; this._loadEntries(); });
    }

    activate() {
        this._loadSubTab(this._activeSubTab);
    }

    deactivate() {
        this._stopMonitoring();
    }

    _switchSubTab(subtab) {
        if (subtab === this._activeSubTab) return;

        const nav = document.getElementById('tls-fp-sub-nav');
        nav?.querySelectorAll('.sub-tab-btn').forEach(btn => {
            const isActive = btn.dataset.subtab === subtab;
            btn.classList.toggle('active', isActive);
            btn.setAttribute('aria-selected', isActive ? 'true' : 'false');
            btn.tabIndex = isActive ? 0 : -1;
        });

        const tabPanel = document.getElementById('tab-tls-fp');
        tabPanel?.querySelectorAll('.sub-tab-content').forEach(content => {
            const isActive = content.id === subtab;
            content.classList.toggle('active', isActive);
            content.hidden = !isActive;
        });

        if (this._activeSubTab === 'tls-fp-monitoring') {
            this._stopMonitoring();
        }

        this._activeSubTab = subtab;
        this._loadSubTab(subtab);
    }

    _loadSubTab(subtab) {
        switch (subtab) {
            case 'tls-fp-overview':
                this._loadOverview();
                break;
            case 'tls-fp-entries':
                this._loadEntries();
                break;
            case 'tls-fp-feeds':
                this._loadFeeds();
                break;
            case 'tls-fp-zones':
                this._loadZonePolicies();
                break;
            case 'tls-fp-monitoring':
                this._loadMonitoring();
                this._startMonitoring();
                break;
        }
    }

    async _apiCall(url, options = {}) {
        if (window.MockDataService && window.MockDataService.useMockData) {
            const method = (options.method || 'GET').toUpperCase();
            let payload = { success: true };
            if (method === 'GET') {
                const fx = await window.MockDataService.fetch('tls-fingerprint', url);
                const path = url.replace(this.API_BASE, '');
                if (path.startsWith('/statistics')) payload = fx.statistics;
                else if (path.startsWith('/entries')) payload = fx.entries;
                else if (path.startsWith('/feeds')) payload = fx.feeds;
                else if (path.startsWith('/zones')) payload = fx.zones;
                else if (path.startsWith('/observed')) payload = fx.observed;
                else if (path.startsWith('/blocked')) payload = fx.blocked;
                else if (path.startsWith('/enforcer')) payload = fx.enforcer_rules;
            }
            return { ok: true, status: 200, json: async () => payload };
        }

        const method = (options.method || 'GET').toUpperCase();
        const endpoint = url.replace(/^\/admin\/api/, '');
        try {
            const data = await window.APIClient.request(method, endpoint, {
                body: options.body,
                signal: options.signal,
                headers: options.headers,
                silentError: true,
            });
            return { ok: true, status: 200, json: async () => data };
        } catch (error) {
            if (error.name === 'AbortError') throw error;
            return {
                ok: false,
                status: error.status || 500,
                json: async () => (error.body || { detail: error.message || this._t('tlsFp.requestFailed', 'Request failed') }),
            };
        }
    }

    _applyOverview(stats) {
        this._updateStat('tls-fp-stat-total', stats.total_entries);
        this._updateStat('tls-fp-stat-blocked', stats.blocked_connections_24h);
        this._updateStat('tls-fp-stat-observed', stats.observed_fingerprints_24h);
        this._updateStat('tls-fp-stat-feeds', stats.active_feeds);
        this._updateStat('tls-fp-stat-zones', stats.zones_enabled);

        const captureEl = document.getElementById('tls-fp-stat-capture');
        if (captureEl) {
            const status = stats.capture_status || 'stopped';
            const dotClass = status === 'running' ? 'tls-fp-capture-running'
                : status === 'error' ? 'tls-fp-capture-error'
                : 'tls-fp-capture-stopped';
            const label = this._t(`tlsFp.capture.${status}`, status.charAt(0).toUpperCase() + status.slice(1));
            captureEl.innerHTML = `<span class="tls-fp-capture-dot ${dotClass}"></span> ${this._escapeHtml(label)}`;
        }
    }

    async _loadOverview() {
        const cacheOpts = {};
        if (window.InstantCache && !(window.MockDataService && window.MockDataService.useMockData)) {
            window.InstantCache.hydrate('tlsfp:statistics', (s, meta) => {
                this._applyOverview(s);
                if (window.PageFreshness) window.PageFreshness.markFrom(meta);
            }, cacheOpts);
        }
        try {
            const resp = await this._apiCall(`${this.API_BASE}/statistics`);
            if (!resp.ok) return;
            const stats = await resp.json();
            this._applyOverview(stats);
            if (window.PageFreshness) window.PageFreshness.mark();
            if (window.InstantCache && !(window.MockDataService && window.MockDataService.useMockData)) {
                window.InstantCache.store('tlsfp:statistics', stats, cacheOpts);
            }
        } catch (error) {
            if (typeof GadnetLogger !== 'undefined') {
                GadnetLogger.error('[TLSFingerprint] Error loading overview:', error);
            }
        }
    }

    _updateStat(id, value) {
        const el = document.getElementById(id);
        if (el) el.textContent = value ?? '-';
    }

    async _captureStart() {
        try {
            const resp = await this._apiCall(`${this.API_BASE}/capture/start`, { method: 'POST' });
            if (resp.ok) {
                if (window.Toast) window.Toast.success(this._t('tlsFp.captureStarted', 'TLS capture started'));
                this._loadOverview();
            } else {
                const data = await resp.json();
                if (window.Toast) window.Toast.error(data.detail || this._t('tlsFp.captureStartFailed', 'Failed to start capture'));
            }
        } catch (error) {
            if (window.Toast) window.Toast.error(this._t('tlsFp.captureStartFailed', 'Failed to start capture'));
        }
    }

    async _captureStop() {
        try {
            const resp = await this._apiCall(`${this.API_BASE}/capture/stop`, { method: 'POST' });
            if (resp.ok) {
                if (window.Toast) window.Toast.success(this._t('tlsFp.captureStopped', 'TLS capture stopped'));
                this._loadOverview();
            } else {
                const data = await resp.json();
                if (window.Toast) window.Toast.error(data.detail || this._t('tlsFp.captureStopFailed', 'Failed to stop capture'));
            }
        } catch (error) {
            if (window.Toast) window.Toast.error(this._t('tlsFp.captureStopFailed', 'Failed to stop capture'));
        }
    }

    async _loadEntries() {
        const tbody = document.getElementById('tls-fp-entries-tbody');
        if (!tbody) return;

        const search = document.getElementById('tls-fp-entry-search')?.value || '';
        const action = document.getElementById('tls-fp-filter-action')?.value || '';
        const type = document.getElementById('tls-fp-filter-type')?.value || '';

        const params = new URLSearchParams();
        if (search) params.set('search', search);
        if (action) params.set('action', action);
        if (type) params.set('fingerprint_type', type);
        params.set('page', this._entriesPage);
        params.set('per_page', this._entriesPerPage);

        try {
            const resp = await this._apiCall(`${this.API_BASE}/entries?${params}`);
            if (!resp.ok) return;
            const data = await resp.json();

            const entries = Array.isArray(data) ? data : (data.items || data.data || []);
            const total = data.total || entries.length;

            const fragment = document.createDocumentFragment();

            if (entries.length === 0) {
                const tr = document.createElement('tr');
                tr.innerHTML = `<td colspan="9" class="text-center text-muted">${this._escapeHtml(this._t('tlsFp.noEntries', 'No entries found'))}</td>`;
                fragment.appendChild(tr);
            } else {
                for (const entry of entries) {
                    fragment.appendChild(this._createEntryRow(entry));
                }
            }

            tbody.innerHTML = '';
            tbody.appendChild(fragment);
            this._renderPagination(total);
        } catch (error) {
            if (typeof GadnetLogger !== 'undefined') {
                GadnetLogger.error('[TLSFingerprint] Error loading entries:', error);
            }
        }
    }

    _createEntryRow(entry) {
        const tr = document.createElement('tr');

        const actionBadge = entry.action === 'block' ? 'badge-danger'
            : entry.action === 'allow' ? 'badge-success' : 'badge-secondary';

        const lastSeen = entry.last_seen
            ? new Date(entry.last_seen).toLocaleString() : '-';
        const expires = entry.expires_at
            ? new Date(entry.expires_at).toLocaleString() : '-';

        tr.innerHTML = `
            <td class="hash-cell" title="${this._escapeHtml(entry.hash_value)}">${this._truncateHash(entry.hash_value)}</td>
            <td><span class="badge badge-secondary">${(entry.fingerprint_type || 'ja3').toUpperCase()}</span></td>
            <td><span class="badge ${actionBadge}">${entry.action}</span></td>
            <td>${this._escapeHtml(entry.label || '-')}</td>
            <td>${this._escapeHtml(entry.zone_id || this._t('tlsFp.global', 'Global'))}</td>
            <td>${entry.hit_count ?? 0}</td>
            <td>${lastSeen}</td>
            <td>${expires}</td>
            <td class="actions-cell">
                <button class="btn btn-icon" title="${this._escapeHtml(this._t('common.edit', 'Edit'))}" data-action="edit-entry" data-id="${entry.entry_id}">
                    <img src="/static/images/icons/18/edit.png" alt="${this._escapeHtml(this._t('common.edit', 'Edit'))}" class="icon-png icon-sm">
                </button>
                <button class="btn btn-icon btn-danger" title="${this._escapeHtml(this._t('common.delete', 'Delete'))}" data-action="delete-entry" data-id="${entry.entry_id}">
                    <img src="/static/images/icons/18/trash.png" alt="${this._escapeHtml(this._t('common.delete', 'Delete'))}" class="icon-png icon-sm">
                </button>
            </td>`;

        tr.querySelector('[data-action="edit-entry"]')
            ?.addEventListener('click', () => this._editEntry(entry));
        tr.querySelector('[data-action="delete-entry"]')
            ?.addEventListener('click', () => this._deleteEntry(entry.entry_id));

        return tr;
    }

    _renderPagination(total) {
        const container = document.getElementById('tls-fp-entries-pagination');
        if (!container) return;

        const totalPages = Math.max(1, Math.ceil(total / this._entriesPerPage));
        container.innerHTML = '';

        if (totalPages <= 1) return;

        const prevBtn = document.createElement('button');
        prevBtn.textContent = this._t('tlsFp.previous', 'Previous');
        prevBtn.disabled = this._entriesPage <= 1;
        prevBtn.addEventListener('click', () => { this._entriesPage--; this._loadEntries(); });
        container.appendChild(prevBtn);

        const info = document.createElement('span');
        info.className = 'page-info';
        info.textContent = this._t('tlsFp.pageOf', `Page ${this._entriesPage} of ${totalPages}`, { page: this._entriesPage, total: totalPages });
        container.appendChild(info);

        const nextBtn = document.createElement('button');
        nextBtn.textContent = this._t('tlsFp.next', 'Next');
        nextBtn.disabled = this._entriesPage >= totalPages;
        nextBtn.addEventListener('click', () => { this._entriesPage++; this._loadEntries(); });
        container.appendChild(nextBtn);
    }

    _openEntryModal(entry = null) {
        this._editingEntryId = entry?.entry_id || null;
        const modal = document.getElementById('tls-fp-entry-modal');
        const title = document.getElementById('tls-fp-entry-modal-title');
        if (title) title.textContent = entry ? this._t('tlsFp.entryModalEdit', 'Edit TLS Fingerprint Entry') : this._t('tlsFp.entryModalAdd', 'Add TLS Fingerprint Entry');

        document.getElementById('tls-fp-entry-id').value = entry?.entry_id || '';
        document.getElementById('tls-fp-entry-hash').value = entry?.hash_value || '';
        document.getElementById('tls-fp-entry-type').value = entry?.fingerprint_type || 'ja3';
        document.getElementById('tls-fp-entry-action').value = entry?.action || 'block';
        document.getElementById('tls-fp-entry-label').value = entry?.label || '';
        document.getElementById('tls-fp-entry-description').value = entry?.description || '';
        document.getElementById('tls-fp-entry-zone').value = entry?.zone_id || '';
        document.getElementById('tls-fp-entry-expires').value = entry?.expires_at
            ? new Date(entry.expires_at).toISOString().slice(0, 16) : '';

        if (entry) {
            document.getElementById('tls-fp-entry-hash').readOnly = true;
            document.getElementById('tls-fp-entry-type').disabled = true;
        } else {
            document.getElementById('tls-fp-entry-hash').readOnly = false;
            document.getElementById('tls-fp-entry-type').disabled = false;
        }

        modal?.showModal();
    }

    _editEntry(entry) {
        this._openEntryModal(entry);
    }

    async _saveEntry() {
        const hash = document.getElementById('tls-fp-entry-hash').value.trim();
        const type = document.getElementById('tls-fp-entry-type').value;
        const action = document.getElementById('tls-fp-entry-action').value;
        const label = document.getElementById('tls-fp-entry-label').value.trim();
        const description = document.getElementById('tls-fp-entry-description').value.trim();
        const zone = document.getElementById('tls-fp-entry-zone').value;
        const expires = document.getElementById('tls-fp-entry-expires').value;

        if (!hash) {
            if (window.Toast) window.Toast.error(this._t('tlsFp.hashRequired', 'Hash value is required'));
            return;
        }

        try {
            const isEdit = !!this._editingEntryId;
            const url = isEdit
                ? `${this.API_BASE}/entries/${this._editingEntryId}`
                : `${this.API_BASE}/entries`;
            const method = isEdit ? 'PUT' : 'POST';

            const body = isEdit
                ? {
                    action,
                    label,
                    description: description || null,
                    zone_id: zone || null,
                    expires_at: expires ? new Date(expires).toISOString() : null,
                }
                : {
                    hash_value: hash,
                    fingerprint_type: type,
                    action,
                    label,
                    ...(description && { description }),
                    ...(zone && { zone_id: zone }),
                    ...(expires && { expires_at: new Date(expires).toISOString() }),
                };

            const resp = await this._apiCall(url, {
                method,
                body: JSON.stringify(body),
            });

            if (resp.ok) {
                if (window.Toast) window.Toast.success(isEdit ? this._t('tlsFp.entryUpdated', 'Entry updated') : this._t('tlsFp.entryAdded', 'Entry added'));
                this._closeModal('tls-fp-entry-modal');
                this._loadEntries();
                this._loadOverview();
            } else {
                const data = await resp.json();
                if (window.Toast) window.Toast.error(data.detail || this._t('tlsFp.entrySaveFailed', 'Failed to save entry'));
            }
        } catch (error) {
            if (window.Toast) window.Toast.error(this._t('tlsFp.entrySaveFailed', 'Failed to save entry'));
        }
    }

    async _deleteEntry(entryId) {
        if (!confirm(this._t('tlsFp.entryConfirmDelete', 'Delete this TLS fingerprint entry?'))) return;
        try {
            const resp = await this._apiCall(`${this.API_BASE}/entries/${entryId}`, { method: 'DELETE' });
            if (resp.ok) {
                if (window.Toast) window.Toast.success(this._t('tlsFp.entryDeleted', 'Entry deleted'));
                this._loadEntries();
                this._loadOverview();
            } else {
                const data = await resp.json();
                if (window.Toast) window.Toast.error(data.detail || this._t('tlsFp.entryDeleteFailed', 'Failed to delete entry'));
            }
        } catch (error) {
            if (window.Toast) window.Toast.error(this._t('tlsFp.entryDeleteFailed', 'Failed to delete entry'));
        }
    }

    _openBulkModal() {
        document.getElementById('tls-fp-bulk-hashes').value = '';
        document.getElementById('tls-fp-bulk-type').value = 'ja3';
        document.getElementById('tls-fp-bulk-action').value = 'block';
        document.getElementById('tls-fp-bulk-label').value = '';
        document.getElementById('tls-fp-bulk-zone').value = '';
        document.getElementById('tls-fp-bulk-modal')?.showModal();
    }

    async _saveBulk() {
        const raw = document.getElementById('tls-fp-bulk-hashes').value.trim();
        if (!raw) {
            if (window.Toast) window.Toast.error(this._t('tlsFp.enterHash', 'Enter at least one hash'));
            return;
        }

        const hashValues = raw.split('\n')
            .map(h => h.trim())
            .filter(h => h.length > 0);

        if (hashValues.length === 0) {
            if (window.Toast) window.Toast.error(this._t('tlsFp.noValidHashes', 'No valid hashes found'));
            return;
        }

        const body = {
            hash_values: hashValues,
            fingerprint_type: document.getElementById('tls-fp-bulk-type').value,
            action: document.getElementById('tls-fp-bulk-action').value,
            label: document.getElementById('tls-fp-bulk-label').value.trim(),
        };
        const zone = document.getElementById('tls-fp-bulk-zone').value;
        if (zone) body.zone_id = zone;

        try {
            const resp = await this._apiCall(`${this.API_BASE}/entries/bulk`, {
                method: 'POST',
                body: JSON.stringify(body),
            });

            if (resp.ok) {
                const data = await resp.json();
                const count = data.added ?? hashValues.length;
                if (window.Toast) window.Toast.success(this._t('tlsFp.imported', `Imported ${count} entries`, { count }));
                this._closeModal('tls-fp-bulk-modal');
                this._loadEntries();
                this._loadOverview();
            } else {
                const data = await resp.json();
                if (window.Toast) window.Toast.error(data.detail || this._t('tlsFp.bulkFailed', 'Bulk import failed'));
            }
        } catch (error) {
            if (window.Toast) window.Toast.error(this._t('tlsFp.bulkFailed', 'Bulk import failed'));
        }
    }

    async _loadFeeds() {
        const tbody = document.getElementById('tls-fp-feeds-tbody');
        if (!tbody) return;

        try {
            const resp = await this._apiCall(`${this.API_BASE}/feeds`);
            if (!resp.ok) return;
            const data = await resp.json();
            const feeds = Array.isArray(data) ? data : (data.data || []);

            const fragment = document.createDocumentFragment();

            if (!feeds.length) {
                const tr = document.createElement('tr');
                tr.innerHTML = `<td colspan="8" class="text-center text-muted">${this._escapeHtml(this._t('tlsFp.noFeeds', 'No feeds configured'))}</td>`;
                fragment.appendChild(tr);
            } else {
                for (const feed of feeds) {
                    fragment.appendChild(this._createFeedRow(feed));
                }
            }

            tbody.innerHTML = '';
            tbody.appendChild(fragment);
        } catch (error) {
            if (typeof GadnetLogger !== 'undefined') {
                GadnetLogger.error('[TLSFingerprint] Error loading feeds:', error);
            }
        }
    }

    _createFeedRow(feed) {
        const tr = document.createElement('tr');

        const statusBadge = feed.status === 'active' ? 'badge-success'
            : feed.status === 'error' ? 'badge-danger' : 'badge-secondary';

        const refreshHours = Math.round((feed.refresh_interval_minutes || 1440) / 60);

        tr.innerHTML = `
            <td>${this._escapeHtml(feed.name)}</td>
            <td class="url-cell" title="${this._escapeHtml(feed.url)}">${this._escapeHtml(feed.url)}</td>
            <td>${(feed.format || 'txt').toUpperCase()}</td>
            <td><span class="badge badge-secondary">${(feed.fingerprint_type || 'ja3').toUpperCase()}</span></td>
            <td>${feed.entry_count ?? 0}</td>
            <td>${refreshHours}h</td>
            <td><span class="badge ${statusBadge}">${feed.status || 'active'}</span></td>
            <td class="actions-cell">
                <button class="btn btn-icon" title="${this._escapeHtml(this._t('action.refresh', 'Refresh'))}" data-action="refresh-feed">
                    <img src="/static/images/icons/18/refresh.png" alt="${this._escapeHtml(this._t('action.refresh', 'Refresh'))}" class="icon-png icon-sm">
                </button>
                <button class="btn btn-icon" title="${this._escapeHtml(this._t('common.edit', 'Edit'))}" data-action="edit-feed">
                    <img src="/static/images/icons/18/edit.png" alt="${this._escapeHtml(this._t('common.edit', 'Edit'))}" class="icon-png icon-sm">
                </button>
                <button class="btn btn-icon btn-danger" title="${this._escapeHtml(this._t('common.delete', 'Delete'))}" data-action="delete-feed">
                    <img src="/static/images/icons/18/trash.png" alt="${this._escapeHtml(this._t('common.delete', 'Delete'))}" class="icon-png icon-sm">
                </button>
            </td>`;

        tr.querySelector('[data-action="refresh-feed"]')
            ?.addEventListener('click', () => this._refreshFeed(feed.feed_id));
        tr.querySelector('[data-action="edit-feed"]')
            ?.addEventListener('click', () => this._openFeedModal(feed));
        tr.querySelector('[data-action="delete-feed"]')
            ?.addEventListener('click', () => this._deleteFeed(feed.feed_id));

        return tr;
    }

    _openFeedModal(feed = null) {
        this._editingFeedId = feed?.feed_id || null;
        const title = document.getElementById('tls-fp-feed-modal-title');
        if (title) title.textContent = feed ? this._t('tlsFp.feedModalEdit', 'Edit TLS Fingerprint Feed') : this._t('tlsFp.feedModalAdd', 'Add TLS Fingerprint Feed');

        document.getElementById('tls-fp-feed-id').value = feed?.feed_id || '';
        document.getElementById('tls-fp-feed-name').value = feed?.name || '';
        document.getElementById('tls-fp-feed-url').value = feed?.url || '';
        document.getElementById('tls-fp-feed-description').value = feed?.description || '';
        document.getElementById('tls-fp-feed-format').value = feed?.format || 'txt';
        document.getElementById('tls-fp-feed-type').value = feed?.fingerprint_type || 'ja3';
        document.getElementById('tls-fp-feed-action').value = feed?.default_action || 'block';
        document.getElementById('tls-fp-feed-refresh').value = feed?.refresh_interval_minutes || 1440;
        document.getElementById('tls-fp-feed-enabled').checked = feed?.enabled ?? true;

        document.getElementById('tls-fp-feed-modal')?.showModal();
    }

    async _saveFeed() {
        const name = document.getElementById('tls-fp-feed-name').value.trim();
        const url = document.getElementById('tls-fp-feed-url').value.trim();

        if (!name || !url) {
            if (window.Toast) window.Toast.error(this._t('tlsFp.nameUrlRequired', 'Name and URL are required'));
            return;
        }

        const body = {
            name,
            url,
            description: document.getElementById('tls-fp-feed-description').value.trim() || null,
            format: document.getElementById('tls-fp-feed-format').value,
            fingerprint_type: document.getElementById('tls-fp-feed-type').value,
            default_action: document.getElementById('tls-fp-feed-action').value,
            refresh_interval_minutes: parseInt(document.getElementById('tls-fp-feed-refresh').value) || 1440,
            enabled: document.getElementById('tls-fp-feed-enabled').checked,
        };

        try {
            const isEdit = !!this._editingFeedId;
            const apiUrl = isEdit
                ? `${this.API_BASE}/feeds/${this._editingFeedId}`
                : `${this.API_BASE}/feeds`;

            const resp = await this._apiCall(apiUrl, {
                method: isEdit ? 'PUT' : 'POST',
                body: JSON.stringify(body),
            });

            if (resp.ok) {
                if (window.Toast) window.Toast.success(isEdit ? this._t('tlsFp.feedUpdated', 'Feed updated') : this._t('tlsFp.feedAdded', 'Feed added'));
                this._closeModal('tls-fp-feed-modal');
                this._loadFeeds();
                this._loadOverview();
            } else {
                const data = await resp.json();
                if (window.Toast) window.Toast.error(data.detail || this._t('tlsFp.feedSaveFailed', 'Failed to save feed'));
            }
        } catch (error) {
            if (window.Toast) window.Toast.error(this._t('tlsFp.feedSaveFailed', 'Failed to save feed'));
        }
    }

    async _refreshFeed(feedId) {
        try {
            const resp = await this._apiCall(`${this.API_BASE}/feeds/${feedId}/refresh`, { method: 'POST' });
            if (resp.ok) {
                if (window.Toast) window.Toast.success(this._t('tlsFp.feedRefreshStarted', 'Feed refresh started'));
                setTimeout(() => this._loadFeeds(), 2000);
            } else {
                const data = await resp.json();
                if (window.Toast) window.Toast.error(data.detail || this._t('tlsFp.feedRefreshFailed', 'Failed to refresh feed'));
            }
        } catch (error) {
            if (window.Toast) window.Toast.error(this._t('tlsFp.feedRefreshFailed', 'Failed to refresh feed'));
        }
    }

    async _deleteFeed(feedId) {
        if (!confirm(this._t('tlsFp.feedConfirmDelete', 'Delete this TLS fingerprint feed?'))) return;
        try {
            const resp = await this._apiCall(`${this.API_BASE}/feeds/${feedId}`, { method: 'DELETE' });
            if (resp.ok) {
                if (window.Toast) window.Toast.success(this._t('tlsFp.feedDeleted', 'Feed deleted'));
                this._loadFeeds();
                this._loadOverview();
            } else {
                const data = await resp.json();
                if (window.Toast) window.Toast.error(data.detail || this._t('tlsFp.feedDeleteFailed', 'Failed to delete feed'));
            }
        } catch (error) {
            if (window.Toast) window.Toast.error(this._t('tlsFp.feedDeleteFailed', 'Failed to delete feed'));
        }
    }

    async _loadZonePolicies() {
        const grid = document.getElementById('tls-fp-zones-grid');
        if (!grid) return;

        try {
            const resp = await this._apiCall(`${this.API_BASE}/zones`);
            if (!resp.ok) return;
            const data = await resp.json();
            const policies = Array.isArray(data) ? data : (data.data || []);

            const fragment = document.createDocumentFragment();

            if (!policies.length) {
                const div = document.createElement('div');
                div.className = 'empty-state';
                div.innerHTML = `<h3>${this._escapeHtml(this._t('dnsFilter.safeSearch.noZones', 'No zones available'))}</h3><p>${this._escapeHtml(this._t('tlsFp.configureZonesFirst', 'Configure network zones first.'))}</p>`;
                fragment.appendChild(div);
            } else {
                for (const policy of policies) {
                    fragment.appendChild(this._createZoneCard(policy));
                }
            }

            grid.innerHTML = '';
            grid.appendChild(fragment);
        } catch (error) {
            if (typeof GadnetLogger !== 'undefined') {
                GadnetLogger.error('[TLSFingerprint] Error loading zone policies:', error);
            }
        }
    }

    _createZoneCard(policy) {
        const card = document.createElement('div');
        card.className = 'zone-config-card card-glass';
        card.innerHTML = `
            <div class="zone-config-header">
                <h4>${this._escapeHtml(policy.zone_id)}</h4>
                <label class="toggle-label">
                    <input type="checkbox" ${policy.enabled ? 'checked' : ''} data-zone="${policy.zone_id}" data-field="enabled">
                    ${this._escapeHtml(this._t('common.enabled', 'Enabled'))}
                </label>
            </div>
            <div class="form-group">
                <label>${this._escapeHtml(this._t('tlsFp.enforcementMode', 'Enforcement Mode'))}</label>
                <select data-zone="${policy.zone_id}" data-field="enforcement_mode">
                    <option value="block" ${policy.enforcement_mode === 'block' ? 'selected' : ''}>${this._escapeHtml(this._t('dnsFilter.assignments.action.block', 'Block'))}</option>
                    <option value="log_only" ${policy.enforcement_mode === 'log_only' ? 'selected' : ''}>${this._escapeHtml(this._t('tlsFp.logOnly', 'Log Only'))}</option>
                    <option value="disabled" ${policy.enforcement_mode === 'disabled' ? 'selected' : ''}>${this._escapeHtml(this._t('common.disabled', 'Disabled'))}</option>
                </select>
            </div>
            <div class="zone-config-actions">
                <button class="btn btn-primary btn-sm" data-action="save-zone" data-zone="${policy.zone_id}">${this._escapeHtml(this._t('common.save', 'Save'))}</button>
            </div>`;

        card.querySelector('[data-action="save-zone"]')
            ?.addEventListener('click', () => this._saveZonePolicy(policy.zone_id, card));

        return card;
    }

    async _saveZonePolicy(zoneId, card) {
        const enabled = card.querySelector(`[data-zone="${zoneId}"][data-field="enabled"]`)?.checked ?? false;
        const mode = card.querySelector(`[data-zone="${zoneId}"][data-field="enforcement_mode"]`)?.value || 'log_only';

        try {
            const resp = await this._apiCall(`${this.API_BASE}/zones/${encodeURIComponent(zoneId)}`, {
                method: 'PUT',
                body: JSON.stringify({ enabled, enforcement_mode: mode }),
            });

            if (resp.ok) {
                if (window.Toast) window.Toast.success(this._t('tlsFp.zonePolicyUpdated', `Zone "${zoneId}" policy updated`, { zone: zoneId }));
                this._loadOverview();
            } else {
                const data = await resp.json();
                if (window.Toast) window.Toast.error(data.detail || this._t('tlsFp.zonePolicyFailed', 'Failed to update zone policy'));
            }
        } catch (error) {
            if (window.Toast) window.Toast.error(this._t('tlsFp.zonePolicyFailed', 'Failed to update zone policy'));
        }
    }

    _startMonitoring() {
        this._stopMonitoring();
        this._monitoringActive = true;
        this._beginMonitoringTimer();
        this._visibilityHandler = () => {
            if (!this._monitoringActive) return;
            if (document.hidden) {
                this._clearMonitoringTimer();
            } else {
                this._loadMonitoring();
                this._beginMonitoringTimer();
            }
        };
        document.addEventListener('visibilitychange', this._visibilityHandler);
    }

    _beginMonitoringTimer() {
        this._clearMonitoringTimer();
        if (document.hidden) return;
        this._monitoringInterval = setInterval(() => this._loadMonitoring(), 10000);
    }

    _clearMonitoringTimer() {
        if (this._monitoringInterval) {
            clearInterval(this._monitoringInterval);
            this._monitoringInterval = null;
        }
    }

    _stopMonitoring() {
        this._monitoringActive = false;
        this._clearMonitoringTimer();
        if (this._visibilityHandler) {
            document.removeEventListener('visibilitychange', this._visibilityHandler);
            this._visibilityHandler = null;
        }
    }

    async _loadMonitoring() {
        await Promise.all([
            this._loadObserved(),
            this._loadBlocked(),
            this._loadEnforcerRules(),
        ]);
    }

    static get _MONITOR_CACHE_OPTS() {
        return { storage: 'session' };
    }

    _monitorCache(action, key, payload, render) {
        if (!window.InstantCache) return false;
        if (window.MockDataService && window.MockDataService.useMockData) return false;
        const opts = TLSFingerprintManager._MONITOR_CACHE_OPTS;
        if (action === 'hydrate') return window.InstantCache.hydrate(key, render, opts);
        if (action === 'store') window.InstantCache.store(key, payload, opts);
        return false;
    }

    _applyObserved(data) {
        const tbody = document.getElementById('tls-fp-observed-tbody');
        if (!tbody) return;
        const observed = Array.isArray(data) ? data : (data.data || []);

        const fragment = document.createDocumentFragment();

            if (!observed.length) {
                const tr = document.createElement('tr');
                tr.innerHTML = `<td colspan="8" class="text-center text-muted">${this._escapeHtml(this._t('tlsFp.noObserved', 'No observed fingerprints'))}</td>`;
                fragment.appendChild(tr);
            } else {
                for (const fp of observed) {
                    const tr = document.createElement('tr');
                    const actionBadge = fp.action_taken === 'block' ? 'badge-danger'
                        : fp.action_taken === 'allow' ? 'badge-success' : 'badge-secondary';
                    tr.innerHTML = `
                        <td class="hash-cell" title="${this._escapeHtml(fp.hash_value)}">${this._truncateHash(fp.hash_value)}</td>
                        <td>${(fp.fingerprint_type || 'ja3').toUpperCase()}</td>
                        <td>${this._escapeHtml(fp.source_ip || '-')}</td>
                        <td>${this._escapeHtml(fp.destination_ip || '-')}</td>
                        <td>${this._escapeHtml(fp.server_name || '-')}</td>
                        <td>${fp.hit_count ?? 0}</td>
                        <td>${fp.last_seen ? new Date(fp.last_seen).toLocaleString() : '-'}</td>
                        <td><span class="badge ${actionBadge}">${fp.action_taken || 'log'}</span></td>`;
                    fragment.appendChild(tr);
                }
            }

        tbody.innerHTML = '';
        tbody.appendChild(fragment);
    }

    async _loadObserved() {
        const tbody = document.getElementById('tls-fp-observed-tbody');
        if (!tbody) return;
        this._monitorCache('hydrate', 'tlsfp:observed', null, (d) => this._applyObserved(d));
        try {
            const resp = await this._apiCall(`${this.API_BASE}/observed?limit=50`);
            if (!resp.ok) return;
            const data = await resp.json();
            this._applyObserved(data);
            this._monitorCache('store', 'tlsfp:observed', data);
        } catch (error) {
        }
    }

    _applyBlocked(data) {
        const tbody = document.getElementById('tls-fp-blocked-tbody');
        if (!tbody) return;
        const blocked = Array.isArray(data) ? data : (data.data || []);

        const fragment = document.createDocumentFragment();

            if (!blocked.length) {
                const tr = document.createElement('tr');
                tr.innerHTML = `<td colspan="6" class="text-center text-muted">${this._escapeHtml(this._t('tlsFp.noBlocked', 'No blocked connections'))}</td>`;
                fragment.appendChild(tr);
            } else {
                for (const conn of blocked) {
                    const tr = document.createElement('tr');
                    tr.innerHTML = `
                        <td class="hash-cell" title="${this._escapeHtml(conn.hash_value)}">${this._truncateHash(conn.hash_value)}</td>
                        <td>${(conn.fingerprint_type || 'ja3').toUpperCase()}</td>
                        <td>${this._escapeHtml(conn.source_ip || '-')}</td>
                        <td>${this._escapeHtml(conn.destination_ip || '-')}</td>
                        <td>${this._escapeHtml(conn.server_name || '-')}</td>
                        <td>${conn.timestamp ? new Date(conn.timestamp).toLocaleString() : '-'}</td>`;
                    fragment.appendChild(tr);
                }
            }

        tbody.innerHTML = '';
        tbody.appendChild(fragment);
    }

    async _loadBlocked() {
        const tbody = document.getElementById('tls-fp-blocked-tbody');
        if (!tbody) return;
        this._monitorCache('hydrate', 'tlsfp:blocked', null, (d) => this._applyBlocked(d));
        try {
            const resp = await this._apiCall(`${this.API_BASE}/blocked-log?limit=50`);
            if (!resp.ok) return;
            const data = await resp.json();
            this._applyBlocked(data);
            this._monitorCache('store', 'tlsfp:blocked', data);
        } catch (error) {
        }
    }

    _applyEnforcerRules(data) {
        const tbody = document.getElementById('tls-fp-enforcer-tbody');
        if (!tbody) return;
        const rules = Array.isArray(data) ? data : (data.data || []);

        const fragment = document.createDocumentFragment();

            if (!rules.length) {
                const tr = document.createElement('tr');
                tr.innerHTML = `<td colspan="3" class="text-center text-muted">${this._escapeHtml(this._t('tlsFp.noRules', 'No active rules'))}</td>`;
                fragment.appendChild(tr);
            } else {
                for (const rule of rules) {
                    const tr = document.createElement('tr');
                    tr.innerHTML = `
                        <td>${this._escapeHtml(rule.ip || '-')}</td>
                        <td>${this._escapeHtml(rule.reason || '-')}</td>
                        <td>${rule.remaining || '-'}</td>`;
                    fragment.appendChild(tr);
                }
            }

        tbody.innerHTML = '';
        tbody.appendChild(fragment);
    }

    async _loadEnforcerRules() {
        const tbody = document.getElementById('tls-fp-enforcer-tbody');
        if (!tbody) return;
        this._monitorCache('hydrate', 'tlsfp:enforcer', null, (d) => this._applyEnforcerRules(d));
        try {
            const resp = await this._apiCall(`${this.API_BASE}/enforcer/rules`);
            if (!resp.ok) return;
            const data = await resp.json();
            this._applyEnforcerRules(data);
            this._monitorCache('store', 'tlsfp:enforcer', data);
        } catch (error) {
        }
    }

    _closeModal(id) {
        const dialog = document.getElementById(id);
        if (dialog) dialog.close();
    }

    _escapeHtml(str) {
        if (!str) return '';
        return window.HTMLSecurity.escapeHtml(String(str));
    }

    _truncateHash(hash) {
        if (!hash) return '-';
        if (hash.length <= 20) return hash;
        return hash.slice(0, 12) + '...' + hash.slice(-8);
    }

    _debounce(fn, delay) {
        let timer;
        return (...args) => {
            clearTimeout(timer);
            timer = setTimeout(() => fn.apply(this, args), delay);
        };
    }
}

function _bootstrapTlsFingerprint() {
    const prev = window.tlsFingerprintManager;
    if (prev && typeof prev.deactivate === 'function') {
        prev.deactivate();
    }
    window.tlsFingerprintManager = new TLSFingerprintManager();
}
function _teardownTlsFingerprint() {
    const mgr = window.tlsFingerprintManager;
    if (mgr && typeof mgr.deactivate === 'function') {
        mgr.deactivate();
    }
}
if (window.registerPageBootstrap) {
    window.registerPageBootstrap('dns-filter', _bootstrapTlsFingerprint, _teardownTlsFingerprint);
} else if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', _bootstrapTlsFingerprint);
} else {
    _bootstrapTlsFingerprint();
}
