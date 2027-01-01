'use strict';

class DNSFilterCustom {
    constructor(manager) {
        this.manager = manager;
    }

    _deviceKey(device) {
        if (window.GadnetDeviceLabel?.filterKey) return window.GadnetDeviceLabel.filterKey(device);
        if (!device) return '';
        if (device.device_uuid) return String(device.device_uuid).toLowerCase();
        return String(device.mac_address || device.mac || '').toLowerCase().replace(/-/g, ':');
    }

    _deviceLabel(device) {
        if (window.GadnetDeviceLabel) return window.GadnetDeviceLabel.label(device);
        return device.device_name || device.hostname || this._deviceKey(device);
    }

    async _loadNamedLists() {
        this.manager._showTableLoading(this.manager.elements.listsTbody, 6);

        try {
            const response = await this.manager._apiCall(`${this.manager.API_BASE}/lists`);
            if (!response.ok) {
                throw new Error('Failed to load named lists');
            }
            const data = await response.json();
            this.manager.namedLists = data.named_lists || data.lists || [];
            this._renderNamedLists();

        } catch (error) {
            GadnetLogger.warn('[DNSFilter] Error loading named lists:', error);
            this.manager._clearTable(this.manager.elements.listsTbody);
            this.manager.elements.listsEmpty?.classList.remove('hidden');
        }
    }

    _renderNamedLists() {
        if (!this.manager.namedLists || this.manager.namedLists.length === 0) {
            this.manager._clearTable(this.manager.elements.listsTbody);
            this.manager.elements.listsEmpty?.classList.remove('hidden');
            return;
        }

        this.manager.elements.listsEmpty?.classList.add('hidden');
        const fragment = document.createDocumentFragment();

        this.manager.namedLists.forEach(list => {
            const row = this._createNamedListRow(list);
            fragment.appendChild(row);
        });

        this.manager.elements.listsTbody.replaceChildren(fragment);
    }

    _createNamedListRow(list) {
        const row = document.createElement('tr');
        row.dataset.listId = list.list_id;
        row.dataset.listType = list.list_type;
        row.dataset.name = list.name.toLowerCase();
        row.dataset.description = (list.description || '').toLowerCase();

        const nameCell = document.createElement('td');
        const nameStrong = document.createElement('strong');
        nameStrong.textContent = list.name;
        nameCell.appendChild(nameStrong);
        if (list.description) {
            nameCell.appendChild(document.createElement('br'));
            const descSmall = document.createElement('small');
            descSmall.className = 'text-muted';
            descSmall.textContent = list.description;
            nameCell.appendChild(descSmall);
        }
        if (list.entry_type && list.entry_type !== 'domain') {
            nameCell.appendChild(document.createElement('br'));
            const kindSmall = document.createElement('small');
            kindSmall.className = 'text-muted';
            kindSmall.textContent = `${this._entryTypeLabel(list.entry_type)} · ${this.manager._t('dnsFilter.assignments.browserOnly', 'browser only')}`;
            nameCell.appendChild(kindSmall);
        }
        row.appendChild(nameCell);

        const typeCell = document.createElement('td');
        const typeBadge = document.createElement('span');
        typeBadge.className = `badge badge-${list.list_type === 'blacklist' ? 'danger' : 'success'}`;
        typeBadge.textContent = this._listTypeLabel(list.list_type);
        typeCell.appendChild(typeBadge);
        row.appendChild(typeCell);

        const countCell = document.createElement('td');
        countCell.textContent = this.manager._formatNumber(list.domain_count || 0);
        row.appendChild(countCell);

        const assignCell = document.createElement('td');
        assignCell.textContent = '-';
        row.appendChild(assignCell);

        const dateCell = document.createElement('td');
        dateCell.textContent = this.manager._formatDate(list.created_at);
        row.appendChild(dateCell);

        const actionsCell = document.createElement('td');
        actionsCell.className = 'actions-cell';

        const editBtn = document.createElement('button');
        editBtn.className = 'btn btn-sm btn-secondary';
        editBtn.title = this.manager._t('dnsFilter.lists.edit', 'Edit list');
        this.manager._setIconImg(editBtn, 'edit', this.manager._t('common.edit', 'Edit'));
        editBtn.addEventListener('click', () => this._editNamedList(list));
        actionsCell.appendChild(editBtn);

        const deleteBtn = document.createElement('button');
        deleteBtn.className = 'btn btn-sm btn-danger';
        deleteBtn.title = this.manager._t('dnsFilter.lists.delete', 'Delete list');
        this.manager._setIconImg(deleteBtn, 'trash', this.manager._t('common.delete', 'Delete'));
        deleteBtn.addEventListener('click', () => this._confirmDeleteList(list));
        actionsCell.appendChild(deleteBtn);

        row.appendChild(actionsCell);

        return row;
    }

    _openListModal() {
        this.manager.editingListId = null;
        document.getElementById('list-modal-title').textContent = this.manager._t('dnsFilter.lists.modalCreate', 'Create Named List');
        document.getElementById('btn-list-submit').textContent = this.manager._t('dnsFilter.lists.createButton', 'Create List');
        this.manager.elements.listForm?.reset();
        document.getElementById('list-id').value = '';
        this._bindEntryTools();
        this._setEntryType('domain', false);
        this.manager._openModal(this.manager.elements.listModal);
    }

    _bindEntryTools() {
        if (this._entryToolsBound) return;
        this._entryToolsBound = true;
        document.getElementById('list-entry-type')?.addEventListener('change', (e) => {
            this._setEntryType(e.target.value, false);
        });
        document.getElementById('list-list-type')?.addEventListener('change', () => this._updateEntryTypeHint());
        document.getElementById('list-domains')?.addEventListener('input', () => this._schedulePreview());
        document.getElementById('btn-list-resolve')?.addEventListener('click', () => this._resolveChannels());
    }

    _setEntryType(type, locked) {
        const t = (k, f) => this.manager._t(k, f);
        const select = document.getElementById('list-entry-type');
        if (select) {
            if (![...select.options].some((o) => o.value === type)) {
                const extra = document.createElement('option');
                extra.value = type;
                extra.textContent = type === 'keyword' ? t('dnsFilter.lists.type.keyword', 'Words') : type;
                extra.dataset.extra = '1';
                select.appendChild(extra);
            }
            if (!locked) select.querySelectorAll('option[data-extra]').forEach((o) => o.remove());
            select.value = type;
            select.disabled = locked;
        }
        const label = document.getElementById('list-domains-label');
        const hint = document.getElementById('list-domains-hint');
        const area = document.getElementById('list-domains');
        const texts = {
            domain: [
                t('dnsFilter.lists.entries.domain', 'Domains'),
                t('dnsFilter.lists.entries.domainHint', 'One domain per line. Empty lines and duplicates will be ignored.'),
                'facebook.com\ntwitter.com\ninstagram.com',
            ],
            youtube_channel: [
                t('dnsFilter.lists.entries.channel', 'Channels'),
                t('dnsFilter.lists.entries.channelHint', 'One channel per line: paste its link, or type @handle. Look up channel ids so a renamed handle stays blocked.'),
                'https://www.youtube.com/@channel\n@another.channel',
            ],
            youtube_video: [
                t('dnsFilter.lists.entries.video', 'Videos'),
                t('dnsFilter.lists.entries.videoHint', 'One video per line: paste its link (watch, Shorts, youtu.be).'),
                'https://www.youtube.com/watch?v=dQw4w9WgXcQ\nhttps://youtu.be/dQw4w9WgXcQ',
            ],
            social_handle: [
                t('dnsFilter.lists.entries.profile', 'Profiles'),
                t('dnsFilter.lists.entries.profileHint', 'One profile per line: paste its link, or type platform:name (instagram, tiktok, x, facebook, snapchat, reddit, threads, twitch).'),
                'https://www.tiktok.com/@name\nhttps://x.com/name\ninstagram:name',
            ],
            url_pattern: [
                t('dnsFilter.lists.entries.page', 'Pages'),
                t('dnsFilter.lists.entries.pageHint', 'One address per line; * matches anything (example.com/games/*).'),
                'example.com/games/*\n*.example.com/live',
            ],
        };
        const [labelText, hintText, sample] = texts[type] || texts.domain;
        if (label) label.textContent = labelText;
        if (hint) hint.textContent = hintText;
        if (area) area.placeholder = sample;
        const browserOnly = type !== 'domain';
        this._entryType = type;
        this._updateEntryTypeHint();
        document.getElementById('list-entry-tools')?.toggleAttribute('hidden', !browserOnly || type === 'keyword');
        document.getElementById('btn-list-resolve')?.toggleAttribute('hidden', type !== 'youtube_channel');
        this._renderPreview([]);
        if (browserOnly && type !== 'keyword') this._schedulePreview();
    }

    _entryTypeLabel(type) {
        const t = (k, f) => this.manager._t(k, f);
        const labels = {
            domain: t('dnsFilter.lists.entries.domain', 'Domains'),
            keyword: t('dnsFilter.lists.type.keyword', 'Words'),
            url_pattern: t('dnsFilter.lists.entries.page', 'Pages'),
            youtube_channel: t('dnsFilter.lists.entries.channelLong', 'YouTube channels'),
            youtube_video: t('dnsFilter.lists.entries.videoLong', 'YouTube videos'),
            social_handle: t('dnsFilter.lists.entries.profileLong', 'Social media profiles'),
        };
        return labels[type] || type;
    }

    _updateEntryTypeHint() {
        const hint = document.getElementById('list-entry-type-hint');
        if (!hint) return;
        const type = this._entryType || 'domain';
        const allow = document.getElementById('list-list-type')?.value === 'whitelist';
        const authors = ['youtube_channel', 'youtube_video', 'social_handle'].includes(type);
        if (!authors) {
            hint.toggleAttribute('hidden', true);
            return;
        }
        if (!hint.dataset.blockText) hint.dataset.blockText = hint.textContent.trim();
        hint.textContent = allow
            ? this.manager._t('dnsFilter.assignments.allowOnlyHint',
                'Only these: on this site the GADNET Browser opens only the channels or profiles on this list. Every other one is blocked, and cards and comments by anyone else are hidden. Look up channel ids first, so a channel shown by its id is recognised.')
            : hint.dataset.blockText;
        hint.toggleAttribute('hidden', false);
    }

    _schedulePreview() {
        if (!this._entryType || this._entryType === 'domain' || this._entryType === 'keyword') return;
        clearTimeout(this._previewTimer);
        this._previewTimer = setTimeout(() => this._previewEntries(), 400);
    }

    _lines() {
        return (document.getElementById('list-domains')?.value || '')
            .split('\n')
            .map((l) => l.trim())
            .filter((l) => l);
    }

    async _previewEntries() {
        const lines = this._lines().slice(0, 500);
        const seq = (this._previewSeq = (this._previewSeq || 0) + 1);
        if (!lines.length) return this._renderPreview([]);
        try {
            const res = await this.manager._apiCall(`${this.manager.API_BASE}/entries/parse`, {
                method: 'POST',
                body: JSON.stringify({ entry_type: this._entryType, lines }),
            });
            if (!res.ok || seq !== this._previewSeq) return;
            const data = await res.json();
            if (seq !== this._previewSeq) return;
            this._renderPreview(data.entries || []);
        } catch (error) {
            GadnetLogger.warn('[DNSFilter] entry preview failed:', error);
        }
    }

    _renderPreview(entries) {
        const t = (k, f, p) => this.manager._t(k, f, p);
        const list = document.getElementById('list-entry-preview');
        const status = document.getElementById('list-entry-status');
        if (!list) return;
        list.replaceChildren();
        let refused = 0;
        for (const entry of entries) {
            const li = document.createElement('li');
            const value = document.createElement('span');
            value.className = 'entry-value';
            const kind = document.createElement('span');
            kind.className = 'entry-kind';
            if (entry.value) {
                value.textContent = entry.value;
                kind.textContent = entry.value === entry.input ? '' : entry.input;
                if (kind.textContent) kind.title = entry.input;
            } else {
                refused += 1;
                li.classList.add('is-refused');
                value.textContent = entry.input;
                kind.textContent = t('dnsFilter.lists.entries.refused', 'not recognised');
            }
            li.append(value);
            if (kind.textContent) li.append(kind);
            list.appendChild(li);
        }
        list.toggleAttribute('hidden', entries.length === 0);
        if (status) {
            status.textContent = entries.length
                ? t('dnsFilter.lists.entries.summary', '{ok} recognised, {bad} not recognised', {
                      ok: entries.length - refused,
                      bad: refused,
                  })
                : '';
        }
    }

    async _resolveChannels() {
        const t = (k, f, p) => this.manager._t(k, f, p);
        const area = document.getElementById('list-domains');
        const button = document.getElementById('btn-list-resolve');
        const status = document.getElementById('list-entry-status');
        if (!area || !button) return;
        const lines = this._lines();
        const todo = lines.map((l, i) => [l, i]).filter(([l]) => !/(^|\|)UC[\w-]{22}(\||$)/.test(l)).slice(0, 25);
        if (!todo.length) return;
        button.disabled = true;
        area.readOnly = true;
        let found = 0;
        let failed = false;
        try {
            for (let n = 0; n < todo.length; n += 1) {
                const [line, index] = todo[n];
                if (status) {
                    status.textContent = t('dnsFilter.lists.entries.resolving', 'Looking up {n} of {total}...', {
                        n: n + 1,
                        total: todo.length,
                    });
                }
                const res = await this.manager._apiCall(`${this.manager.API_BASE}/entries/resolve-channel`, {
                    method: 'POST',
                    body: JSON.stringify({ value: line }),
                });
                const data = res.ok ? await res.json() : null;
                if (data && data.found && data.entry) {
                    lines[index] = data.entry;
                    found += 1;
                }
            }
        } catch (error) {
            failed = true;
            GadnetLogger.warn('[DNSFilter] channel lookup failed:', error);
            if (window.Toast) window.Toast.error(window.extractError(error).message);
        } finally {
            if (found) area.value = lines.join('\n');
            area.readOnly = false;
            button.disabled = false;
            this._previewEntries();
        }
        if (!failed && window.Toast) {
            window.Toast.info(t('dnsFilter.lists.entries.resolved', 'Channel ids found for {found} of {total}.', {
                found,
                total: todo.length,
            }));
        }
    }

    _editNamedList(list) {
        this.manager.editingListId = list.list_id;
        document.getElementById('list-modal-title').textContent = this.manager._t('dnsFilter.lists.modalEdit', 'Edit Named List');
        document.getElementById('btn-list-submit').textContent = this.manager._t('dnsFilter.modal.saveChanges', 'Save Changes');

        document.getElementById('list-id').value = list.list_id;
        document.getElementById('list-name').value = list.name || '';
        document.getElementById('list-description').value = list.description || '';
        document.getElementById('list-list-type').value = list.list_type || 'blacklist';
        document.getElementById('list-domains').value = (list.domains || []).join('\n');
        this._bindEntryTools();
        this._setEntryType(list.entry_type || 'domain', true);

        this.manager._openModal(this.manager.elements.listModal);
    }

    async _handleListSubmit(e) {
        e.preventDefault();

        const form = e.target;
        this.manager._setSubmitting(form, true);

        const domainsText = document.getElementById('list-domains').value;
        const domains = domainsText.split('\n').map(d => d.trim()).filter(d => d);

        const data = {
            name: document.getElementById('list-name').value.trim(),
            description: document.getElementById('list-description').value.trim() || null,
            list_type: document.getElementById('list-list-type').value,
            domains: domains
        };
        if (!this.manager.editingListId) data.entry_type = this._entryType || 'domain';

        try {
            let response;
            if (this.manager.editingListId) {
                response = await this.manager._apiCall(`${this.manager.API_BASE}/lists/${this.manager.editingListId}`, {
                    method: 'PUT',
                    body: JSON.stringify(data)
                });
            } else {
                response = await this.manager._apiCall(`${this.manager.API_BASE}/lists`, {
                    method: 'POST',
                    body: JSON.stringify(data)
                });
            }

            if (!response.ok) {
                const error = await response.json();
                throw new Error(window.extractError(error).message || this.manager._t('dnsFilter.toast.saveListFailed', 'Failed to save list'));
            }

            const saved = await response.json().catch(() => ({}));
            if (window.Toast) {
                window.Toast.success(this.manager._t(
                    this.manager.editingListId ? 'dnsFilter.toast.listUpdated' : 'dnsFilter.toast.listCreated',
                    this.manager.editingListId ? 'List updated' : 'List created'
                ));
                this.manager._toastRejected(saved && saved.list && saved.list.rejected_domains);
            }

            this.manager._closeModal(this.manager.elements.listModal);
            await this._loadNamedLists();

        } catch (error) {
            GadnetLogger.error('[DNSFilter] Error saving list:', error);
            if (window.Toast) window.Toast.error(window.extractError(error).message);
        } finally {
            this.manager._setSubmitting(form, false);
        }
    }

    _confirmDeleteList(list) {
        document.getElementById('delete-item-type').value = 'list';
        document.getElementById('delete-item-id').value = list.list_id;
        document.getElementById('delete-message').textContent = this.manager._t('dnsFilter.lists.confirmDelete', `Are you sure you want to delete list "${list.name}"? All assignments will be removed.`, { name: list.name });
        this.manager.deleteCallback = () => this._deleteNamedList(list.list_id);
        this.manager._openModal(this.manager.elements.deleteModal);
    }

    async _deleteNamedList(listId) {
        try {
            const response = await this.manager._apiCall(`${this.manager.API_BASE}/lists/${listId}`, {
                method: 'DELETE'
            });

            if (!response.ok) {
                const error = await response.json();
                throw new Error(window.extractError(error).message || this.manager._t('dnsFilter.toast.deleteListFailed', 'Failed to delete list'));
            }

            if (window.Toast) window.Toast.success(this.manager._t('dnsFilter.toast.listDeleted', 'List deleted'));
            await this._loadNamedLists();

        } catch (error) {
            GadnetLogger.error('[DNSFilter] Error deleting list:', error);
            if (window.Toast) window.Toast.error(window.extractError(error).message);
        }
    }

    _filterNamedLists() {
        const searchTerm = document.getElementById('list-search')?.value?.toLowerCase() || '';
        const typeFilter = document.getElementById('list-type-filter')?.value || '';

        const rows = this.manager.elements.listsTbody?.querySelectorAll('tr') || [];

        let visibleCount = 0;
        rows.forEach(row => {
            const matchesSearch = !searchTerm ||
                (row.dataset.name || '').includes(searchTerm) ||
                (row.dataset.description || '').includes(searchTerm);

            const matchesType = !typeFilter || row.dataset.listType === typeFilter;

            const isVisible = matchesSearch && matchesType;
            row.style.display = isVisible ? '' : 'none';
            if (isVisible) visibleCount++;
        });
    }

    async _loadListAssignments() {
        this.manager._showTableLoading(this.manager.elements.assignmentsTbody, 7);

        try {
            const response = await this.manager._apiCall(`${this.manager.API_BASE}/list-assignments`);
            if (!response.ok) {
                throw new Error('Failed to load list assignments');
            }
            const data = await response.json();
            this.manager.listAssignments = data.list_assignments || data.assignments || [];
            await Promise.all([this._ensureNamedLists(), this._ensureTargetNames()]);
            this._renderListAssignments();

        } catch (error) {
            GadnetLogger.warn('[DNSFilter] Error loading list assignments:', error);
            this.manager._clearTable(this.manager.elements.assignmentsTbody);
            this.manager.elements.assignmentsEmpty?.classList.remove('hidden');
        }
    }

    async _ensureNamedLists() {
        if (this.manager.namedLists.length > 0) return;
        try {
            const response = await this.manager._apiCall(`${this.manager.API_BASE}/lists`);
            if (response.ok) {
                const data = await response.json();
                this.manager.namedLists = data.named_lists || data.lists || [];
            }
        } catch (error) {
            GadnetLogger.warn('[DNSFilter] Error loading named lists:', error);
        }
    }

    async _ensureTargetNames() {
        if (this.devices && this.users && this.roles) return;
        const [devices, users, roles] = await Promise.all([
            this._fetchArray('/admin/api/devices?limit=1000', 'devices'),
            this._fetchArray('/admin/api/users', 'users'),
            this._fetchArray('/admin/api/roles', 'roles'),
        ]);
        this.devices = devices;
        this.users = users;
        this.roles = roles;
    }

    async _fetchArray(url, key) {
        try {
            const response = await this.manager._apiCall(url);
            if (!response.ok) return [];
            const data = await response.json();
            return Array.isArray(data?.[key]) ? data[key] : [];
        } catch (error) {
            GadnetLogger.warn(`[DNSFilter] Error loading ${key}:`, error);
            return [];
        }
    }

    _describeList(assignment) {
        const t = (k, f) => this.manager._t(k, f);
        if (assignment.source_id) {
            const source = this.manager.sources.find(s => s.source_id === assignment.source_id);
            return {
                name: source ? source.name : t('dnsFilter.assignments.missingList', 'List no longer exists'),
                kind: source?.origin === 'gadnet'
                    ? t('dnsFilter.catalog.signedBadge', 'Signed by GADNET')
                    : t('dnsFilter.assignments.kindSource', 'Subscribed list'),
                listType: source?.list_type || null,
                count: source?.domain_count ?? null,
            };
        }
        const list = this.manager.namedLists.find(l => l.list_id === assignment.list_id);
        return {
            name: list ? list.name : t('dnsFilter.assignments.missingList', 'List no longer exists'),
            kind: t('dnsFilter.assignments.kindNamed', 'Named list'),
            listType: list?.list_type || null,
            count: list?.domain_count ?? (Array.isArray(list?.domains) ? list.domains.length : null),
        };
    }

    _listTypeLabel(listType) {
        return listType === 'whitelist'
            ? this.manager._t('dnsFilter.listType.allow', 'Allow list')
            : this.manager._t('dnsFilter.listType.block', 'Block list');
    }

    _targetName(assignment) {
        if (assignment.scope === 'all') {
            return this.manager._t('dnsFilter.assignments.everyone', 'Every client');
        }
        if (assignment.scope === 'zone') {
            const zone = this.manager.zones.find(z => z.zone_id === assignment.zone_id);
            return zone?.zone_name || assignment.zone_id || '-';
        }
        if (assignment.scope === 'device') {
            const key = assignment.device_uuid || '';
            const device = (this.devices || []).find(d => this._deviceKey(d) === key);
            if (device) return this._deviceLabel(device);
            return (key.includes(':') ? key : key.substring(0, 12)) || '-';
        }
        if (assignment.scope === 'role') {
            const role = (this.roles || []).find(r => r.slug === assignment.role);
            return role?.name || assignment.role || '-';
        }
        const user = (this.users || []).find(u => u.username === assignment.username);
        return user?.display_name || assignment.username || '-';
    }

    _scopeLabel(scope) {
        const t = (k, f) => this.manager._t(k, f);
        return {
            all: t('dnsFilter.assignments.scope.all', 'Every client'),
            zone: t('dnsFilter.assignments.scope.zone', 'Zone'),
            device: t('dnsFilter.assignments.scope.device', 'Device'),
            user: t('dnsFilter.assignments.scope.user', 'User'),
            role: t('dnsFilter.assignments.scope.role', 'Role'),
        }[scope] || scope;
    }

    _renderListAssignments() {
        if (!this.manager.listAssignments || this.manager.listAssignments.length === 0) {
            this.manager._clearTable(this.manager.elements.assignmentsTbody);
            this.manager.elements.assignmentsEmpty?.classList.remove('hidden');
            return;
        }

        this.manager.elements.assignmentsEmpty?.classList.add('hidden');
        const fragment = document.createDocumentFragment();

        this.manager.listAssignments.forEach(assignment => {
            const row = this._createAssignmentRow(assignment);
            fragment.appendChild(row);
        });

        this.manager.elements.assignmentsTbody.replaceChildren(fragment);
        this._filterAssignments();
    }

    _createAssignmentRow(assignment) {
        const t = (k, f) => this.manager._t(k, f);
        const row = document.createElement('tr');
        row.dataset.assignmentId = assignment.assignment_id;
        row.dataset.scope = assignment.scope;
        const info = this._describeList(assignment);

        const listCell = document.createElement('td');
        const nameEl = document.createElement('strong');
        nameEl.textContent = info.name;
        listCell.appendChild(nameEl);
        listCell.appendChild(document.createTextNode(' '));
        const kindBadge = document.createElement('span');
        kindBadge.className = `badge badge-${assignment.source_id ? 'info' : 'secondary'}`;
        kindBadge.textContent = info.kind;
        listCell.appendChild(kindBadge);
        if (info.listType) {
            const meta = document.createElement('small');
            meta.className = 'source-meta';
            let text = this._listTypeLabel(info.listType);
            if (info.count !== null && info.count !== undefined) {
                text += ' · ' + t('dnsFilter.assignments.domainCount', '{n} domains')
                    .replace('{n}', this.manager._formatNumber(info.count));
            }
            meta.textContent = text;
            listCell.appendChild(meta);
        }
        row.appendChild(listCell);

        const scopeCell = document.createElement('td');
        const scopeBadge = document.createElement('span');
        scopeBadge.className = 'badge badge-secondary';
        scopeBadge.textContent = this._scopeLabel(assignment.scope);
        scopeCell.appendChild(scopeBadge);
        row.appendChild(scopeCell);

        const targetCell = document.createElement('td');
        targetCell.textContent = this._targetName(assignment);
        if (assignment.scope === 'device' && assignment.device_uuid) {
            targetCell.title = assignment.device_uuid;
        }
        row.appendChild(targetCell);

        const actionCell = document.createElement('td');
        const actionBadge = document.createElement('span');
        const blocks = assignment.action === 'block';
        actionBadge.className = `badge badge-${blocks ? 'danger' : 'success'}`;
        actionBadge.textContent = blocks
            ? t('dnsFilter.assignments.action.block', 'Block')
            : t('dnsFilter.assignments.action.allow', 'Allow');
        actionCell.appendChild(actionBadge);
        const ownAction = info.listType === 'whitelist' ? 'allow' : 'block';
        if (info.listType && ownAction !== assignment.action) {
            const note = document.createElement('small');
            note.className = 'source-meta';
            note.textContent = t('dnsFilter.assignments.reversed', 'opposite of the list type');
            actionCell.appendChild(note);
        }
        row.appendChild(actionCell);

        const priorityCell = document.createElement('td');
        priorityCell.textContent = assignment.source_id ? '-' : assignment.priority;
        row.appendChild(priorityCell);

        const statusCell = document.createElement('td');
        const statusBadge = document.createElement('span');
        statusBadge.className = `badge badge-${assignment.enabled ? 'success' : 'secondary'}`;
        statusBadge.textContent = assignment.enabled
            ? t('dnsFilter.assignments.enabled', 'Enabled')
            : t('dnsFilter.assignments.disabled', 'Disabled');
        statusCell.appendChild(statusBadge);
        row.appendChild(statusCell);

        const actionsCell = document.createElement('td');
        actionsCell.className = 'actions-cell';

        const deleteBtn = document.createElement('button');
        deleteBtn.type = 'button';
        deleteBtn.className = 'btn btn-sm btn-danger';
        const deleteLabel = t('dnsFilter.assignments.delete', 'Delete assignment');
        deleteBtn.title = deleteLabel;
        deleteBtn.setAttribute('aria-label', deleteLabel);
        this.manager._setIconImg(deleteBtn, 'trash', deleteLabel);
        deleteBtn.addEventListener('click', () => this._confirmDeleteAssignment(assignment));
        actionsCell.appendChild(deleteBtn);

        row.appendChild(actionsCell);

        return row;
    }

    async _openListAssignmentModal(preset = {}) {
        this.manager.elements.listAssignmentForm?.reset();
        document.getElementById('assignment-priority').value = '100';
        document.getElementById('assignment-enabled').checked = true;

        if (preset.sourceId && !this.manager.sources.some(s => s.source_id === preset.sourceId)) {
            await this.manager._loadSources(true);
        }
        await this._populateListsSelect();
        this.manager._populateZoneSelect('assignment-zone-id');
        await this._ensureTargetNames();
        this._populateDevicesSelect();
        this._populateUsersSelect();
        this._populateRolesSelect();

        const listSelect = document.getElementById('assignment-list');
        if (listSelect && !listSelect.dataset.bound) {
            listSelect.dataset.bound = '1';
            listSelect.addEventListener('change', () => this._syncActionToList());
            document.getElementById('assignment-action')
                ?.addEventListener('change', () => this._updateActionHint());
        }
        if (listSelect && preset.sourceId) {
            listSelect.value = `source:${preset.sourceId}`;
        }
        this._syncActionToList();

        const scopeSelect = document.getElementById('assignment-scope');
        if (scopeSelect) scopeSelect.value = 'all';
        this._handleAssignmentScopeChange('all');

        this.manager._openModal(this.manager.elements.listAssignmentModal);
    }

    _selectedListType() {
        const option = document.getElementById('assignment-list')?.selectedOptions?.[0];
        return option?.dataset.listType || null;
    }

    _syncActionToList() {
        const listType = this._selectedListType();
        const action = document.getElementById('assignment-action');
        if (action && listType) {
            action.value = listType === 'whitelist' ? 'allow' : 'block';
        }
        this._updateActionHint();
    }

    _updateActionHint() {
        const hint = document.getElementById('assignment-action-hint');
        if (!hint) return;
        const listType = this._selectedListType();
        const action = document.getElementById('assignment-action')?.value;
        const entryType = document.getElementById('assignment-list')?.selectedOptions?.[0]?.dataset.entryType;
        if (action === 'allow' && ['youtube_channel', 'youtube_video', 'social_handle'].includes(entryType)) {
            hint.textContent = this.manager._t('dnsFilter.assignments.allowOnlyHint',
                'Only these: on this site the GADNET Browser opens only the channels or profiles on this list. Every other one is blocked, and cards and comments by anyone else are hidden. Look up channel ids first, so a channel shown by its id is recognised.');
            return;
        }
        if (action === 'allow' && entryType === 'url_pattern') {
            hint.textContent = this.manager._t('dnsFilter.assignments.allowPatternHint',
                'Pages cannot be allowed: a URL-pattern list only blocks. Assigned as allow, it does nothing.');
            return;
        }
        const own = listType === 'whitelist' ? 'allow' : 'block';
        if (!listType || action === own) {
            hint.textContent = '';
            return;
        }
        hint.textContent = action === 'allow'
            ? this.manager._t('dnsFilter.assignments.reversedAllowHint',
                'This is a block list: every domain on it will be allowed for the chosen target.')
            : this.manager._t('dnsFilter.assignments.reversedBlockHint',
                'This is an allow list: every domain on it will be blocked for the chosen target.');
    }

    async _populateListsSelect() {
        const select = document.getElementById('assignment-list');
        if (!select) return;
        const t = (k, f) => this.manager._t(k, f);

        select.querySelectorAll('optgroup').forEach(group => group.remove());
        while (select.options.length > 1) {
            select.remove(1);
        }

        await this._ensureNamedLists();

        const option = (value, label, listType) => {
            const opt = document.createElement('option');
            opt.value = value;
            opt.textContent = label;
            opt.dataset.listType = listType;
            return opt;
        };
        const describe = (name, listType, count) => {
            const parts = [this._listTypeLabel(listType)];
            if (typeof count === 'number') {
                parts.push(t('dnsFilter.assignments.domainCount', '{n} domains')
                    .replace('{n}', this.manager._formatNumber(count)));
            }
            return `${name} (${parts.join(', ')})`;
        };

        const sources = this.manager.sources || [];
        const groups = [
            [t('dnsFilter.assignments.groupSigned', 'Lists signed by GADNET'),
                sources.filter(s => s.origin === 'gadnet')],
            [t('dnsFilter.assignments.groupExternal', 'External and URL lists'),
                sources.filter(s => s.origin !== 'gadnet')],
        ];
        groups.forEach(([label, items]) => {
            if (!items.length) return;
            const group = document.createElement('optgroup');
            group.label = label;
            items.forEach(s => {
                let text = describe(s.name, s.list_type, s.domain_count);
                if (!s.enabled) text += ` - ${t('dnsFilter.assignments.paused', 'paused')}`;
                group.appendChild(option(`source:${s.source_id}`, text, s.list_type));
            });
            select.appendChild(group);
        });

        if (this.manager.namedLists.length) {
            const group = document.createElement('optgroup');
            group.label = t('dnsFilter.assignments.groupNamed', 'Named lists');
            this.manager.namedLists.forEach(list => {
                const count = list.domain_count ?? list.domains?.length;
                let text = describe(list.name, list.list_type, count);
                if (list.entry_type && list.entry_type !== 'domain') {
                    const parts = [this._listTypeLabel(list.list_type), this._entryTypeLabel(list.entry_type)];
                    if (typeof count === 'number') {
                        parts.push(t('dnsFilter.assignments.entryCount', '{n} entries')
                            .replace('{n}', this.manager._formatNumber(count)));
                    }
                    text = `${list.name} (${parts.join(', ')}) - ${t('dnsFilter.assignments.browserOnly', 'browser only')}`;
                }
                const opt = option(`list:${list.list_id}`, text, list.list_type);
                opt.dataset.entryType = list.entry_type || 'domain';
                group.appendChild(opt);
            });
            select.appendChild(group);
        }
    }

    _populateDevicesSelect() {
        const select = document.getElementById('assignment-device-uuid');
        if (!select) return;

        while (select.options.length > 1) {
            select.remove(1);
        }

        (this.devices || []).forEach(device => {
            const key = this._deviceKey(device);
            if (!key) return;
            const option = document.createElement('option');
            option.value = key;
            option.textContent = this._deviceLabel(device);
            select.appendChild(option);
        });
    }

    _populateUsersSelect() {
        const select = document.getElementById('assignment-username');
        if (!select) return;

        while (select.options.length > 1) {
            select.remove(1);
        }

        (this.users || []).forEach(user => {
            const option = document.createElement('option');
            option.value = user.username;
            option.textContent = user.display_name && user.display_name !== user.username
                ? `${user.display_name} (${user.username})`
                : user.username;
            select.appendChild(option);
        });
    }

    _populateRolesSelect() {
        const select = document.getElementById('assignment-role');
        if (!select) return;

        while (select.options.length > 1) {
            select.remove(1);
        }

        (this.roles || []).forEach(role => {
            const option = document.createElement('option');
            option.value = role.slug;
            option.textContent = role.name && role.name !== role.slug
                ? `${role.name} (${role.slug})`
                : role.slug;
            select.appendChild(option);
        });
    }

    _handleAssignmentScopeChange(scope) {
        const selects = {
            zone: document.getElementById('assignment-zone-id'),
            device: document.getElementById('assignment-device-uuid'),
            user: document.getElementById('assignment-username'),
            role: document.getElementById('assignment-role'),
        };
        const label = document.getElementById('assignment-target-label');
        const group = document.getElementById('assignment-target-group');
        if (group) group.hidden = scope === 'all';

        Object.entries(selects).forEach(([key, select]) => {
            if (!select) return;
            select.hidden = key !== scope;
            select.required = key === scope;
        });

        if (label && selects[scope]) {
            label.htmlFor = selects[scope].id;
            label.firstChild.textContent = this._scopeLabel(scope) + ' ';
        }
    }

    async _handleListAssignmentSubmit(e) {
        e.preventDefault();

        const form = e.target;
        this.manager._setSubmitting(form, true);

        const scope = document.getElementById('assignment-scope').value;
        const [kind, refId] = (document.getElementById('assignment-list').value || '').split(':');

        const data = {
            scope: scope,
            action: document.getElementById('assignment-action').value,
            priority: parseInt(document.getElementById('assignment-priority').value, 10) || 100,
            enabled: document.getElementById('assignment-enabled').checked
        };
        if (kind === 'source') {
            data.source_id = refId;
        } else {
            data.list_id = refId;
        }

        if (scope === 'zone') {
            data.zone_id = document.getElementById('assignment-zone-id').value;
        } else if (scope === 'device') {
            data.device_uuid = document.getElementById('assignment-device-uuid').value;
        } else if (scope === 'user') {
            data.username = document.getElementById('assignment-username').value;
        } else if (scope === 'role') {
            data.role = document.getElementById('assignment-role').value;
        }

        try {
            const response = await this.manager._apiCall(`${this.manager.API_BASE}/list-assignments`, {
                method: 'POST',
                body: JSON.stringify(data)
            });

            if (!response.ok) {
                const error = await response.json();
                throw new Error(window.extractError(error).message || this.manager._t('dnsFilter.toast.createAssignmentFailed', 'Failed to create assignment'));
            }

            if (window.Toast) window.Toast.success(this.manager._t('dnsFilter.toast.assignmentCreated', 'Assignment created'));
            this.manager._closeModal(this.manager.elements.listAssignmentModal);
            await this._loadListAssignments();

        } catch (error) {
            GadnetLogger.error('[DNSFilter] Error creating assignment:', error);
            if (window.Toast) window.Toast.error(window.extractError(error).message);
        } finally {
            this.manager._setSubmitting(form, false);
        }
    }

    _confirmDeleteAssignment(assignment) {
        document.getElementById('delete-item-type').value = 'assignment';
        document.getElementById('delete-item-id').value = assignment.assignment_id;
        document.getElementById('delete-message').textContent = this.manager._t(
            'dnsFilter.assignments.confirmDelete',
            'Remove "{list}" from {target}? The list itself is kept.'
        ).replace('{list}', this._describeList(assignment).name)
            .replace('{target}', this._targetName(assignment));
        this.manager.deleteCallback = () => this._deleteListAssignment(assignment.assignment_id);
        this.manager._openModal(this.manager.elements.deleteModal);
    }

    async _deleteListAssignment(assignmentId) {
        try {
            const response = await this.manager._apiCall(`${this.manager.API_BASE}/list-assignments/${assignmentId}`, {
                method: 'DELETE'
            });

            if (!response.ok) {
                const error = await response.json();
                throw new Error(window.extractError(error).message || this.manager._t('dnsFilter.toast.deleteAssignmentFailed', 'Failed to delete assignment'));
            }

            if (window.Toast) window.Toast.success(this.manager._t('dnsFilter.toast.assignmentDeleted', 'Assignment deleted'));
            await this._loadListAssignments();

        } catch (error) {
            GadnetLogger.error('[DNSFilter] Error deleting assignment:', error);
            if (window.Toast) window.Toast.error(window.extractError(error).message);
        }
    }

    _filterAssignments() {
        const scopeFilter = document.getElementById('assignment-scope-filter')?.value || '';

        const rows = this.manager.elements.assignmentsTbody?.querySelectorAll('tr') || [];

        rows.forEach(row => {
            const matchesScope = !scopeFilter || row.dataset.scope === scopeFilter;
            row.style.display = matchesScope ? '' : 'none';
        });
    }

}

window.DNSFilterCustom = DNSFilterCustom;
