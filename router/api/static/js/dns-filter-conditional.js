'use strict';

const DNS_FILTER_CONDITIONAL_CACHE_KEY = 'dnsfilter:conditional';
const DNS_FILTER_CONDITIONAL_CACHE_KEY_RESP = 'dnsfilter:conditional:resp';

class DNSFilterConditional {
    constructor(manager) {
        this.manager = manager;
    }

    async _loadConditionalHealth() {
        const banner = document.getElementById('conditional-health-banner');
        if (!banner) return;

        try {
            const response = await this.manager._apiCall(`${this.manager.API_BASE}/conditional/health`);
            if (!response.ok) return;
            const health = await response.json();

            if (health.healthy) {
                banner.classList.add('hidden');
                return;
            }

            const content = document.createElement('div');
            content.className = 'health-banner-content';

            const icon = document.createElement('img');
            icon.src = '/static/images/icons/18/alert-triangle.png';
            icon.alt = '';
            icon.className = 'icon-png icon-sm';
            icon.setAttribute('aria-hidden', 'true');

            const textWrap = document.createElement('div');
            const title = document.createElement('strong');
            title.textContent = this.manager._t('dnsFilter.conditional.prereqTitle', 'Conditional blocking prerequisites not met');
            const list = document.createElement('ul');
            list.className = 'health-issues-list';
            (health.issues || []).forEach(issue => {
                const li = document.createElement('li');
                li.textContent = issue;
                list.appendChild(li);
            });
            textWrap.appendChild(title);
            textWrap.appendChild(list);

            const fixBtn = document.createElement('button');
            fixBtn.className = 'btn btn-sm btn-warning';
            fixBtn.textContent = this.manager._t('dnsFilter.conditional.autoFix', 'Auto-fix');
            fixBtn.addEventListener('click', () => this._fixConditionalHealth());

            content.appendChild(icon);
            content.appendChild(textWrap);
            content.appendChild(fixBtn);

            banner.replaceChildren(content);
            banner.classList.remove('hidden');
        } catch (error) {
            if (error.name === 'AbortError') return;
            GadnetLogger.debug('[DNSFilter] Health check skipped:', error);
        }
    }

    async _fixConditionalHealth() {
        try {
            const response = await this.manager._apiCall(`${this.manager.API_BASE}/conditional/health/fix`, {
                method: 'POST',
            });
            if (!response.ok) throw new Error('Auto-fix failed');
            const result = await response.json();

            if (result.fixed) {
                window.Toast?.success(this.manager._t('dnsFilter.conditional.prereqFixed', 'Prerequisites fixed - log-queries enabled'));
            } else {
                window.Toast?.warning(this.manager._t('dnsFilter.conditional.prereqPartial', 'Could not auto-fix all issues. Check server logs.'));
            }
            await this._loadConditionalHealth();
        } catch (error) {
            GadnetLogger.error('[DNSFilter] Auto-fix failed:', error);
            window.Toast?.error(this.manager._t('dnsFilter.conditional.prereqFixFailed', 'Failed to auto-fix prerequisites'));
        }
    }

    _invalidateConditionalRulesCache() {
        if (!window.InstantCache || !window.InstantCache.invalidate) return;
        window.InstantCache.invalidate(DNS_FILTER_CONDITIONAL_CACHE_KEY);
        window.InstantCache.invalidate(DNS_FILTER_CONDITIONAL_CACHE_KEY_RESP);
    }

    async _loadConditionalRules(force = false) {
        const tbody = document.getElementById('conditional-rules-tbody');

        let painted = false;
        if (!this.manager._mockOn() && window.InstantCache) {
            painted = window.InstantCache.hydrate(
                DNS_FILTER_CONDITIONAL_CACHE_KEY,
                (cached) => this._applyConditionalRules(cached),
            );
        }
        if (!painted) this.manager._showTableLoading(tbody, 6);

        try {
            let data;
            if (this.manager._mockOn()) {
                const response = await this.manager._apiCall(`${this.manager.API_BASE}/conditional/rules`);
                if (!response.ok) throw new Error('Failed to load conditional rules');
                data = await response.json();
            } else {
                data = await window.APIClient.get('/dns-filter/conditional/rules', {
                    silentError: true,
                    signal: this.manager._abortController?.signal,
                    swrKey: DNS_FILTER_CONDITIONAL_CACHE_KEY_RESP,
                    swrForce: force,
                });
            }
            this._applyConditionalRules(data.rules || []);
            if (!this.manager._mockOn() && window.InstantCache) {
                window.InstantCache.store(DNS_FILTER_CONDITIONAL_CACHE_KEY, this.manager.conditionalRules);
            }
        } catch (error) {
            if (error.name === 'AbortError') return;
            GadnetLogger.error('[DNSFilter] Failed to load conditional rules:', error);
            this.manager._clearTable(tbody);
        }
    }

    _applyConditionalRules(rules) {
        this.manager.conditionalRules = rules || [];
        this._renderConditionalRules();
    }

    _renderConditionalRules() {
        const tbody = document.getElementById('conditional-rules-tbody');
        const empty = document.getElementById('conditional-rules-empty');
        if (!tbody) return;

        this.manager._clearTable(tbody);

        if (this.manager.conditionalRules.length === 0) {
            if (empty) empty.classList.remove('hidden');
            return;
        }
        if (empty) empty.classList.add('hidden');

        const escape = (v) => this.manager._escapeHtml(v);
        this.manager.conditionalRules.forEach(rule => {
            const row = document.createElement('tr');
            const triggerDomains = rule.trigger_domains || [];
            const blockedDomains = rule.blocked_domains || [];
            const triggerPreview = triggerDomains.slice(0, 3).join(', ') +
                (triggerDomains.length > 3 ? ` +${triggerDomains.length - 3}` : '');
            const blockedPreview = blockedDomains.slice(0, 3).join(', ') +
                (blockedDomains.length > 3 ? ` +${blockedDomains.length - 3}` : '');

            row.innerHTML = `
                <td>
                    <strong>${escape(rule.name)}</strong>
                    ${rule.description ? `<br><small class="text-muted">${escape(rule.description)}</small>` : ''}
                    ${rule.is_preset ? `<br><span class="badge badge-secondary">${escape(this.manager._t('dnsFilter.conditional.preset', 'Preset'))}</span>` : ''}
                </td>
                <td><span class="trigger-domains-preview" title="${escape(triggerDomains.join(', '))}">${escape(triggerPreview)}</span></td>
                <td><span class="blocked-domains-preview" title="${escape(blockedDomains.join(', '))}">${escape(blockedPreview)}</span></td>
                <td>
                    ${rule.mode === 'always'
                        ? `<span class="badge badge-info">${escape(this.manager._t('dnsFilter.conditional.always', 'Always'))}</span>`
                        : `<span class="badge badge-secondary">${escape(this.manager._t('dnsFilter.conditional.triggeredFor', `Triggered ${rule.timeout_minutes}m`, { n: rule.timeout_minutes }))}</span>`}
                    ${rule.zone_ids && rule.zone_ids.length > 0
                        ? `<br><small class="text-muted">${escape(this.manager._t('dnsFilter.conditional.zonesList', `Zones: ${rule.zone_ids.join(', ')}`, { zones: rule.zone_ids.join(', ') }))}</small>` : ''}
                    ${rule.usernames && rule.usernames.length > 0
                        ? `<br><small class="text-muted">${escape(rule.usernames.join(', '))}</small>` : ''}
                    ${rule.device_ids && rule.device_ids.length > 0
                        ? `<br><small class="text-muted">${escape(this.manager._t('dnsFilter.conditional.devicesCount', `Devices: ${rule.device_ids.length}`, { n: rule.device_ids.length }))}</small>` : ''}
                </td>
                <td>${rule.enabled
                    ? `<span class="badge badge-success">${escape(this.manager._t('common.enabled', 'Enabled'))}</span>`
                    : `<span class="badge badge-secondary">${escape(this.manager._t('common.disabled', 'Disabled'))}</span>`}</td>
                <td class="actions-cell">
                    <button class="btn btn-icon btn-sm" title="${escape(this.manager._t('dnsFilter.conditional.activate', 'Activate'))}" data-action="conditional-activate" data-rule-id="${rule.rule_id}">
                        <img src="/static/images/icons/18/play.png" alt="${escape(this.manager._t('dnsFilter.conditional.activate', 'Activate'))}" class="icon-png icon-sm">
                    </button>
                    <button class="btn btn-icon btn-sm" title="${escape(this.manager._t('common.edit', 'Edit'))}" data-action="conditional-edit" data-rule-id="${rule.rule_id}">
                        <img src="/static/images/icons/18/edit.png" alt="${escape(this.manager._t('common.edit', 'Edit'))}" class="icon-png icon-sm">
                    </button>
                    <button class="btn btn-icon btn-sm btn-danger" title="${escape(this.manager._t('common.delete', 'Delete'))}" data-action="conditional-delete" data-rule-id="${rule.rule_id}">
                        <img src="/static/images/icons/18/trash.png" alt="${escape(this.manager._t('common.delete', 'Delete'))}" class="icon-png icon-sm">
                    </button>
                </td>
            `;
            tbody.appendChild(row);
        });
    }

    _filterConditionalRules() {
        const query = document.getElementById('conditional-rule-search')?.value?.toLowerCase() || '';
        const tbody = document.getElementById('conditional-rules-tbody');
        if (!tbody) return;

        Array.from(tbody.rows).forEach(row => {
            const text = row.textContent.toLowerCase();
            row.style.display = text.includes(query) ? '' : 'none';
        });
    }

    async _loadConditionalActivations() {
        const tbody = document.getElementById('conditional-activations-tbody');
        this.manager._showTableLoading(tbody, 7);

        try {
            const response = await this.manager._apiCall(`${this.manager.API_BASE}/conditional/activations`);
            if (!response.ok) throw new Error('Failed to load activations');
            const data = await response.json();
            this.manager.conditionalActivations = data.activations || [];
            this._renderConditionalActivations();
            this._startCountdownTimer();
        } catch (error) {
            if (error.name === 'AbortError') return;
            GadnetLogger.error('[DNSFilter] Failed to load activations:', error);
            this.manager._clearTable(tbody);
        }
    }

    _renderConditionalActivations() {
        const tbody = document.getElementById('conditional-activations-tbody');
        const empty = document.getElementById('conditional-activations-empty');
        if (!tbody) return;

        this.manager._clearTable(tbody);

        if (this.manager.conditionalActivations.length === 0) {
            if (empty) empty.classList.remove('hidden');
            return;
        }
        if (empty) empty.classList.add('hidden');

        const escape = (v) => this.manager._escapeHtml(v);
        this.manager.conditionalActivations.forEach(activation => {
            const row = document.createElement('tr');
            row.dataset.activationId = activation.activation_id;
            row.dataset.expiresAt = activation.expires_at;

            row.innerHTML = `
                <td><strong>${escape(activation.rule_name)}</strong></td>
                <td>${escape(activation.zone_id)}</td>
                <td class="domain-cell">${escape(activation.trigger_domain)}</td>
                <td class="domain-cell">${activation.username ? `${escape(activation.username)}<br>` : ''}${escape(activation.source_ip)}</td>
                <td><span class="countdown-timer" data-expires="${escape(activation.expires_at)}">${this._formatCountdown(activation.expires_at)}</span></td>
                <td>
                    <span class="activation-badge activation-badge-${escape(activation.status)}">${escape(activation.status)}</span>
                    <br><small class="text-muted">${escape(activation.iptables_chain || activation.iptables_port_chain
                        ? tbody.dataset.labelFirewallRecorded : tbody.dataset.labelFirewallNone)}</small>
                </td>
                <td class="actions-cell">
                    ${activation.status === 'active' ? `
                        <button class="btn btn-icon btn-sm btn-danger" title="${escape(this.manager._t('dnsFilter.conditional.deactivate', 'Deactivate'))}" data-action="conditional-deactivate" data-activation-id="${escape(activation.activation_id)}">
                            <img src="/static/images/icons/18/x.png" alt="${escape(this.manager._t('dnsFilter.conditional.deactivate', 'Deactivate'))}" class="icon-png icon-sm">
                        </button>
                    ` : ''}
                </td>
            `;
            tbody.appendChild(row);
        });
    }

    _formatCountdown(expiresAt) {
        const now = new Date();
        const expires = new Date(expiresAt);
        const diff = Math.max(0, expires - now);

        if (diff <= 0) return this.manager._t('dnsFilter.conditional.expired', 'Expired');

        const minutes = Math.floor(diff / 60000);
        const seconds = Math.floor((diff % 60000) / 1000);
        return `${minutes}m ${seconds.toString().padStart(2, '0')}s`;
    }

    _startCountdownTimer() {
        if (this.manager._conditionalCountdownInterval) {
            clearInterval(this.manager._conditionalCountdownInterval);
        }

        this.manager._conditionalCountdownInterval = setInterval(() => {
            const timers = document.querySelectorAll('.countdown-timer[data-expires]');
            if (timers.length === 0) {
                clearInterval(this.manager._conditionalCountdownInterval);
                this.manager._conditionalCountdownInterval = null;
                return;
            }

            timers.forEach(timer => {
                const expiresAt = timer.dataset.expires;
                const text = this._formatCountdown(expiresAt);
                timer.textContent = text;

                const now = new Date();
                const expires = new Date(expiresAt);
                const diff = expires - now;
                timer.classList.toggle('expiring-soon', diff > 0 && diff < 120000);
                timer.classList.toggle('expired', diff <= 0);
            });
        }, 1000);
    }

    async _loadConditionalPresets() {
        const grid = document.getElementById('conditional-presets-grid');
        if (!grid) return;

        try {
            const response = await this.manager._apiCall(`${this.manager.API_BASE}/conditional/presets`);
            if (!response.ok) throw new Error('Failed to load presets');
            const data = await response.json();
            this.manager.conditionalPresets = data.presets || [];
            this._renderConditionalPresets();
        } catch (error) {
            if (error.name === 'AbortError') return;
            GadnetLogger.error('[DNSFilter] Failed to load presets:', error);
            grid.innerHTML = `<p class="text-muted">${this.manager._escapeHtml(this.manager._t('dnsFilter.conditional.presetsFailed', 'Failed to load presets'))}</p>`;
        }
    }

    _renderConditionalPresets() {
        const grid = document.getElementById('conditional-presets-grid');
        if (!grid) return;
        grid.innerHTML = '';

        const escape = (v) => this.manager._escapeHtml(v);
        this.manager.conditionalPresets.forEach(preset => {
            const card = document.createElement('div');
            card.className = 'preset-card card-glass';

            const triggerPreview = (preset.trigger_domains || []).slice(0, 4).join(', ');
            const blockedPreview = (preset.blocked_domains || []).slice(0, 4).join(', ');

            card.innerHTML = `
                <div class="preset-card-header">
                    <img src="/static/images/icons/32/shield.png" alt="" class="icon-png icon-xl" aria-hidden="true">
                    <h4>${escape(preset.name)}</h4>
                </div>
                <p>${escape(preset.description)}</p>
                <div class="preset-card-stats">
                    <div class="preset-stat">
                        <span class="preset-stat-value">${preset.trigger_count}</span>
                        <span class="preset-stat-label">${escape(this.manager._t('dnsFilter.catalog.triggerDomains', 'Trigger domains'))}</span>
                    </div>
                    <div class="preset-stat">
                        <span class="preset-stat-value">${preset.blocked_count}</span>
                        <span class="preset-stat-label">${escape(this.manager._t('dnsFilter.conditional.blockedDomains', 'Blocked domains'))}</span>
                    </div>
                    <div class="preset-stat">
                        <span class="preset-stat-value">${preset.timeout_minutes}m</span>
                        <span class="preset-stat-label">${escape(this.manager._t('dnsFilter.conditional.timeout', 'Timeout'))}</span>
                    </div>
                </div>
                <div class="preset-domains-preview" title="${escape(this.manager._t('dnsFilter.conditional.triggersPreview', `Triggers: ${triggerPreview}`, { list: triggerPreview }))}">
                    ${escape(this.manager._t('dnsFilter.conditional.triggersPreview', `Triggers: ${triggerPreview}`, { list: triggerPreview }))}...
                </div>
                <div class="preset-domains-preview" title="${escape(this.manager._t('dnsFilter.conditional.blocksPreview', `Blocks: ${blockedPreview}`, { list: blockedPreview }))}" style="margin-top: var(--space-2); margin-bottom: var(--space-4);">
                    ${escape(this.manager._t('dnsFilter.conditional.blocksPreview', `Blocks: ${blockedPreview}`, { list: blockedPreview }))}...
                </div>
                <button class="btn btn-primary btn-sm" style="width: 100%;" data-action="conditional-use-preset" data-preset-id="${preset.preset_id}">
                    <img src="/static/images/icons/18/plus.png" alt="" class="icon-png icon-sm" aria-hidden="true">
                    ${escape(this.manager._t('dnsFilter.conditional.usePreset', 'Use This Preset'))}
                </button>
            `;
            grid.appendChild(card);
        });
    }

    async _loadConditionalLog() {
        const tbody = document.getElementById('conditional-log-tbody');
        this.manager._showTableLoading(tbody, 6);

        try {
            const response = await this.manager._apiCall(`${this.manager.API_BASE}/conditional/log`);
            if (!response.ok) throw new Error('Failed to load log');
            const data = await response.json();
            this.manager.conditionalLog = data.log || [];
            this._renderConditionalLog();
        } catch (error) {
            if (error.name === 'AbortError') return;
            GadnetLogger.error('[DNSFilter] Failed to load conditional log:', error);
            this.manager._clearTable(tbody);
        }
    }

    _renderConditionalLog() {
        const tbody = document.getElementById('conditional-log-tbody');
        const empty = document.getElementById('conditional-log-empty');
        if (!tbody) return;

        this.manager._clearTable(tbody);

        if (this.manager.conditionalLog.length === 0) {
            if (empty) empty.classList.remove('hidden');
            return;
        }
        if (empty) empty.classList.add('hidden');

        const escape = (v) => this.manager._escapeHtml(v);
        this.manager.conditionalLog.forEach(entry => {
            const row = document.createElement('tr');
            const actionBadge = entry.action === 'activated'
                ? `<span class="badge badge-success">${escape(this.manager._t('dnsFilter.conditional.activated', 'Activated'))}</span>`
                : `<span class="badge badge-secondary">${escape(this.manager._t('dnsFilter.conditional.deactivated', 'Deactivated'))}</span>`;

            row.innerHTML = `
                <td>${this.manager._formatDate(entry.timestamp)}</td>
                <td><strong>${escape(entry.rule_name)}</strong></td>
                <td>${actionBadge}</td>
                <td>${escape(entry.zone_id)}</td>
                <td class="domain-cell">${escape(entry.trigger_domain)}</td>
                <td class="domain-cell">${escape(entry.source_ip)}</td>
            `;
            tbody.appendChild(row);
        });
    }

    _openConditionalModal(rule = null) {
        const modal = document.getElementById('conditional-rule-modal');
        const title = document.getElementById('conditional-rule-modal-title');
        if (!modal) return;

        const timeout = document.getElementById('conditional-rule-timeout');
        timeout.querySelector('option[data-saved-timeout]')?.remove();
        const portSummary = document.getElementById('conditional-rule-current-ports');
        const ports = [['TCP', rule?.blocked_ports_tcp], ['UDP', rule?.blocked_ports_udp]]
            .filter(([, values]) => values?.length)
            .map(([protocol, values]) => `${protocol} ${values.join(', ')}`);
        portSummary.hidden = ports.length === 0;
        portSummary.textContent = portSummary.dataset.labelPorts.replace('{ports}', ports.join(' · '));
        if (rule) {
            this.manager.editingConditionalRuleId = rule.rule_id;
            title.textContent = this.manager._t('dnsFilter.conditional.modalEdit', 'Edit Conditional Rule');
            document.getElementById('conditional-rule-name').value = rule.name || '';
            document.getElementById('conditional-rule-description').value = rule.description || '';
            document.getElementById('conditional-rule-triggers').value = (rule.trigger_domains || []).join('\n');
            document.getElementById('conditional-rule-blocked').value = (rule.blocked_domains || []).join('\n');
            document.getElementById('conditional-rule-mode').value = rule.mode || 'triggered';
            const minutes = String(rule.timeout_minutes ?? 15);
            if (!Array.from(timeout.options).some(option => option.value === minutes)) {
                const option = new Option(minutes, minutes);
                option.dataset.savedTimeout = '';
                timeout.add(option);
            }
            timeout.value = minutes;
            document.getElementById('conditional-rule-enabled').checked = rule.enabled !== false;
            document.getElementById('conditional-rule-id').value = rule.rule_id;
        } else {
            this.manager.editingConditionalRuleId = null;
            title.textContent = this.manager._t('dnsFilter.conditional.modalAdd', 'Add Conditional Rule');
            document.getElementById('conditional-rule-form').reset();
            document.getElementById('conditional-rule-mode').value = 'triggered';
            document.getElementById('conditional-rule-enabled').checked = true;
            document.getElementById('conditional-rule-id').value = '';
        }

        this._updateConditionalModeUI();

        this._populateConditionalZones(rule?.zone_ids);

        this._populateConditionalDevices(rule);

        this.manager._buildSchedulePicker(
            document.getElementById('conditional-rule-schedule-picker'),
            rule ? rule.schedule : null
        );

        this.manager._openModal(modal);
    }

    _populateConditionalZones(zoneIds = []) {
        const select = document.getElementById('conditional-rule-zones');
        if (!select) return;

        const selected = new Set(zoneIds || []);
        const zones = new Map(this.manager.zones.map(zone => [zone.zone_id, zone.name || zone.zone_id]));
        for (const id of selected) {
            if (!zones.has(id)) zones.set(id, id);
        }
        const label = select.labels[0];
        if (label) label.id = 'conditional-rule-zones-label';

        const choices = document.createElement('div');
        choices.className = 'conditional-zone-choices';
        choices.setAttribute('role', 'group');
        if (label) choices.setAttribute('aria-labelledby', label.id);
        const hint = document.getElementById('conditional-rule-zones-hint');
        if (hint) choices.setAttribute('aria-describedby', hint.id);

        select.replaceChildren();
        for (const [id, name] of zones) {
            const option = new Option(name, id, selected.has(id), selected.has(id));
            select.add(option);

            const item = document.createElement('label');
            item.className = 'conditional-zone-choice';
            const control = document.createElement('input');
            control.type = 'checkbox';
            control.checked = option.selected;
            control.addEventListener('change', () => { option.selected = control.checked; });
            item.append(control, name);
            choices.append(item);
        }

        const previous = select.nextElementSibling;
        if (previous?.matches('.conditional-zone-choices')) previous.replaceWith(choices);
        else select.after(choices);
        select.hidden = true;
    }

    async _populateConditionalDevices(rule = null) {
        const devicesSelect = document.getElementById('conditional-rule-devices');
        if (!devicesSelect) return;

        const request = Symbol();
        this._conditionalDeviceRequest = request;
        devicesSelect.replaceChildren(...(rule?.device_ids || []).map(id => new Option(id, id, true, true)));
        const loading = new Option(this.manager._t('action.loading', 'Loading...'));
        loading.disabled = true;
        devicesSelect.add(loading);

        try {
            const response = await this.manager._apiCall('/admin/api/devices');
            if (!response.ok) throw new Error('Failed to load devices');

            const data = await response.json();
            if (this._conditionalDeviceRequest !== request) return;
            loading.remove();
            const options = new Map(Array.from(devicesSelect.options, option => [option.value, option]));

            for (const device of data.devices || []) {
                const mac = device.mac_address || '';
                const zone = device.zone || '';
                if (!mac || !zone) continue;

                const assignmentId = `${mac.replace(/:/g, '')}_${zone}`;
                const name = window.GadnetDeviceLabel
                    ? window.GadnetDeviceLabel.label(device)
                    : (device.name || device.hostname || mac);
                const option = options.get(assignmentId) || new Option('', assignmentId);
                option.textContent = `${name} (${zone})`;
                if (!options.has(assignmentId)) {
                    devicesSelect.add(option);
                    options.set(assignmentId, option);
                }
            }
            if (options.size === 0) {
                loading.textContent = this.manager._t('dnsFilter.conditional.noDevices', 'No devices found');
                devicesSelect.add(loading);
            }
        } catch {
            if (this._conditionalDeviceRequest === request) {
                loading.textContent = this.manager._t('dnsFilter.conditional.devicesFailed', 'Failed to load devices');
            }
        }
    }

    async _handleConditionalSubmit() {
        const saveBtn = document.getElementById('btn-conditional-save');
        const name = document.getElementById('conditional-rule-name').value.trim();
        const triggers = document.getElementById('conditional-rule-triggers').value
            .split('\n').map(d => d.trim()).filter(d => d);
        const blocked = document.getElementById('conditional-rule-blocked').value
            .split('\n').map(d => d.trim()).filter(d => d);
        const mode = document.getElementById('conditional-rule-mode').value || 'triggered';
        const current = this.manager.conditionalRules.find(rule => rule.rule_id === this.manager.editingConditionalRuleId);
        const hasPortBlock = Boolean(current?.blocked_ports_tcp?.length || current?.blocked_ports_udp?.length);
        const errorLabel = saveBtn.dataset;

        if (!name || (mode === 'triggered' && triggers.length === 0)
            || (blocked.length === 0 && (mode !== 'triggered' || !hasPortBlock))) {
            window.Toast?.error(mode === 'triggered' ? errorLabel.labelTriggeredRequired : errorLabel.labelAlwaysRequired);
            return;
        }

        if (saveBtn) {
            if (saveBtn.disabled || saveBtn.hasAttribute('aria-busy')) return;
            if (window.GadnetUI && window.GadnetUI.setBusy) {
                window.GadnetUI.setBusy(saveBtn, true, this.manager._t('dnsFilter.safeSearch.saving', 'Saving...'));
            } else {
                saveBtn.disabled = true;
                saveBtn.textContent = this.manager._t('dnsFilter.safeSearch.saving', 'Saving...');
            }
        }

        const schedule = this.manager._readSchedulePicker(
            document.getElementById('conditional-rule-schedule-picker')
        );
        const data = {
            name,
            description: document.getElementById('conditional-rule-description').value.trim() || null,
            trigger_domains: triggers,
            blocked_domains: blocked,
            timeout_minutes: parseInt(document.getElementById('conditional-rule-timeout').value) || 15,
            mode,
            zone_ids: Array.from(document.getElementById('conditional-rule-zones')?.selectedOptions || []).map(o => o.value),
            device_ids: Array.from(document.getElementById('conditional-rule-devices')?.selectedOptions || [])
                .filter(option => !option.disabled)
                .map(option => option.value),
            enabled: document.getElementById('conditional-rule-enabled').checked,
            schedule,
        };

        try {
            let response;
            if (this.manager.editingConditionalRuleId) {
                response = await this.manager._apiCall(`${this.manager.API_BASE}/conditional/rules/${this.manager.editingConditionalRuleId}`, {
                    method: 'PUT',
                    body: JSON.stringify(data)
                });
            } else {
                response = await this.manager._apiCall(`${this.manager.API_BASE}/conditional/rules`, {
                    method: 'POST',
                    body: JSON.stringify(data)
                });
            }

            if (!response.ok) {
                const error = await response.json();
                throw new Error(window.extractError(error).message || this.manager._t('dnsFilter.toast.saveRuleFailed', 'Failed to save rule'));
            }

            const modal = document.getElementById('conditional-rule-modal');
            if (modal) this.manager._closeModal(modal);

            if (window.Toast) window.Toast.success(this.manager._t(
                this.manager.editingConditionalRuleId ? 'dnsFilter.toast.ruleUpdated' : 'dnsFilter.toast.ruleCreated',
                this.manager.editingConditionalRuleId ? 'Rule updated' : 'Rule created'
            ));
            this.manager._tabLoaded['conditional'] = false;
            this._invalidateConditionalRulesCache();
            this._loadConditionalRules(true);

        } catch (error) {
            GadnetLogger.error('[DNSFilter] Failed to save conditional rule:', error);
            if (window.Toast) window.Toast.error(window.extractError(error).message || this.manager._t('dnsFilter.toast.saveRuleFailed', 'Failed to save rule'));
        } finally {
            if (saveBtn) {
                saveBtn.disabled = false;
                saveBtn.textContent = this.manager._t('dnsFilter.conditional.saveRule', 'Save Rule');
            }
        }
    }

    async _editConditionalRule(ruleId) {
        const rule = this.manager.conditionalRules.find(r => r.rule_id === ruleId);
        if (rule) {
            this._openConditionalModal(rule);
        }
    }

    _updateConditionalModeUI() {
        const modeSelect = document.getElementById('conditional-rule-mode');
        const timeoutGroup = document.getElementById('conditional-timeout-group');
        if (modeSelect && timeoutGroup) {
            const triggered = modeSelect.value !== 'always';
            const current = this.manager.conditionalRules.find(rule => rule.rule_id === this.manager.editingConditionalRuleId);
            timeoutGroup.hidden = !triggered;
            document.getElementById('conditional-rule-triggers').required = triggered;
            document.getElementById('conditional-rule-blocked').required =
                !triggered || !(current?.blocked_ports_tcp?.length || current?.blocked_ports_udp?.length);
        }
    }

    async _deleteConditionalRule(ruleId) {
        const rule = this.manager.conditionalRules.find(r => r.rule_id === ruleId);
        if (!rule) return;

        document.getElementById('delete-message').textContent =
            this.manager._t('dnsFilter.conditional.confirmDelete', `Are you sure you want to delete the conditional rule "${rule.name}"?`, { name: rule.name });
        this.manager.deleteCallback = async () => {
            try {
                const response = await this.manager._apiCall(`${this.manager.API_BASE}/conditional/rules/${ruleId}`, {
                    method: 'DELETE'
                });
                if (!response.ok) {
                    const error = await response.json();
                    throw new Error(window.extractError(error).message || this.manager._t('dnsFilter.toast.deleteRuleFailed', 'Failed to delete rule'));
                }
                if (window.Toast) window.Toast.success(this.manager._t('dnsFilter.toast.ruleDeleted', 'Rule deleted'));
                this._invalidateConditionalRulesCache();
                this._loadConditionalRules(true);
            } catch (error) {
                GadnetLogger.error('[DNSFilter] Failed to delete conditional rule:', error);
                if (window.Toast) window.Toast.error(window.extractError(error).message);
            }
        };
        this.manager._openModal(this.manager.elements.deleteModal);
    }

    async _usePreset(presetName) {
        try {
            const response = await this.manager._apiCall(`${this.manager.API_BASE}/conditional/from-preset/${presetName}`, {
                method: 'POST'
            });

            if (!response.ok) {
                const error = await response.json();
                throw new Error(window.extractError(error).message || this.manager._t('dnsFilter.toast.presetRuleFailed', 'Failed to create from preset'));
            }

            if (window.Toast) window.Toast.success(this.manager._t('dnsFilter.toast.rulePresetCreated', 'Rule created from preset'));
            this._invalidateConditionalRulesCache();
            this._loadConditionalRules(true);

            document.querySelectorAll('#conditional-sub-nav .sub-tab-btn').forEach(b => {
                const isActive = b.dataset.subtab === 'conditional-rules';
                b.classList.toggle('active', isActive);
                b.setAttribute('aria-selected', isActive);
                b.tabIndex = isActive ? 0 : -1;
            });
            document.querySelectorAll('#tab-conditional .sub-tab-content').forEach(c => {
                const isRules = c.id === 'conditional-rules';
                c.classList.toggle('active', isRules);
                c.hidden = !isRules;
            });

        } catch (error) {
            GadnetLogger.error('[DNSFilter] Failed to create from preset:', error);
            if (window.Toast) window.Toast.error(window.extractError(error).message);
        }
    }

    async _manualActivate(ruleId) {
        try {
            const response = await this.manager._apiCall(`${this.manager.API_BASE}/conditional/activate/${ruleId}`, {
                method: 'POST'
            });

            if (!response.ok) {
                const error = await response.json();
                throw new Error(window.extractError(error).message || this.manager._t('dnsFilter.toast.activateRuleFailed', 'Failed to activate rule'));
            }

            if (window.Toast) window.Toast.success(this.manager._t('dnsFilter.toast.ruleActivated', 'Rule activated'));
            this._loadConditionalActivations();
        } catch (error) {
            GadnetLogger.error('[DNSFilter] Failed to activate rule:', error);
            if (window.Toast) window.Toast.error(window.extractError(error).message);
        }
    }

    async _manualDeactivate(activationId) {
        try {
            const response = await this.manager._apiCall(`${this.manager.API_BASE}/conditional/deactivate/${activationId}`, {
                method: 'POST'
            });

            if (!response.ok) {
                const error = await response.json();
                throw new Error(window.extractError(error).message || this.manager._t('dnsFilter.toast.deactivateFailed', 'Failed to deactivate'));
            }

            if (window.Toast) window.Toast.success(this.manager._t('dnsFilter.toast.protectionDeactivated', 'Protection deactivated'));
            this._loadConditionalActivations();
            this._loadConditionalLog();
        } catch (error) {
            GadnetLogger.error('[DNSFilter] Failed to deactivate:', error);
            if (window.Toast) window.Toast.error(window.extractError(error).message);
        }
    }

}

window.DNSFilterConditional = DNSFilterConditional;
