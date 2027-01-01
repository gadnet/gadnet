'use strict';

class DNSProtocolManager {
    constructor() {
        this.settings = null;
        this.resolvers = [];
        this.healthData = {};
        this._initialized = false;

        this.elements = {
            statProtocol: document.getElementById('protocol-stat-protocol'),
            statDnssec: document.getElementById('protocol-stat-dnssec'),
            statResolvers: document.getElementById('protocol-stat-resolvers'),
            statAnchor: document.getElementById('protocol-stat-anchor'),
            btnProtocolDot: document.getElementById('btn-protocol-dot'),
            btnProtocolPlain: document.getElementById('btn-protocol-plain'),
            resolversTbody: document.getElementById('resolvers-tbody'),
            resolversEmpty: document.getElementById('resolvers-empty'),
            btnDnssecStrict: document.getElementById('dnssec-mode-strict'),
            btnDnssecPermissive: document.getElementById('dnssec-mode-permissive'),
            dnssecToggle: document.getElementById('dnssec-enabled-toggle'),
            hardenToggle: document.getElementById('harden-stripped-toggle'),
            insecureDomainsList: document.getElementById('insecure-domains-list'),
            insecureDomainInput: document.getElementById('insecure-domain-input'),
            dohZoneList: document.getElementById('doh-zone-list'),
            doqZoneList: document.getElementById('doq-zone-list'),
            doqUnsupportedNotice: document.getElementById('doq-unsupported-notice'),
            dohAdminPasskeyNotice: document.getElementById('doh-admin-passkey-notice'),
            dohPort: document.getElementById('doh-server-port'),
            dohEndpoint: document.getElementById('doh-server-endpoint'),
            doqPort: document.getElementById('doq-server-port'),
            plainFallbackToggle: document.getElementById('allow-plain-fallback-toggle'),
            plainFallbackWarning: document.getElementById('plain-fallback-warning'),
            dohPaddingToggle: document.getElementById('doh-padding-toggle'),
            dohDiscoveryToggle: document.getElementById('doh-discovery-toggle'),
            dotIdleTimeout: document.getElementById('dot-idle-timeout'),
            dotHealthProbe: document.getElementById('dot-health-probe'),
            dohListenerBridges: document.getElementById('doh-listener-bridges'),
            dohListenerBridgesEmpty: document.getElementById('doh-listener-bridges-empty'),
            doqListenerBridges: document.getElementById('doq-listener-bridges'),
            doqListenerBridgesEmpty: document.getElementById('doq-listener-bridges-empty'),
            applyAuditEvents: document.getElementById('dns-apply-audit-events'),
            btnRefreshAuditEvents: document.getElementById('btn-refresh-audit-events'),
            statValidated: document.getElementById('dnssec-stat-validated'),
            statBogus: document.getElementById('dnssec-stat-bogus'),
            statAnchorAge: document.getElementById('dnssec-stat-anchor-age'),
            applyStatus: document.getElementById('protocol-apply-status'),
        };
    }

    async init() {
        if (this._initialized) return;
        this._initialized = true;
        this._bindEvents();
        await this.loadAll();
    }

    _bindEvents() {
        this.elements.btnProtocolDot?.addEventListener('click', () => this._setProtocol('dot'));
        this.elements.btnProtocolPlain?.addEventListener('click', () => this._setProtocol('plain'));

        this.elements.btnDnssecStrict?.addEventListener('click', () => this._setDnssecMode('strict'));
        this.elements.btnDnssecPermissive?.addEventListener('click', () => this._setDnssecMode('permissive'));

        this.elements.dnssecToggle?.addEventListener('change', (e) => {
            this._updateSetting('dnssec_enabled', e.target.checked);
        });

        this.elements.hardenToggle?.addEventListener('change', (e) => {
            this._updateSetting('harden_dnssec_stripped', e.target.checked);
        });

        this.elements.dohZoneList?.addEventListener('change', (e) => {
            if (e.target.matches('input[type="checkbox"]')) {
                this._renderAdminPasskeyNotice();
                this._saveZoneSelection('doh');
            }
        });
        this.elements.doqZoneList?.addEventListener('change', (e) => {
            if (e.target.matches('input[type="checkbox"]')) this._saveZoneSelection('doq');
        });

        this.elements.dohPort?.addEventListener('change', (e) => {
            this._renderAdminPasskeyNotice();
            this._updateSetting('doh_server_port', parseInt(e.target.value, 10));
        });
        this.elements.dohEndpoint?.addEventListener('change', (e) => {
            this._updateSetting('doh_server_endpoint', e.target.value);
        });

        this.elements.doqPort?.addEventListener('change', (e) => {
            this._updateSetting('doq_server_port', parseInt(e.target.value, 10));
        });

        this.elements.plainFallbackToggle?.addEventListener('change', (e) => {
            this._updateSetting('allow_plain_fallback', e.target.checked);
        });
        this.elements.dohPaddingToggle?.addEventListener('change', (e) => {
            this._updateSetting('doh_response_padding_enabled', e.target.checked);
        });
        this.elements.dohDiscoveryToggle?.addEventListener('change', (e) => {
            this._updateSetting('doh_discovery_enabled', e.target.checked);
        });

        this.elements.dotIdleTimeout?.addEventListener('change', (e) => {
            const v = parseInt(e.target.value, 10);
            if (!isNaN(v) && v >= 1 && v <= 3600) {
                this._updateSetting('dot_tls_idle_timeout_sec', v);
            }
        });
        this.elements.dotHealthProbe?.addEventListener('change', (e) => {
            this._updateSetting('dot_health_probe_name', e.target.value.trim());
        });
        this.elements.btnRefreshAuditEvents?.addEventListener('click', () => {
            this._loadAuditEvents();
        });

        document.getElementById('btn-add-insecure-domain')?.addEventListener('click', () => {
            this._addInsecureDomain();
        });
        this.elements.insecureDomainInput?.addEventListener('keypress', (e) => {
            if (e.key === 'Enter') {
                e.preventDefault();
                this._addInsecureDomain();
            }
        });

        document.getElementById('btn-preset-cloudflare')?.addEventListener('click', () => this._addPreset('cloudflare'));
        document.getElementById('btn-preset-google')?.addEventListener('click', () => this._addPreset('google'));
        document.getElementById('btn-preset-quad9')?.addEventListener('click', () => this._addPreset('quad9'));

        document.getElementById('btn-add-resolver')?.addEventListener('click', () => this._showResolverModal());

        document.getElementById('btn-protocol-apply')?.addEventListener('click', () => this._applyConfiguration());

        document.getElementById('btn-health-check')?.addEventListener('click', () => this._checkHealth());

        document.getElementById('btn-update-anchor')?.addEventListener('click', () => this._updateTrustAnchor());

        document.getElementById('btn-save-resolver')?.addEventListener('click', () => this._saveResolver());

        document.getElementById('btn-cancel-resolver')?.addEventListener('click', () => this._hideResolverModal());
        document.getElementById('btn-cancel-resolver-footer')?.addEventListener('click', () => this._hideResolverModal());

        this.elements.resolversTbody?.addEventListener('change', (e) => {
            const input = e.target.closest('input[data-action="toggle-resolver"]');
            if (!input) return;
            this._toggleResolver(input.dataset.resolverId, input.checked);
        });
        this.elements.resolversTbody?.addEventListener('click', (e) => {
            const btn = e.target.closest('button[data-action]');
            if (!btn) return;
            if (btn.dataset.action === 'edit-resolver') {
                this._editResolver(btn.dataset.resolverId);
            } else if (btn.dataset.action === 'delete-resolver') {
                this._deleteResolver(btn.dataset.resolverId);
            }
        });

        this.elements.insecureDomainsList?.addEventListener('click', (e) => {
            const btn = e.target.closest('button[data-action="remove-insecure-domain"]');
            if (!btn) return;
            this._removeInsecureDomain(btn.dataset.domain);
        });
    }

    async loadAll() {
        try {
            const [settingsRes, healthRes, dnssecRes, statusRes] = await Promise.all([
                this._fetch('/settings'),
                this._fetch('/resolvers/health').catch(() => ({ success: false })),
                this._fetch('/dnssec/status').catch(() => ({ success: false })),
                this._fetch('/status').catch(() => ({ success: false })),
            ]);

            if (settingsRes.success) {
                this.settings = settingsRes.settings;
                this.resolvers = this.settings.upstream_resolvers || [];
                this._renderAll();
            }

            if (healthRes.success) {
                for (const h of healthRes.resolvers) {
                    this.healthData[h.resolver_id] = h;
                }
                this._renderResolvers();
            }

            if (dnssecRes.success) {
                this._renderDnssecStats(dnssecRes.dnssec);
            }

            if (statusRes && statusRes.success && statusRes.status) {
                this._renderDoqCapability(statusRes.status.doq_server_supported !== false);
                this._renderBridgeListeners(
                    statusRes.status.doh_listener_bridges || [],
                    this.elements.dohListenerBridges,
                    this.elements.dohListenerBridgesEmpty,
                );
                this._renderBridgeListeners(
                    statusRes.status.doq_listener_bridges || [],
                    this.elements.doqListenerBridges,
                    this.elements.doqListenerBridgesEmpty,
                );
            }

            this._loadAuditEvents();
        } catch (e) {
            GadnetLogger.error('Failed to load DNS protocol data:', e);
        }
    }

    _renderAll() {
        if (!this.settings) return;

        const isDot = this.settings.upstream_protocol === 'dot';
        this.elements.btnProtocolDot?.classList.toggle('active', isDot);
        this.elements.btnProtocolPlain?.classList.toggle('active', !isDot);

        if (this.elements.statProtocol) {
            this.elements.statProtocol.textContent = window.t(
                isDot ? 'dns.protocol.statusDot' : 'dns.protocol.statusPlain'
            );
        }
        if (this.elements.statDnssec) {
            const dnssecKey = this.settings.dnssec_enabled
                ? (this.settings.dnssec_mode === 'strict'
                    ? 'dns.protocol.statusStrict'
                    : 'dns.protocol.statusPermissive')
                : 'dns.protocol.statusDisabled';
            this.elements.statDnssec.textContent = window.t(dnssecKey);
        }
        if (this.elements.statResolvers) {
            const enabled = this.resolvers.filter(r => r.enabled).length;
            this.elements.statResolvers.textContent = `${enabled}/${this.resolvers.length}`;
        }

        if (this.elements.dnssecToggle) {
            this.elements.dnssecToggle.checked = this.settings.dnssec_enabled;
        }
        if (this.elements.hardenToggle) {
            this.elements.hardenToggle.checked = this.settings.harden_dnssec_stripped;
        }

        const isStrict = this.settings.dnssec_mode === 'strict';
        this.elements.btnDnssecStrict?.classList.toggle('active', isStrict);
        this.elements.btnDnssecPermissive?.classList.toggle('active', !isStrict);

        this._renderZoneSelection('doh', this.settings.doh_server_zones || []);
        this._renderZoneSelection('doq', this.settings.doq_server_zones || []);
        if (this._doqSupported === false) this._renderDoqCapability(false);
        if (this.elements.dohPort) {
            this.elements.dohPort.value = this.settings.doh_server_port || 443;
        }
        if (this.elements.dohEndpoint) {
            this.elements.dohEndpoint.value = this.settings.doh_server_endpoint || '/dns-query';
        }

        if (this.elements.doqPort) {
            this.elements.doqPort.value = this.settings.doq_server_port || 853;
        }

        if (this.elements.plainFallbackToggle) {
            this.elements.plainFallbackToggle.checked = !!this.settings.allow_plain_fallback;
        }
        if (this.elements.dohPaddingToggle) {
            this.elements.dohPaddingToggle.checked = this.settings.doh_response_padding_enabled !== false;
        }
        if (this.elements.dohDiscoveryToggle) {
            this.elements.dohDiscoveryToggle.checked = this.settings.doh_discovery_enabled !== false;
        }
        if (this.elements.dotIdleTimeout && this.settings.dot_tls_idle_timeout_sec != null) {
            this.elements.dotIdleTimeout.value = this.settings.dot_tls_idle_timeout_sec;
        }
        if (this.elements.dotHealthProbe && this.settings.dot_health_probe_name != null) {
            this.elements.dotHealthProbe.value = this.settings.dot_health_probe_name;
        }
        this._renderRfcC03Warning();

        this._renderResolvers();
        this._renderInsecureDomains();
    }

    _renderRfcC03Warning() {
        const warningEl = this.elements.plainFallbackWarning;
        if (!warningEl || !this.settings) return;
        const inconsistent = (
            this.settings.dnssec_mode === 'strict'
            && this.settings.allow_plain_fallback
            && this.settings.upstream_protocol === 'dot'
        );
        warningEl.hidden = !inconsistent;
    }

    _renderResolvers() {
        const tbody = this.elements.resolversTbody;
        const empty = this.elements.resolversEmpty;
        if (!tbody) return;

        const sorted = [...this.resolvers].sort((a, b) => a.priority - b.priority);

        if (sorted.length === 0) {
            tbody.innerHTML = '';
            if (empty) empty.classList.remove('hidden');
            return;
        }
        if (empty) empty.classList.add('hidden');

        tbody.innerHTML = sorted.map(r => {
            const health = this.healthData[r.resolver_id];
            const healthClass = health ? (health.reachable ? 'healthy' : 'unhealthy') : 'unknown';
            const latency = health && health.latency_ms ? `${health.latency_ms}ms` : '-';
            const tlsInfo = health && health.tls_valid !== null
                ? window.t(health.tls_valid ? 'dns.protocol.tlsValid' : 'dns.protocol.tlsInvalid')
                : '-';
            const probeStatus = health && health.probe_status ? health.probe_status : 'skipped';
            const probeBadge = `<span class="badge badge-sm badge-probe-${probeStatus}">${this._escapeHtml(window.t('dns.protocol.probeStatus.' + probeStatus))}</span>`;

            return `<tr>
                <td>
                    <span class="health-dot ${healthClass}"></span>
                    ${this._escapeHtml(r.name)}
                    ${r.preset !== 'custom' ? `<span class="badge badge-sm">${this._escapeHtml(r.preset)}</span>` : ''}
                </td>
                <td><code>${this._escapeHtml(r.address)}</code></td>
                <td>${r.port}</td>
                <td>${r.tls_hostname ? this._escapeHtml(r.tls_hostname) : '-'}</td>
                <td>${latency}</td>
                <td>${tlsInfo} ${probeBadge}</td>
                <td>
                    <label class="toggle-switch toggle-sm">
                        <input type="checkbox" ${r.enabled ? 'checked' : ''} data-action="toggle-resolver" data-resolver-id="${this._escapeHtml(r.resolver_id)}">
                        <span class="toggle-slider"></span>
                    </label>
                </td>
                <td>
                    <button class="btn btn-sm btn-icon" data-action="edit-resolver" data-resolver-id="${this._escapeHtml(r.resolver_id)}" title="${window.t('action.edit')}">
                        <img src="/static/images/icons/18/edit.png" alt="${window.t('action.edit')}" class="icon-png icon-sm">
                    </button>
                    <button class="btn btn-sm btn-icon btn-danger-ghost" data-action="delete-resolver" data-resolver-id="${this._escapeHtml(r.resolver_id)}" title="${window.t('action.delete')}">
                        <img src="/static/images/icons/18/trash.png" alt="${window.t('action.delete')}" class="icon-png icon-sm">
                    </button>
                </td>
            </tr>`;
        }).join('');
    }

    _renderInsecureDomains() {
        const list = this.elements.insecureDomainsList;
        if (!list || !this.settings) return;

        const domains = this.settings.domain_insecure_list || [];
        list.innerHTML = domains.map(d => {
            const ownDomain = window.location.hostname.replace(/^(admin|setup)\./, '');
            const isProtected = d === ownDomain || d === 'gadnet';
            return `<li>
                <span class="insecure-domain-name">${this._escapeHtml(d)}</span>
                ${isProtected
                    ? `<span class="insecure-domain-protected">${window.t('dns.protocol.badgeRequired')}</span>`
                    : `<button class="btn btn-sm btn-icon btn-danger-ghost" data-action="remove-insecure-domain" data-domain="${this._escapeHtml(d)}" title="${window.t('action.remove')}">
                        <img src="/static/images/icons/18/trash.png" alt="${window.t('action.remove')}" class="icon-png icon-sm">
                    </button>`
                }
            </li>`;
        }).join('');
    }

    _renderBridgeListeners(bridges, tbodyEl, emptyEl) {
        if (!tbodyEl) return;
        if (!bridges || bridges.length === 0) {
            tbodyEl.innerHTML = '';
            if (emptyEl) emptyEl.classList.remove('hidden');
            return;
        }
        if (emptyEl) emptyEl.classList.add('hidden');
        tbodyEl.innerHTML = bridges.map(b => {
            const status = b.active
                ? `<span class="badge badge-sm badge-success">${window.t('dns.protocol.bridge.active')}</span>`
                : `<span class="badge badge-sm badge-warning" title="${this._escapeHtml(b.missing_key || '')}">${window.t('dns.protocol.bridge.skipped')}</span>`;
            return `<tr>
                <td>${this._escapeHtml(b.bridge_label || '')}</td>
                <td><code>${this._escapeHtml(b.gateway_ip || '-')}</code></td>
                <td><code>${this._escapeHtml(b.subnet_cidr || '-')}</code></td>
                <td>${status}</td>
            </tr>`;
        }).join('');
    }

    async _loadAuditEvents() {
        const list = this.elements.applyAuditEvents;
        if (!list) return;
        try {
            const res = await this._fetch('/audit-events').catch(() => ({ success: false }));
            if (!res || !res.success || !Array.isArray(res.events) || res.events.length === 0) {
                list.innerHTML = `<li class="empty-state">${window.t('dns.protocol.auditEventsEmpty')}</li>`;
                return;
            }
            list.innerHTML = res.events.map(evt => {
                const ts = evt.timestamp
                    ? new Date(evt.timestamp * 1000).toLocaleString()
                    : '-';
                const sev = evt.severity || 'info';
                const detail = evt.details && typeof evt.details === 'object'
                    ? Object.entries(evt.details).slice(0, 5).map(([k, v]) => `${this._escapeHtml(k)}=${this._escapeHtml(String(v))}`).join(' ')
                    : '';
                return `<li class="audit-event audit-event-${this._escapeHtml(sev)}">
                    <span class="audit-event-ts">${this._escapeHtml(ts)}</span>
                    <span class="audit-event-type">${this._escapeHtml(evt.event_type || '')}</span>
                    <span class="audit-event-detail">${detail}</span>
                </li>`;
            }).join('');
        } catch (e) {
            GadnetLogger.error('Failed to load DNS audit events:', e);
        }
    }

    _renderDnssecStats(dnssec) {
        if (this.elements.statValidated) {
            this.elements.statValidated.textContent = dnssec.num_queries_validated || 0;
        }
        if (this.elements.statBogus) {
            this.elements.statBogus.textContent = dnssec.num_queries_bogus || 0;
        }
        if (this.elements.statAnchorAge) {
            if (dnssec.trust_anchor_age_hours !== null) {
                this.elements.statAnchorAge.textContent = `${dnssec.trust_anchor_age_hours}h`;
            } else {
                this.elements.statAnchorAge.textContent = '-';
            }
        }
        if (this.elements.statAnchor) {
            if (dnssec.trust_anchor_exists) {
                const age = dnssec.trust_anchor_age_hours;
                this.elements.statAnchor.textContent = age !== null
                    ? window.t('dns.protocol.trustAnchorAgeAgo', `${Math.round(age)}h ago`, { n: Math.round(age) })
                    : window.t('dns.protocol.trustAnchorPresent');
            } else {
                this.elements.statAnchor.textContent = window.t('dns.protocol.trustAnchorMissing');
            }
        }
    }

    async _setProtocol(protocol) {
        await this._updateSetting('upstream_protocol', protocol);
    }

    async _setDnssecMode(mode) {
        await this._updateSetting('dnssec_mode', mode);
    }

    async _updateSetting(key, value) {
        try {
            const body = {};
            body[key] = value;
            const res = await this._fetch('/settings', {
                method: 'PUT',
                body: JSON.stringify(body),
            });
            if (res.success) {
                this.settings = res.settings;
                this.resolvers = this.settings.upstream_resolvers || [];
                this._renderAll();
                this._showStatus(window.t('dns.protocol.settingUpdated'), 'info');
                return true;
            }
            return false;
        } catch (e) {
            const msg = (e && e.status === 422 && e.message)
                ? e.message
                : window.t('dns.protocol.settingUpdateFailed');
            this._showStatus(msg, 'error');
            this._renderAll();
            return false;
        }
    }

    _zoneCheckboxes(proto) {
        const list = proto === 'doh' ? this.elements.dohZoneList : this.elements.doqZoneList;
        return list ? Array.from(list.querySelectorAll('input[type="checkbox"]')) : [];
    }

    _renderZoneSelection(proto, zones) {
        const enabled = new Set(zones);
        for (const box of this._zoneCheckboxes(proto)) {
            box.checked = enabled.has(box.value);
        }
        if (proto === 'doh') this._renderAdminPasskeyNotice();
    }

    _renderAdminPasskeyNotice() {
        const notice = this.elements.dohAdminPasskeyNotice;
        if (!notice) return;
        const adminTicked = this._zoneCheckboxes('doh')
            .some(box => box.value === 'admin' && box.checked);
        const port = Number(this.elements.dohPort?.value || this.settings?.doh_server_port || 443);
        notice.hidden = !(adminTicked && port === 443);
    }

    async _saveZoneSelection(proto) {
        const zones = this._zoneCheckboxes(proto)
            .filter(box => box.checked)
            .map(box => box.value);
        if (await this._updateSetting(`${proto}_server_zones`, zones)) {
            this._showStatus(window.t('dns.protocol.zonesApplyHint'), 'info');
        }
    }

    _renderDoqCapability(supported) {
        this._doqSupported = supported;
        if (this.elements.doqUnsupportedNotice) {
            this.elements.doqUnsupportedNotice.hidden = supported;
        }
        for (const box of this._zoneCheckboxes('doq')) {
            box.disabled = !supported && !box.checked;
        }
    }

    async _addPreset(preset) {
        try {
            const res = await this._fetch(`/resolvers/from-preset?preset=${preset}`, {
                method: 'POST',
            });
            if (res.success) {
                this._showStatus(res.message, 'success');
                await this.loadAll();
            }
        } catch (e) {
            this._showStatus(window.t('dns.protocol.presetAddFailed'), 'error');
        }
    }

    async _toggleResolver(id, enabled) {
        try {
            await this._fetch(`/resolvers/${id}`, {
                method: 'PUT',
                body: JSON.stringify({ enabled }),
            });
            const r = this.resolvers.find(r => r.resolver_id === id);
            if (r) r.enabled = enabled;
            this._renderAll();
        } catch (e) {
            this._showStatus(window.t('dns.protocol.resolverToggleFailed'), 'error');
        }
    }

    async _deleteResolver(id) {
        if (!confirm(window.t('dns.protocol.resolverDeleteConfirm'))) return;
        try {
            const res = await this._fetch(`/resolvers/${id}`, { method: 'DELETE' });
            if (res.success) {
                this.resolvers = this.resolvers.filter(r => r.resolver_id !== id);
                this._renderResolvers();
                this._showStatus(window.t('dns.protocol.resolverDeleted'), 'success');
            }
        } catch (e) {
            this._showStatus(window.t('dns.protocol.resolverDeleteFailed'), 'error');
        }
    }

    _editResolver(id) {
        const resolver = this.resolvers.find(r => r.resolver_id === id);
        if (!resolver) return;

        document.getElementById('resolver-modal-title').textContent = window.t('dns.protocol.modalEditResolver');
        document.getElementById('resolver-id').value = resolver.resolver_id;
        document.getElementById('resolver-name').value = resolver.name;
        document.getElementById('resolver-address').value = resolver.address;
        document.getElementById('resolver-port').value = resolver.port;
        document.getElementById('resolver-tls-hostname').value = resolver.tls_hostname || '';
        document.getElementById('resolver-priority').value = resolver.priority;

        document.getElementById('resolver-modal')?.showModal();
    }

    _showResolverModal() {
        document.getElementById('resolver-modal-title').textContent = window.t('dns.protocol.modalAddResolver');
        document.getElementById('resolver-id').value = '';
        document.getElementById('resolver-name').value = '';
        document.getElementById('resolver-address').value = '';
        document.getElementById('resolver-port').value = '853';
        document.getElementById('resolver-tls-hostname').value = '';
        document.getElementById('resolver-priority').value = '100';

        document.getElementById('resolver-modal')?.showModal();
    }

    _hideResolverModal() {
        document.getElementById('resolver-modal')?.close();
    }

    async _saveResolver() {
        const id = document.getElementById('resolver-id').value;
        const address = document.getElementById('resolver-address').value;
        const data = {
            name: document.getElementById('resolver-name').value,
            address: address,
            port: parseInt(document.getElementById('resolver-port').value, 10),
            tls_hostname: document.getElementById('resolver-tls-hostname').value || null,
            priority: parseInt(document.getElementById('resolver-priority').value, 10),
        };

        if (this._isPublicIp(address)) {
            const ok = window.confirm(
                window.t('dns.protocol.publicIpWarning', { address })
            );
            if (!ok) {
                this._showStatus(window.t('dns.protocol.resolverSaveCanceled'), 'info');
                return;
            }
            data.confirm_external = true;
        }

        try {
            let res;
            if (id) {
                res = await this._fetch(`/resolvers/${id}`, {
                    method: 'PUT',
                    body: JSON.stringify(data),
                });
            } else {
                data.protocol = this.settings?.upstream_protocol || 'dot';
                res = await this._fetch('/resolvers', {
                    method: 'POST',
                    body: JSON.stringify(data),
                });
            }

            if (res.success) {
                this._hideResolverModal();
                this._showStatus(
                    window.t(id ? 'dns.protocol.resolverUpdated' : 'dns.protocol.resolverAdded'),
                    'success'
                );
                await this.loadAll();
            }
        } catch (e) {
            this._showStatus(window.t('dns.protocol.resolverSaveFailed'), 'error');
        }
    }

    _isPublicIp(address) {
        if (!address || typeof address !== 'string') return false;
        const v4 = address.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.\d{1,3}$/);
        if (v4) {
            const o1 = parseInt(v4[1], 10);
            const o2 = parseInt(v4[2], 10);
            const o3 = parseInt(v4[3], 10);
            if (o1 === 10) return false;
            if (o1 === 127) return false;
            if (o1 === 172 && o2 >= 16 && o2 <= 31) return false;
            if (o1 === 192 && o2 === 168) return false;
            if (o1 === 169 && o2 === 254) return false;
            if (o1 === 100 && o2 >= 64 && o2 <= 127) return false;
            if (o1 >= 224) return false;
            if (o1 === 0) return false;
            return true;
        }
        const lower = address.toLowerCase();
        if (lower === '::1' || lower === '::') return false;
        if (lower.startsWith('fc') || lower.startsWith('fd')) return false;
        if (lower.startsWith('fe8') || lower.startsWith('fe9') ||
            lower.startsWith('fea') || lower.startsWith('feb')) return false;
        if (lower.startsWith('ff')) return false;
        return lower.includes(':');
    }

    async _addInsecureDomain() {
        const input = this.elements.insecureDomainInput;
        if (!input) return;
        const domain = input.value.trim();
        if (!domain) return;

        try {
            const res = await this._fetch('/dnssec/insecure-domains', {
                method: 'POST',
                body: JSON.stringify({ domain }),
            });
            if (res.success) {
                input.value = '';
                this.settings.domain_insecure_list = res.domains;
                this._renderInsecureDomains();
            }
        } catch (e) {
            this._showStatus(window.t('dns.protocol.domainAddFailed'), 'error');
        }
    }

    async _removeInsecureDomain(domain) {
        try {
            const res = await this._fetch(`/dnssec/insecure-domains/${encodeURIComponent(domain)}`, {
                method: 'DELETE',
            });
            if (res.success) {
                this.settings.domain_insecure_list = this.settings.domain_insecure_list.filter(d => d !== domain);
                this._renderInsecureDomains();
            }
        } catch (e) {
            this._showStatus(window.t('dns.protocol.domainRemoveFailed'), 'error');
        }
    }

    async _applyConfiguration() {
        const btn = document.getElementById('btn-protocol-apply');
        if (btn) {
            btn.disabled = true;
            btn.textContent = window.t('dns.protocol.applying');
        }

        try {
            const res = await this._fetch('/apply', { method: 'POST' });
            if (res.success) {
                this._showStatus(window.t('dns.protocol.applySuccess'), 'success');
            } else {
                this._showStatus(res.message || window.t('dns.protocol.applyFailed'), 'error');
            }
        } catch (e) {
            if (e.status === 429) {
                this._showStatus(window.t('dns.protocol.applyRateLimited'), 'warning');
            } else {
                this._showStatus(window.t('dns.protocol.applyError'), 'error');
            }
        } finally {
            if (btn) {
                btn.disabled = false;
                btn.textContent = window.t('dns.protocol.applyConfigurationBtn');
            }
        }
    }

    async _checkHealth() {
        try {
            const res = await this._fetch('/resolvers/health');
            if (res.success) {
                this.healthData = {};
                for (const h of res.resolvers) {
                    this.healthData[h.resolver_id] = h;
                }
                this._renderResolvers();

                const healthy = res.resolvers.filter(r => r.reachable).length;
                this._showStatus(
                    window.t('dns.protocol.healthCheckResult', {
                        healthy, total: res.resolvers.length,
                    }),
                    'info'
                );
            }
        } catch (e) {
            this._showStatus(window.t('dns.protocol.healthCheckFailed'), 'error');
        }
    }

    async _updateTrustAnchor() {
        try {
            const res = await this._fetch('/dnssec/update-anchor', { method: 'POST' });
            if (res.success) {
                this._showStatus(window.t('dns.protocol.trustAnchorUpdated'), 'success');
                const dnssecRes = await this._fetch('/dnssec/status');
                if (dnssecRes.success) {
                    this._renderDnssecStats(dnssecRes.dnssec);
                }
            } else {
                this._showStatus(res.message || window.t('dns.protocol.trustAnchorFailed'), 'error');
            }
        } catch (e) {
            this._showStatus(window.t('dns.protocol.trustAnchorFailed'), 'error');
        }
    }

    _showStatus(message, type = 'info') {
        const el = this.elements.applyStatus;
        if (el) {
            el.textContent = message;
            el.className = `apply-status status-${type}`;
            setTimeout(() => { el.textContent = ''; }, 5000);
        }
    }

    _escapeHtml(str) {
        if (!str) return '';
        return window.HTMLSecurity.escapeHtml(String(str));
    }

    async _fetch(path, options = {}) {
        const { method = 'GET', body, headers, signal = this._pageSignal } = options;

        if (window.MockDataService && window.MockDataService.useMockData) {
            const m = window.MockDataService;
            if ((method || 'GET').toUpperCase() === 'GET') {
                if (path === '/settings') return m.fetch('dns-protocol-settings', path);
                if (path === '/resolvers/health') return m.fetch('dns-protocol-health', path);
                if (path === '/dnssec/status') return m.fetch('dns-protocol-dnssec', path);
                if (path === '/status') return m.fetch('dns-protocol-status', path);
                if (path === '/audit-events') return m.fetch('dns-protocol-audit', path);
            }
            return { success: true };
        }
        const data = await window.APIClient.request(
            method,
            '/dns-protocol' + path,
            { body, headers, signal, silentError: true }
        );
        return data === null ? { success: true } : data;
    }
}

let dnsProtocolManager;

function _bootstrapDnsProtocol(ctx) {
    dnsProtocolManager = new DNSProtocolManager();
    dnsProtocolManager._pageSignal = ctx && ctx.signal;

    const panel = document.getElementById('tab-upstream');
    if (panel) {
        const open = () => dnsProtocolManager.init();
        panel.addEventListener('dns:tab-open', open);
        if (!panel.hidden) open();
    }
}
if (window.registerPageBootstrap) {
    window.registerPageBootstrap('dns-filter', _bootstrapDnsProtocol);
} else if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', _bootstrapDnsProtocol);
} else {
    _bootstrapDnsProtocol();
}
