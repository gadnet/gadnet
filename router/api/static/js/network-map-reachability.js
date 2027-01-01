'use strict';

(function () {
    const ENDPOINT = '/network-map/reachability/';
    const CACHE_TTL_MS = 15000;

    const REASON_KEYS = {
        setup_mode: 'networkMap.reach.reason.setupMode',
        same_zone: 'networkMap.reach.reason.sameZone',
        zone_matrix_allows: 'networkMap.reach.reason.zoneAllows',
        zone_matrix_denies: 'networkMap.reach.reason.zoneDenies',
        zone_matrix_undeclared: 'networkMap.reach.reason.zoneUndeclared',
        isolation_zone_peers: 'networkMap.reach.reason.isolationPeers',
        isolated_source: 'networkMap.reach.reason.isolatedSource',
        isolated_target: 'networkMap.reach.reason.isolatedTarget',
        browser_only_source: 'networkMap.reach.reason.browserOnlySource',
        browser_only_target: 'networkMap.reach.reason.browserOnlyTarget',
        unzoned_source: 'networkMap.reach.reason.unzonedSource',
        unzoned_target: 'networkMap.reach.reason.unzonedTarget',
        no_address: 'networkMap.reach.reason.noAddress',
        connection_rule_allows: 'networkMap.reach.reason.ruleAllows',
        connection_rule_allows_unscoped: 'networkMap.reach.reason.ruleAllowsUnscoped',
        connection_rule_blocks: 'networkMap.reach.reason.ruleBlocks',
        printer_pinhole: 'networkMap.reach.reason.printerPinhole',
        camera_pinhole: 'networkMap.reach.reason.cameraPinhole',
        zone_internet_allowed: 'networkMap.reach.reason.internetAllowed',
        zone_internet_denied: 'networkMap.reach.reason.internetDenied',
        internet_policy_allowlist: 'networkMap.reach.reason.internetPolicyAllowlist',
        internet_policy_blocked: 'networkMap.reach.reason.internetPolicyBlocked'
    };

    const NOTE_KEYS = {
        derived_from_policy_model: 'networkMap.reach.note.derived',
        zone_pending: 'networkMap.reach.note.zonePending',
        unscoped_rules_present: 'networkMap.reach.note.unscopedRules',
        connection_rule_peer_unresolved: 'networkMap.reach.note.rulePeerUnresolved',
        isolation_unknown: 'networkMap.reach.note.partialData',
        browser_only_unknown: 'networkMap.reach.note.partialData',
        connection_rules_unknown: 'networkMap.reach.note.partialData',
        printer_pinholes_unknown: 'networkMap.reach.note.partialData',
        camera_pinholes_unknown: 'networkMap.reach.note.partialData',
        zones_unavailable: 'networkMap.reach.note.partialData',
        firewall_structure_matches: 'networkMap.reach.note.firewallStructureMatches',
        firewall_structure_mismatch: 'networkMap.reach.note.firewallStructureMismatch',
        firewall_structure_unknown: 'networkMap.reach.note.firewallStructureUnknown',
        firewall_structure_unsupported: 'networkMap.reach.note.firewallStructureUnsupported',
        firewall_records_present: 'networkMap.reach.note.firewallRecordsPresent',
        firewall_records_mismatch: 'networkMap.reach.note.firewallRecordsMismatch',
        firewall_records_unknown: 'networkMap.reach.note.firewallRecordsUnknown',
        firewall_conditions_matches: 'networkMap.reach.note.firewallConditionsMatches',
        firewall_conditions_mismatch: 'networkMap.reach.note.firewallConditionsMismatch',
        firewall_conditions_unknown: 'networkMap.reach.note.firewallConditionsUnknown',
        firewall_owner_order_matches: 'networkMap.reach.note.firewallOwnerOrderMatches',
        firewall_owner_order_mismatch: 'networkMap.reach.note.firewallOwnerOrderMismatch',
        firewall_owner_order_unknown: 'networkMap.reach.note.firewallOwnerOrderUnknown',
        dhcp_host_entry_present: 'networkMap.reach.note.dhcpHostEntryPresent',
        dhcp_host_entry_missing: 'networkMap.reach.note.dhcpHostEntryMissing',
        dhcp_host_entry_unknown: 'networkMap.reach.note.dhcpHostEntryUnknown',
        dhcp_lease_matches_zone: 'networkMap.reach.note.dhcpLeaseMatchesZone',
        dhcp_lease_outside_zone: 'networkMap.reach.note.dhcpLeaseOutsideZone',
        dhcp_lease_absent: 'networkMap.reach.note.dhcpLeaseAbsent',
        dhcp_lease_unknown: 'networkMap.reach.note.dhcpLeaseUnknown',
        dhcp_lease_after_configuration: 'networkMap.reach.note.dhcpLeaseAfterConfiguration',
        dhcp_lease_before_configuration: 'networkMap.reach.note.dhcpLeaseBeforeConfiguration',
        local_dns_responds: 'networkMap.reach.note.localDnsResponds',
        local_dns_unavailable: 'networkMap.reach.note.localDnsUnavailable',
        local_dns_unknown: 'networkMap.reach.note.localDnsUnknown'
    };

    const ACTION_KEYS = {
        no_address: 'address',
        unzoned_source: 'zone', unzoned_target: 'zone',
        isolated_source: 'isolation', isolated_target: 'isolation',
        isolation_zone_peers: 'isolation',
        browser_only_source: 'browser', browser_only_target: 'browser',
        zone_matrix_denies: 'rule', zone_matrix_undeclared: 'rule',
        connection_rule_blocks: 'rule',
        zone_internet_denied: 'internet', internet_policy_blocked: 'internet',
        internet_policy_allowlist: 'allowlist'
    };

    function appendActions(parent, reasons) {
        const actions = new Set((reasons || []).map(reason => ACTION_KEYS[reason.code]).filter(Boolean));
        for (const action of actions) {
            parent.appendChild(el('li', null, t(`networkMap.reach.action.${action}`)));
        }
    }

    function zoneLabel(zoneId) {
        if (!zoneId) return t('networkMap.reach.zoneUnknown');
        if (typeof ConfigOptions !== 'undefined' && ConfigOptions.zoneLabelSync) {
            return ConfigOptions.zoneLabelSync(zoneId);
        }
        return zoneId;
    }

    function el(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined && text !== null) node.textContent = text;
        return node;
    }

    class NetworkMapReachability {
        constructor({ networkMap, panel, announce }) {
            this.networkMap = networkMap;
            this.panel = panel;
            this.announce = typeof announce === 'function' ? announce : () => {};
            this.device = null;
            this.report = null;
            this.direction = 'outbound';
            this.focusMac = null;
            this._cache = new Map();
            this._requestSeq = 0;
            this._namesByMac = new Map();
            this._build();
        }

        async show(device, { panel = true } = {}) {
            if (!device || !device.mac_address || !this.panel) return;
            const sameDevice = this.device && this.device.mac_address === device.mac_address;
            this.device = device;
            if (!sameDevice) this.focusMac = null;
            this._title.textContent = t('networkMap.reach.title', { name: device.name || device.mac_address });
            if (panel) this.openPanel();
            await this._load(false);
        }

        openPanel() {
            if (!this.device || !this.panel) return;
            this.panel.classList.remove('hidden');
            this.panel.removeAttribute('aria-hidden');
            this.panel.parentElement?.classList.add('reach-open');
        }

        hide() {
            this.device = null;
            this.report = null;
            this.focusMac = null;
            if (this.panel) {
                this.panel.classList.add('hidden');
                this.panel.setAttribute('aria-hidden', 'true');
                this.panel.parentElement?.classList.remove('reach-open');
            }
            this.networkMap?.renderer?.clearReachability?.();
        }

        async refresh() {
            this._cache.clear();
            if (this.device) await this._load(true);
        }

        destroy() {
            this.hide();
            this._cache.clear();
            this.networkMap = null;
        }

        async _load(quiet) {
            const mac = this.device.mac_address;
            const seq = ++this._requestSeq;
            const cached = this._cache.get(mac);
            if (cached && Date.now() - cached.at < CACHE_TTL_MS) {
                this._apply(cached.report, !quiet);
                return;
            }
            if (!quiet) this._setStatus(t('networkMap.reach.loading'));
            try {
                const report = await window.GadnetAuth.apiCall(ENDPOINT + encodeURIComponent(mac));
                if (seq !== this._requestSeq || !this.device || this.device.mac_address !== mac) {
                    return;
                }
                this._cache.set(mac, { at: Date.now(), report });
                this._apply(report, !quiet);
            } catch (err) {
                if (seq !== this._requestSeq) return;
                console.warn('[NetworkMap] Reachability request failed:', err);
                this.report = null;
                this._clearLists();
                this._setStatus(t('networkMap.reach.loadFailed'));
                this.networkMap?.renderer?.clearReachability?.();
            }
        }

        _apply(report, announce) {
            this.report = report;
            this._namesByMac = new Map();
            for (const d of this.networkMap?.devices || []) {
                this._namesByMac.set(String(d.mac_address).toUpperCase(), d.name);
            }
            this._render();
            this._pushOverlay();
            if (!announce) return;
            const outbound = report.outbound?.length || 0;
            const inbound = report.inbound?.length || 0;
            this.announce(t('networkMap.reach.announce', {
                name: report.name, outbound, inbound
            }));
        }

        _paths() {
            if (!this.report) return [];
            return this.direction === 'inbound' ? this.report.inbound : this.report.outbound;
        }

        _accessLabel(path) {
            if (path.access === 'full') return t('networkMap.reach.access.full');
            if (path.allowed_ports?.length) {
                return t('networkMap.reach.access.onlyPorts', { ports: path.allowed_ports.join(', ') });
            }
            if (path.blocked_ports?.length) {
                return t('networkMap.reach.access.exceptPorts', { ports: path.blocked_ports.join(', ') });
            }
            return t('networkMap.reach.access.limited');
        }

        _reasonText(reason) {
            const key = REASON_KEYS[reason.code];
            if (!key) return reason.code;
            const peerMac = reason.intended_peer || '';
            return t(key, {
                from: zoneLabel(reason.from_zone),
                to: zoneLabel(reason.to_zone),
                rule: reason.rule_id || '',
                ports: (reason.ports || []).join(', '),
                peer: this._namesByMac.get(peerMac) || peerMac
            });
        }

        _summaryLines(path) {
            return [this._accessLabel(path), ...(path.reasons || []).map(r => this._reasonText(r))];
        }

        _build() {
            const panel = this.panel;
            if (!panel) return;
            panel.replaceChildren();
            panel.setAttribute('role', 'region');
            panel.setAttribute('aria-labelledby', 'reach-panel-title');

            const header = el('div', 'reach-panel-header');
            this._title = el('h2', 'reach-panel-title');
            this._title.id = 'reach-panel-title';
            const close = el('button', 'reach-panel-close');
            close.type = 'button';
            close.setAttribute('aria-label', t('networkMap.reach.close'));
            const closeIcon = el('img', 'icon-png');
            closeIcon.src = '/static/images/icons/16/x.png';
            closeIcon.alt = '';
            close.appendChild(closeIcon);
            close.addEventListener('click', () => {
                this.hide();
                this.networkMap?.clearSelection?.();
            });
            header.append(this._title, close);

            this._subtitle = el('p', 'reach-panel-subtitle');
            this._internet = el('p', 'reach-panel-internet');

            const tabs = el('div', 'reach-panel-tabs');
            tabs.setAttribute('role', 'tablist');
            tabs.setAttribute('aria-label', t('networkMap.reach.directionLabel'));
            this._tabOut = this._makeTab('outbound', tabs);
            this._tabIn = this._makeTab('inbound', tabs);
            tabs.addEventListener('keydown', (event) => {
                if (event.key !== 'ArrowLeft' && event.key !== 'ArrowRight') return;
                event.preventDefault();
                this._setDirection(this.direction === 'outbound' ? 'inbound' : 'outbound', true);
            });

            this._status = el('p', 'reach-panel-status');
            this._status.setAttribute('role', 'status');
            this._list = el('ul', 'reach-panel-list');
            this._list.id = 'reach-panel-list';
            this._list.setAttribute('role', 'tabpanel');
            this._notes = el('ul', 'reach-panel-notes');

            panel.append(header, this._subtitle, this._internet, tabs, this._status, this._list, this._notes);

            this._keyHandler = (event) => {
                if (event.key === 'Escape' && this.device && panel.contains(document.activeElement)) {
                    this.hide();
                    this.networkMap?.clearSelection?.();
                }
            };
            panel.addEventListener('keydown', this._keyHandler);
        }

        _makeTab(direction, parent) {
            const tab = el('button', 'reach-panel-tab');
            tab.type = 'button';
            tab.id = `reach-tab-${direction}`;
            tab.setAttribute('role', 'tab');
            tab.setAttribute('aria-controls', 'reach-panel-list');
            tab.addEventListener('click', () => this._setDirection(direction, false));
            parent.appendChild(tab);
            return tab;
        }

        _setDirection(direction, moveFocus) {
            if (this.direction === direction) return;
            this.direction = direction;
            this.focusMac = null;
            this._render();
            this._pushOverlay();
            if (moveFocus) (direction === 'outbound' ? this._tabOut : this._tabIn).focus();
        }

        _setStatus(text) {
            if (this._status) this._status.textContent = text || '';
        }

        _clearLists() {
            this._list?.replaceChildren();
            this._notes?.replaceChildren();
        }

        _render() {
            const report = this.report;
            if (!report) return;
            const outCount = report.outbound?.length || 0;
            const inCount = report.inbound?.length || 0;

            this._subtitle.textContent = report.stage === 'setup'
                ? t('networkMap.reach.stageSetup')
                : t('networkMap.reach.subtitle', {
                    zone: zoneLabel(report.enforced_zone || report.recorded_zone),
                    considered: report.peers_considered
                });
            this._internet.textContent = report.internet?.allowed
                ? t('networkMap.reach.internetYes')
                : t('networkMap.reach.internetNo');

            this._tabOut.textContent = t('networkMap.reach.tabOutbound', { count: outCount });
            this._tabIn.textContent = t('networkMap.reach.tabInbound', { count: inCount });
            for (const [tab, dir] of [[this._tabOut, 'outbound'], [this._tabIn, 'inbound']]) {
                const active = this.direction === dir;
                tab.setAttribute('aria-selected', active ? 'true' : 'false');
                tab.tabIndex = active ? 0 : -1;
                tab.classList.toggle('active', active);
            }
            this._list.setAttribute('aria-labelledby', `reach-tab-${this.direction}`);

            const paths = this._paths();
            this._setStatus(paths.length ? '' : t(
                this.direction === 'inbound' ? 'networkMap.reach.emptyInbound' : 'networkMap.reach.emptyOutbound'
            ));

            const fragment = document.createDocumentFragment();
            for (const path of paths) fragment.appendChild(this._renderItem(path));
            this._list.replaceChildren(fragment);

            const noteKeys = new Set((report.notes || []).map(n => NOTE_KEYS[n]).filter(Boolean));
            const notes = document.createDocumentFragment();
            for (const key of noteKeys) notes.appendChild(el('li', null, t(key)));
            appendActions(notes, report.internet?.reasons);
            if ((report.notes || []).includes('zone_pending')) {
                notes.appendChild(el('li', null, t('networkMap.reach.action.renew')));
            }
            if ((report.notes || []).some(note => note.endsWith('_unknown') || note === 'zones_unavailable')) {
                notes.appendChild(el('li', null, t('networkMap.reach.action.incomplete')));
            }
            this._notes.replaceChildren(notes);
        }

        _renderItem(path) {
            const item = el('li', `reach-item reach-item-${path.access}`);
            const button = el('button', 'reach-item-button');
            button.type = 'button';
            button.dataset.mac = path.mac_address;
            const expanded = this.focusMac === path.mac_address;
            button.setAttribute('aria-expanded', expanded ? 'true' : 'false');

            const head = el('span', 'reach-item-head');
            head.append(
                el('span', 'reach-item-name', path.name),
                el('span', 'reach-item-zone', zoneLabel(path.zone))
            );
            button.append(head, el('span', 'reach-item-access', this._accessLabel(path)));

            const reasons = el('ul', 'reach-item-reasons');
            reasons.hidden = !expanded;
            for (const reason of path.reasons || []) {
                reasons.appendChild(el('li', null, this._reasonText(reason)));
            }
            appendActions(reasons, path.reasons);
            const reasonsId = `reach-reasons-${path.mac_address.replace(/[^A-Za-z0-9]/g, '')}`;
            reasons.id = reasonsId;
            button.setAttribute('aria-controls', reasonsId);

            button.addEventListener('click', () => {
                this.focusMac = this.focusMac === path.mac_address ? null : path.mac_address;
                const open = this.focusMac === path.mac_address;
                for (const other of this._list.querySelectorAll('.reach-item-button')) {
                    const isThis = other === button;
                    other.setAttribute('aria-expanded', isThis && open ? 'true' : 'false');
                    const panelId = other.getAttribute('aria-controls');
                    const region = panelId ? document.getElementById(panelId) : null;
                    if (region) region.hidden = !(isThis && open);
                }
                this._pushOverlay();
            });
            button.addEventListener('mouseenter', () => this._hoverFromList(path.mac_address));
            button.addEventListener('mouseleave', () => this._hoverFromList(null));
            button.addEventListener('focus', () => this._hoverFromList(path.mac_address));
            button.addEventListener('blur', () => this._hoverFromList(null));

            item.append(button, reasons);
            return item;
        }

        _hoverFromList(mac) {
            const renderer = this.networkMap?.renderer;
            if (!renderer?.reach) return;
            renderer.reach.listHover = mac ? this._mapMac(mac) : null;
            renderer.requestRender();
        }

        _pushOverlay() {
            const renderer = this.networkMap?.renderer;
            if (!renderer?.setReachability || !this.report) return;
            const peers = new Map();
            for (const path of this._paths()) {
                peers.set(path.mac_address, {
                    access: path.access,
                    lines: this._summaryLines(path)
                });
            }
            renderer.setReachability({
                subject: this._mapMac(this.report.mac_address),
                direction: this.direction,
                peers: this._remapToMapMacs(peers),
                focus: this.focusMac ? this._mapMac(this.focusMac) : null,
                listHover: null
            });
        }

        _mapMac(mac) {
            const upper = String(mac).toUpperCase();
            for (const d of this.networkMap?.devices || []) {
                if (String(d.mac_address).toUpperCase() === upper) return d.mac_address;
            }
            return mac;
        }

        _remapToMapMacs(peers) {
            const byUpper = new Map();
            for (const d of this.networkMap?.devices || []) {
                byUpper.set(String(d.mac_address).toUpperCase(), d.mac_address);
            }
            const out = new Map();
            for (const [mac, value] of peers) {
                out.set(byUpper.get(String(mac).toUpperCase()) || mac, value);
            }
            return out;
        }
    }

    window.NetworkMapReachability = NetworkMapReachability;
})();
