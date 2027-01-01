'use strict';

function _dcmT(key, fallback, params) {
    if (typeof window.t === 'function') return window.t(key, fallback, params);
    return String(fallback).replace(/\{(\w+)\}/g, (m, n) => (params && n in params ? String(params[n]) : m));
}

class DeviceContextMenu {
    constructor(networkMapApp) {
        this.app = networkMapApp;
        this.popup = null;
        this.currentDevice = null;

        this.API_BASE = '/admin/api/devices';

        this.availableTags = [];

        this._boundTagDropdownOutsideClick = null;

        this._tagsLoadFailed = false;

        this._scanPollInterval = null;
        this._scanPollAttempts = 0;
        this._scanMaxPollAttempts = 60;

        this._loadAvailableConfig();
    }

    _useMockData() {
        return window.MockDataService?.useMockData ??
            (typeof GadnetLogger !== 'undefined' && GadnetLogger.isDevelopment());
    }

    _getStoredDeviceTags(deviceId) {
        try {
            const store = JSON.parse(localStorage.getItem('gadnet_device_tags_all') || '{}');
            return store[deviceId] || [];
        } catch (e) {
            return [];
        }
    }

    _setStoredDeviceTags(deviceId, tags) {
        try {
            const store = JSON.parse(localStorage.getItem('gadnet_device_tags_all') || '{}');
            if (tags.length > 0) {
                store[deviceId] = tags;
            } else {
                delete store[deviceId];
            }
            localStorage.setItem('gadnet_device_tags_all', JSON.stringify(store));
        } catch (e) {
            console.warn('[DeviceContextMenu] Failed to save tags to localStorage:', e);
        }
    }

    getDeviceId(device) {
        return device.device_uuid || device.mac_address;
    }

    open(device) {
        this.close();
        this.currentDevice = device;
        this._createPopup();
        this._bindEvents();
        this.popup.showModal();
        this._loadDeviceData();
    }

    close() {
        if (!this.popup) return;
        this._clearScanPolling();
        this._unbindEvents();
        this.popup.close();
        this.popup.remove();
        this.popup = null;
        this.currentDevice = null;
    }

    async _loadAvailableConfig() {
        try {
            await this._loadTags();
        } catch (error) {
            console.warn('[DeviceContextMenu] Failed to load config:', error);
        }
    }

    async _loadTags() {
        try {
            if (window.MockDataService?.useMockData) {
                const tagsData = await window.MockDataService.fetch('device-tags', '/config/device-tags');
                this.availableTags = tagsData?.tags || [];
            } else {
                const tagsResponse = await this._apiCall('/config/device-tags');
                if (tagsResponse.ok) {
                    const tagsData = await tagsResponse.json();
                    this.availableTags = tagsData.tags || [];
                } else {
                    console.warn('[DeviceContextMenu] Tags API returned non-ok');
                    this.availableTags = [];
                }
            }
        } catch (error) {
            console.warn('[DeviceContextMenu] Failed to load tags:', error);
            this.availableTags = [];
            this._tagsLoadFailed = true;
        }
    }

    async _ensureTagsLoaded() {
        if (this.availableTags.length > 0) return;
        if (this._tagsLoadFailed) return;
        await this._loadTags();
    }

    _createPopup() {
        this.popup = document.createElement('dialog');
        this.popup.className = 'device-context-popup';
        this.popup.dataset.configSheet = '';
        this.popup.setAttribute('aria-labelledby', 'map-device-panel-title');

        const body = document.createElement('div');
        body.className = 'modal-body';
        body.append(
            this._createSection('info', 'Information', this._createInfoContent(), true),
            this._createSection('scan', 'Scan Results', this._createScanResultsContent(), true),
            this._createSection('tags', 'Tags', this._createTagsContent(), true),
            this._createSection('zone', 'Zone', this._createZoneContent(), false),
            this._createSection('connections', 'Connection Rules', this._createConnectionsContent(), true),
            this._createSection('vm', 'VM - Virtual Machine', this._createVMContent(), true)
        );

        const footer = document.createElement('footer');
        footer.className = 'modal-footer';
        const reachButton = this._createReachabilityAction();
        if (reachButton) footer.append(reachButton);
        const closeButton = document.createElement('button');
        closeButton.type = 'button';
        closeButton.className = 'btn btn-secondary';
        closeButton.textContent = _dcmT('action.close', 'Close');
        closeButton.addEventListener('click', () => this.close());
        footer.append(closeButton);

        this.popup.append(this._createHeader(), body, footer);
        this.popup.addEventListener('cancel', event => {
            event.preventDefault();
            this.close();
        });
        this.popup.addEventListener('click', event => {
            if (event.target === this.popup) this.close();
        });
        document.body.appendChild(this.popup);
    }

    _createHeader() {
        const header = document.createElement('header');
        header.className = 'modal-header popup-header';

        const titleWrapper = document.createElement('div');
        titleWrapper.className = 'popup-title-wrapper';

        const statusDot = document.createElement('span');
        statusDot.className = `popup-status-dot ${this.currentDevice.online ? 'online' : 'offline'}`;
        statusDot.setAttribute('aria-hidden', 'true');

        const title = document.createElement('h3');
        title.className = 'popup-title modal-title';
        title.id = 'map-device-panel-title';
        title.textContent = this.currentDevice.name || _dcmT('device.unknownDevice', 'Unknown Device');

        titleWrapper.appendChild(statusDot);
        titleWrapper.appendChild(title);

        const closeBtn = document.createElement('button');
        closeBtn.className = 'popup-close modal-close';
        closeBtn.type = 'button';
        closeBtn.autofocus = true;
        closeBtn.setAttribute('aria-label', _dcmT('action.close', 'Close'));
        closeBtn.textContent = '\u00D7';
        closeBtn.addEventListener('click', () => this.close());

        header.appendChild(titleWrapper);
        header.appendChild(closeBtn);

        return header;
    }

    _createSection(id, label, content, collapsed = true) {
        const section = document.createElement('section');
        section.className = 'popup-section';
        section.dataset.section = id;

        const toggle = document.createElement('button');
        toggle.className = 'section-toggle';
        toggle.setAttribute('aria-expanded', collapsed ? 'false' : 'true');
        toggle.setAttribute('aria-controls', `section-${id}-content`);
        toggle.type = 'button';

        const labelSpan = document.createElement('span');
        labelSpan.className = 'section-label';
        labelSpan.textContent = _dcmT(`deviceMenu.section.${id}`, label);

        const iconSpan = document.createElement('span');
        iconSpan.className = 'toggle-icon';
        iconSpan.textContent = collapsed ? '\u25B6' : '\u25BC';

        toggle.appendChild(labelSpan);
        toggle.appendChild(iconSpan);

        const contentDiv = document.createElement('div');
        contentDiv.id = `section-${id}-content`;
        contentDiv.className = 'section-content' + (collapsed ? ' hidden' : '');
        contentDiv.appendChild(content);

        section.appendChild(toggle);
        section.appendChild(contentDiv);
        return section;
    }

    _createInfoContent() {
        const dl = document.createElement('dl');
        dl.className = 'device-info-list';

        const device = this.currentDevice;
        const info = [
            ['MAC', device.mac_address || _dcmT('devices.na', 'N/A')],
            ['IP', device.ip_address || _dcmT('devices.na', 'N/A')],
            [_dcmT('devices.filter.type', 'Type'), this._formatDeviceType(device.device_type)],
            [_dcmT('devices.col.status', 'Status'), device.online ? _dcmT('status.online', 'Online') : _dcmT('status.offline', 'Offline')]
        ];
        if (device.vendor) {
            info.push([_dcmT('devices.details.vendor', 'Vendor'), device.vendor]);
        }
        if (device.nic_vendor && device.nic_vendor !== device.vendor) {
            info.push([_dcmT('devices.details.nicVendor', 'NIC Vendor'), device.nic_vendor]);
        }
        if (device.hostname && device.hostname !== device.name) {
            info.push([_dcmT('devices.details.hostname', 'Hostname'), device.hostname]);
        }
        const os = window.GadnetDeviceLabel ? window.GadnetDeviceLabel.describeOs(device) : (device.os || '');
        if (os) {
            info.push([_dcmT('devices.details.os', 'OS'), os]);
        }
        if (device.vendor_mismatch_status === 'suspicious') {
            info.push([_dcmT('devices.details.vendorStatus', 'Vendor Status'), _dcmT('devices.details.vendorChanged', 'NIC vendor changed - review device')]);
        }
        if (device.connection_type) {
            info.push([_dcmT('devices.details.connection', 'Connection'), this._formatConnectionType(device.connection_type)]);
        }

        if (device.device_uuid) {
            info.push(['UUID', device.device_uuid.substring(0, 8) + '...']);
        }
        if (device.browser_only) {
            info.push([
                _dcmT('deviceMenu.info.access', 'Access'),
                _dcmT('deviceMenu.info.browserOnly', 'GADNET Browser only')
            ]);
        }

        info.forEach(([label, value]) => {
            const dt = document.createElement('dt');
            dt.textContent = label;
            const dd = document.createElement('dd');
            dd.textContent = value;
            dl.appendChild(dt);
            dl.appendChild(dd);
        });

        return dl;
    }

    _formatDeviceType(type) {
        const types = {
            'desktop': _dcmT('devicePicker.type.desktop', 'Desktop'),
            'laptop': _dcmT('devicePicker.type.laptop', 'Laptop'),
            'mobile': _dcmT('deviceMenu.type.smartphone', 'Smartphone'),
            'smartphone': _dcmT('deviceMenu.type.smartphone', 'Smartphone'),
            'tablet': _dcmT('devicePicker.type.tablet', 'Tablet'),
            'router': _dcmT('deviceMenu.type.router', 'Router'),
            'switch': _dcmT('deviceMenu.type.switch', 'Switch'),
            'camera': _dcmT('devicePicker.type.camera', 'Camera'),
            'printer': _dcmT('devicePicker.type.printer', 'Printer'),
            'iot': _dcmT('devicePicker.typeOption.iot', 'IoT Device'),
            'server': _dcmT('devicePicker.type.server', 'Server'),
            'unknown': _dcmT('devices.unknown', 'Unknown')
        };
        return types[type] || type || _dcmT('devices.unknown', 'Unknown');
    }

    _formatConnectionType(type) {
        const types = {
            'ethernet': 'Ethernet',
            'wifi': 'Wi-Fi',
            'wireless': _dcmT('deviceMenu.conn.wireless', 'Wireless'),
            'unknown': _dcmT('devices.unknown', 'Unknown'),
            'certificate': _dcmT('devices.unknown', 'Unknown')
        };
        return types[type] || type || _dcmT('devices.unknown', 'Unknown');
    }

    _createTagsContent() {
        const container = document.createElement('div');
        container.className = 'tags-section-content';

        const tagsContainer = document.createElement('div');
        tagsContainer.className = 'tags-container';
        tagsContainer.id = 'device-tags-container';

        const inputWrapper = document.createElement('div');
        inputWrapper.className = 'tag-input-wrapper';

        const searchWrapper = document.createElement('div');
        searchWrapper.className = 'tag-search-wrapper';

        const input = document.createElement('input');
        input.type = 'text';
        input.className = 'form-input tag-search-input';
        input.id = 'new-tag-search';
        input.placeholder = _dcmT('deviceMenu.tags.search', 'Search tags...');
        input.autocomplete = 'off';

        const dropdown = document.createElement('div');
        dropdown.className = 'tag-dropdown';
        dropdown.id = 'tag-dropdown';

        this._populateTagDropdown(dropdown, '');

        input.addEventListener('input', async (e) => {
            await this._populateTagDropdown(dropdown, e.target.value);
            dropdown.classList.add('visible');
        });

        input.addEventListener('focus', async () => {
            await this._populateTagDropdown(dropdown, input.value);
            dropdown.classList.add('visible');
        });

        this._boundTagDropdownOutsideClick = (e) => {
            if (!searchWrapper.contains(e.target)) {
                dropdown.classList.remove('visible');
            }
        };

        searchWrapper.appendChild(input);
        searchWrapper.appendChild(dropdown);

        const addBtn = document.createElement('button');
        addBtn.className = 'btn btn-sm btn-primary';
        addBtn.textContent = '+';
        addBtn.type = 'button';
        addBtn.addEventListener('click', () => this._addTagFromSearch());

        inputWrapper.appendChild(searchWrapper);
        inputWrapper.appendChild(addBtn);

        container.appendChild(tagsContainer);
        container.appendChild(inputWrapper);
        return container;
    }

    async _populateTagDropdown(dropdown, filter) {
        if (this.availableTags.length === 0 && !this._tagsLoadFailed) {
            await this._ensureTagsLoaded();
        }

        while (dropdown.firstChild) dropdown.removeChild(dropdown.firstChild);
        const filterLower = filter.toLowerCase();

        const assignedTags = this.currentDevice?.tags || [];

        const filtered = this.availableTags.filter(tag =>
            (tag.label.toLowerCase().includes(filterLower) ||
             tag.value.toLowerCase().includes(filterLower)) &&
            !assignedTags.includes(tag.value)
        );

        if (filtered.length === 0) {
            const empty = document.createElement('div');
            empty.className = 'tag-dropdown-empty';
            empty.textContent = _dcmT('deviceMenu.tags.noneFound', 'No tags found');
            dropdown.appendChild(empty);
            return;
        }

        filtered.forEach(tag => {
            const item = document.createElement('div');
            item.className = 'tag-dropdown-item';
            item.dataset.value = tag.value;

            const colorDot = document.createElement('span');
            colorDot.className = 'tag-color-dot';
            colorDot.style.backgroundColor = tag.color || '#666';

            const label = document.createElement('span');
            label.textContent = tag.label;

            item.appendChild(colorDot);
            item.appendChild(label);

            item.addEventListener('click', () => {
                document.getElementById('new-tag-search').value = tag.value;
                dropdown.classList.remove('visible');
            });

            dropdown.appendChild(item);
        });
    }

    _addTagFromSearch() {
        const input = document.getElementById('new-tag-search');
        const tag = input?.value?.trim();

        if (!tag) {
            this._showNotification(_dcmT('deviceMenu.tags.enterFirst', 'Enter a tag first'), 'warning');
            return;
        }

        const validTag = this.availableTags.find(t =>
            t.value === tag || t.label.toLowerCase() === tag.toLowerCase()
        );

        if (!validTag) {
            this._showNotification(_dcmT('deviceMenu.tags.invalid', 'Invalid tag'), 'warning');
            return;
        }

        this._addTagValue(validTag.value);
        input.value = '';
    }

    _createZoneContent() {
        const container = document.createElement('div');
        container.className = 'zone-options';

        const currentZone = this.currentDevice.zone || 'isolation';

        const fallbackZones = [
            { id: 'admin', label: _dcmT('deviceMenu.zone.admin', 'Admin'), description: _dcmT('deviceMenu.zone.adminDesc', 'Administrative access, full control') },
            { id: 'trusted', label: _dcmT('devices.zone.trusted', 'Trusted'), description: _dcmT('deviceMenu.zone.trustedDesc', 'Full trust, access to everything') },
            { id: 'guest', label: _dcmT('devices.zone.guest', 'Guest'), description: _dcmT('deviceMenu.zone.guestDesc', 'Internet only, no local network access') },
            { id: 'iot', label: _dcmT('devices.zone.iot', 'IoT'), description: _dcmT('deviceMenu.zone.iotDesc', 'Limited access for IoT devices') },
            { id: 'isolation', label: _dcmT('deviceMenu.zone.isolation', 'Isolation'), description: _dcmT('deviceMenu.zone.isolationDesc', 'Complete isolation, no network access') }
        ];

        const renderZones = (zones) => {
            zones.forEach(zone => {
                const label = document.createElement('label');
                label.className = 'zone-option';

                const radio = document.createElement('input');
                radio.type = 'radio';
                radio.name = 'device-zone';
                radio.value = zone.id;
                radio.checked = zone.id === currentZone;
                radio.addEventListener('change', () => this._setZone(zone.id));

                const badge = document.createElement('span');
                badge.className = `zone-type-badge zone-type-${zone.id}`;
                badge.textContent = zone.label;

                const desc = document.createElement('span');
                desc.className = 'zone-description';
                desc.textContent = zone.description;

                label.appendChild(radio);
                label.appendChild(badge);
                label.appendChild(desc);
                container.appendChild(label);
            });
        };

        if (typeof ConfigOptions !== 'undefined' && typeof ConfigOptions.getZones === 'function') {
            ConfigOptions.getZones().then(zones => {
                if (Array.isArray(zones) && zones.length > 0) {
                    renderZones(zones.map(z => ({
                        id: z.value || z.id,
                        label: z.label || z.name,
                        description: z.description || ''
                    })));
                } else {
                    renderZones(fallbackZones);
                }
            }).catch(() => {
                renderZones(fallbackZones);
            });
        } else {
            renderZones(fallbackZones);
        }

        return container;
    }

    _createConnectionsContent() {
        const container = document.createElement('div');
        container.className = 'connections-section-content';

        const list = document.createElement('ul');
        list.className = 'connection-rules-list';
        list.id = 'device-connections-list';

        const loading = document.createElement('li');
        loading.className = 'connection-loading';
        loading.textContent = _dcmT('deviceMenu.rules.loading', 'Loading rules...');
        list.appendChild(loading);

        const addBtn = document.createElement('button');
        addBtn.className = 'btn btn-sm btn-secondary btn-full-width';
        addBtn.textContent = _dcmT('deviceMenu.rules.new', '+ New rule');
        addBtn.type = 'button';
        addBtn.addEventListener('click', () => this._openConnectionBuilder(addBtn));

        container.appendChild(list);
        container.appendChild(addBtn);
        return container;
    }

    _bindEvents() {
        if (this._boundTagDropdownOutsideClick) {
            document.addEventListener('click', this._boundTagDropdownOutsideClick, { capture: true });
        }

        this.popup.querySelectorAll('.section-toggle').forEach(toggle => {
            toggle.addEventListener('click', (e) => this._toggleSection(e.currentTarget));
        });
    }

    _unbindEvents() {
        if (this._boundTagDropdownOutsideClick) {
            document.removeEventListener('click', this._boundTagDropdownOutsideClick, { capture: true });
        }
    }

    _toggleSection(toggle) {
        const expanded = toggle.getAttribute('aria-expanded') === 'true';
        const contentId = toggle.getAttribute('aria-controls');
        const content = document.getElementById(contentId);

        toggle.setAttribute('aria-expanded', !expanded);
        toggle.querySelector('.toggle-icon').textContent = expanded ? '\u25B6' : '\u25BC';
        content.classList.toggle('hidden', expanded);
    }

    async _apiCall(endpoint, options = {}) {
        if (window.GadnetAuth && typeof window.GadnetAuth.apiCall === 'function') {
            try {
                const data = await window.GadnetAuth.apiCall(endpoint, options);
                return {
                    ok: true,
                    status: 200,
                    json: async () => data
                };
            } catch (error) {
                console.error('[DeviceContextMenu] API call failed:', error);
                return {
                    ok: false,
                    status: error.message?.includes('401') ? 401 : 500,
                    json: async () => ({ detail: error.message || _dcmT('devices.requestFailed', 'Request failed') })
                };
            }
        }

        const url = endpoint.startsWith('/') ? `/admin/api${endpoint}` : endpoint;
        return fetch(url, {
            ...options,
            credentials: 'include',
            headers: {
                'Content-Type': 'application/json',
                ...options.headers
            }
        });
    }

    async _loadDeviceData() {
        const deviceId = this.getDeviceId(this.currentDevice);

        try {
            const deviceTags = this.currentDevice.tags || [];

            if (deviceTags.length > 0) {
                this._renderTags(deviceTags);
            } else {
                const tags = this._getStoredDeviceTags(deviceId);
                this._renderTags(tags);
            }

            if (this._useMockData()) {
                this._loadMockConnections(deviceId);
            } else {
                await this._loadServerData(deviceId);
            }

            this._loadScanResults();
        } catch (error) {
            console.error('[DeviceContextMenu] Failed to load device data:', error);
            this._showLoadError();
        }
    }

    _loadMockConnections(deviceId) {
        this._renderConnections([]);
    }

    async _loadServerData(deviceId) {

        try {
            const macAddress = this.currentDevice?.mac_address;
            if (!macAddress) {
                this._renderConnections([]);
                return;
            }

            const response = await fetch(
                `/admin/api/network-map/connections/device/${encodeURIComponent(macAddress)}`,
                { credentials: 'include' }
            );

            if (response.ok) {
                const connections = await response.json();
                this._renderConnections(connections);
            } else {
                console.warn('[DeviceContextMenu] Failed to load connections:', response.status);
                this._renderConnections([]);
            }
        } catch (error) {
            console.error('[DeviceContextMenu] Failed to load connections:', error);
            this._renderConnections([]);
        }
    }

    _createScanResultsContent() {
        const container = document.createElement('div');
        container.className = 'scan-results-content';
        container.id = 'device-scan-results';

        const loading = document.createElement('div');
        loading.className = 'scan-loading-placeholder';
        loading.textContent = _dcmT('devices.details.loadingScan', 'Loading scan data...');
        container.appendChild(loading);

        return container;
    }

    async _loadScanResults() {
        const mac = this.currentDevice?.mac_address;
        if (!mac) {
            this._renderNoScanData();
            return;
        }

        if (this._useMockData()) {
            this._renderMockScanResults();
            return;
        }

        try {
            const response = await this._apiCall(`/devices/${encodeURIComponent(mac)}/scan-results`);
            if (response.ok) {
                const data = await response.json();
                if (data.success && data.result) {
                    this._renderScanResults(data.result, data.identity || null);
                } else {
                    this._renderNoScanData(data.identity || null);
                }
            } else {
                this._renderNoScanData();
            }
        } catch (error) {
            console.warn('[DeviceContextMenu] Failed to load scan results:', error);
            this._renderNoScanData();
        }
    }

    _renderMockScanResults() {
        this._renderScanResults({
            os_detection: 'Linux 5.15',
            os_accuracy: 92,
            hostname_nmap: this.currentDevice.name || 'unknown-host',
            device_type_nmap: this.currentDevice.device_type || 'unknown',
            open_ports: [
                { port: 22, protocol: 'tcp', state: 'open', service: 'ssh', version: 'OpenSSH 9.2' },
                { port: 80, protocol: 'tcp', state: 'open', service: 'http', version: 'nginx 1.24' },
                { port: 443, protocol: 'tcp', state: 'open', service: 'https', version: 'nginx 1.24' }
            ],
            services: ['ssh', 'http', 'https'],
            scan_timestamp: new Date().toISOString(),
            scan_duration: 12.4
        });
    }

    _appendKnownIdentity(container, identity) {
        if (!identity) return;
        const hostname = identity.hostname && identity.hostname !== 'unknown' ? identity.hostname : '';
        if (hostname) {
            const src = identity.hostname_source ? ` (${identity.hostname_source})` : '';
            container.appendChild(this._createScanInfoRow(_dcmT('devices.details.hostname', 'Hostname'), hostname + src));
        }
        const os = window.GadnetDeviceLabel
            ? window.GadnetDeviceLabel.describeOs({
                os: identity.os,
                identity_source: identity.identity_source,
                identity_confidence: identity.confidence
            })
            : (identity.os || '');
        if (os) {
            container.appendChild(this._createScanInfoRow(_dcmT('devices.details.os', 'OS'), os));
        }
        if (identity.device_type && identity.device_type !== 'unknown') {
            container.appendChild(this._createScanInfoRow(_dcmT('devices.filter.type', 'Type'), identity.device_type));
        }
        if (identity.vendor) {
            container.appendChild(this._createScanInfoRow(_dcmT('devices.details.vendor', 'Vendor'), identity.vendor));
        }
        if (identity.nic_vendor && identity.nic_vendor !== identity.vendor) {
            container.appendChild(this._createScanInfoRow(_dcmT('devices.details.nicVendor', 'NIC Vendor'), identity.nic_vendor));
        }
        const fp = identity.fingerprint || {};
        if (fp.dhcp_vendor_class) {
            container.appendChild(this._createScanInfoRow(_dcmT('devices.details.dhcpVendorClass', 'DHCP vendor class (opt 60)'), fp.dhcp_vendor_class));
        }
        if (fp.dhcp_param_list) {
            container.appendChild(this._createScanInfoRow(_dcmT('devices.details.dhcpParamList', 'DHCP parameter list (opt 55)'), fp.dhcp_param_list));
        }
    }

    _renderScanResults(result, identity = null) {
        const container = this.popup?.querySelector('#device-scan-results');
        if (!container) return;

        while (container.firstChild) container.removeChild(container.firstChild);

        this._appendKnownIdentity(container, identity);

        if (result.os_detection) {
            const osRow = this._createScanInfoRow(_dcmT('devices.details.os', 'OS'), '');
            const osValue = osRow.querySelector('.scan-info-value');

            const osText = document.createElement('span');
            osText.textContent = result.os_detection;
            osValue.appendChild(osText);

            if (result.os_accuracy > 0) {
                const badge = document.createElement('span');
                badge.className = 'scan-os-badge';
                badge.textContent = `${result.os_accuracy}%`;
                if (result.os_accuracy >= 90) badge.classList.add('high');
                else if (result.os_accuracy >= 70) badge.classList.add('medium');
                else badge.classList.add('low');
                osValue.appendChild(badge);
            }
            container.appendChild(osRow);
        } else if (!(result.open_ports && result.open_ports.length > 0)) {
            container.appendChild(this._createScanInfoRow(_dcmT('devices.scan.osNmap', 'OS (nmap)'), _dcmT('devices.scan.notDetectedNoPorts', 'not detected (no open ports)')));
        }

        if (result.hostname_nmap) {
            container.appendChild(this._createScanInfoRow(_dcmT('deviceMenu.scan.hostnameNmap', 'Hostname (nmap)'), result.hostname_nmap));
        }

        if (result.device_type_nmap) {
            container.appendChild(this._createScanInfoRow(_dcmT('deviceMenu.scan.typeNmap', 'Type (nmap)'), result.device_type_nmap));
        }

        if (result.open_ports && result.open_ports.length > 0) {
            const portsHeader = document.createElement('div');
            portsHeader.className = 'scan-ports-header';
            portsHeader.textContent = _dcmT('devices.scan.openPorts', 'Open Ports') + ` (${result.open_ports.length})`;
            container.appendChild(portsHeader);

            const table = document.createElement('table');
            table.className = 'scan-results-table';

            const thead = document.createElement('thead');
            const headerRow = document.createElement('tr');
            [_dcmT('devices.scan.port', 'Port'), _dcmT('deviceMenu.scan.proto', 'Proto'), _dcmT('devices.scan.state', 'State'), _dcmT('devices.scan.service', 'Service'), _dcmT('devices.scan.version', 'Version')].forEach(col => {
                const th = document.createElement('th');
                th.textContent = col;
                headerRow.appendChild(th);
            });
            thead.appendChild(headerRow);
            table.appendChild(thead);

            const tbody = document.createElement('tbody');
            result.open_ports.forEach(port => {
                const tr = document.createElement('tr');
                [port.port, port.protocol, port.state, port.service, port.version].forEach(val => {
                    const td = document.createElement('td');
                    td.textContent = val || '';
                    tr.appendChild(td);
                });
                tbody.appendChild(tr);
            });
            table.appendChild(tbody);
            container.appendChild(table);
        }

        if (result.services && result.services.length > 0) {
            const servicesRow = document.createElement('div');
            servicesRow.className = 'scan-services-row';

            const servicesLabel = document.createElement('span');
            servicesLabel.className = 'scan-info-label';
            servicesLabel.textContent = _dcmT('devices.scan.services', 'Services');
            servicesRow.appendChild(servicesLabel);

            const serviceList = document.createElement('div');
            serviceList.className = 'scan-service-list';
            result.services.forEach(svc => {
                const chip = document.createElement('span');
                chip.className = 'scan-service-chip';
                chip.textContent = svc;
                serviceList.appendChild(chip);
            });
            servicesRow.appendChild(serviceList);
            container.appendChild(servicesRow);
        }

        if (result.scan_timestamp) {
            const scanTime = new Date(result.scan_timestamp);
            const timeStr = scanTime.toLocaleString(undefined, {
                month: 'short', day: 'numeric',
                hour: '2-digit', minute: '2-digit'
            });
            const durationStr = result.scan_duration
                ? ` (${Math.round(result.scan_duration)}s)`
                : '';
            container.appendChild(this._createScanInfoRow(_dcmT('deviceMenu.scan.scanned', 'Scanned'), timeStr + durationStr));
        }

        const rescanBtn = document.createElement('button');
        rescanBtn.className = 'btn btn-sm btn-secondary scan-action-btn';
        rescanBtn.textContent = _dcmT('deviceMenu.scan.rescan', 'Rescan');
        rescanBtn.type = 'button';
        rescanBtn.addEventListener('click', () => this._triggerDeviceScan());
        container.appendChild(rescanBtn);
    }

    _renderNoScanData(identity = null) {
        const container = this.popup?.querySelector('#device-scan-results');
        if (!container) return;

        while (container.firstChild) container.removeChild(container.firstChild);

        this._appendKnownIdentity(container, identity);

        const empty = document.createElement('div');
        empty.className = 'scan-empty-state';
        empty.textContent = _dcmT('deviceMenu.scan.noData', 'No scan data available');
        container.appendChild(empty);

        const scanBtn = document.createElement('button');
        scanBtn.className = 'btn btn-sm btn-primary scan-action-btn';
        scanBtn.textContent = _dcmT('devices.scan.now', 'Scan Now');
        scanBtn.type = 'button';
        scanBtn.addEventListener('click', () => this._triggerDeviceScan());
        container.appendChild(scanBtn);
    }

    _createScanInfoRow(label, value) {
        const row = document.createElement('div');
        row.className = 'scan-info-row';

        const labelEl = document.createElement('span');
        labelEl.className = 'scan-info-label';
        labelEl.textContent = label;

        const valueEl = document.createElement('span');
        valueEl.className = 'scan-info-value';
        valueEl.textContent = value;

        row.appendChild(labelEl);
        row.appendChild(valueEl);
        return row;
    }

    async _triggerDeviceScan() {
        const mac = this.currentDevice?.mac_address;
        if (!mac) return;

        if (this._useMockData()) {
            this._showScanLoading();
            setTimeout(() => {
                this._renderMockScanResults();
                this._showNotification(_dcmT('deviceMenu.scan.completed', 'Scan completed'), 'success');
            }, 2000);
            return;
        }

        this._showScanLoading();

        try {
            const response = await this._apiCall(`/devices/${encodeURIComponent(mac)}/scan`, {
                method: 'POST'
            });

            if (!response.ok) {
                const err = await response.json();
                this._showNotification(err.detail || _dcmT('deviceMenu.scan.startFailed', 'Failed to start scan'), 'error');
                this._loadScanResults();
                return;
            }

            const data = await response.json();
            const scanId = data.scan_id;

            if (!scanId) {
                this._showNotification(_dcmT('deviceMenu.scan.noId', 'No scan ID returned'), 'error');
                this._loadScanResults();
                return;
            }

            this._scanPollAttempts = 0;
            this._clearScanPolling();
            this._scanPollInterval = setInterval(() => this._pollScanStatus(scanId), 3000);
        } catch (error) {
            console.error('[DeviceContextMenu] Failed to trigger scan:', error);
            this._showNotification(_dcmT('deviceMenu.scan.startFailed', 'Failed to start scan'), 'error');
            this._loadScanResults();
        }
    }

    async _pollScanStatus(scanId) {
        this._scanPollAttempts++;

        if (this._scanPollAttempts >= this._scanMaxPollAttempts) {
            this._clearScanPolling();
            this._showNotification(_dcmT('deviceMenu.scan.timedOut', 'Scan timed out'), 'warning');
            this._loadScanResults();
            return;
        }

        try {
            const response = await this._apiCall(`/devices/scan/${encodeURIComponent(scanId)}`);
            if (!response.ok) {
                this._clearScanPolling();
                this._showNotification(_dcmT('deviceMenu.scan.statusFailed', 'Failed to check scan status'), 'error');
                this._loadScanResults();
                return;
            }

            const status = await response.json();

            const loadingEl = this.popup?.querySelector('.scan-loading');
            if (loadingEl) {
                const statusText = loadingEl.querySelector('.scan-loading-text');
                if (statusText) {
                    statusText.textContent = _dcmT('deviceMenu.scan.scanningStatus', 'Scanning... ({status})', { status: status.status });
                }
            }

            if (status.status === 'completed') {
                this._clearScanPolling();
                this._showNotification(_dcmT('deviceMenu.scan.completed', 'Scan completed'), 'success');
                this._loadScanResults();
            } else if (status.status === 'failed') {
                this._clearScanPolling();
                this._showNotification(status.error || _dcmT('deviceMenu.scan.failed', 'Scan failed'), 'error');
                this._loadScanResults();
            }
        } catch (error) {
            console.warn('[DeviceContextMenu] Poll error:', error);
        }
    }

    _showScanLoading() {
        const container = this.popup?.querySelector('#device-scan-results');
        if (!container) return;

        while (container.firstChild) container.removeChild(container.firstChild);

        const loading = document.createElement('div');
        loading.className = 'scan-loading';

        const spinner = document.createElement('span');
        spinner.className = 'scan-spinner';

        const text = document.createElement('span');
        text.className = 'scan-loading-text';
        text.textContent = _dcmT('deviceMenu.scan.running', 'Scanning... (running)');

        loading.appendChild(spinner);
        loading.appendChild(text);
        container.appendChild(loading);
    }

    _clearScanPolling() {
        if (this._scanPollInterval) {
            clearInterval(this._scanPollInterval);
            this._scanPollInterval = null;
        }
        this._scanPollAttempts = 0;
    }

    _showLoadError() {
        const tagsContainer = this.popup?.querySelector('#device-tags-container');
        if (tagsContainer) {
            tagsContainer.textContent = _dcmT('deviceMenu.loadError', 'Error loading data');
        }
    }

    _renderTags(tags) {
        const container = this.popup?.querySelector('#device-tags-container');
        if (!container) return;

        while (container.firstChild) {
            container.removeChild(container.firstChild);
        }

        if (!tags || tags.length === 0) {
            const empty = document.createElement('span');
            empty.className = 'tags-empty';
            empty.textContent = _dcmT('devices.tags.noneAssigned', 'No tags assigned');
            container.appendChild(empty);
            return;
        }

        tags.forEach(tag => {
            const tagEl = this._createTagElement(tag);
            container.appendChild(tagEl);
        });
    }

    _createTagElement(tag) {
        const tagInfo = this.availableTags.find(t => t.value === tag) || { value: tag, label: tag, color: '#6b7280' };

        const span = document.createElement('span');
        span.className = 'device-tag';
        span.style.setProperty('--device-tag-color', tagInfo.color);

        const text = document.createElement('span');
        text.className = 'tag-text';
        text.textContent = tagInfo.label;

        const removeBtn = document.createElement('button');
        removeBtn.className = 'tag-remove';
        removeBtn.textContent = '\u00D7';
        removeBtn.type = 'button';
        removeBtn.setAttribute('aria-label', _dcmT('deviceMenu.tags.removeNamed', 'Remove tag {tag}', { tag: tagInfo.label }));
        removeBtn.addEventListener('click', (e) => {
            e.stopPropagation();
            this._removeTag(tag);
        });

        span.appendChild(text);
        span.appendChild(removeBtn);
        return span;
    }

    _renderConnections(connections) {
        const list = document.getElementById('device-connections-list');
        if (!list) return;

        while (list.firstChild) {
            list.removeChild(list.firstChild);
        }

        if (!connections || connections.length === 0) {
            const empty = document.createElement('li');
            empty.className = 'connection-empty';
            empty.textContent = _dcmT('deviceMenu.rules.none', 'No connection rules');
            list.appendChild(empty);
            return;
        }

        connections.forEach(conn => {
            const item = document.createElement('li');
            item.className = `connection-item rule-${conn.rule_type || 'default'}`;

            const currentMac = this.currentDevice?.mac_address?.toUpperCase();
            const fromMac = (conn.from_device || '').toUpperCase();
            const isSource = fromMac === currentMac;
            const otherDevice = isSource ? conn.to_device : conn.from_device;
            const direction = isSource ? '→' : '←';

            const typeLabels = {
                'allow_communication': _dcmT('deviceMenu.rule.allow', 'ALLOW'),
                'block_communication': _dcmT('deviceMenu.rule.block', 'BLOCK'),
                'log_only': _dcmT('deviceMenu.rule.log', 'LOG'),
                'see_network': _dcmT('deviceMenu.rule.discover', 'DISCOVER')
            };
            const typeLabel = typeLabels[conn.rule_type] || conn.rule_type || _dcmT('deviceMenu.rule.generic', 'RULE');

            const badge = document.createElement('span');
            badge.className = `rule-type-badge ${conn.rule_type || 'default'}`;
            badge.textContent = typeLabel;

            const dirSpan = document.createElement('span');
            dirSpan.className = 'rule-direction';
            dirSpan.textContent = direction;

            const deviceSpan = document.createElement('span');
            deviceSpan.className = 'rule-device';
            deviceSpan.textContent = this._getDeviceName(otherDevice);

            item.appendChild(badge);
            item.appendChild(dirSpan);
            item.appendChild(deviceSpan);
            list.appendChild(item);
        });
    }

    _getDeviceName(macAddress) {
        if (!macAddress) return _dcmT('devices.unknown', 'Unknown');

        if (this.app?.networkMap?.devices) {
            const device = this.app.networkMap.devices.find(d =>
                d.mac_address?.toUpperCase() === macAddress.toUpperCase()
            );
            if (device) {
                return window.GadnetDeviceLabel ? window.GadnetDeviceLabel.label(device) : (device.name || macAddress);
            }
        }

        return macAddress.length > 11 ? macAddress.substring(0, 11) + '...' : macAddress;
    }

    async _addTagValue(tag) {
        if (!tag) {
            this._showNotification(_dcmT('deviceMenu.tags.selectFirst', 'Select a tag first'), 'warning');
            return;
        }

        const deviceId = this.getDeviceId(this.currentDevice);

        try {
            if (this._useMockData()) {
                const tags = this._getStoredDeviceTags(deviceId);
                if (!tags.includes(tag)) {
                    tags.push(tag);
                    this._setStoredDeviceTags(deviceId, tags);
                }

                if (this.app?.networkMap?.devices) {
                    const device = this.app.networkMap.devices.find(d =>
                        d.mac_address === this.currentDevice.mac_address ||
                        d.device_uuid === this.currentDevice.device_uuid
                    );
                    if (device) {
                        device.tags = device.tags || [];
                        if (!device.tags.includes(tag)) {
                            device.tags.push(tag);
                        }
                    }
                }

                this.currentDevice.tags = this.currentDevice.tags || [];
                if (!this.currentDevice.tags.includes(tag)) {
                    this.currentDevice.tags.push(tag);
                }

                this._renderTags(tags);
                this._showNotification(_dcmT('deviceMenu.tags.added', 'Tag "{tag}" added', { tag }), 'success');

                if (this.app?.networkMap?.renderer?.requestRender) {
                    this.app.networkMap.renderer.requestRender();
                }
            } else {
                const response = await this._apiCall(`/devices/${deviceId}/tags?tag=${encodeURIComponent(tag)}`, {
                    method: 'POST'
                });

                if (response.ok) {
                    const data = await response.json();
                    this._renderTags(data.data?.tags || []);
                    this._showNotification(_dcmT('deviceMenu.tags.added', 'Tag "{tag}" added', { tag }), 'success');

                    if (this.app?.networkMap?.renderer?.requestRender) {
                        this.app.networkMap.renderer.requestRender();
                    }
                } else {
                    const error = await response.json();
                    console.error('[DeviceContextMenu] Failed to add tag:', error);
                    this._showNotification(_dcmT('deviceMenu.tags.addError', 'Error adding tag'), 'error');
                }
            }
        } catch (error) {
            console.error('[DeviceContextMenu] Error adding tag:', error);
            this._showNotification(_dcmT('deviceMenu.tags.addError', 'Error adding tag'), 'error');
        }
    }

    async _removeTag(tag) {
        const deviceId = this.getDeviceId(this.currentDevice);

        try {
            if (this._useMockData()) {
                const tags = this._getStoredDeviceTags(deviceId).filter(t => t !== tag);
                this._setStoredDeviceTags(deviceId, tags);

                if (this.app?.networkMap?.devices) {
                    const device = this.app.networkMap.devices.find(d =>
                        d.mac_address === this.currentDevice.mac_address ||
                        d.device_uuid === this.currentDevice.device_uuid
                    );
                    if (device && device.tags) {
                        device.tags = device.tags.filter(t => t !== tag);
                    }
                }

                if (this.currentDevice.tags) {
                    this.currentDevice.tags = this.currentDevice.tags.filter(t => t !== tag);
                }

                this._renderTags(tags);

                if (this.app?.networkMap?.renderer?.requestRender) {
                    this.app.networkMap.renderer.requestRender();
                }
            } else {
                const response = await this._apiCall(`/devices/${deviceId}/tags/${encodeURIComponent(tag)}`, {
                    method: 'DELETE'
                });

                if (response.ok) {
                    const data = await response.json();
                    this._renderTags(data.data?.tags || []);

                    if (this.app?.networkMap?.renderer?.requestRender) {
                        this.app.networkMap.renderer.requestRender();
                    }
                } else {
                    console.error('[DeviceContextMenu] Failed to remove tag');
                    this._showNotification(_dcmT('deviceMenu.tags.removeError', 'Error removing tag'), 'error');
                }
            }
        } catch (error) {
            console.error('[DeviceContextMenu] Error removing tag:', error);
            this._showNotification(_dcmT('deviceMenu.tags.removeError', 'Error removing tag'), 'error');
        }
    }

    async _setZone(zoneId) {
        const deviceId = this.getDeviceId(this.currentDevice);
        const deviceMac = this.currentDevice.mac_address;
        const deviceName = this.currentDevice.name || 'Unknown';
        const oldZone = this.currentDevice.zone;

        try {
            if (this._useMockData()) {
                this.currentDevice.zone = zoneId;
                this._showNotification(_dcmT('deviceMenu.zone.changed', 'Zone changed to {zone}', { zone: zoneId }), 'success');

                if (this.app?.networkMap?.devices) {
                    const device = this.app.networkMap.devices.find(d =>
                        d.mac_address === this.currentDevice.mac_address ||
                        d.device_uuid === this.currentDevice.device_uuid
                    );
                    if (device) {
                        device.zone = zoneId;

                        if (this.app?.networkMap?.connections) {
                            this._updateConnectionsForZoneChange(device, zoneId);
                        }

                        this.app.networkMap.updateRenderer?.();
                    }
                }
            } else {
                const response = await this._apiCall(`/devices/${deviceId}/assign-zone`, {
                    method: 'POST',
                    body: JSON.stringify({
                        device_mac: deviceMac,
                        device_name: deviceName,
                        zone_id: zoneId
                    })
                });

                if (response.ok) {
                    this.currentDevice.zone = zoneId;
                    this._showNotification(_dcmT('deviceMenu.zone.changed', 'Zone changed to {zone}', { zone: zoneId }), 'success');

                    if (this.app?.networkMap) {
                        this.app.networkMap.refreshData?.();
                    }
                    this._notifyZoneChanged(deviceMac, oldZone, zoneId);
                } else {
                    const error = await response.json();
                    console.error('[DeviceContextMenu] Failed to set zone:', error);
                    this._showNotification(_dcmT('deviceMenu.zone.changeError', 'Error changing zone'), 'error');
                }
            }
        } catch (error) {
            console.error('[DeviceContextMenu] Error setting zone:', error);
            this._showNotification(_dcmT('deviceMenu.zone.changeError', 'Error changing zone'), 'error');
        }
    }

    _notifyZoneChanged(mac, oldZone, newZone) {
        if (typeof DataSyncManager === 'undefined' || !mac) return;
        try {
            DataSyncManager.getInstance().notifyDeviceZoneChanged(mac, oldZone, newZone);
        } catch (err) {
            console.warn('[DeviceContextMenu] zone-change notify failed:', err);
        }
    }

    _updateConnectionsForZoneChange(device, newZone) {
        const connections = this.app.networkMap.connections;
        const deviceMac = device.mac_address;

        const zoneRouter = this.app.networkMap.devices.find(d =>
            d.zone === newZone && (d.type === 'router' || d.type === 'gateway' || d.is_gateway)
        );

        if (!zoneRouter) {
            return;
        }

        let updated = false;
        connections.forEach(conn => {
            if (conn.from_device === deviceMac || conn.source === deviceMac) {
                const toDevice = this.app.networkMap.devices.find(d =>
                    d.mac_address === (conn.to_device || conn.target)
                );
                if (toDevice && (toDevice.type === 'router' || toDevice.type === 'gateway' || toDevice.is_gateway)) {
                    if (conn.to_device) conn.to_device = zoneRouter.mac_address;
                    if (conn.target) conn.target = zoneRouter.mac_address;
                    updated = true;
                }
            }
        });

        if (updated) {
        }
    }

    _createVMContent() {
        const container = document.createElement('div');
        container.className = 'vm-section-content';

        const desc = document.createElement('div');
        desc.className = 'vm-section-description';
        desc.textContent = _dcmT('deviceMenu.vm.desc', "Simulate network access from this device's perspective");

        const info = document.createElement('div');
        info.className = 'vm-section-info';
        info.textContent = _dcmT('deviceMenu.vm.info', 'Results verify rule configuration \u2014 not real device operation');

        const buttons = document.createElement('div');
        buttons.className = 'vm-buttons';

        const termBtn = document.createElement('button');
        termBtn.className = 'vm-btn';
        termBtn.type = 'button';
        const termIcon = document.createElement('span');
        termIcon.className = 'vm-btn-icon';
        termIcon.textContent = '\u25A3';
        termIcon.setAttribute('aria-hidden', 'true');
        const termLabel = document.createElement('span');
        termLabel.textContent = _dcmT('deviceMenu.vm.terminal', 'Terminal');
        termBtn.appendChild(termIcon);
        termBtn.appendChild(termLabel);
        termBtn.addEventListener('click', () => this._openVMTerminal());

        const browserBtn = document.createElement('button');
        browserBtn.className = 'vm-btn';
        browserBtn.type = 'button';
        const browserIcon = document.createElement('span');
        browserIcon.className = 'vm-btn-icon';
        if (window.GadnetIcons && window.GadnetIcons.buildPngIcon) {
            browserIcon.appendChild(window.GadnetIcons.buildPngIcon('globe', ''));
        }
        browserIcon.setAttribute('aria-hidden', 'true');
        const browserLabel = document.createElement('span');
        browserLabel.textContent = _dcmT('deviceMenu.vm.browser', 'Browser');
        browserBtn.appendChild(browserIcon);
        browserBtn.appendChild(browserLabel);
        browserBtn.addEventListener('click', () => this._openVMBrowser());

        buttons.appendChild(termBtn);
        buttons.appendChild(browserBtn);

        container.appendChild(desc);
        container.appendChild(info);
        container.appendChild(buttons);
        return container;
    }

    async _openVMTerminal() {
        try {
            if (this.app && typeof this.app._ensureVmModules === 'function') {
                await this.app._ensureVmModules();
            }
        } catch (err) {
            console.error('[DeviceContextMenu] Failed to load VM modules', err);
        }
        if (typeof VMTerminal === 'undefined') {
            console.error('[DeviceContextMenu] VMTerminal not loaded');
            return;
        }
        if (!this.currentDevice) return;
        const device = this.currentDevice;
        this.close();
        new VMTerminal(device).open();
    }

    async _openVMBrowser() {
        try {
            if (this.app && typeof this.app._ensureVmModules === 'function') {
                await this.app._ensureVmModules();
            }
        } catch (err) {
            console.error('[DeviceContextMenu] Failed to load VM modules', err);
        }
        if (typeof VMBrowser === 'undefined') {
            console.error('[DeviceContextMenu] VMBrowser not loaded');
            return;
        }
        if (!this.currentDevice) return;
        const device = this.currentDevice;
        this.close();
        new VMBrowser(device).open();
    }

    _createReachabilityAction() {
        if (!this.app?.reachability) return null;
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'btn btn-sm btn-secondary popup-reach-btn';
        if (window.GadnetIcons && window.GadnetIcons.buildPngIcon) {
            btn.appendChild(window.GadnetIcons.buildPngIcon('network', '', 16));
        }
        const label = document.createElement('span');
        label.textContent = _dcmT('deviceMenu.action.reachability', 'Who it can reach');
        btn.appendChild(label);
        btn.addEventListener('click', () => this._openReachability());
        return btn;
    }

    _openReachability() {
        const reach = this.app?.reachability;
        const device = this.currentDevice;
        if (!reach || !device) return;
        if (reach.device?.mac_address !== device.mac_address) {
            this.app.networkMap?.selectDevice(device.mac_address);
        }
        this.close();
        reach.openPanel();
    }

    async _openConnectionBuilder(button) {
        const { popup, currentDevice } = this;
        if (!popup || !currentDevice || button.disabled) return;

        button.disabled = true;
        let builder;
        try {
            builder = await this.app._ensureConnectionBuilder();
        } catch {
            return;
        } finally {
            button.disabled = false;
        }
        if (!builder || this.popup !== popup) return;

        this.close();
        builder.open(currentDevice);
    }

    _showNotification(message, type = 'info') {
        if (this.app?.announceStatus) {
            this.app.announceStatus(message);
        }

        window.Toast?.[type]?.(message) || window.Toast?.info(message);

        const logMethod = type === 'error' ? 'error' : type === 'warning' ? 'warn' : 'log';
        console[logMethod](`[DeviceContextMenu] ${message}`);
    }
}

window.DeviceContextMenu = DeviceContextMenu;
