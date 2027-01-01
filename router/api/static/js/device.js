'use strict';

function _gdT(key, fallback, params) {
    if (typeof window.t === 'function') return window.t(key, fallback, params);
    return String(fallback).replace(/\{(\w+)\}/g, (m, n) => (params && n in params ? String(params[n]) : m));
}

class GadnetDevice {
    constructor() {
        this.apiBase = '/admin/api';
        this.devices = [];
        this.refreshInterval = null;
    }

    static init() {
        const device = new GadnetDevice();
        window.GadnetDevice = device;
        return device;
    }

    async discoverDevices() {
        try {
            this.showDeviceStatus(_gdT('device.status.discovering', 'Discovering devices...'), 'info');

            const response = await window.GadnetAuth.apiCall('/discover-devices', {
                method: 'POST'
            });

            if (response.success) {
                this.devices = response.devices;
                this.updateDeviceDisplay();
                this.showDeviceStatus(_gdT('device.status.found', 'Found {count} devices', { count: response.count }), 'success');
            } else {
                this.showDeviceStatus(_gdT('device.status.discoveryFailed', 'Device discovery failed'), 'error');
            }

        } catch (error) {
            GadnetLogger.error('Device discovery error:', error);
            this.showDeviceStatus(_gdT('devices.discover.failed', 'Discovery failed:') + ' ' + window.extractError(error).message, 'error');
        }
    }

    async authorizeDevice(macAddress, zone, durationHours = 8) {
        try {
            const response = await window.GadnetAuth.apiCall('/devices/authorize', {
                method: 'POST',
                body: JSON.stringify({
                    mac_address: macAddress,
                    zone: zone,
                    duration_hours: durationHours
                })
            });

            if (response.success) {
                this.showDeviceStatus(_gdT('device.status.authorized', 'Device authorized to {zone} zone', { zone }), 'success');
                await this.refreshDeviceList();
                return true;
            } else {
                this.showDeviceStatus(_gdT('device.status.authFailed', 'Authorization failed:') + ' ' + response.message, 'error');
                return false;
            }

        } catch (error) {
            GadnetLogger.error('Device authorization error:', error);
            this.showDeviceStatus(_gdT('device.status.authFailed', 'Authorization failed:') + ' ' + window.extractError(error).message, 'error');
            return false;
        }
    }

    async revokeDevice(macAddress) {
        try {
            if (!macAddress || typeof macAddress !== 'string') {
                throw new Error(_gdT('device.error.macMissing', 'Invalid MAC address provided'));
            }

            if (!HTMLSecurity.validateMacAddress(macAddress)) {
                throw new Error(_gdT('device.error.macFormat', 'Invalid MAC address format'));
            }

            const encodedMacAddress = encodeURIComponent(macAddress);
            const response = await window.GadnetAuth.apiCall(`/devices/revoke?mac_address=${encodedMacAddress}`, {
                method: 'POST'
            });

            if (response.success) {
                this.showDeviceStatus(_gdT('devices.revoke.done', 'Device access revoked'), 'success');
                await this.refreshDeviceList();
                return true;
            } else {
                this.showDeviceStatus(_gdT('devices.revoke.failed', 'Revocation failed:') + ' ' + response.message, 'error');
                return false;
            }

        } catch (error) {
            GadnetLogger.error('Device revocation error:', error);
            this.showDeviceStatus(_gdT('devices.revoke.failed', 'Revocation failed:') + ' ' + window.extractError(error).message, 'error');
            return false;
        }
    }

    async refreshDeviceList() {
        try {
            const response = await window.GadnetAuth.apiCall('/devices');
            this.devices = response.devices || [];
            this.updateDeviceDisplay();

        } catch (error) {
            GadnetLogger.error('Error refreshing device list:', error);
        }
    }

    updateDeviceDisplay() {
        const deviceList = document.getElementById('device-list');
        if (!deviceList) return;

        while (deviceList.firstChild) {
            deviceList.removeChild(deviceList.firstChild);
        }

        if (this.devices.length === 0) {
            const emptyDiv = document.createElement('div');
            emptyDiv.style.cssText = 'text-align: center; padding: 40px; color: var(--text-secondary);';

            const message = document.createElement('p');
            message.textContent = _gdT('devicePicker.noDevices', 'No devices found');

            const button = document.createElement('button');
            button.id = 'discover-btn';
            button.className = 'btn';
            button.textContent = _gdT('devices.discover.button', 'Discover Devices');
            button.style.marginTop = '16px';

            emptyDiv.appendChild(message);
            emptyDiv.appendChild(button);
            deviceList.appendChild(emptyDiv);

            this.bindDiscoverButton();
            return;
        }

        const deviceHTML = this.devices.map(device => this.createDeviceCard(device)).join('');
        const template = `
            <div class="device-grid" style="
                display: grid;
                grid-template-columns: repeat(auto-fill, minmax(300px, 1fr));
                gap: 16px;
                margin-top: 20px;
            ">
                ${deviceHTML}
            </div>
        `;

        const parser = new DOMParser();
        const doc = parser.parseFromString(template, 'text/html');
        deviceList.appendChild(doc.body.firstChild);

        this.bindDeviceActions();
    }

    createDeviceCard(device) {
        if (!device || typeof device !== 'object') {
            GadnetLogger.warn('Invalid device data provided to createDeviceCard');
            return '';
        }

        const safeDevice = HTMLSecurity.sanitizeDeviceData(device);

        const isActive = Boolean(device.is_active) || (device.expires_at && new Date(device.expires_at) > new Date());
        const statusColor = isActive ? '#22c55e' : '#6b7280';
        const statusText = HTMLSecurity.escapeHtml(isActive ? _gdT('device.active', 'Active') : _gdT('device.inactive', 'Inactive'));

        const rawMacAddress = device.mac_address || device.device_mac || '';
        const macAddress = this.validateAndSanitizeMacAddress(rawMacAddress);

        if (!macAddress) {
            GadnetLogger.warn(`Invalid MAC address for device: ${rawMacAddress}`);
            return '';
        }

        return `
            <div class="device-card" style="
                background: var(--bg-tertiary);
                border-radius: 12px;
                padding: 20px;
                border: 1px solid var(--border-primary);
                transition: transform 0.2s ease;
            ">
                <div class="device-header" style="
                    display: flex;
                    justify-content: space-between;
                    align-items: start;
                    margin-bottom: 16px;
                ">
                    <div>
                        <h3 style="margin: 0; font-size: 1.1rem;">
                            ${window.GadnetDeviceLabel ? HTMLSecurity.escapeHtml(window.GadnetDeviceLabel.label(device)) : (safeDevice.device_name || safeDevice.hostname || HTMLSecurity.escapeHtml(_gdT('device.unknownDevice', 'Unknown Device')))}
                        </h3>
                        <p style="
                            margin: 4px 0 0 0;
                            color: var(--text-secondary);
                            font-size: 0.9rem;
                        ">
                            ${macAddress}
                        </p>
                    </div>
                    <div style="
                        padding: 4px 8px;
                        border-radius: 6px;
                        font-size: 0.8rem;
                        background: rgba(${this.hexToRgb(statusColor)}, 0.2);
                        color: ${statusColor};
                    ">
                        ${statusText}
                    </div>
                </div>

                <div class="device-info" style="margin-bottom: 16px;">
                    ${safeDevice.ip_address ? `
                        <div style="margin-bottom: 8px;">
                            <span style="color: var(--text-secondary);">${HTMLSecurity.escapeHtml(_gdT('device.card.ip', 'IP:'))}</span>
                            <span>${safeDevice.ip_address}</span>
                        </div>
                    ` : ''}
                    ${safeDevice.zone ? `
                        <div style="margin-bottom: 8px;">
                            <span style="color: var(--text-secondary);">${HTMLSecurity.escapeHtml(_gdT('device.card.zone', 'Zone:'))}</span>
                            <span style="
                                padding: 2px 6px;
                                border-radius: 4px;
                                background: var(--accent-soft);
                                color: var(--accent);
                                font-size: 0.8rem;
                            ">${safeDevice.zone}</span>
                        </div>
                    ` : ''}
                    ${safeDevice.device_type ? `
                        <div style="margin-bottom: 8px;">
                            <span style="color: var(--text-secondary);">${HTMLSecurity.escapeHtml(_gdT('device.card.type', 'Type:'))}</span>
                            <span>${safeDevice.device_type}</span>
                        </div>
                    ` : ''}
                    ${device.connection_type === 'wifi' || device.connection_type === 'ethernet' ? `
                        <div style="margin-bottom: 8px;">
                            <span style="color: var(--text-secondary);">${HTMLSecurity.escapeHtml(_gdT('device.card.connection', 'Connection:'))}</span>
                            <span style="
                                padding: 2px 6px;
                                border-radius: 4px;
                                background: ${device.connection_type === 'wifi' ? 'rgba(59, 130, 246, 0.2)' : 'rgba(107, 114, 128, 0.2)'};
                                color: ${device.connection_type === 'wifi' ? '#3b82f6' : '#6b7280'};
                                font-size: 0.8rem;
                                text-transform: uppercase;
                            ">${device.connection_type === 'wifi' ? 'WiFi' : 'Ethernet'}</span>
                        </div>
                    ` : ''}
                    ${device.expires_at ? `
                        <div style="margin-bottom: 8px;">
                            <span style="color: var(--text-secondary);">${HTMLSecurity.escapeHtml(_gdT('device.card.expires', 'Expires:'))}</span>
                            <span>${new Date(device.expires_at).toLocaleString()}</span>
                        </div>
                    ` : ''}
                </div>

                <div class="device-actions" style="
                    display: flex;
                    gap: 8px;
                    flex-wrap: wrap;
                ">
                    ${!isActive ? `
                        <button class="device-authorize-btn btn"
                                data-mac="${macAddress}"
                                data-device-name="${safeDevice.device_name || safeDevice.hostname || HTMLSecurity.escapeHtml(_gdT('devices.unknown', 'Unknown'))}"
                                style="
                                    font-size: 0.9rem;
                                    padding: 8px 12px;
                                    background: rgba(34, 197, 94, 0.8);
                                ">
                            ${HTMLSecurity.escapeHtml(_gdT('device.action.authorize', 'Authorize'))}
                        </button>
                    ` : `
                        <button class="device-revoke-btn btn"
                                data-mac="${macAddress}"
                                data-device-name="${safeDevice.device_name || safeDevice.hostname || HTMLSecurity.escapeHtml(_gdT('devices.unknown', 'Unknown'))}"
                                style="
                                    font-size: 0.9rem;
                                    padding: 8px 12px;
                                    background: rgba(239, 68, 68, 0.8);
                                ">
                            ${HTMLSecurity.escapeHtml(_gdT('devices.action.revoke', 'Revoke'))}
                        </button>
                    `}
                    <button class="device-details-btn btn"
                            data-mac="${macAddress}"
                            data-device-name="${safeDevice.device_name || safeDevice.hostname || HTMLSecurity.escapeHtml(_gdT('devices.unknown', 'Unknown'))}"
                            style="
                                font-size: 0.9rem;
                                padding: 8px 12px;
                                background: var(--ghost-bg); color: var(--text-primary); border: 1px solid var(--ghost-border);
                            ">
                        ${HTMLSecurity.escapeHtml(_gdT('devices.action.details', 'Details'))}
                    </button>
                </div>
            </div>
        `;
    }

    bindDeviceActions() {
        document.querySelectorAll('.device-authorize-btn').forEach(btn => {
            btn.addEventListener('click', async (e) => {
                const mac = e.target.dataset.mac;
                const deviceName = e.target.dataset.deviceName || _gdT('device.unknownDevice', 'Unknown Device');

                const validatedMac = this.validateAndSanitizeMacAddress(mac);
                if (!validatedMac) {
                    GadnetLogger.error('Invalid MAC address for authorization');
                    this.showDeviceStatus(_gdT('device.status.invalidData', 'Invalid device data'), 'error');
                    return;
                }

                await this.showAuthorizeDialog(validatedMac, deviceName);
            });
        });

        document.querySelectorAll('.device-revoke-btn').forEach(btn => {
            btn.addEventListener('click', async (e) => {
                const mac = e.target.dataset.mac;
                const deviceName = e.target.dataset.deviceName || _gdT('device.unknownDevice', 'Unknown Device');

                const validatedMac = this.validateAndSanitizeMacAddress(mac);
                if (!validatedMac) {
                    GadnetLogger.error('Invalid MAC address for revocation');
                    this.showDeviceStatus(_gdT('device.status.invalidData', 'Invalid device data'), 'error');
                    return;
                }

                const safeName = HTMLSecurity.escapeHtml(deviceName);
                const confirmed = await DOMBuilder.confirm(
                    _gdT('devices.revoke.title', 'Revoke Device Access'),
                    _gdT('device.revoke.confirmNamed', 'Are you sure you want to revoke access for {name}?', { name: safeName }),
                    { confirmText: _gdT('devices.action.revoke', 'Revoke'), type: 'danger', dangerous: true }
                );
                if (confirmed) {
                    await this.revokeDevice(validatedMac);
                }
            });
        });

        document.querySelectorAll('.device-details-btn').forEach(btn => {
            btn.addEventListener('click', (e) => {
                const mac = e.target.dataset.mac;

                const validatedMac = this.validateAndSanitizeMacAddress(mac);
                if (!validatedMac) {
                    GadnetLogger.error('Invalid MAC address for details view');
                    this.showDeviceStatus(_gdT('device.status.invalidData', 'Invalid device data'), 'error');
                    return;
                }

                this.showDeviceDetails(validatedMac);
            });
        });
    }

    bindDiscoverButton() {
        const discoverBtn = document.getElementById('discover-btn');
        if (discoverBtn) {
            discoverBtn.addEventListener('click', () => this.discoverDevices());
        }
    }

    async showAuthorizeDialog(macAddress, deviceName = _gdT('device.unknownDevice', 'Unknown Device')) {
        let zones = ['admin', 'trusted', 'guest', 'iot', 'isolation'];
        if (typeof ConfigOptions !== 'undefined' && ConfigOptions.getZones) {
            try {
                const catalog = await ConfigOptions.getZones();
                if (catalog.length) zones = catalog.map(z => z.value);
            } catch (e) { }
        }
        const durations = [
            { label: _gdT('device.duration.4h', '4 hours'), value: 4 },
            { label: _gdT('device.duration.8h', '8 hours'), value: 8 },
            { label: _gdT('device.duration.24h', '24 hours'), value: 24 },
            { label: _gdT('device.duration.1w', '1 week'), value: 168 }
        ];

        const modal = document.createElement('div');
        modal.style.cssText = `
            position: fixed; top: 0; left: 0; width: 100%; height: 100%;
            background: rgba(0, 0, 0, 0.8); z-index: 1000;
            display: flex; align-items: center; justify-content: center;
        `;

        const container = document.createElement('div');
        container.style.cssText = `
            background: var(--surface); border-radius: 16px; padding: 32px;
            max-width: 400px; width: 90%; border: 1px solid var(--border-primary);
        `;

        const title = document.createElement('h3');
        title.style.cssText = 'margin: 0 0 24px 0; color: var(--text-primary);';
        title.textContent = _gdT('devices.authorize.title', 'Authorize Device');
        container.appendChild(title);

        const zoneGroup = document.createElement('div');
        zoneGroup.style.marginBottom = '20px';

        const zoneLabel = document.createElement('label');
        zoneLabel.style.cssText = 'display: block; margin-bottom: 8px; color: var(--text-primary);';
        zoneLabel.textContent = _gdT('devices.col.zone', 'Zone');

        const zoneSelect = document.createElement('select');
        zoneSelect.id = 'zone-select';
        zoneSelect.style.cssText = `
            width: 100%; padding: 12px; border-radius: 8px;
            border: 1px solid var(--border-secondary);
            background: var(--bg-tertiary); color: var(--text-primary);
        `;

        zones.forEach(zone => {
            const option = document.createElement('option');
            option.value = zone;
            option.textContent = (typeof ConfigOptions !== 'undefined' && ConfigOptions.zoneLabelSync)
                ? ConfigOptions.zoneLabelSync(zone)
                : zone.charAt(0).toUpperCase() + zone.slice(1);
            zoneSelect.appendChild(option);
        });

        zoneGroup.appendChild(zoneLabel);
        zoneGroup.appendChild(zoneSelect);
        container.appendChild(zoneGroup);

        const durationGroup = document.createElement('div');
        durationGroup.style.marginBottom = '24px';

        const durationLabel = document.createElement('label');
        durationLabel.style.cssText = 'display: block; margin-bottom: 8px; color: var(--text-primary);';
        durationLabel.textContent = _gdT('devices.scan.duration', 'Duration');

        const durationSelect = document.createElement('select');
        durationSelect.id = 'duration-select';
        durationSelect.style.cssText = `
            width: 100%; padding: 12px; border-radius: 8px;
            border: 1px solid var(--border-secondary);
            background: var(--bg-tertiary); color: var(--text-primary);
        `;

        durations.forEach(d => {
            const option = document.createElement('option');
            option.value = d.value;
            option.textContent = d.label;
            durationSelect.appendChild(option);
        });

        durationGroup.appendChild(durationLabel);
        durationGroup.appendChild(durationSelect);
        container.appendChild(durationGroup);

        const buttonGroup = document.createElement('div');
        buttonGroup.style.cssText = 'display: flex; gap: 12px;';

        const confirmBtn = document.createElement('button');
        confirmBtn.id = 'authorize-confirm';
        confirmBtn.className = 'btn';
        confirmBtn.style.flex = '1';
        confirmBtn.textContent = _gdT('device.action.authorize', 'Authorize');

        const cancelBtn = document.createElement('button');
        cancelBtn.id = 'authorize-cancel';
        cancelBtn.className = 'btn';
        cancelBtn.style.cssText = 'flex: 1; background: var(--ghost-bg); color: var(--text-primary); border: 1px solid var(--ghost-border);';
        cancelBtn.textContent = _gdT('action.cancel', 'Cancel');

        buttonGroup.appendChild(confirmBtn);
        buttonGroup.appendChild(cancelBtn);
        container.appendChild(buttonGroup);

        modal.appendChild(container);
        document.body.appendChild(modal);

        modal.querySelector('#authorize-confirm').addEventListener('click', async () => {
            const zone = modal.querySelector('#zone-select').value;
            const duration = parseInt(modal.querySelector('#duration-select').value, 10);

            document.body.removeChild(modal);
            await this.authorizeDevice(macAddress, zone, duration);
        });

        modal.querySelector('#authorize-cancel').addEventListener('click', () => {
            document.body.removeChild(modal);
        });

        modal.addEventListener('click', (e) => {
            if (e.target === modal) {
                document.body.removeChild(modal);
            }
        });
    }

    showDeviceDetails(macAddress) {
        const validatedMac = this.validateAndSanitizeMacAddress(macAddress);
        if (!validatedMac) {
            GadnetLogger.error('Invalid MAC address provided to showDeviceDetails');
            return;
        }

        const device = this.devices.find(d =>
            (d.mac_address === validatedMac || d.device_mac === validatedMac)
        );

        if (!device) {
            GadnetLogger.warn(`Device not found for MAC: ${validatedMac}`);
            return;
        }

        const modal = document.createElement('div');
        modal.style.cssText = `
            position: fixed; top: 0; left: 0; width: 100%; height: 100%;
            background: rgba(0, 0, 0, 0.8); z-index: 1000;
            display: flex; align-items: center; justify-content: center;
        `;

        const container = document.createElement('div');
        container.style.cssText = `
            background: var(--surface); border-radius: 16px; padding: 32px;
            max-width: 500px; width: 90%; border: 1px solid var(--border-primary);
            max-height: 80vh; overflow-y: auto;
        `;

        const title = document.createElement('h3');
        title.style.cssText = 'margin: 0 0 24px 0; color: var(--text-primary);';
        title.textContent = _gdT('devices.details.title', 'Device Details');
        container.appendChild(title);

        const safeDeviceDetails = this.getSafeDeviceDetails(device);

        const detailsContainer = document.createElement('div');
        detailsContainer.style.cssText = 'color: var(--text-primary); line-height: 1.6;';

        safeDeviceDetails.forEach(detail => {
            const detailDiv = document.createElement('div');
            detailDiv.style.marginBottom = '12px';

            const label = document.createElement('strong');
            label.style.color = '#9ca3af';
            label.textContent = `${detail.label}:`;

            const value = document.createElement('span');
            value.style.marginLeft = '8px';
            value.textContent = detail.value;

            detailDiv.appendChild(label);
            detailDiv.appendChild(value);
            detailsContainer.appendChild(detailDiv);
        });

        container.appendChild(detailsContainer);

        const closeBtn = document.createElement('button');
        closeBtn.id = 'details-close';
        closeBtn.className = 'btn';
        closeBtn.style.cssText = 'width: 100%; margin-top: 24px; background: var(--ghost-bg); color: var(--text-primary); border: 1px solid var(--ghost-border);';
        closeBtn.textContent = _gdT('action.close', 'Close');
        container.appendChild(closeBtn);

        modal.appendChild(container);
        document.body.appendChild(modal);

        modal.querySelector('#details-close').addEventListener('click', () => {
            document.body.removeChild(modal);
        });

        modal.addEventListener('click', (e) => {
            if (e.target === modal) {
                document.body.removeChild(modal);
            }
        });
    }

    showDeviceStatus(message, type) {
        const existingStatus = document.getElementById('device-status');
        if (existingStatus) {
            existingStatus.remove();
        }

        const status = document.createElement('div');
        status.id = 'device-status';
        status.textContent = message;
        status.style.cssText = `
            position: fixed; top: 20px; right: 20px; z-index: 1001;
            padding: 12px 16px; border-radius: 8px; color: white;
            font-weight: 500; max-width: 300px;
            animation: slideIn 0.3s ease;
        `;

        if (type === 'success') {
            status.style.background = 'rgba(34, 197, 94, 0.9)';
        } else if (type === 'error') {
            status.style.background = 'rgba(239, 68, 68, 0.9)';
        } else {
            status.style.background = 'rgba(59, 130, 246, 0.9)';
        }

        document.body.appendChild(status);

        setTimeout(() => {
            if (status.parentNode) {
                status.parentNode.removeChild(status);
            }
        }, 5000);
    }

    validateAndSanitizeMacAddress(macAddress) {
        if (!macAddress || typeof macAddress !== 'string') {
            return null;
        }

        const cleanMac = macAddress.replace(/[^a-fA-F0-9:-]/g, '');
        const macPattern = /^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$/;

        if (!macPattern.test(cleanMac)) {
            return null;
        }

        return cleanMac.toLowerCase().replace(/-/g, ':');
    }

    getSafeDeviceDetails(device) {
        const safeFields = {
            'device_name': _gdT('device.field.deviceName', 'Device Name'),
            'hostname': _gdT('devices.details.hostname', 'Hostname'),
            'mac_address': _gdT('devices.col.mac', 'MAC Address'),
            'device_mac': _gdT('device.field.deviceMac', 'Device MAC'),
            'ip_address': _gdT('devices.col.ip', 'IP Address'),
            'device_type': _gdT('devices.details.deviceType', 'Device Type'),
            'zone': _gdT('device.field.networkZone', 'Network Zone'),
            'is_active': _gdT('devices.col.status', 'Status'),
            'created_at': _gdT('devices.col.firstSeen', 'First Seen'),
            'expires_at': _gdT('device.field.expiresAt', 'Expires At'),
            'last_seen': _gdT('devices.col.lastSeen', 'Last Seen')
        };

        const details = [];

        for (const [key, label] of Object.entries(safeFields)) {
            if (device[key] !== undefined && device[key] !== null && device[key] !== '') {
                let value = device[key];

                if (key.includes('_at')) {
                    try {
                        value = new Date(value).toLocaleString();
                    } catch (e) {
                        value = _gdT('device.invalidDate', 'Invalid Date');
                    }
                } else if (key === 'is_active') {
                    value = value ? _gdT('device.active', 'Active') : _gdT('device.inactive', 'Inactive');
                } else {
                    value = String(value);
                }

                details.push({
                    label: HTMLSecurity.escapeHtml(label),
                    value: HTMLSecurity.escapeHtml(value)
                });
            }
        }

        return details;
    }

    hexToRgb(hex) {
        if (!hex || typeof hex !== 'string') {
            return '255, 255, 255';
        }

        const cleanHex = hex.replace(/[^#a-fA-F0-9]/g, '');
        const result = /^#?([a-f\d]{2})([a-f\d]{2})([a-f\d]{2})$/i.exec(cleanHex);

        if (!result) {
            return '255, 255, 255';
        }

        try {
            const r = parseInt(result[1], 16);
            const g = parseInt(result[2], 16);
            const b = parseInt(result[3], 16);

            if (isNaN(r) || isNaN(g) || isNaN(b) || r < 0 || r > 255 || g < 0 || g > 255 || b < 0 || b > 255) {
                return '255, 255, 255';
            }

            return `${r}, ${g}, ${b}`;
        } catch (e) {
            return '255, 255, 255';
        }
    }
}

if (!document.getElementById('device-animations')) {
    const style = document.createElement('style');
    style.id = 'device-animations';
    style.textContent = `
        @keyframes slideIn {
            from { transform: translateX(100%); opacity: 0; }
            to { transform: translateX(0); opacity: 1; }
        }

        .device-card:hover {
            transform: translateY(-2px);
        }
    `;
    document.head.appendChild(style);
}

window.GadnetDevice = GadnetDevice;