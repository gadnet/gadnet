'use strict';

(function() {
    function _(key, fallback, params) {
        if (typeof window.t === 'function') return window.t(key, fallback, params);
        return String(fallback).replace(/\{(\w+)\}/g, (m, n) => (params && n in params ? String(params[n]) : m));
    }

    function _h(key, fallback, params) {
        return String(_(key, fallback, params)).replace(/[&<>"']/g, (c) => ({
            '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
        }[c]));
    }

    function _label(d) {
        if (window.GadnetDeviceLabel) return window.GadnetDeviceLabel.label(d);
        return (d && (d.name || d.device_name || d.hostname)) || _('devicePicker.unknown', 'Unknown');
    }

    function DevicePicker() {
        this.modal = null;
        this.searchInput = null;
        this.zoneFilter = null;
        this.typeFilter = null;
        this.deviceList = null;
        this.selectBtn = null;
        this.selectedDevice = null;
        this.onSelect = null;
        this.searchTimeout = null;
        this.focusTrap = null;
        this.zones = [];
    }

    DevicePicker.prototype.init = function() {
        this.createModal();
        this.bindEvents();
        this.loadZones();
    };

    DevicePicker.prototype.createModal = function() {
        if (document.getElementById('devicePickerModal')) {
            this.modal = document.getElementById('devicePickerModal');
            this.cacheElements();
            return;
        }

        const modalHtml =
            '<div class="modal-overlay" id="devicePickerModal" role="dialog" aria-modal="true" ' +
            'aria-labelledby="devicePickerTitle" style="display: none;">' +
                '<div class="modal-container device-picker-container">' +
                    '<div class="modal-header">' +
                        '<h2 class="modal-title" id="devicePickerTitle">' + _h('devicePicker.title', 'Select Device') + '</h2>' +
                        '<button type="button" class="modal-close" id="devicePickerClose" ' +
                            'aria-label="' + _h('devices.closeDialog', 'Close dialog') + '">&times;</button>' +
                    '</div>' +
                    '<div class="modal-body">' +
                        '<div class="device-picker-filters">' +
                            '<div class="device-picker-search">' +
                                '<input type="search" id="devicePickerSearch" aria-label="' + _h('devicePicker.searchPlaceholder', 'Search by name, MAC, IP or UUID...') + '" ' +
                                    'placeholder="' + _h('devicePicker.searchPlaceholder', 'Search by name, MAC, IP or UUID...') + '" ' +
                                    'autocomplete="off" spellcheck="false">' +
                            '</div>' +
                            '<div class="device-picker-filter-row">' +
                                '<select id="devicePickerZoneFilter" aria-label="' + _h('devices.filter.allZones', 'All Zones') + '">' +
                                    '<option value="">' + _h('devices.filter.allZones', 'All Zones') + '</option>' +
                                '</select>' +
                                '<select id="devicePickerTypeFilter" aria-label="' + _h('devicePicker.allTypes', 'All Types') + '">' +
                                    '<option value="">' + _h('devicePicker.allTypes', 'All Types') + '</option>' +
                                    '<option value="desktop">' + _h('devicePicker.typeOption.desktop', 'Desktop') + '</option>' +
                                    '<option value="laptop">' + _h('devicePicker.typeOption.laptop', 'Laptop') + '</option>' +
                                    '<option value="mobile">' + _h('devicePicker.typeOption.mobile', 'Mobile / Phone') + '</option>' +
                                    '<option value="tablet">' + _h('devicePicker.typeOption.tablet', 'Tablet') + '</option>' +
                                    '<option value="server">' + _h('devicePicker.typeOption.server', 'Server') + '</option>' +
                                    '<option value="printer">' + _h('devicePicker.typeOption.printer', 'Printer') + '</option>' +
                                    '<option value="camera">' + _h('devicePicker.typeOption.camera', 'Camera') + '</option>' +
                                    '<option value="tv">' + _h('devicePicker.typeOption.tv', 'Smart TV') + '</option>' +
                                    '<option value="iot">' + _h('devicePicker.typeOption.iot', 'IoT Device') + '</option>' +
                                    '<option value="sensor">' + _h('devicePicker.typeOption.sensor', 'Sensor') + '</option>' +
                                    '<option value="lock">' + _h('devicePicker.typeOption.lock', 'Lock') + '</option>' +
                                    '<option value="network">' + _h('devicePicker.typeOption.network', 'Network') + '</option>' +
                                    '<option value="unknown">' + _h('devicePicker.typeOption.unknown', 'Unknown') + '</option>' +
                                '</select>' +
                            '</div>' +
                        '</div>' +
                        '<div class="device-picker-list" id="devicePickerList" role="listbox" aria-labelledby="devicePickerTitle">' +
                            '<div class="device-picker-empty">' +
                                '<p>' + _h('devicePicker.startTyping', 'Start typing to search for devices') + '</p>' +
                            '</div>' +
                        '</div>' +
                    '</div>' +
                    '<div class="modal-footer">' +
                        '<button type="button" class="btn btn-secondary" id="devicePickerCancel">' + _h('action.cancel', 'Cancel') + '</button>' +
                        '<button type="button" class="btn btn-primary" id="devicePickerSelect" disabled>' + _h('devicePicker.title', 'Select Device') + '</button>' +
                    '</div>' +
                '</div>' +
            '</div>';

        document.body.insertAdjacentHTML('beforeend', modalHtml);
        this.modal = document.getElementById('devicePickerModal');
        this.cacheElements();

        if (typeof FocusTrap !== 'undefined') {
            const container = this.modal.querySelector('.modal-container');
            if (container) {
                this.focusTrap = new FocusTrap(container);
            }
        }
    };

    DevicePicker.prototype.cacheElements = function() {
        this.searchInput = document.getElementById('devicePickerSearch');
        this.zoneFilter = document.getElementById('devicePickerZoneFilter');
        this.typeFilter = document.getElementById('devicePickerTypeFilter');
        this.deviceList = document.getElementById('devicePickerList');
        this.selectBtn = document.getElementById('devicePickerSelect');
    };

    DevicePicker.prototype.bindEvents = function() {
        const self = this;

        this.searchInput.addEventListener('input', function() {
            clearTimeout(self.searchTimeout);
            self.searchTimeout = setTimeout(function() {
                self.searchDevices();
            }, 300);
        });

        this.zoneFilter.addEventListener('change', function() {
            self.searchDevices();
        });

        this.typeFilter.addEventListener('change', function() {
            self.searchDevices();
        });

        document.getElementById('devicePickerClose').addEventListener('click', function() {
            self.hide();
        });

        document.getElementById('devicePickerCancel').addEventListener('click', function() {
            self.hide();
        });

        this.selectBtn.addEventListener('click', function() {
            if (self.selectedDevice && self.onSelect) {
                self.onSelect(self.selectedDevice);
                self.hide();
            }
        });

        this.modal.addEventListener('click', function(e) {
            if (e.target === self.modal) {
                self.hide();
            }
        });

        document.addEventListener('keydown', function(e) {
            if (e.key === 'Escape' && self.modal.style.display === 'flex') {
                self.hide();
            }
        });

        this.deviceList.addEventListener('keydown', function(e) {
            self.handleListKeydown(e);
        });
    };

    DevicePicker.prototype.handleListKeydown = function(e) {
        const items = this.deviceList.querySelectorAll('.device-picker-item');
        if (items.length === 0) return;

        let currentIndex = -1;
        const focused = document.activeElement;

        items.forEach(function(item, index) {
            if (item === focused || item.contains(focused)) {
                currentIndex = index;
            }
        });

        if (e.key === 'ArrowDown') {
            e.preventDefault();
            const nextIndex = currentIndex < items.length - 1 ? currentIndex + 1 : 0;
            items[nextIndex].focus();
        } else if (e.key === 'ArrowUp') {
            e.preventDefault();
            const prevIndex = currentIndex > 0 ? currentIndex - 1 : items.length - 1;
            items[prevIndex].focus();
        } else if (e.key === 'Enter') {
            e.preventDefault();
            if (currentIndex >= 0) {
                items[currentIndex].click();
            }
        }
    };

    DevicePicker.prototype.loadZones = async function() {
        const self = this;

        try {
            let data;
            if (window.MockDataService && window.MockDataService.useMockData) {
                data = await window.MockDataService.fetch('zones', '/admin/api/zones');
            } else {
                data = await window.APIClient.get('/zones', { silentError: true });
            }

            const rawZones = data.zones || data || [];
            self.zones = rawZones.map(function(z) {
                return {
                    zone_id: z.zone_id || z.id,
                    zone_name: z.zone_name || z.name
                };
            });

            self.zoneFilter.innerHTML = '<option value="">' + _h('devices.filter.allZones', 'All Zones') + '</option>';
            self.zones.forEach(function(zone) {
                const option = document.createElement('option');
                option.value = zone.zone_id;
                option.textContent = zone.zone_name;
                self.zoneFilter.appendChild(option);
            });

        } catch (error) {
            console.error('Error loading zones:', error);
        }
    };

    DevicePicker.prototype.searchDevices = async function() {
        const self = this;
        const query = this.searchInput.value.trim();
        const zoneId = this.zoneFilter.value;
        const deviceType = this.typeFilter.value;

        this.deviceList.innerHTML =
            '<div class="device-picker-loading">' +
                '<span class="spinner"></span>' +
                '<p>' + _h('devicePicker.searching', 'Searching...') + '</p>' +
            '</div>';

        try {
            let devices;

            if (window.MockDataService && window.MockDataService.useMockData) {
                let data = await window.MockDataService.fetch('devices', '/admin/api/network-map/search');
                let allDevices = Array.isArray(data) ? data : (data.devices || []);

                allDevices = allDevices.map(function(d) {
                    return {
                        device_name: _label(d),
                        mac_address: d.mac_address,
                        ip_address: d.ip_address || d.ip,
                        device_type: d.device_type,
                        device_uuid: d.device_uuid,
                        zone_id: d.zone_id || d.zone,
                        is_online: d.is_online !== undefined ? d.is_online : d.online
                    };
                });

                devices = allDevices.filter(function(d) {
                    if (query) {
                        const q = query.toLowerCase();
                        const matchesName = (d.device_name || '').toLowerCase().indexOf(q) !== -1;
                        const matchesMac = (d.mac_address || '').toLowerCase().indexOf(q) !== -1;
                        const matchesIp = (d.ip_address || '').toLowerCase().indexOf(q) !== -1;
                        const matchesUuid = (d.device_uuid || '').toLowerCase().indexOf(q) !== -1;
                        if (!matchesName && !matchesMac && !matchesIp && !matchesUuid) {
                            return false;
                        }
                    }

                    if (zoneId && (d.zone_id || '') !== zoneId) {
                        return false;
                    }

                    if (deviceType) {
                        const dType = (d.device_type || '').toLowerCase();
                        const fType = deviceType.toLowerCase();
                        const isMatch = dType === fType ||
                            (fType === 'mobile' && dType === 'phone') ||
                            (fType === 'phone' && dType === 'mobile');
                        if (!isMatch) return false;
                    }

                    if (self.currentStatusFilter) {
                        if (self.currentStatusFilter === 'online' && !d.is_online) return false;
                        if (self.currentStatusFilter === 'offline' && d.is_online) return false;
                    }

                    return true;
                });
            } else {
                const params = new URLSearchParams();
                if (query) params.append('q', query);
                if (zoneId) params.append('zone_id', zoneId);
                if (deviceType) params.append('device_type', deviceType);
                if (self.currentStatusFilter) params.append('status', self.currentStatusFilter);
                params.append('limit', '50');

                const apiUrl = self.currentApiUrl || '/admin/api/network-map/search';
                const basePath = apiUrl.replace(/^\/admin\/api/, '');
                let data = await window.APIClient.get(
                    basePath + '?' + params.toString(),
                    { silentError: true }
                );
                const rawDevices = Array.isArray(data) ? data : (data.devices || []);

                devices = rawDevices.map(function(d) {
                    return {
                        device_name: _label(d),
                        icon: d.icon,
                        mac_address: d.mac_address,
                        ip_address: d.ip_address || d.ip,
                        device_type: d.device_type,
                        device_uuid: d.device_uuid,
                        zone_id: d.zone_id || d.zone,
                        suggested_zone: d.suggested_zone || null,
                        is_online: d.is_online !== undefined ? d.is_online : d.online
                    };
                });
            }

            self.renderDeviceList(devices);

        } catch (error) {
            console.error('Error searching devices:', error);
            self.deviceList.innerHTML =
                '<div class="device-picker-error">' +
                    '<p>' + _h('devicePicker.loadError', 'Error loading devices. Please try again.') + '</p>' +
                '</div>';
        }
    };

    DevicePicker.prototype.renderDeviceList = function(devices) {
        const self = this;

        if (devices.length === 0) {
            this.deviceList.innerHTML =
                '<div class="device-picker-empty">' +
                    '<p>' + _h('devicePicker.noDevices', 'No devices found') + '</p>' +
                '</div>';
            return;
        }

        this.deviceList.innerHTML = '';

        devices.forEach(function(device) {
            const item = document.createElement('div');
            item.className = 'device-picker-item';
            item.setAttribute('tabindex', '0');
            item.setAttribute('role', 'option');
            item.setAttribute('aria-selected', 'false');
            item.setAttribute('data-mac', device.mac_address);

            const statusClass = device.is_online ? 'status-online' : 'status-offline';
            const statusText = device.is_online ? _('status.online', 'Online') : _('status.offline', 'Offline');
            const zoneName = self.getZoneName(device.zone_id || device.zone);
            const typeLabel = self.getTypeLabel(device.device_type);

            const iconWrap = document.createElement('div');
            iconWrap.className = 'device-picker-icon';
            const deviceIcon = document.createElement('img');
            deviceIcon.src = window.GadnetDeviceLabel
                ? window.GadnetDeviceLabel.iconSrc(device, 24)
                : '/static/images/icons/24/help-circle.png';
            deviceIcon.className = 'icon-png';
            deviceIcon.alt = '';
            deviceIcon.width = 24;
            deviceIcon.height = 24;
            iconWrap.appendChild(deviceIcon);

            const content = document.createElement('div');
            content.className = 'device-picker-content';

            const mainRow = document.createElement('div');
            mainRow.className = 'device-picker-item-main';

            const nameSpan = document.createElement('span');
            nameSpan.className = 'device-picker-name';
            nameSpan.textContent = _label(device);
            nameSpan.title = nameSpan.textContent;

            const statusSpan = document.createElement('span');
            statusSpan.className = 'device-picker-status ' + statusClass;
            statusSpan.textContent = statusText;

            mainRow.appendChild(nameSpan);
            mainRow.appendChild(statusSpan);

            const detailsRow = document.createElement('div');
            detailsRow.className = 'device-picker-item-details';

            const macSpan = document.createElement('span');
            macSpan.className = 'device-picker-mac';
            macSpan.textContent = device.mac_address;

            const metaSpan = document.createElement('span');
            metaSpan.className = 'device-picker-meta';
            metaSpan.textContent = typeLabel + (zoneName ? ' \u2022 ' + zoneName : '');

            detailsRow.appendChild(macSpan);
            detailsRow.appendChild(metaSpan);

            content.appendChild(mainRow);
            content.appendChild(detailsRow);

            item.appendChild(iconWrap);
            item.appendChild(content);

            item.addEventListener('click', function() {
                self.selectDevice(device, item);
            });

            item.addEventListener('keydown', function(e) {
                if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    self.selectDevice(device, item);
                }
            });

            self.deviceList.appendChild(item);
        });
    };

    DevicePicker.prototype.selectDevice = function(device, item) {
        this.deviceList.querySelectorAll('.device-picker-item').forEach(function(el) {
            el.classList.remove('selected');
            el.setAttribute('aria-selected', 'false');
        });

        item.classList.add('selected');
        item.setAttribute('aria-selected', 'true');

        this.selectedDevice = device;
        this.selectBtn.disabled = false;
    };

    DevicePicker.prototype.getZoneName = function(zoneId) {
        if (!zoneId) return '';
        const zone = this.zones.find(function(z) {
            return z.zone_id === zoneId;
        });
        return zone ? zone.zone_name : '';
    };

    DevicePicker.prototype.getTypeLabel = function(type) {
        const labels = {
            'desktop': _('devicePicker.type.desktop', 'Desktop'),
            'laptop': _('devicePicker.type.laptop', 'Laptop'),
            'mobile': _('devicePicker.type.mobile', 'Mobile'),
            'phone': _('devicePicker.type.phone', 'Phone'),
            'tablet': _('devicePicker.type.tablet', 'Tablet'),
            'server': _('devicePicker.type.server', 'Server'),
            'printer': _('devicePicker.type.printer', 'Printer'),
            'camera': _('devicePicker.type.camera', 'Camera'),
            'tv': _('devicePicker.type.tv', 'Smart TV'),
            'iot': _('devicePicker.type.iot', 'IoT'),
            'sensor': _('devicePicker.type.sensor', 'Sensor'),
            'lock': _('devicePicker.type.lock', 'Lock'),
            'network': _('devicePicker.type.network', 'Network'),
            'unknown': _('devicePicker.type.unknown', 'Unknown'),
            'other': _('devicePicker.type.other', 'Other')
        };
        return labels[type] || type || _('devicePicker.unknown', 'Unknown');
    };

    DevicePicker.prototype.show = function(callback, options) {
        const opts = options || {};
        this.onSelect = callback;
        this.selectedDevice = null;
        this.selectBtn.disabled = true;

        this.currentApiUrl = opts.apiUrl || '/admin/api/network-map/search';
        this.currentStatusFilter = opts.statusFilter || '';
        this.returnFocusId = opts.returnFocusId || 'bottomBarBlockDevice';

        const titleEl = document.getElementById('devicePickerTitle');
        if (titleEl) {
            titleEl.textContent = opts.title || _('devicePicker.title', 'Select Device');
        }

        this.searchInput.value = '';
        this.zoneFilter.value = '';
        this.typeFilter.value = '';

        this.deviceList.innerHTML =
            '<div class="device-picker-empty">' +
                '<p>' + _h('devicePicker.startTyping', 'Start typing to search for devices') + '</p>' +
            '</div>';

        this.modal.style.display = 'flex';
        this.modal.setAttribute('aria-hidden', 'false');

        if (this.focusTrap) {
            this.focusTrap.activate();
        }

        const self = this;
        setTimeout(function() {
            self.searchInput.focus();
        }, 50);

        this.searchDevices();
    };

    DevicePicker.prototype.hide = function() {
        this.modal.style.display = 'none';
        this.modal.setAttribute('aria-hidden', 'true');

        if (this.focusTrap) {
            this.focusTrap.deactivate();
        }

        const returnId = this.returnFocusId || 'bottomBarBlockDevice';
        const returnBtn = document.getElementById(returnId);
        if (returnBtn) {
            returnBtn.focus();
        }

        this.selectedDevice = null;
        this.onSelect = null;
        this.currentApiUrl = '/admin/api/network-map/search';
        this.currentStatusFilter = '';
        this.returnFocusId = 'bottomBarBlockDevice';
    };

    const devicePicker = new DevicePicker();

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', function() {
            devicePicker.init();
        });
    } else {
        devicePicker.init();
    }

    window.DevicePicker = devicePicker;

})();
