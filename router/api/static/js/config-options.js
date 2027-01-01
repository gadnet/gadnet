'use strict';

(function(global) {
    function _(key, fallback, params) {
        if (typeof window.t === 'function') return window.t(key, fallback, params);
        return String(fallback).replace(/\{(\w+)\}/g, (m, n) => (params && n in params ? String(params[n]) : m));
    }

    class ConfigOptionsLoader {
        constructor() {
            this.options = null;
            this.defaults = null;
            this.loaded = false;
            this.loading = false;
            this.loadPromise = null;
            this.defaultsPromise = null;
            this.cacheExpiry = 5 * 60 * 1000;
            this.lastLoadTime = null;
            this.lastDefaultsLoadTime = null;

            this._syncManager = null;
            this._initSyncManager();
        }

        _initSyncManager() {
            if (typeof DataSyncManager !== 'undefined') {
                this._syncManager = DataSyncManager.getInstance();

                this._onZoneChange = () => {
                    DebugLogger.log('[ConfigOptions] Zone change detected, invalidating cache');
                    this.loaded = false;
                    this.options = null;
                    this.lastLoadTime = null;
                };
                this._syncManager.on('zones:*', this._onZoneChange);

                this._onTagChange = () => {
                    DebugLogger.log('[ConfigOptions] Tag change detected, invalidating cache');
                    this.loaded = false;
                    this.options = null;
                    this.lastLoadTime = null;
                };
                this._syncManager.on('tags:*', this._onTagChange);
            }
        }

        async load() {
            if (this.loaded && this.options && this._isCacheValid()) {
                return this.options;
            }

            if (this.loading && this.loadPromise) {
                return this.loadPromise;
            }

            this.loading = true;
            this.loadPromise = this._fetchOptions();

            try {
                this.options = await this.loadPromise;
                this.loaded = true;
                this.lastLoadTime = Date.now();
                return this.options;
            } finally {
                this.loading = false;
                this.loadPromise = null;
            }
        }

        _isCacheValid() {
            if (!this.lastLoadTime) return false;
            return (Date.now() - this.lastLoadTime) < this.cacheExpiry;
        }

        async _fetchOptions() {
            if (window.MockDataService && window.MockDataService.useMockData) {
                DebugLogger.log('[ConfigOptions] Mock mode - using mock options');
                return await this._getMockOptions();
            }

            try {
                return await window.APIClient.get('/config/ui-options', {
                    silentError: true
                });
            } catch (error) {
                console.error('[ConfigOptions] Error loading options:', error);
                return this._getFallbackOptions();
            }
        }

        async _getMockOptions() {
            let zones = [];
            try {
                const data = await window.MockDataService.fetch('zones', '/admin/api/zones');
                const rawZones = data.zones || data || [];
                zones = rawZones.map(z => ({
                    value: z.id || z.zone_id,
                    label: z.name || z.zone_name,
                    color: z.color,
                    description: z.description
                }));
            } catch (e) {
                console.warn('[ConfigOptions] Failed to load zones from mock:', e);
                zones = [
                    { value: 'trusted', label: 'Trusted (LAN)' },
                    { value: 'guest', label: 'Guest Network' }
                ];
            }

            let device_tags = [];
            try {
                const data = await window.MockDataService.fetch('device-tags', '/admin/api/config/device-tags');
                device_tags = data.tags || data || [];
            } catch (e) {
                console.warn('[ConfigOptions] Failed to load device tags from mock:', e);
                device_tags = [];
            }

            return {
                zones: zones,
                device_tags: device_tags,
                device_types: [
                    { value: 'laptop', label: 'Laptop' },
                    { value: 'phone', label: 'Phone' },
                    { value: 'tablet', label: 'Tablet' },
                    { value: 'iot', label: 'IoT Device' },
                    { value: 'server', label: 'Server' }
                ],
                timezones: ['UTC', 'Europe/Warsaw', 'America/New_York', 'Asia/Tokyo'],
                session_modes: [
                    { value: 'per_user', label: 'Per User' },
                    { value: 'per_device', label: 'Per Device' },
                    { value: 'global', label: 'Global' }
                ],
                timeout_options: [
                    { value: 300, label: '5 minutes' },
                    { value: 900, label: '15 minutes' },
                    { value: 1800, label: '30 minutes' },
                    { value: 3600, label: '1 hour' }
                ],
                _mock: true
            };
        }

        _getFallbackOptions() {
            console.warn('[ConfigOptions] Using empty fallback - API unavailable');
            return {
                zones: [],
                device_types: [],
                timezones: ['UTC'],
                session_modes: [],
                timeout_options: [],
                unauthorized_actions: [],
                holiday_calendars: [],
                qos_priorities: [],
                _fallback: true,
                _error: 'API unavailable - configuration not loaded'
            };
        }

        async getDefaults() {
            if (this.defaults && this._isDefaultsCacheValid()) {
                return this.defaults;
            }

            if (this.defaultsPromise) {
                return this.defaultsPromise;
            }

            this.defaultsPromise = this._fetchDefaults();

            try {
                this.defaults = await this.defaultsPromise;
                this.lastDefaultsLoadTime = Date.now();
                return this.defaults;
            } finally {
                this.defaultsPromise = null;
            }
        }

        _isDefaultsCacheValid() {
            if (!this.lastDefaultsLoadTime) return false;
            return (Date.now() - this.lastDefaultsLoadTime) < this.cacheExpiry;
        }

        async _fetchDefaults() {
            if (window.MockDataService && window.MockDataService.useMockData) {
                DebugLogger.log('[ConfigOptions] Mock mode - using mock defaults');
                return {
                    timezone: 'Europe/Warsaw',
                    holiday_calendar: 'PL',
                    session_mode: 'per_user_with_schedule',
                    timeout_minutes: 480,
                    unauthorized_action: 'quarantine',
                    allowed_zones: ['trusted'],
                    _mock: true
                };
            }

            try {
                return await window.APIClient.get('/config/defaults', {
                    silentError: true
                });
            } catch (error) {
                console.error('[ConfigOptions] Error loading defaults:', error);
                return {
                    timezone: 'UTC',
                    holiday_calendar: 'US',
                    session_mode: 'per_user_with_schedule',
                    timeout_minutes: 480,
                    unauthorized_action: 'quarantine',
                    allowed_zones: ['trusted'],
                    _fallback: true
                };
            }
        }

        async reload() {
            this.loaded = false;
            this.options = null;
            this.lastLoadTime = null;
            return this.load();
        }

        async populateSelect(selectId, optionKey, config = {}) {
            const {
                includeAll = false,
                allLabel = _('configOptions.all', 'All'),
                selectedValue = '',
                valueKey = 'value',
                labelKey = 'label'
            } = config;

            const select = typeof selectId === 'string'
                ? document.getElementById(selectId)
                : selectId;

            if (!select) {
                console.warn(`[ConfigOptions] Select element not found: ${selectId}`);
                return;
            }

            select.disabled = true;
            while (select.firstChild) select.removeChild(select.firstChild);
            const loadingOption = document.createElement('option');
            loadingOption.value = '';
            loadingOption.textContent = _('action.loading', 'Loading...');
            select.appendChild(loadingOption);

            try {
                const options = await this.load();
                const items = options[optionKey];

                if (!items || !Array.isArray(items)) {
                    console.warn(`[ConfigOptions] No options found for key: ${optionKey}`);
                    while (select.firstChild) select.removeChild(select.firstChild);
                    const emptyOption = document.createElement('option');
                    emptyOption.value = '';
                    emptyOption.textContent = _('configOptions.none', 'No options available');
                    select.appendChild(emptyOption);
                    select.disabled = false;
                    return;
                }

                while (select.firstChild) select.removeChild(select.firstChild);

                if (includeAll) {
                    const allOption = document.createElement('option');
                    allOption.value = '';
                    allOption.textContent = allLabel;
                    select.appendChild(allOption);
                }

                items.forEach(item => {
                    const option = document.createElement('option');

                    if (typeof item === 'object') {
                        option.value = item[valueKey] || '';
                        option.textContent = item[labelKey] || item[valueKey] || '';

                        if (item.color) {
                            option.dataset.color = item.color;
                        }

                        if (item.description) {
                            option.title = item.description;
                        }
                    } else {
                        option.value = item;
                        option.textContent = item;
                    }

                    if (option.value === selectedValue) {
                        option.selected = true;
                    }

                    select.appendChild(option);
                });

                select.disabled = false;

            } catch (error) {
                console.error(`[ConfigOptions] Error populating select ${selectId}:`, error);
                while (select.firstChild) select.removeChild(select.firstChild);
                const errorOption = document.createElement('option');
                errorOption.value = '';
                errorOption.textContent = _('configOptions.loadError', 'Error loading options');
                select.appendChild(errorOption);
                select.disabled = false;
            }
        }

        async populateCheckboxGroup(containerId, optionKey, config = {}) {
            const {
                name,
                checkedValues = [],
                valueKey = 'value',
                labelKey = 'label',
                excludeValues = []
            } = config;

            if (!name) {
                console.error('[ConfigOptions] populateCheckboxGroup requires a name');
                return;
            }

            const container = typeof containerId === 'string'
                ? document.getElementById(containerId)
                : containerId;

            if (!container) {
                console.warn(`[ConfigOptions] Container element not found: ${containerId}`);
                return;
            }

            while (container.firstChild) container.removeChild(container.firstChild);
            const loadingSpan = document.createElement('span');
            loadingSpan.className = 'loading-text';
            loadingSpan.textContent = _('configOptions.loading', 'Loading options...');
            container.appendChild(loadingSpan);

            try {
                const options = await this.load();
                const items = options[optionKey];

                if (!items || !Array.isArray(items)) {
                    console.warn(`[ConfigOptions] No options found for key: ${optionKey}`);
                    while (container.firstChild) container.removeChild(container.firstChild);
                    const emptySpan = document.createElement('span');
                    emptySpan.textContent = _('configOptions.none', 'No options available');
                    container.appendChild(emptySpan);
                    return;
                }

                while (container.firstChild) container.removeChild(container.firstChild);

                items.forEach(item => {
                    const value = typeof item === 'object' ? String(item[valueKey]) : String(item);
                    if (excludeValues.includes(value)) return;
                    const label = document.createElement('label');
                    label.className = 'checkbox-label';

                    const checkbox = document.createElement('input');
                    checkbox.type = 'checkbox';
                    checkbox.name = name;

                    if (typeof item === 'object') {
                        checkbox.value = item[valueKey] || '';
                        label.appendChild(checkbox);
                        label.appendChild(document.createTextNode(' ' + (item[labelKey] || item[valueKey] || '')));

                        if (item.color) {
                            const colorDot = document.createElement('span');
                            colorDot.className = 'color-indicator';
                            colorDot.style.backgroundColor = item.color;
                            label.appendChild(colorDot);
                        }
                    } else {
                        checkbox.value = item;
                        label.appendChild(checkbox);
                        label.appendChild(document.createTextNode(' ' + item));
                    }

                    if (checkedValues.includes(checkbox.value)) {
                        checkbox.checked = true;
                    }

                    container.appendChild(label);
                });

            } catch (error) {
                console.error(`[ConfigOptions] Error populating checkbox group ${containerId}:`, error);
                while (container.firstChild) container.removeChild(container.firstChild);
                const errorSpan = document.createElement('span');
                errorSpan.className = 'error-text';
                errorSpan.textContent = _('configOptions.loadError', 'Error loading options');
                container.appendChild(errorSpan);
            }
        }

        async get(optionKey) {
            const options = await this.load();
            return options[optionKey];
        }

        get DEFAULT_ZONE() { return 'isolation'; }

        get ZONE_ALIASES() {
            return { isolated: 'isolation', quarantine: 'isolation' };
        }

        canonicalZone(zoneId) {
            if (!zoneId) return this.DEFAULT_ZONE;
            const key = String(zoneId).trim().toLowerCase();
            return this.ZONE_ALIASES[key] || key;
        }

        isIsolationZone(zoneId) {
            return this.canonicalZone(zoneId) === this.DEFAULT_ZONE;
        }

        getZonesSync() {
            return (this.options && this.options.zones) || [];
        }

        zoneLabelSync(zoneId) {
            const id = this.canonicalZone(zoneId);
            const zone = this.getZonesSync().find(z => z.value === id);
            if (zone && zone.label) return zone.label;
            return id.charAt(0).toUpperCase() + id.slice(1);
        }

        zoneColorSync(zoneId) {
            const id = this.canonicalZone(zoneId);
            const zone = this.getZonesSync().find(z => z.value === id);
            if (zone && zone.color) return zone.color;
            const fallback = {
                admin: '#3b82f6', trusted: '#22c55e', guest: '#f59e0b',
                iot: '#8b5cf6', isolation: '#ef4444'
            };
            return fallback[id] || '#6b7280';
        }

        zoneBadgeTone(zoneId) {
            const tones = {
                admin: 'blue', trusted: 'green', guest: 'yellow',
                iot: 'purple', isolation: 'red'
            };
            return tones[this.canonicalZone(zoneId)] || 'gray';
        }

        zoneCssKey(zoneId) {
            const id = this.canonicalZone(zoneId);
            return id === 'isolation' ? 'isolated' : id;
        }

        zoneBadgeHTML(zoneId, opts = {}) {
            const esc = (v) => String(v).replace(/[&<>"']/g, c => (
                { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
            const colour = this.zoneColorSync(zoneId);
            const safeColour = /^(#[0-9a-fA-F]{3,8}|[a-z]+|(rgb|hsl|oklch)a?\([0-9.,%\s/-]+\))$/.test(colour)
                ? colour : '#6b7280';
            const cls = `badge badge-zone${opts.small ? ' badge-sm' : ''}`;
            return `<span class="${cls}" data-zone="${esc(this.canonicalZone(zoneId) || '')}" style="--badge-tone: ${safeColour}">${esc(this.zoneLabelSync(zoneId))}</span>`;
        }

        async getZones() {
            const options = await this.load();
            return options.zones || [];
        }

        async getDeviceTags() {
            const options = await this.load();
            return options.device_tags || [];
        }

        async getZoneLabels() {
            const options = await this.load();
            return options.zone_labels || {};
        }

        async getZoneLabel(zoneId) {
            const labels = await this.getZoneLabels();
            return labels[zoneId] || zoneId.charAt(0).toUpperCase() + zoneId.slice(1);
        }

    }

    const configOptions = new ConfigOptionsLoader();

    global.ConfigOptions = configOptions;

    global.ConfigOptionsLoader = ConfigOptionsLoader;

})(typeof window !== 'undefined' ? window : this);
