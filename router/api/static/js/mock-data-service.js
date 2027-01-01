'use strict';

class MockDataService {
    constructor() {

        this._useMockData = (typeof window !== 'undefined' && window.GADNET_DEV_MOCK_ENABLED === true);

        this.FIXTURE_VERSION = '2026-10-18.1';

        if (this._useMockData) {
            this._ensureFixtureVersion();
        }

        this.MOCK_STORAGE = {
            ZONES: 'gadnet-mock-zones',
            DEVICES: 'gadnet-mock-devices',
            TAGS: 'gadnet-mock-tags',
            NETWORK_MAP: 'gadnet-mock-network-map',
            SESSIONS: 'gadnet-mock-sessions',
            DNS_FILTER_DOMAINS: 'gadnet-mock-dns-filter-domains',
            ZONES_INIT: 'gadnet-mock-zones-init',
            DEVICES_INIT: 'gadnet-mock-devices-init',
            TAGS_INIT: 'gadnet-mock-tags-init',
            NETWORK_MAP_INIT: 'gadnet-mock-network-map-init',
            SESSIONS_INIT: 'gadnet-mock-sessions-init',
            DNS_FILTER_DOMAINS_INIT: 'gadnet-mock-dns-filter-domains-init',
            SETTINGS: 'gadnet-mock-settings',
            SETTINGS_INIT: 'gadnet-mock-settings-init'
        };

        this.mockEndpoints = {
            'network-map': '/static/mock/network-map.json',

            'dashboard-stats': '/static/mock/dashboard-stats.json',
            'dashboard': '/static/mock/dashboard-stats.json',
            'dashboard-aggregated': '/static/mock/dashboard-stats.json',
            'metrics-history': '/static/mock/metrics-history.json',
            'dns-stats': '/static/mock/dns-stats.json',

            'active-sessions': '/static/mock/active-sessions.json',
            'session-policies': '/static/mock/session-policies.json',
            'sessions': '/static/mock/active-sessions.json',

            'devices': '/static/mock/devices.json',
            'devices-list': '/static/mock/devices.json',
            'device-stats': '/static/mock/devices.json',

            'wifi-config': '/static/mock/wifi-config.json',
            'wifi': '/static/mock/wifi-config.json',
            'wifi-stations': '/static/mock/wifi-stations.json',

            'device-tags': '/static/mock/device-tags.json',
            'zone-labels': '/static/mock/zone-labels.json',
            'zones': '/static/mock/zone-labels.json',

            'users': '/static/mock/users.json',
            'users-list': '/static/mock/users.json',
            'user-stats': '/static/mock/users.json',

            'credentials': '/static/mock/credentials.json',
            'credentials-list': '/static/mock/credentials.json',

            'dns-protocol-settings': '/static/mock/dns-protocol-settings.json',
            'dns-protocol-health': '/static/mock/dns-protocol-health.json',
            'dns-protocol-dnssec': '/static/mock/dns-protocol-dnssec.json',
            'dns-protocol-status': '/static/mock/dns-protocol-status.json',
            'dns-protocol-audit': '/static/mock/dns-protocol-audit.json',

            'tls-fingerprint': '/static/mock/tls-fingerprint.json',

            'dns-filter': '/static/mock/dns-filter.json',
            'dns-filter-sources': '/static/mock/dns-filter.json',
            'dns-filter-statistics': '/static/mock/dns-filter.json',
            'dns-filter-settings': '/static/mock/dns-filter.json',
            'dns-filter-domains': '/static/mock/dns-filter.json',
            'dns-filter-lists': '/static/mock/dns-filter.json',
            'dns-filter-policies': '/static/mock/dns-filter.json',
            'dns-filter-assignments': '/static/mock/dns-filter.json',
            'dns-filter-categories': '/static/mock/dns-filter.json',

            'vm-terminal': '/static/mock/vm-responses.json',
            'vm-browser': '/static/mock/vm-responses.json',

            'settings-sections': '/static/mock/settings.json',

            'traffic-destinations': '/static/mock/traffic-destinations.json',

            'printing': '/static/mock/printing.json',

            'audit-logs': '/static/mock/audit-logs.json',

            'smart-home-status': '/static/mock/smart-home-status.json',
            'smart-home-devices': '/static/mock/smart-home-devices.json',
            'smart-home-knobs': '/static/mock/smart-home-knobs.json',

            'connections': '/static/mock/connection-rules.json',

            'anomaly-stats': '/static/mock/anomaly-stats.json',
            'anomaly-alerts': '/static/mock/anomaly-alerts.json',
            'anomaly-ips-config': '/static/mock/anomaly-ips-config.json',
            'anomaly-ips-blocked': '/static/mock/anomaly-ips-blocked.json',

            'cert-ca-status': '/static/mock/cert-ca-status.json',
            'cert-expiration': '/static/mock/cert-expiration.json',
            'cert-list': '/static/mock/cert-list.json',
            'cert-ca-backups': '/static/mock/cert-ca-backups.json',
            'cert-mtls-status': '/static/mock/cert-mtls-status.json',
            'cert-local-list': '/static/mock/cert-local-list.json',

            'pqc-status': '/static/mock/pqc-status.json',
            'pqc-listener-status': '/static/mock/pqc-listener-status.json',

            'recovery-escrow-status': '/static/mock/recovery-escrow-status.json',

            'sni-mode-status': '/static/mock/sni-mode-status.json',
            'sni-mode-observations': '/static/mock/sni-mode-observations.json',

            'internet-access': '/static/mock/internet-access.json',
            'internet-access-preview': '/static/mock/internet-access-preview.json',

            'roles': '/static/mock/roles.json'
        };

        this._PERSISTED_ENDPOINTS = [
            'smart-home-devices', 'smart-home-knobs',
            'connections',
            'anomaly-alerts', 'anomaly-ips-config', 'anomaly-ips-blocked',
            'cert-list', 'cert-ca-backups', 'cert-mtls-status', 'cert-local-list',
            'pqc-status',
            'recovery-escrow-status',
            'sni-mode-status'
        ];

        this.listeners = new Set();

        if (this._useMockData && (typeof GadnetLogger !== 'undefined' && GadnetLogger.isDevelopment())) {
            console.log('%c[GADNET] Mock Data Service initialized - MOCK MODE ACTIVE', 'background: #f59e0b; color: black; padding: 4px 8px;');
        }
    }

    get useMockData() {
        return this._useMockData;
    }

    set useMockData(value) {
        this._useMockData = value;
        localStorage.setItem('gadnet-use-mock-data', String(value));
        this._notifyListeners();

        if (typeof GadnetLogger !== 'undefined' && GadnetLogger.isDevelopment()) {
            if (value) {
                console.log('%c[GADNET] MOCK DATA MODE ENABLED', 'background: #f59e0b; color: black; padding: 4px 8px;');
            } else {
                console.log('%c[GADNET] API DATA MODE ENABLED', 'background: #22c55e; color: black; padding: 4px 8px;');
            }
        }
    }

    toggle() {
        this.useMockData = !this.useMockData;
        return this.useMockData;
    }

    _ensureFixtureVersion() {
        if (typeof localStorage === 'undefined') return;
        const versionKey = 'gadnet-mock-fixture-version';
        try {
            if (localStorage.getItem(versionKey) === this.FIXTURE_VERSION) return;

            const stale = [];
            for (let i = 0; i < localStorage.length; i++) {
                const key = localStorage.key(i);
                if (key && key.startsWith('gadnet-mock')) stale.push(key);
            }
            stale.forEach(key => localStorage.removeItem(key));
            localStorage.setItem(versionKey, this.FIXTURE_VERSION);

            if (typeof GadnetLogger !== 'undefined' && GadnetLogger.isDevelopment()) {
                console.log(`[GADNET MOCK] Fixture version -> ${this.FIXTURE_VERSION}; cleared ${stale.length} stale cache key(s)`);
            }
        } catch (e) {
        }
    }

    async _initFromStatic(dataType) {
        const normalizedType = dataType.replace(/-/g, '_').toUpperCase();
        const storageKey = this.MOCK_STORAGE[normalizedType];
        const initKey = this.MOCK_STORAGE[`${normalizedType}_INIT`];

        if (!storageKey || !initKey) return null;

        if (localStorage.getItem(initKey)) {
            const data = localStorage.getItem(storageKey);
            if (data) {
                try {
                    return JSON.parse(data);
                } catch (e) {
                    localStorage.removeItem(storageKey);
                    localStorage.removeItem(initKey);
                }
            } else {
                return null;
            }
        }

        const endpointMap = {
            'zones': 'zones',
            'devices': 'devices',
            'tags': 'device-tags',
            'network-map': 'network-map',
            'sessions': 'active-sessions',
            'dns-filter-domains': 'dns-filter-domains',
            'settings': 'settings-sections'
        };
        const endpointName = endpointMap[dataType] || dataType;
        const mockPath = this.mockEndpoints[endpointName];
        if (!mockPath) return null;

        try {
            const response = await fetch(mockPath);
            if (!response.ok) {
                throw new Error(`Failed to load static mock: ${response.status}`);
            }
            const data = await response.json();
            localStorage.setItem(storageKey, JSON.stringify(data));
            localStorage.setItem(initKey, 'true');

            if (typeof GadnetLogger !== 'undefined' && GadnetLogger.isDevelopment()) {
                console.log(`[GADNET MOCK] Initialized ${dataType} from static file`);
            }

            return data;
        } catch (error) {
            console.warn(`[GADNET MOCK] Failed to init ${dataType}:`, error.message);
            return null;
        }
    }

    async getMockData(dataType) {
        const storageKey = this.MOCK_STORAGE[dataType.replace(/-/g, '_').toUpperCase()];
        if (!storageKey) return null;

        const stored = localStorage.getItem(storageKey);
        if (stored) {
            try {
                return JSON.parse(stored);
            } catch (e) {
                localStorage.removeItem(storageKey);
                localStorage.removeItem(`${storageKey}-init`);
            }
        }

        return await this._initFromStatic(dataType);
    }

    _saveMockData(dataType, data) {
        const storageKey = this.MOCK_STORAGE[dataType.replace(/-/g, '_').toUpperCase()];
        if (storageKey) {
            localStorage.setItem(storageKey, JSON.stringify(data));
        }
    }

    async fetch(endpoint, apiUrl, options = {}) {
        if (this._useMockData && this.mockEndpoints[endpoint]) {
            if (!localStorage.getItem('gadnet-mock-seeded')) {
                await this.seedDataSyncManager();
                localStorage.setItem('gadnet-mock-seeded', 'true');
            }

            try {
                if (['dashboard-stats', 'dashboard', 'dashboard-aggregated'].includes(endpoint)) {
                    return await this._computeDashboardStats();
                } else if (['device-stats'].includes(endpoint)) {
                    return await this._computeDeviceStats();
                } else if (['user-stats'].includes(endpoint)) {
                    const usersData = await this._enrichUsersWithCounts();
                    const users = usersData?.users || [];
                    return {
                        ...usersData,
                        stats: this._computeUserStats(users)
                    };
                } else if (['active-sessions', 'sessions'].includes(endpoint)) {
                    const data = await this.getMockData('sessions');
                    if (data) {
                        const sessions = data.active_sessions || [];
                        return {
                            active_sessions: sessions,
                            stats: this._computeSessionStats(sessions)
                        };
                    }
                } else if (['session-policies'].includes(endpoint)) {
                    const data = await this._fetchStaticMock('session-policies');
                    if (data) {
                        const policies = data.policies || [];
                        const policyStats = this._computePolicyStats(policies);
                        return {
                            policies,
                            ...policyStats
                        };
                    }
                } else if (['zones', 'zone-labels'].includes(endpoint)) {
                    const data = await this.getMockData('zones');
                    if (data) {
                        if (typeof GadnetLogger !== 'undefined' && GadnetLogger.isDevelopment()) {
                            console.log(`[GADNET MOCK] Loaded zones from localStorage`);
                        }
                        return data;
                    }
                } else if (['devices', 'devices-list'].includes(endpoint)) {
                    const data = await this.getMockData('devices');
                    if (data) {
                        if (typeof GadnetLogger !== 'undefined' && GadnetLogger.isDevelopment()) {
                            console.log(`[GADNET MOCK] Loaded devices from localStorage`);
                        }
                        return data;
                    }
                } else if (['device-tags'].includes(endpoint)) {
                    const data = await this.getMockData('tags');
                    if (data) {
                        if (typeof GadnetLogger !== 'undefined' && GadnetLogger.isDevelopment()) {
                            console.log(`[GADNET MOCK] Loaded tags from localStorage`);
                        }
                        return data;
                    }
                } else if (['network-map'].includes(endpoint)) {
                    const data = await this.getMockData('network-map');
                    if (data) {
                        if (typeof GadnetLogger !== 'undefined' && GadnetLogger.isDevelopment()) {
                            console.log(`[GADNET MOCK] Loaded network-map from localStorage`);
                        }
                        return data;
                    }
                } else if (['dns-filter-domains'].includes(endpoint)) {
                    const data = await this.getMockData('dns-filter-domains');
                    if (data) {
                        if (typeof GadnetLogger !== 'undefined' && GadnetLogger.isDevelopment()) {
                            console.log(`[GADNET MOCK] Loaded dns-filter-domains from localStorage`);
                        }
                        return data;
                    }
                } else if (['users', 'users-list'].includes(endpoint)) {
                    return await this._enrichUsersWithCounts();
                } else if (endpoint === 'smart-home-status') {
                    return await this._computeSmartHomeStatus();
                } else if (endpoint === 'anomaly-stats') {
                    return await this._computeAnomalyStats();
                } else if (endpoint === 'traffic-destinations') {
                    return await this._computeTrafficDestinations(apiUrl);
                } else if (this._PERSISTED_ENDPOINTS.includes(endpoint)) {
                    const data = await this._getPersisted(endpoint);
                    if (data !== null && data !== undefined) {
                        return data;
                    }
                }

                const response = await fetch(this.mockEndpoints[endpoint]);
                if (!response.ok) {
                    throw new Error(`Mock data not found: ${response.status}`);
                }
                const data = await response.json();
                if (typeof GadnetLogger !== 'undefined' && GadnetLogger.isDevelopment()) {
                    console.log(`[GADNET MOCK] Loaded mock data for: ${endpoint}`);
                }
                return data;
            } catch (error) {
                if (typeof GadnetLogger !== 'undefined' && GadnetLogger.isDevelopment()) {
                    console.warn(`[GADNET] Mock data failed for ${endpoint}, falling back to API:`, error.message);
                }
            }
        }

        if (typeof GadnetAuth !== 'undefined' && typeof GadnetAuth.apiCall === 'function') {
            const cleanEndpoint = apiUrl.replace(/^\/admin\/api/, '');
            return GadnetAuth.apiCall(cleanEndpoint, options);
        }

        const apiUrlWithPrefix = apiUrl.startsWith('/admin/api') || apiUrl.startsWith('/admin/session-policies')
            ? apiUrl
            : `/admin/api${apiUrl}`;

        const fetchOptions = {
            credentials: 'include',
            headers: {
                'Content-Type': 'application/json',
                ...options.headers
            },
            ...options
        };

        const response = await fetch(apiUrlWithPrefix, fetchOptions);
        if (!response.ok) {
            throw new Error(`API error: ${response.status}`);
        }
        return response.json();
    }

    onChange(callback) {
        this.listeners.add(callback);
        return () => this.listeners.delete(callback);
    }

    _notifyListeners() {
        this.listeners.forEach(callback => {
            try {
                callback(this._useMockData);
            } catch (e) {
                console.error('[GADNET] Mock listener error:', e);
            }
        });
    }

    async _fetchStaticMock(endpoint) {
        const mockPath = this.mockEndpoints[endpoint];
        if (!mockPath) return null;
        try {
            const response = await fetch(mockPath);
            if (!response.ok) return null;
            return await response.json();
        } catch {
            return null;
        }
    }

    async _computeTrafficDestinations(apiUrl) {
        const base = (await this._fetchStaticMock('traffic-destinations')) || {};
        const catalogue = Array.isArray(base.items) ? base.items : [];
        const q = new URLSearchParams((apiUrl && apiUrl.split('?')[1]) || '');
        const deviceMac = q.get('device_mac') || '';
        const direction = q.get('direction') || 'both';
        const limit = Math.min(parseInt(q.get('limit'), 10) || 50, 500);

        let items;
        if (deviceMac && catalogue.length) {
            const seed = deviceMac.split('').reduce(
                (a, c) => (a * 31 + c.charCodeAt(0)) >>> 0, 7);
            const count = Math.min(catalogue.length, 3 + (seed % 6));
            const start = seed % catalogue.length;
            const factor = 0.25 + ((seed >> 3) % 76) / 100;
            items = [];
            for (let i = 0; i < count; i++) {
                const d = catalogue[(start + i) % catalogue.length];
                const rowF = Math.max(0.05, factor * (1 - i * 0.07));
                items.push({
                    ...d,
                    bytes_out: Math.round((d.bytes_out || 0) * rowF),
                    bytes_in: Math.round((d.bytes_in || 0) * rowF),
                    conn_count: Math.max(1, Math.round((d.conn_count || 0) * rowF)),
                });
            }
        } else {
            items = catalogue.slice();
        }

        if (direction === 'upload') {
            items.sort((a, b) => (b.bytes_out || 0) - (a.bytes_out || 0));
        } else if (direction === 'download') {
            items.sort((a, b) => (b.bytes_in || 0) - (a.bytes_in || 0));
        } else {
            items.sort((a, b) =>
                ((b.bytes_out || 0) + (b.bytes_in || 0)) -
                ((a.bytes_out || 0) + (a.bytes_in || 0)));
        }
        items = items.slice(0, limit);

        const summary = items.reduce((s, d) => {
            s.total_bytes_out += d.bytes_out || 0;
            s.total_bytes_in += d.bytes_in || 0;
            s.total_connections += d.conn_count || 0;
            return s;
        }, { total_bytes_out: 0, total_bytes_in: 0, total_connections: 0, unique_destinations: 0 });
        summary.unique_destinations = items.length;

        return {
            enabled: true,
            device_id: deviceMac || 'all',
            items,
            count: items.length,
            summary,
            aggregated_at: new Date().toISOString(),
        };
    }

    async _computeDeviceStats() {
        const devicesData = await this.getMockData('devices');
        const sessionsData = await this.getMockData('sessions');
        const devices = devicesData?.devices || [];
        const sessions = sessionsData?.active_sessions || [];

        const byZone = {};
        const byType = {};
        let online = 0, offline = 0;

        const today = new Date().toISOString().slice(0, 10);

        devices.forEach(d => {
            byZone[d.zone] = (byZone[d.zone] || 0) + 1;
            byType[d.device_type] = (byType[d.device_type] || 0) + 1;
            if (d.online) online++; else offline++;
        });

        return {
            total_devices: devices.length,
            online_devices: online,
            offline_devices: offline,
            active_sessions: sessions.filter(s => s.status === 'active').length,
            new_devices_today: devices.filter(d => d.first_seen && d.first_seen.slice(0, 10) === today).length,
            devices_by_zone: byZone,
            devices_by_type: byType
        };
    }

    _computeSessionStats(sessions) {
        const uniqueActiveUsers = new Set(
            sessions.filter(s => s.status === 'active').map(s => s.user_id).filter(Boolean)
        );
        return {
            total_sessions: sessions.length,
            active: sessions.filter(s => s.status === 'active').length,
            active_users: uniqueActiveUsers.size,
            idle: sessions.filter(s => s.status === 'idle').length,
            inactive: sessions.filter(s => s.status === 'inactive').length,
            expired: sessions.filter(s => s.status === 'expired').length,
            last_24h: sessions.length
        };
    }

    _computeUserStats(users) {
        return {
            total_users: users.length,
            active_users: users.filter(u => u.status === 'active').length,
            inactive_users: users.filter(u => u.status === 'inactive').length,
            disabled_users: users.filter(u => u.status === 'disabled').length,
            users_with_mfa: users.filter(u => u.mfa_enabled).length,
            users_without_mfa: users.filter(u => !u.mfa_enabled).length,
            admin_count: users.filter(u => u.roles?.includes('admin')).length,
            guests: users.filter(u => u.roles?.includes('guest')).length,
            contractors: users.filter(u => u.roles?.includes('contractor')).length
        };
    }

    _computePolicyStats(policies) {
        const byMode = {};
        policies.forEach(p => {
            byMode[p.session_mode] = (byMode[p.session_mode] || 0) + 1;
        });
        return {
            total_policies: policies.length,
            policies_by_mode: byMode
        };
    }

    async _enrichUsersWithCounts() {
        const usersData = await this._fetchStaticMock('users');
        const sessionsData = await this.getMockData('sessions');
        if (!usersData?.users) return usersData;

        const sessions = sessionsData?.active_sessions || [];

        usersData.users.forEach(user => {
            user.sessions_count = sessions.filter(
                s => s.user_id === user.id
            ).length;
            const userMacs = new Set(
                sessions.filter(s => s.user_id === user.id).map(s => s.device_mac)
            );
            user.devices_count = userMacs.size;
        });

        return usersData;
    }

    async _computeDashboardStats() {
        const [devicesData, sessionsData, staticData] = await Promise.all([
            this.getMockData('devices'),
            this.getMockData('sessions'),
            this._fetchStaticMock('dashboard-stats')
        ]);

        const devices = devicesData?.devices || [];
        const sessions = sessionsData?.active_sessions || [];

        const byZone = {};
        const byType = {};
        let online = 0, offline = 0;
        const today = new Date().toISOString().slice(0, 10);

        devices.forEach(d => {
            byZone[d.zone] = (byZone[d.zone] || 0) + 1;
            byType[d.device_type] = (byType[d.device_type] || 0) + 1;
            if (d.online) online++; else offline++;
        });

        const sessionStats = this._computeSessionStats(sessions);

        const policiesData = await this._fetchStaticMock('session-policies');
        const policies = policiesData?.policies || [];
        const policyStats = this._computePolicyStats(policies);

        const allZones = ['trusted', 'guest', 'iot', 'dmz', 'infrastructure', 'quarantine', 'admin'];
        const allDevicesByZone = {};
        allZones.forEach(z => { allDevicesByZone[z] = 0; });
        Object.entries(byZone).forEach(([z, count]) => { allDevicesByZone[z] = count; });

        const blockedToday = staticData?.security_status?.threats_blocked_today || 0;

        return {
            ...staticData,
            blocked_today: blockedToday,
            device_stats: {
                total_devices: devices.length,
                online_devices: online,
                offline_devices: offline,
                active_sessions: sessionStats.active,
                new_devices_today: devices.filter(d => d.first_seen && d.first_seen.slice(0, 10) === today).length,
                devices_by_zone: byZone,
                all_devices_by_zone: allDevicesByZone,
                devices_by_type: byType
            },
            session_stats: {
                active_sessions: sessionStats.active,
                active_users: sessionStats.active_users,
                idle_sessions: sessionStats.idle,
                inactive_sessions: sessionStats.inactive,
                last_24h_sessions: sessionStats.last_24h,
                total_policies: policyStats.total_policies,
                policies_by_mode: policyStats.policies_by_mode
            }
        };
    }

    async createZone(zoneData) {
        const data = await this.getMockData('zones');
        if (!data || !data.zones) {
            throw new Error('Failed to load zones data');
        }

        if (data.zones.find(z => z.zone_id === zoneData.zone_id)) {
            throw new Error(`Zone with ID "${zoneData.zone_id}" already exists`);
        }

        const newZone = {
            ...zoneData,
            status: zoneData.status || 'active',
            device_count: 0,
            created_at: new Date().toISOString()
        };

        data.zones.push(newZone);
        this._saveMockData('zones', data);

        if (typeof DataSyncManager !== 'undefined') {
            DataSyncManager.getInstance().notifyZoneCreated(newZone);
        }

        if (typeof GadnetLogger !== 'undefined' && GadnetLogger.isDevelopment()) {
            console.log(`[GADNET MOCK] Created zone: ${zoneData.zone_id}`);
        }

        return { zone: newZone, message: 'Zone created successfully' };
    }

    async updateZone(zoneId, zoneData) {
        const data = await this.getMockData('zones');
        if (!data || !data.zones) {
            throw new Error('Failed to load zones data');
        }

        const index = data.zones.findIndex(z => (z.zone_id || z.id) === zoneId);
        if (index === -1) {
            throw new Error(`Zone "${zoneId}" not found`);
        }

        const updatedZone = {
            ...data.zones[index],
            ...zoneData,
            zone_id: zoneId,
            updated_at: new Date().toISOString()
        };

        data.zones[index] = updatedZone;
        this._saveMockData('zones', data);

        if (typeof DataSyncManager !== 'undefined') {
            DataSyncManager.getInstance().notifyZoneUpdated(zoneId, updatedZone, zoneData);
        }

        if (typeof GadnetLogger !== 'undefined' && GadnetLogger.isDevelopment()) {
            console.log(`[GADNET MOCK] Updated zone: ${zoneId}`);
        }

        return { zone: updatedZone, message: 'Zone updated successfully' };
    }

    async deleteZone(zoneId, targetZoneId = null) {
        const data = await this.getMockData('zones');
        if (!data || !data.zones) {
            throw new Error('Failed to load zones data');
        }

        const zone = data.zones.find(z => (z.zone_id || z.id) === zoneId);
        if (!zone) {
            throw new Error(`Zone "${zoneId}" not found`);
        }

        if (targetZoneId && zone.device_count > 0) {
            const devicesData = await this.getMockData('devices');
            if (devicesData && devicesData.devices) {
                devicesData.devices.forEach(device => {
                    if (device.zone === zoneId) {
                        device.zone = targetZoneId;
                    }
                });
                this._saveMockData('devices', devicesData);

                const targetZone = data.zones.find(z => (z.zone_id || z.id) === targetZoneId);
                if (targetZone) {
                    targetZone.device_count = (targetZone.device_count || 0) + zone.device_count;
                }
            }
        }

        data.zones = data.zones.filter(z => (z.zone_id || z.id) !== zoneId);
        this._saveMockData('zones', data);

        if (typeof DataSyncManager !== 'undefined') {
            DataSyncManager.getInstance().notifyZoneDeleted(zoneId);
        }

        if (typeof GadnetLogger !== 'undefined' && GadnetLogger.isDevelopment()) {
            console.log(`[GADNET MOCK] Deleted zone: ${zoneId}`);
        }

        return { message: 'Zone deleted successfully' };
    }

    async updateDevice(macAddress, deviceData) {
        const data = await this.getMockData('devices');
        if (!data || !data.devices) {
            throw new Error('Failed to load devices data');
        }

        const index = data.devices.findIndex(d => d.mac_address === macAddress);
        if (index === -1) {
            throw new Error(`Device "${macAddress}" not found`);
        }

        const oldDevice = data.devices[index];
        const oldZone = oldDevice.zone;
        const oldTags = oldDevice.tags ? [...oldDevice.tags] : [];

        const updatedDevice = {
            ...oldDevice,
            ...deviceData,
            mac_address: macAddress,
            updated_at: new Date().toISOString()
        };

        if (deviceData.parameters) {
            updatedDevice.parameters = {
                ...oldDevice.parameters,
                ...deviceData.parameters
            };
        }

        data.devices[index] = updatedDevice;
        this._saveMockData('devices', data);

        if (deviceData.zone && deviceData.zone !== oldZone) {
            await this._updateZoneDeviceCounts(oldZone, deviceData.zone);
            await this._updateSessionsForDevice(macAddress, deviceData.zone);
        }

        await this._syncDeviceToNetworkMap(updatedDevice, 'update');

        if (typeof DataSyncManager !== 'undefined') {
            const syncManager = DataSyncManager.getInstance();
            syncManager.notifyDeviceUpdated(macAddress, updatedDevice);

            if (deviceData.zone && deviceData.zone !== oldZone) {
                syncManager.notifyDeviceZoneChanged(macAddress, oldZone, deviceData.zone);
            }

            if (deviceData.tags && JSON.stringify(deviceData.tags) !== JSON.stringify(oldTags)) {
                syncManager.notifyDeviceTagsChanged(macAddress, oldTags, deviceData.tags);
            }
        }

        if (typeof GadnetLogger !== 'undefined' && GadnetLogger.isDevelopment()) {
            console.log(`[GADNET MOCK] Updated device: ${macAddress}`);
        }

        return { device: updatedDevice, message: 'Device updated successfully' };
    }

    async _updateZoneDeviceCounts(oldZone, newZone) {
        const zonesData = await this.getMockData('zones');
        if (!zonesData || !zonesData.zones) return;

        let oldZoneData = null;
        let newZoneData = null;

        zonesData.zones.forEach(zone => {
            const zoneIdentifier = zone.zone_id || zone.id;
            if (zoneIdentifier === oldZone) {
                zone.device_count = Math.max(0, (zone.device_count || 0) - 1);
                oldZoneData = zone;
            } else if (zoneIdentifier === newZone) {
                zone.device_count = (zone.device_count || 0) + 1;
                newZoneData = zone;
            }
        });

        this._saveMockData('zones', zonesData);

        if (typeof DataSyncManager !== 'undefined') {
            const syncManager = DataSyncManager.getInstance();
            if (oldZoneData) {
                syncManager.notifyZoneUpdated(oldZone, oldZoneData, { device_count: oldZoneData.device_count });
            }
            if (newZoneData) {
                syncManager.notifyZoneUpdated(newZone, newZoneData, { device_count: newZoneData.device_count });
            }
        }
    }

    async _syncDeviceToNetworkMap(device, action) {
        const networkMap = await this.getMockData('network-map');
        if (!networkMap) return;

        if (action === 'delete') {
            if (networkMap.devices) {
                networkMap.devices = networkMap.devices.filter(d => d.mac_address !== device.mac_address);
                networkMap.total_devices = networkMap.devices.length;
            }
        } else if (action === 'create') {
            if (networkMap.devices) {
                const router = networkMap.devices.find(
                    d => d.device_type === 'router' || !d.connected_to
                );
                networkMap.devices.push({
                    mac_address: device.mac_address,
                    device_uuid: device.device_uuid || `dev-uuid-${Date.now()}`,
                    name: device.hostname || device.name || 'New Device',
                    device_type: device.device_type || 'unknown',
                    zone: device.zone,
                    online: device.online !== undefined ? device.online : true,
                    ip_address: device.ip_address,
                    connection_type: device.connection_type || 'unknown',
                    position: { x: 400, y: 300 },
                    description: device.description || '',
                    connected_to: device.connected_to || router?.mac_address || null
                });
                networkMap.total_devices = networkMap.devices.length;
            }
        } else if (action === 'update') {
            if (networkMap.devices) {
                const nmDevice = networkMap.devices.find(d => d.mac_address === device.mac_address);
                if (nmDevice) {
                    if (device.zone !== undefined) nmDevice.zone = device.zone;
                    if (device.hostname !== undefined) nmDevice.name = device.hostname;
                    if (device.name !== undefined) nmDevice.name = device.name;
                    if (device.online !== undefined) nmDevice.online = device.online;
                    if (device.ip_address !== undefined) nmDevice.ip_address = device.ip_address;
                }
            }
        }

        if (networkMap.zones_summary && typeof networkMap.zones_summary === 'object') {
            const zoneCounts = {};
            if (networkMap.devices) {
                networkMap.devices.forEach(d => {
                    zoneCounts[d.zone] = (zoneCounts[d.zone] || 0) + 1;
                });
            }
            Object.keys(networkMap.zones_summary).forEach(zoneId => {
                networkMap.zones_summary[zoneId].device_count = zoneCounts[zoneId] || 0;
            });
        }
        if (Array.isArray(networkMap.zones)) {
            const zoneCounts = {};
            if (networkMap.devices) {
                networkMap.devices.forEach(d => {
                    zoneCounts[d.zone] = (zoneCounts[d.zone] || 0) + 1;
                });
            }
            networkMap.zones.forEach(z => {
                z.device_count = zoneCounts[z.id] || 0;
            });
        }

        this._saveMockData('network-map', networkMap);
    }

    async _updateSessionsForDevice(macAddress, newZone) {
        const sessions = await this.getMockData('sessions');
        if (!sessions || !sessions.active_sessions) return;

        let changed = false;
        sessions.active_sessions.forEach(s => {
            if (s.device_mac === macAddress) {
                s.zone = newZone;
                changed = true;
            }
        });

        if (changed) {
            this._saveMockData('sessions', sessions);
        }
    }

    async getSettingsSections() {
        const data = await this.getMockData('settings');
        const cachedSections = (data && Array.isArray(data.sections)) ? data.sections : [];

        const fresh = await this._fetchStaticMock('settings-sections');
        const freshSections = (fresh && Array.isArray(fresh.sections)) ? fresh.sections : [];

        if (freshSections.length) {
            const cachedIds = cachedSections.map(s => s.id).sort().join(',');
            const freshIds = freshSections.map(s => s.id).sort().join(',');
            const fieldDrift = freshSections.some(fs => {
                const cs = cachedSections.find(s => s.id === fs.id);
                if (!cs) return true;
                const csKeys = (cs.fields || []).map(f => f.key).sort().join(',');
                const fsKeys = (fs.fields || []).map(f => f.key).sort().join(',');
                return csKeys !== fsKeys;
            });

            if (!cachedSections.length || cachedIds !== freshIds || fieldDrift) {
                const merged = {
                    ...fresh,
                    sections: freshSections.map(fs => {
                        const cs = cachedSections.find(s => s.id === fs.id);
                        return {
                            ...fs,
                            fields: (fs.fields || []).map(f => {
                                const cf = cs && (cs.fields || []).find(x => x.key === f.key);
                                return (cf && cf.current_value !== undefined)
                                    ? { ...f, current_value: cf.current_value }
                                    : f;
                            }),
                        };
                    }),
                };
                this._saveMockData('settings', merged);
                return merged;
            }
        }

        return data || { sections: [] };
    }

    async getSettingsSection(sectionId) {
        const data = await this.getSettingsSections();
        return (data.sections || []).find(s => s.id === sectionId) || null;
    }

    async updateSettingsSection(sectionId, values) {
        const data = await this.getSettingsSections();
        const section = (data.sections || []).find(s => s.id === sectionId);
        if (!section) {
            throw new Error(`Settings section "${sectionId}" not found`);
        }
        const changed = [];
        let restartRequired = false;
        (section.fields || []).forEach(field => {
            if (!Object.prototype.hasOwnProperty.call(values, field.key)) return;
            const next = values[field.key];
            if (String(field.current_value) !== String(next)) {
                field.current_value = next;
                changed.push(field.key);
                if (field.requires_restart) restartRequired = true;
            }
        });
        this._saveMockData('settings', data);

        if (typeof GadnetLogger !== 'undefined' && GadnetLogger.isDevelopment()) {
            console.log(`[GADNET MOCK] Updated settings section ${sectionId}: ${changed.join(', ') || '(no change)'}`);
        }

        return { section: sectionId, changed, restart_required: restartRequired };
    }

    _persistKey(endpoint) {
        return 'gadnet-mock-' + endpoint;
    }

    async _getPersisted(endpoint) {
        const storageKey = this._persistKey(endpoint);
        const raw = localStorage.getItem(storageKey);
        if (raw) {
            try { return JSON.parse(raw); } catch (_e) { }
        }
        const path = this.mockEndpoints[endpoint];
        if (!path) return null;
        try {
            const response = await fetch(path);
            if (!response.ok) throw new Error(`seed ${response.status}`);
            const data = await response.json();
            localStorage.setItem(storageKey, JSON.stringify(data));
            return data;
        } catch (error) {
            if (typeof GadnetLogger !== 'undefined' && GadnetLogger.isDevelopment()) {
                console.warn(`[GADNET MOCK] Failed to seed ${endpoint}:`, error.message);
            }
            return null;
        }
    }

    _savePersisted(endpoint, data) {
        try {
            localStorage.setItem(this._persistKey(endpoint), JSON.stringify(data));
        } catch (_e) { }
    }

    async _computeSmartHomeStatus() {
        const meta = (await this._getPersisted('smart-home-status')) || {};
        const devData = (await this._getPersisted('smart-home-devices')) || { devices: [] };
        const devices = devData.devices || [];
        const byZone = {};
        let totalReceivers = 0;
        let totalDiscoverers = 0;
        devices.forEach(d => {
            const zid = d.zone_id || 'unknown';
            if (!byZone[zid]) byZone[zid] = { zone_id: zid, receiver_count: 0, discoverer_count: 0 };
            if (d.cast_receiver) { byZone[zid].receiver_count++; totalReceivers++; }
            if (d.cast_discoverer) { byZone[zid].discoverer_count++; totalDiscoverers++; }
        });
        const countsByZone = Object.values(byZone)
            .filter(z => z.receiver_count > 0 || z.discoverer_count > 0);
        return {
            master_enabled: meta.master_enabled !== false,
            master_source: meta.master_source || 'default',
            counts_by_zone: countsByZone,
            total_receivers: totalReceivers,
            total_discoverers: totalDiscoverers
        };
    }

    async setSmartHomeMaster(enabled) {
        const meta = (await this._getPersisted('smart-home-status')) || {};
        meta.master_enabled = !!enabled;
        meta.master_source = 'override';
        this._savePersisted('smart-home-status', meta);
        return { success: true, master_enabled: !!enabled };
    }

    async updateSmartHomeDevice(mac, receiver, discoverer) {
        const data = (await this._getPersisted('smart-home-devices')) || { devices: [] };
        const dev = (data.devices || []).find(d => d.device_mac === mac);
        if (dev) {
            dev.cast_receiver = !!receiver;
            dev.cast_discoverer = !!discoverer;
            this._savePersisted('smart-home-devices', data);
        }
        return { success: true };
    }

    async updateSmartHomeKnobs(payload) {
        const data = Object.assign(
            (await this._getPersisted('smart-home-knobs')) || {},
            payload || {},
            { source: 'override' }
        );
        this._savePersisted('smart-home-knobs', data);
        return data;
    }

    async deleteConnectionRule(ruleId) {
        const rules = (await this._getPersisted('connections')) || [];
        const next = rules.filter(r => r.rule_id !== ruleId);
        this._savePersisted('connections', next);
        return { success: true, message: 'Rule deleted' };
    }

    async reorderConnectionRule(ruleId, direction) {
        const rules = (await this._getPersisted('connections')) || [];
        rules.sort((a, b) => (a.priority || 100) - (b.priority || 100));
        const idx = rules.findIndex(r => r.rule_id === ruleId);
        const swap = direction === 'up' ? idx - 1 : idx + 1;
        if (idx >= 0 && swap >= 0 && swap < rules.length) {
            const p = rules[idx].priority;
            rules[idx].priority = rules[swap].priority;
            rules[swap].priority = p;
            this._savePersisted('connections', rules);
        }
        return { success: true };
    }

    async _computeAnomalyStats() {
        const base = (await this._fetchStaticMock('anomaly-stats')) || {};
        const alerts = (await this._getPersisted('anomaly-alerts')) || [];
        const sevDist = {};
        const typeDist = {};
        let active = 0;
        let resolved = 0;
        alerts.forEach(a => {
            sevDist[a.severity] = (sevDist[a.severity] || 0) + 1;
            typeDist[a.type] = (typeDist[a.type] || 0) + 1;
            if (a.resolved) resolved++; else active++;
        });
        return {
            ...base,
            total_alerts: alerts.length,
            active_alerts: active,
            resolved_alerts: resolved,
            severity_distribution: sevDist,
            type_distribution: typeDist
        };
    }

    async submitAlertFeedback(alertId, classification) {
        const alerts = (await this._getPersisted('anomaly-alerts')) || [];
        const a = alerts.find(x => x.id === alertId);
        if (a) {
            a.feedback = classification;
            this._savePersisted('anomaly-alerts', alerts);
        }
        return { success: true };
    }

    async resolveAlert(alertId) {
        const alerts = (await this._getPersisted('anomaly-alerts')) || [];
        const a = alerts.find(x => x.id === alertId);
        if (a) {
            a.resolved = true;
            a.resolved_at = new Date().toISOString();
            this._savePersisted('anomaly-alerts', alerts);
        }
        return { success: true };
    }

    async updateIpsConfig(body) {
        const cfg = (await this._getPersisted('anomaly-ips-config')) || {};
        const next = { ...cfg };
        if (body.enforcement_mode !== undefined) next.enforcement_mode = body.enforcement_mode;
        if (body.auto_types !== undefined) {
            next.auto_types = typeof body.auto_types === 'string'
                ? body.auto_types.split(',').map(s => s.trim()).filter(Boolean)
                : (body.auto_types || []);
        }
        if (body.auto_critical !== undefined) next.auto_critical = !!body.auto_critical;
        if (body.auto_expire_hours !== undefined && body.auto_expire_hours !== null) {
            next.auto_expire_hours = body.auto_expire_hours;
        }
        if (body.require_tier_agreement !== undefined) {
            next.require_tier_agreement = !!body.require_tier_agreement;
        }
        if (body.portscan_detection_enabled !== undefined) {
            next.portscan_detection_enabled = !!body.portscan_detection_enabled;
        }
        if (body.portscan_allow_sources !== undefined) {
            next.portscan_allow_sources = String(body.portscan_allow_sources || '')
                .split(/[\s,]+/).filter(Boolean);
        }
        this._savePersisted('anomaly-ips-config', next);
        return { config: next };
    }

    async releaseBlockedDevice(mac) {
        const data = (await this._getPersisted('anomaly-ips-blocked')) || { blocked: [] };
        data.blocked = (data.blocked || []).filter(d => d.mac !== mac);
        this._savePersisted('anomaly-ips-blocked', data);
        return { success: true };
    }

    async revokeCertificate(serial) {
        const data = (await this._getPersisted('cert-list')) || { certificates: [] };
        const target = String(serial);
        (data.certificates || []).forEach(c => {
            const s = String(c.serial_number);
            if (s === target || s === '0x' + Number(serial).toString(16).toUpperCase()
                || parseInt(s, 16) === Number(serial)) {
                c.status = 'revoked';
                c.revoked_at = new Date().toISOString();
            }
        });
        this._savePersisted('cert-list', data);
        return { success: true, message: 'Certificate revoked' };
    }

    async createCaBackup() {
        const data = (await this._getPersisted('cert-ca-backups')) || { backups: [] };
        const stamp = new Date().toISOString();
        data.backups.unshift({
            id: 'ca-backup-' + stamp.slice(0, 19).replace(/[:T]/g, '-'),
            created_at: stamp,
            included: ['root', 'intermediate']
        });
        this._savePersisted('cert-ca-backups', data);
        return { success: true, message: 'CA backup created' };
    }

    async toggleMtls(enabled) {
        const data = (await this._getPersisted('cert-mtls-status')) || { mtls_enabled: false };
        data.mtls_enabled = typeof enabled === 'boolean' ? enabled : !data.mtls_enabled;
        data.configured_mtls_enabled = data.mtls_enabled;
        data.live_mode = data.mode = data.mtls_enabled ? 'CERT_OPTIONAL' : 'CERT_NONE';
        this._savePersisted('cert-mtls-status', data);
        return { message: 'mTLS setting updated', data: { restart_triggered: false } };
    }

    async createLocalDomain(body) {
        const data = (await this._getPersisted('cert-local-list')) || { records: [] };
        const serial = '0x' + Math.floor(0x1000 + Math.random() * 0xEFFF).toString(16).toUpperCase();
        const now = new Date();
        const expiry = new Date(now.getTime() + (body.validity_days || 47) * 86400000);
        data.records.push({
            record_id: 'local-' + String(data.records.length + 1).padStart(3, '0'),
            domain: body.domain,
            ip: body.ip,
            cert_serial: serial,
            cert_expiry: expiry.toISOString(),
            status: 'valid',
            auto_renew: !!body.auto_renew
        });
        this._savePersisted('cert-local-list', data);
        return {
            common_name: body.domain,
            serial_number: serial,
            expiry_date: expiry.toISOString(),
            cert_pem: '-----BEGIN CERTIFICATE-----\nMOCK-DEV-CERTIFICATE\n-----END CERTIFICATE-----',
            key_pem: '-----BEGIN PRIVATE KEY-----\nMOCK-DEV-KEY\n-----END PRIVATE KEY-----'
        };
    }

    async deleteLocalDomain(serial) {
        const data = (await this._getPersisted('cert-local-list')) || { records: [] };
        data.records = (data.records || []).filter(r => String(r.cert_serial) !== String(serial));
        this._savePersisted('cert-local-list', data);
        return { success: true, message: 'Local domain removed' };
    }

    async togglePqListener() {
        const data = (await this._getPersisted('pqc-status')) || {};
        if (data.pq_listener) {
            data.pq_listener.enabled = !data.pq_listener.enabled;
        }
        this._savePersisted('pqc-status', data);
        const enabled = data.pq_listener ? data.pq_listener.enabled : false;
        return { data: { restart_triggered: false, enabled } };
    }

    async reissuePqLeaf() {
        return { data: { reissued: true, message: 'PQ leaf reissued (mock)' } };
    }

    async confirmEscrow() {
        this._savePersisted('recovery-escrow-status', { escrowed: true, escrow_confirmed: true });
        return { success: true };
    }

    async generateRecoverySeed() {
        const words = [
            'anchor', 'beacon', 'cipher', 'domain', 'ember', 'falcon',
            'glacier', 'harbor', 'ignite', 'jasmine', 'kernel', 'lantern'
        ];
        return { seed_words: words };
    }

    async setSniMode(mode) {
        const data = (await this._getPersisted('sni-mode-status')) || {};
        data.mode = mode;
        this._savePersisted('sni-mode-status', data);
        return { mode };
    }

    async seedDataSyncManager() {
        if (typeof DataSyncManager === 'undefined') return;

        const syncManager = DataSyncManager.getInstance();

        const zonesData = await this.getMockData('zones');
        if (zonesData && zonesData.zones) {
            syncManager.setZones(zonesData.zones);
        }

        const devicesData = await this.getMockData('devices');
        if (devicesData && devicesData.devices) {
            syncManager.setDevices(devicesData.devices);
        }

        const tagsData = await this.getMockData('tags');
        if (tagsData && tagsData.tags) {
            syncManager.setTags(tagsData.tags);
        }

        if (typeof GadnetLogger !== 'undefined' && GadnetLogger.isDevelopment()) {
            console.log('[GADNET MOCK] DataSyncManager seeded with mock data');
        }
    }
}

window.MockDataService = new MockDataService();

if (typeof module !== 'undefined' && module.exports) {
    module.exports = { MockDataService };
}
