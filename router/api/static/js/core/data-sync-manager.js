'use strict';

(function(global) {
    const STORAGE_KEYS = {
        VERSION: 'gadnet-sync-version'
    };

    const MOCK_STORAGE_TYPES = {
        zones: 'ZONES',
        devices: 'DEVICES',
        tags: 'TAGS'
    };

    const EVENTS = {
        ZONES_CREATED: 'zones:created',
        ZONES_UPDATED: 'zones:updated',
        ZONES_DELETED: 'zones:deleted',
        DEVICES_CREATED: 'devices:created',
        DEVICES_UPDATED: 'devices:updated',
        DEVICES_DELETED: 'devices:deleted',
        DEVICES_ZONE_CHANGED: 'devices:zone-changed',
        DEVICES_TAGS_CHANGED: 'devices:tags-changed',
        TAGS_CREATED: 'tags:created',
        TAGS_UPDATED: 'tags:updated',
        TAGS_DELETED: 'tags:deleted',
        USERS_CREATED: 'users:created',
        USERS_UPDATED: 'users:updated',
        USERS_DISABLED: 'users:disabled',
        RULES_CREATED: 'rules:created',
        RULES_UPDATED: 'rules:updated',
        RULES_DELETED: 'rules:deleted',
        SESSIONS_ENDED: 'sessions:ended',
        DATA_INVALIDATED: 'data:invalidated'
    };

    class DataSyncManager {
        constructor() {
            if (DataSyncManager._instance) {
                return DataSyncManager._instance;
            }
            DataSyncManager._instance = this;

            this._listeners = new Map();

            this._cache = {
                zones: null,
                devices: null,
                tags: null,
                users: null,
                rules: null
            };

            this._cacheTimestamps = {};
            this._cacheExpiry = 5 * 60 * 1000;

            this._setupStorageListener();

            this._debug = window.DEBUG_MODE ||
                          window.location.hostname === 'localhost' ||
                          window.location.hostname === '127.0.0.1';

            if (this._debug) {
                DebugLogger.log('[DataSyncManager] Initialized');
            }
        }

        static getInstance() {
            if (!DataSyncManager._instance) {
                new DataSyncManager();
            }
            return DataSyncManager._instance;
        }

        on(event, callback) {
            if (!this._listeners.has(event)) {
                this._listeners.set(event, []);
            }
            this._listeners.get(event).push(callback);
        }

        off(event, callback) {
            if (this._listeners.has(event)) {
                const listeners = this._listeners.get(event);
                const index = listeners.indexOf(callback);
                if (index >= 0) {
                    listeners.splice(index, 1);
                }
            }
        }

        emit(event, data) {
            if (this._debug) {
                DebugLogger.log(`[DataSyncManager] Emit: ${event}`, data);
            }

            if (this._listeners.has(event)) {
                this._listeners.get(event).forEach(callback => {
                    try {
                        callback(data);
                    } catch (error) {
                        console.error(`[DataSyncManager] Error in event listener for ${event}:`, error);
                    }
                });
            }

            const [category] = event.split(':');
            const wildcardEvent = `${category}:*`;
            if (this._listeners.has(wildcardEvent)) {
                this._listeners.get(wildcardEvent).forEach(callback => {
                    try {
                        callback({ event, data });
                    } catch (error) {
                        console.error(`[DataSyncManager] Error in wildcard listener for ${wildcardEvent}:`, error);
                    }
                });
            }
        }

        removeAllListeners(event) {
            if (event) {
                this._listeners.delete(event);
            } else {
                this._listeners.clear();
            }
        }

        _setupStorageListener() {
            window.addEventListener('storage', (e) => {
                if (e.key === STORAGE_KEYS.VERSION) {
                    if (this._debug) {
                        DebugLogger.log('[DataSyncManager] Cross-tab sync detected');
                    }
                    this.invalidateCache();
                    this.emit(EVENTS.DATA_INVALIDATED, { source: 'cross-tab' });
                }
            });
        }

        _notifyOtherTabs() {
            const version = Date.now().toString();
            try {
                sessionStorage.setItem(STORAGE_KEYS.VERSION, version);
            } catch (e) {
                console.warn('[DataSyncManager] Failed to notify other tabs:', e);
            }
        }

        _isMockMode() {
            return typeof MockDataService !== 'undefined' &&
                   window.MockDataService &&
                   window.MockDataService.useMockData === true;
        }

        _getFromStorage(dataType) {
            if (this._isMockMode()) {
                const storageKey = `gadnet-mock-${dataType}`;
                try {
                    const data = sessionStorage.getItem(storageKey);
                    return data ? JSON.parse(data) : null;
                } catch (e) {
                    console.warn(`[DataSyncManager] Failed to read from mock storage (${storageKey}):`, e);
                    return null;
                }
            }
            return null;
        }

        _saveToStorage(dataType, data) {
            if (this._isMockMode()) {
                const storageKey = `gadnet-mock-${dataType}`;
                try {
                    sessionStorage.setItem(storageKey, JSON.stringify(data));
                    this._notifyOtherTabs();
                } catch (e) {
                    console.warn(`[DataSyncManager] Failed to save to mock storage (${storageKey}):`, e);
                }
                return;
            }
            this._notifyOtherTabs();
        }

        _isCacheValid(cacheKey) {
            const timestamp = this._cacheTimestamps[cacheKey];
            if (!timestamp) return false;
            return (Date.now() - timestamp) < this._cacheExpiry;
        }

        invalidateCache() {
            this._cache = {
                zones: null,
                devices: null,
                tags: null,
                users: null,
                rules: null
            };
            this._cacheTimestamps = {};

            if (this._debug) {
                DebugLogger.log('[DataSyncManager] Cache invalidated');
            }
        }

        getZones() {
            if (this._cache.zones && this._isCacheValid('zones')) {
                return this._cache.zones;
            }

            const stored = this._getFromStorage('zones');
            if (stored) {
                this._cache.zones = stored;
                this._cacheTimestamps.zones = Date.now();
            }
            return this._cache.zones || [];
        }

        setZones(zones) {
            this._cache.zones = zones;
            this._cacheTimestamps.zones = Date.now();
            this._saveToStorage('zones', zones);
        }

        notifyZoneCreated(zone) {
            const zones = this.getZones();
            const updated = [...zones, zone];
            this.setZones(updated);

            this.emit(EVENTS.ZONES_CREATED, { zone });
        }

        notifyZoneUpdated(zoneId, zone, changes = {}) {
            const zones = this.getZones();
            const index = zones.findIndex(z => (z.zone_id || z.id) === zoneId);
            if (index >= 0) {
                zones[index] = { ...zones[index], ...zone };
                this.setZones(zones);
            }

            this.emit(EVENTS.ZONES_UPDATED, { zoneId, zone, changes });
        }

        notifyZoneDeleted(zoneId) {
            const zones = this.getZones();
            const filtered = zones.filter(z => (z.zone_id || z.id) !== zoneId);
            this.setZones(filtered);

            this.emit(EVENTS.ZONES_DELETED, { zoneId });
        }

        getDevices() {
            if (this._cache.devices && this._isCacheValid('devices')) {
                return this._cache.devices;
            }

            const stored = this._getFromStorage('devices');
            if (stored) {
                this._cache.devices = stored;
                this._cacheTimestamps.devices = Date.now();
            }
            return this._cache.devices || [];
        }

        setDevices(devices) {
            this._cache.devices = devices;
            this._cacheTimestamps.devices = Date.now();
            this._saveToStorage('devices', devices);
        }

        notifyDeviceCreated(device) {
            const devices = this.getDevices();
            const updated = [...devices, device];
            this.setDevices(updated);

            this.emit(EVENTS.DEVICES_CREATED, { device });
        }

        notifyDeviceUpdated(mac, device) {
            const devices = this.getDevices();
            const index = devices.findIndex(d => d.mac_address === mac);
            if (index >= 0) {
                devices[index] = { ...devices[index], ...device };
                this.setDevices(devices);
            }

            this.emit(EVENTS.DEVICES_UPDATED, { mac, device });
        }

        notifyDeviceDeleted(mac) {
            const devices = this.getDevices();
            const filtered = devices.filter(d => d.mac_address !== mac);
            this.setDevices(filtered);

            this.emit(EVENTS.DEVICES_DELETED, { mac });
        }

        notifyDeviceZoneChanged(mac, oldZone, newZone) {
            const devices = this.getDevices();
            const device = devices.find(d => d.mac_address === mac);
            if (device) {
                device.zone = newZone;
                this.setDevices(devices);
            }

            this.emit(EVENTS.DEVICES_ZONE_CHANGED, { mac, oldZone, newZone });
        }

        notifyDeviceTagsChanged(mac, oldTags, newTags) {
            const devices = this.getDevices();
            const device = devices.find(d => d.mac_address === mac);
            if (device) {
                device.tags = newTags;
                this.setDevices(devices);
            }

            this.emit(EVENTS.DEVICES_TAGS_CHANGED, { mac, oldTags, newTags });
        }

        getTags() {
            if (this._cache.tags && this._isCacheValid('tags')) {
                return this._cache.tags;
            }

            const stored = this._getFromStorage('tags');
            if (stored) {
                this._cache.tags = stored;
                this._cacheTimestamps.tags = Date.now();
            }
            return this._cache.tags || [];
        }

        setTags(tags) {
            this._cache.tags = tags;
            this._cacheTimestamps.tags = Date.now();
            this._saveToStorage('tags', tags);
        }

        notifyTagCreated(tag) {
            const tags = this.getTags();
            const updated = [...tags, tag];
            this.setTags(updated);

            this.emit(EVENTS.TAGS_CREATED, { tag });
        }

        notifyTagUpdated(tag) {
            const tags = this.getTags();
            const index = tags.findIndex(t => t.value === tag.value);
            if (index >= 0) {
                tags[index] = { ...tags[index], ...tag };
                this.setTags(tags);
            }

            this.emit(EVENTS.TAGS_UPDATED, { tag });
        }

        notifyTagDeleted(tagValue) {
            const tags = this.getTags();
            const filtered = tags.filter(t => t.value !== tagValue);
            this.setTags(filtered);

            this.emit(EVENTS.TAGS_DELETED, { tagValue });
        }

        getUsers() {
            if (this._cache.users && this._isCacheValid('users')) {
                return this._cache.users;
            }
            return this._cache.users || [];
        }

        setUsers(users) {
            this._cache.users = users;
            this._cacheTimestamps.users = Date.now();
            this._notifyOtherTabs();
        }

        notifyUserCreated(user) {
            const users = this.getUsers();
            const updated = [...users, user];
            this.setUsers(updated);

            this.emit(EVENTS.USERS_CREATED, { user });
        }

        notifyUserUpdated(username, user) {
            const users = this.getUsers();
            const index = users.findIndex(u => u.username === username);
            if (index >= 0) {
                users[index] = { ...users[index], ...user };
                this.setUsers(users);
            }

            this.emit(EVENTS.USERS_UPDATED, { username, user });
        }

        notifyUserDisabled(username) {
            const users = this.getUsers();
            const user = users.find(u => u.username === username);
            if (user) {
                user.is_active = false;
                this.setUsers(users);
            }

            this.emit(EVENTS.USERS_DISABLED, { username });
        }

        getRules() {
            if (this._cache.rules && this._isCacheValid('rules')) {
                return this._cache.rules;
            }
            return this._cache.rules || [];
        }

        setRules(rules) {
            this._cache.rules = rules;
            this._cacheTimestamps.rules = Date.now();
            this._notifyOtherTabs();
        }

        notifyRuleCreated(rule) {
            const rules = this.getRules();
            const updated = [...rules, rule];
            this.setRules(updated);

            this.emit(EVENTS.RULES_CREATED, { rule });
        }

        notifyRuleUpdated(ruleId, rule) {
            const rules = this.getRules();
            const index = rules.findIndex(r => r.id === ruleId);
            if (index >= 0) {
                rules[index] = { ...rules[index], ...rule };
                this.setRules(rules);
            }

            this.emit(EVENTS.RULES_UPDATED, { ruleId, rule });
        }

        notifyRuleDeleted(ruleId) {
            const rules = this.getRules();
            const filtered = rules.filter(r => r.id !== ruleId);
            this.setRules(filtered);

            this.emit(EVENTS.RULES_DELETED, { ruleId });
        }

        notifySessionEnded(sessionId, userId) {
            this.emit(EVENTS.SESSIONS_ENDED, { sessionId, userId });
        }

        destroy() {
            this.removeAllListeners();
            this.invalidateCache();
            DataSyncManager._instance = null;

            if (this._debug) {
                DebugLogger.log('[DataSyncManager] Destroyed');
            }
        }
    }

    DataSyncManager._instance = null;

    DataSyncManager.EVENTS = EVENTS;
    DataSyncManager.STORAGE_KEYS = STORAGE_KEYS;

    global.DataSyncManager = DataSyncManager;

    global.getDataSyncManager = function() {
        return DataSyncManager.getInstance();
    };

})(typeof window !== 'undefined' ? window : this);
