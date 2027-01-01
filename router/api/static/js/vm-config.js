'use strict';

class VMConfig {
    static ZONE_COMPAT = {
        'trusted,trusted': true,  'trusted,guest': true,  'trusted,iot': true,
        'trusted,dmz': true,      'trusted,quarantine': false, 'trusted,infrastructure': false,
        'trusted,isolated': false, 'guest,guest': true,    'guest,trusted': false,
        'guest,iot': false,        'guest,dmz': false,     'guest,quarantine': false,
        'guest,infrastructure': false, 'guest,isolated': false, 'iot,iot': true,
        'iot,trusted': false,      'iot,guest': false,      'iot,dmz': false,
        'iot,quarantine': false,   'iot,infrastructure': false, 'iot,isolated': false,
        'dmz,dmz': true,          'dmz,trusted': false,    'dmz,guest': false,
        'dmz,iot': false,          'dmz,quarantine': false, 'dmz,infrastructure': false,
        'dmz,isolated': false,     'quarantine,quarantine': false, 'quarantine,trusted': false,
        'quarantine,guest': false, 'quarantine,iot': false,  'quarantine,dmz': false,
        'quarantine,infrastructure': false, 'quarantine,isolated': false,
        'infrastructure,infrastructure': true, 'infrastructure,trusted': true,
        'infrastructure,iot': true, 'infrastructure,guest': true,
        'infrastructure,dmz': true, 'infrastructure,quarantine': true,
        'infrastructure,isolated': false,
        'isolated,isolated': false, 'isolated,trusted': false,
        'isolated,guest': false,   'isolated,iot': false,
        'isolated,dmz': false,    'isolated,quarantine': false,
        'isolated,infrastructure': false
    };

    static ZONES_NO_INTERNET = ['isolated', 'quarantine'];

    static MOCK_BLOCKED_DOMAINS = {
        'guest': ['facebook.com', 'twitter.com', 'instagram.com', 'tiktok.com'],
        'iot': [],
        'isolated': ['*'],
        'quarantine': ['*'],
        'dmz': [],
        'infrastructure': [],
        'trusted': []
    };

    static WHITELISTED_DOMAINS = {
        'guest': [], 'iot': [], 'isolated': [], 'quarantine': [],
        'dmz': [], 'infrastructure': [], 'trusted': []
    };

    static matrixKey(zone) {
        const canonical = (typeof ConfigOptions !== 'undefined' && ConfigOptions.canonicalZone)
            ? ConfigOptions.canonicalZone(zone)
            : ((zone || 'isolation').toLowerCase());
        return canonical === 'isolation' ? 'isolated' : canonical;
    }

    static canonicalZone(zone) {
        return (typeof ConfigOptions !== 'undefined' && ConfigOptions.canonicalZone)
            ? ConfigOptions.canonicalZone(zone)
            : ((zone || 'isolation').toLowerCase());
    }

    static zoneLabel(zone) {
        if (typeof ConfigOptions !== 'undefined' && ConfigOptions.zoneLabelSync) {
            return ConfigOptions.zoneLabelSync(zone);
        }
        const id = VMConfig.canonicalZone(zone);
        return id.charAt(0).toUpperCase() + id.slice(1);
    }

    static getZoneCompat(srcZone, dstZone) {
        return VMConfig.ZONE_COMPAT[`${srcZone},${dstZone}`] ?? false;
    }

    static getDomainBlocked(zone) {
        return VMConfig.MOCK_BLOCKED_DOMAINS[zone] || [];
    }

    static getDomainWhitelisted(zone) {
        return VMConfig.WHITELISTED_DOMAINS[zone] || [];
    }

    static hasInternetAccess(zone) {
        return !VMConfig.ZONES_NO_INTERNET.includes(zone);
    }

    static async loadFromApi() {
        try {
            if (window.MockDataService?.useMockData) {
                return await VMConfig._loadFromMock();
            }
            return await VMConfig._loadFromBackend();
        } catch {
            return false;
        }
    }

    static async _loadFromMock() {
        const mockService = window.MockDataService;

        VMConfig.MOCK_BLOCKED_DOMAINS = {
            'guest': ['facebook.com', 'twitter.com', 'instagram.com', 'tiktok.com'],
            'iot': [], 'isolated': ['*'], 'quarantine': ['*'],
            'dmz': [], 'infrastructure': [], 'trusted': []
        };
        VMConfig.WHITELISTED_DOMAINS = {
            'guest': [], 'iot': [], 'isolated': [], 'quarantine': [],
            'dmz': [], 'infrastructure': [], 'trusted': []
        };

        const vmData = await mockService.fetch('vm-browser', '/admin/api/vm/zone-compatibility');
        if (vmData?.zone_compatibility) {
            VMConfig.ZONE_COMPAT = vmData.zone_compatibility;
        }
        if (Array.isArray(vmData?.zones_no_internet)) {
            VMConfig.ZONES_NO_INTERNET = vmData.zones_no_internet;
        }

        const dnsData = await mockService.fetch('dns-filter-domains', '/admin/api/dns-filter/domains');
        if (dnsData?.domains && Array.isArray(dnsData.domains)) {
            VMConfig._mergeCustomDomains(dnsData.domains);
        }

        return true;
    }

    static async _loadFromBackend() {
        let data;
        try {
            data = await window.APIClient.get('/vm/zone-compatibility', { silentError: true });
        } catch (_err) {
            return false;
        }

        if (data?.zone_compatibility) {
            VMConfig.ZONE_COMPAT = data.zone_compatibility;
        }
        if (Array.isArray(data?.zones_no_internet)) {
            VMConfig.ZONES_NO_INTERNET = data.zones_no_internet;
        }
        if (data?.blocked_domains_by_zone) {
            for (const [zone, domains] of Object.entries(data.blocked_domains_by_zone)) {
                if (!VMConfig.MOCK_BLOCKED_DOMAINS[zone]) {
                    VMConfig.MOCK_BLOCKED_DOMAINS[zone] = [];
                }
                for (const d of domains) {
                    if (!VMConfig.MOCK_BLOCKED_DOMAINS[zone].includes(d)) {
                        VMConfig.MOCK_BLOCKED_DOMAINS[zone].push(d);
                    }
                }
            }
        }
        if (data?.whitelisted_domains_by_zone) {
            for (const [zone, domains] of Object.entries(data.whitelisted_domains_by_zone)) {
                if (!VMConfig.WHITELISTED_DOMAINS[zone]) {
                    VMConfig.WHITELISTED_DOMAINS[zone] = [];
                }
                for (const d of domains) {
                    if (!VMConfig.WHITELISTED_DOMAINS[zone].includes(d)) {
                        VMConfig.WHITELISTED_DOMAINS[zone].push(d);
                    }
                }
            }
        }
        return true;
    }

    static _mergeCustomDomains(domains) {
        const allZones = Object.keys(VMConfig.MOCK_BLOCKED_DOMAINS);

        for (const entry of domains) {
            const domain = entry.domain;
            const listType = entry.list_type;
            const rawZoneId = entry.zone_id;

            let targetZones;
            if (!rawZoneId) {
                targetZones = allZones;
            } else {
                const zoneName = rawZoneId.replace(/^zone-/, '');
                targetZones = [zoneName];
            }

            for (const zone of targetZones) {
                if (listType === 'blacklist') {
                    if (!VMConfig.MOCK_BLOCKED_DOMAINS[zone]) {
                        VMConfig.MOCK_BLOCKED_DOMAINS[zone] = [];
                    }
                    if (!VMConfig.MOCK_BLOCKED_DOMAINS[zone].includes(domain)) {
                        VMConfig.MOCK_BLOCKED_DOMAINS[zone].push(domain);
                    }
                } else if (listType === 'whitelist') {
                    if (!VMConfig.WHITELISTED_DOMAINS[zone]) {
                        VMConfig.WHITELISTED_DOMAINS[zone] = [];
                    }
                    if (!VMConfig.WHITELISTED_DOMAINS[zone].includes(domain)) {
                        VMConfig.WHITELISTED_DOMAINS[zone].push(domain);
                    }
                }
            }
        }
    }
}

window.VMConfig = VMConfig;
