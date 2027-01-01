'use strict';

(function () {
    window.GadnetDataPrefetchManifest = {
        '/admin': [
            { path: '/dashboard/aggregated', swrKey: 'dashboard:aggregated:resp' }
        ],
        '/admin/devices': [
            { path: '/devices/stats', swrKey: 'devices:stats', tabs: ['network'] },
            { path: '/devices', swrKey: 'devices:list:resp', storage: 'session', tabs: ['network'] }
        ],
        '/admin/users': [
            { path: '/users/stats', swrKey: 'users:stats', tabs: ['accounts'] },
            { path: '/admin/api/users', swrKey: 'users:list',
              storage: 'session', absolute: true }
        ],
        '/admin/active-sessions': [
            { path: '/session-policies/stats', swrKey: 'sessions:stats' }
        ],
        '/admin/settings': [
            { path: '/settings/sections', swrKey: 'settings:sections:resp' }
        ],
        '/admin/plugins': [
            { path: '/plugins', swrKey: 'plugins:list' }
        ],
        '/admin/wifi': [
            { path: '/wifi/status', swrKey: 'wifi:status:resp' },
            { path: '/wifi/stations', swrKey: 'wifi:stations:resp', storage: 'session' }
        ],
        '/admin/sni-mode': [
            { path: '/admin/api/sni-mode', swrKey: 'snimode:state:resp', absolute: true }
        ],
        '/admin/dns-filter': [
            { path: '/dns-filter/sources', swrKey: 'dnsfilter:rules:resp', tabs: ['sources'] },
            { path: '/dns-filter/categories', swrKey: 'dnsfilter:categories:resp', tabs: ['categories'] },
            { path: '/dns-filter/conditional/rules', swrKey: 'dnsfilter:conditional:resp', tabs: ['conditional'] }
        ],
        '/admin/connection-rules': [
            { path: '/network-map/devices', swrKey: 'connrules:devices:resp' },
            { path: '/network-map/connections', swrKey: 'connrules:list:resp' }
        ],
        '/admin/printing': [
            { path: '/printing/status', swrKey: 'printing:status' },
            { path: '/printing/devices', swrKey: 'printing:devices:resp' },
            { path: '/printing/config', swrKey: 'printing:config' },
            { path: '/printing/jobs', swrKey: 'printing:jobs:resp' }
        ],
        '/admin/anomaly': [
            { path: '/admin/api/anomaly/stats', swrKey: 'anomaly:stats:resp', absolute: true, tabs: ['events', 'training'] },
            { path: '/admin/api/anomaly/alerts?limit=50', swrKey: 'anomaly:alerts:resp', absolute: true, tabs: ['events'] },
            { path: '/admin/api/anomaly/ips/config', swrKey: 'anomaly:ips:config:resp', absolute: true, tabs: ['settings'] },
            { path: '/admin/api/anomaly/ips/blocked', swrKey: 'anomaly:ips:blocked:resp', absolute: true, tabs: ['events'] }
        ],
        '/admin/credentials': [
            { path: '/credentials', swrKey: 'credentials:list:resp', storage: 'session' }
        ],
        '/admin/audit-logs': [
            { path: '/admin/api/audit/logs?limit=50&offset=0', swrKey: 'audit:recent',
              storage: 'session', absolute: true }
        ],
        '/admin/pqc-status': [
            { path: '/pqc/status', swrKey: 'pqc:status' }
        ],
        '/admin/roles': [
            { path: '/roles', swrKey: 'roles:list' }
        ],
        '/admin/network-access': [
            { path: '/network-access', swrKey: 'netaccess:settings' }
        ],
        '/admin/smart-home': [
            { path: '/smart-home/status', swrKey: 'smarthome:status' },
            { path: '/smart-home/devices?candidates=true', swrKey: 'smarthome:devices' }
        ],
        '/admin/ai-access': [
            { path: '/ai-access', swrKey: 'ai-access:policy' }
        ],
        '/admin/internet-access': [
            { path: '/internet-access', swrKey: 'internet-access:policy' }
        ],
        '/admin/session-policies': [
            { path: '/session-policies/stats', swrKey: 'sessions:stats' },
            { path: '/admin/session-policies/list', swrKey: 'policies:list', absolute: true }
        ]
    };
    window.GadnetDataPrefetchManifest['/admin/'] =
        window.GadnetDataPrefetchManifest['/admin'];

    window.GadnetDataPrefetchTab = function (url) {
        const fragment = url.hash.slice(1);
        switch (url.pathname.replace(/\/+$/, '')) {
            case '/admin/devices':
                return fragment === 'shared' ? 'shared' : 'network';
            case '/admin/users':
                return fragment === 'guardian' ? 'messages' : /^users-(access|messages)-panel$/.exec(fragment)?.[1] || 'accounts';
            case '/admin/dns-filter':
                if (fragment.startsWith('conditional-')) return fragment === 'conditional-rules' ? 'conditional' : fragment;
                return url.searchParams.get('tab') || fragment || 'statistics';
            case '/admin/anomaly':
                return fragment.includes('settings') ? 'settings' : fragment === 'training' || fragment.includes('model') ? 'training' : 'events';
            default:
                return '';
        }
    };
})();
