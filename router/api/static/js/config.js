'use strict';

const GADNET_CONFIG = Object.freeze({
    TIMEOUTS: Object.freeze({
        CSRF_FETCH: 10000,
        TOKEN_REFRESH: 15000,
        API_CALL: 30000,
        WEBAUTHN: 60000,
        UI_DELAY: 1000,
        AUTO_REFRESH: 30000,
        STATUS_CHECK: 10000,
        SESSION_WARNING: 300000,
        REVEAL_HIDE: 10000
    }),

    LIMITS: Object.freeze({
        PIN_LENGTH: 6,
        TOKEN_MAX_LENGTH: 256,
        SSID_MAX_LENGTH: 32,
        PASSWORD_MIN_LENGTH: 8,
        PASSWORD_MAX_LENGTH: 63,
        DEVICE_NAME_MAX: 64,
        ZONE_NAME_MIN: 2,
        ZONE_NAME_MAX: 20,
        MAC_ADDRESS_LENGTH: 17,
        VLAN_ID_MIN: 1,
        VLAN_ID_MAX: 4094
    }),

    PATTERNS: Object.freeze({
        MAC_ADDRESS: '^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$',
        IP_ADDRESS: '^(\\d{1,3}\\.){3}\\d{1,3}$',
        CIDR_SUBNET: '^(\\d{1,3}\\.){3}\\d{1,3}/\\d{1,2}$',
        ZONE_ID: '^[a-z][a-z0-9_]{1,19}$',
        SSID: '^[\\x20-\\x7E]{1,32}$',
        HOSTNAME: '^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$'
    }),

    UI: Object.freeze({
        TOAST_DURATION: 5000,
        ANIMATION_DURATION: 300,
        SKELETON_MIN_TIME: 500,
        MAX_RETRY_ATTEMPTS: 3,
        DEBOUNCE_DELAY: 300
    }),

    SECURITY: Object.freeze({
        CSRF_CACHE_DURATION: 3000000,
        CSRF_MIN_LENGTH: 16,
        MAX_LOGIN_ATTEMPTS: 5,
        LOCKOUT_DURATION: 300000
    }),

    ENDPOINTS: Object.freeze({
        CSRF_TOKEN: '/auth/csrf-token',
        LOGIN: '/auth/login',
        LOGOUT: '/auth/logout',
        ZONES: '/admin/api/zones',
        DEVICES: '/admin/api/devices',
        WIFI_CONFIG: '/wifi/config',
        WIFI_STATUS: '/wifi/status',
        CREDENTIALS: '/admin/api/credentials',
        SETUP_QR: '/admin/api/generate-setup-qr'
    }),

    VERSION: (typeof document !== 'undefined'
        && document.querySelector('meta[name="frontend-version"]')?.content) || ''
});

if (typeof window !== 'undefined') {
    window.GADNET_CONFIG = GADNET_CONFIG;
}

