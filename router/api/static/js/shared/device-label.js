(function () {
    'use strict';

    function _(key, fallback) {
        if (typeof window.t === 'function') {
            const translated = window.t(key);
            if (translated && translated !== key) return translated;
        }
        return fallback;
    }

    const ICON_BASE = '/static/images/icons/';
    const DEFAULT_ICON = 'help-circle';

    const TYPE_ICONS = Object.freeze({
        mobile: 'smartphone',
        phone: 'smartphone',
        smartphone: 'smartphone',
        desktop: 'monitor',
        laptop: 'laptop',
        tablet: 'tablet',
        server: 'server',
        nas: 'hard-drive',
        router: 'router',
        switch: 'network',
        network: 'network',
        printer: 'printer',
        camera: 'camera',
        media: 'tv',
        tv: 'tv',
        console: 'gamepad',
        speaker: 'speaker',
        wearable: 'watch',
        iot: 'home',
        hub: 'home',
        sensor: 'activity',
        unknown: DEFAULT_ICON
    });

    const GENERIC_HOSTNAME = /^(?:|\*|localhost|android-[0-9a-f]+|dhcp[-_0-9]*|client[-_0-9]*|unknown|host|[0-9.]+|[a-z0-9_.-]+-(?:device|session))$/i;
    const IPV6_LIKE = /^[0-9a-f:]+$/i;

    function clean(value) {
        if (typeof value !== 'string') return '';
        return value.trim();
    }

    function isGenericHostname(hostname, ip) {
        const h = clean(hostname).replace(/\.$/, '');
        if (!h) return true;
        if (ip && h.toLowerCase() === String(ip).trim().toLowerCase()) return true;
        if (GENERIC_HOSTNAME.test(h)) return true;
        if (h.indexOf(':') >= 0 && IPV6_LIKE.test(h)) return true;
        return false;
    }

    function macShort(mac) {
        const m = clean(mac);
        return m.length >= 5 ? m.slice(-5) : m;
    }

    function pick(device, keys) {
        for (const key of keys) {
            const v = clean(device && device[key]);
            if (v) return v;
        }
        return '';
    }

    function identityOf(device) {
        return device && typeof device.identity === 'object' && device.identity
            ? device.identity
            : null;
    }

    function label(device) {
        if (!device || typeof device !== 'object') {
            return _('device.label.unknown', 'Unknown device');
        }
        const identity = identityOf(device);
        if (identity && clean(identity.name)) return clean(identity.name);

        const explicit = pick(device, ['name', 'display_name', 'device_name', 'custom_name']);
        if (explicit) return explicit;

        const ip = pick(device, ['ip_address', 'ip']);
        const hostname = pick(device, ['hostname']);
        if (hostname && !isGenericHostname(hostname, ip)) return hostname;
        const mdns = pick(device, ['mdns_name']);
        if (mdns && !isGenericHostname(mdns, ip)) return mdns;

        const mac = pick(device, ['mac_address', 'mac', 'device_mac']);
        const vendor = pick(device, ['vendor', 'nic_vendor']);
        const suffix = macShort(mac);
        if (vendor) return suffix ? vendor + ' ' + suffix : vendor;
        if (suffix) {
            return _('device.label.deviceSuffix', 'Device {suffix}').replace('{suffix}', suffix);
        }
        if (ip) return ip;
        return _('device.label.unknown', 'Unknown device');
    }

    function iconName(device) {
        if (!device || typeof device !== 'object') return DEFAULT_ICON;
        const identity = identityOf(device);
        const served = clean(device.icon) || (identity ? clean(identity.icon) : '');
        if (served) return served;
        const type = (pick(device, ['device_type']) || (identity ? clean(identity.device_type) : '') || 'unknown').toLowerCase();
        return TYPE_ICONS[type] || DEFAULT_ICON;
    }

    function iconSrc(device, size) {
        return ICON_BASE + (size || 24) + '/' + iconName(device) + '.png';
    }

    function iconEl(device, size, alt) {
        if (window.GadnetIcons && typeof window.GadnetIcons.buildPngIcon === 'function') {
            return window.GadnetIcons.buildPngIcon(iconName(device), alt || '', size || 24);
        }
        const img = document.createElement('img');
        img.src = iconSrc(device, size);
        img.className = 'icon-png';
        img.width = size || 24;
        img.height = size || 24;
        img.alt = alt || '';
        if (!alt) img.setAttribute('aria-hidden', 'true');
        return img;
    }

    const IDENTITY_SOURCE_LABELS = Object.freeze({
        get nmap() { return _('devices.source.nmap', 'nmap OS scan'); },
        get user_agent() { return _('devices.source.browser', 'browser'); },
        get dhcp_param_list() { return _('devices.source.dhcpFingerprint', 'DHCP fingerprint'); },
        get dhcp_param_list_prefix() { return _('devices.source.dhcpFingerprint', 'DHCP fingerprint'); },
        get dhcp_vendor_class() { return _('devices.source.dhcpVendorClass', 'DHCP vendor class'); },
        mdns: 'mDNS',
        get hostname() { return _('devices.source.hostname', 'hostname'); }
    });

    function describeOs(record) {
        if (!record || !clean(record.os)) return '';
        const details = [];
        const source = IDENTITY_SOURCE_LABELS[record.identity_source];
        if (source) details.push(source);
        const confidence = Number(record.identity_confidence);
        if (Number.isFinite(confidence) && confidence > 0) {
            details.push(Math.round(confidence * 100) + '%');
        }
        const os = clean(record.os);
        return details.length ? os + ' (' + details.join(', ') + ')' : os;
    }

    function filterKey(device) {
        if (!device) return '';
        if (device.device_uuid) return String(device.device_uuid).toLowerCase();
        const mac = pick(device, ['mac_address', 'mac', 'device_mac']);
        return mac ? mac.toLowerCase().replace(/-/g, ':') : '';
    }

    window.GadnetDeviceLabel = Object.freeze({
        label: label,
        filterKey: filterKey,
        describeOs: describeOs,
        iconName: iconName,
        iconSrc: iconSrc,
        iconEl: iconEl,
        macShort: macShort,
        isGenericHostname: isGenericHostname,
        TYPE_ICONS: TYPE_ICONS
    });
})();
