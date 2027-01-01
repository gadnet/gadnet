(function () {
    'use strict';

    const ICON_BASE = '/static/images/icons/';

    function buildPngIcon(name, alt, size) {
        const pxBucket = size || 24;
        const img = document.createElement('img');
        img.src = ICON_BASE + pxBucket + '/' + name + '.png';
        img.className = 'icon-png';
        if (alt && alt.length > 0) {
            img.alt = alt;
        } else {
            img.alt = '';
            img.setAttribute('aria-hidden', 'true');
        }
        img.width = pxBucket;
        img.height = pxBucket;
        return img;
    }

    function buildCountryChip(code) {
        const span = document.createElement('span');
        span.className = 'country-chip';
        span.textContent = (code && code.length === 2) ? code.toUpperCase() : '??';
        span.setAttribute('aria-hidden', 'true');
        return span;
    }

    function _(key, fallback, params) {
        if (typeof window.t === 'function') return window.t(key, fallback, params);
        return String(fallback).replace(/\{(\w+)\}/g, (m, n) => (params && n in params ? String(params[n]) : m));
    }

    const PLATFORM_REMINDERS = {
        'ios': {
            type: 'critical',
            get title() { return _('setup.reminders.ios.title', 'Did you enable certificate trust?'); },
            get message() { return _('setup.reminders.ios.message', 'On iOS you must also go to: Settings → General → About → Certificate Trust Settings → Enable GADNET'); },
            iconName: 'alert-circle',
            get iconAlt() { return _('setup.reminders.warningAlt', 'Warning'); }
        },
        'android': {
            type: 'warning',
            get title() { return _('setup.reminders.android.title', 'Browsers only'); },
            get message() { return _('setup.reminders.android.message', 'On Android 7.0+ this certificate only works in web browsers, not in apps.'); },
            iconName: 'info',
            get iconAlt() { return _('setup.reminders.infoAlt', 'Information'); }
        },
        'macos': {
            type: 'info',
            get title() { return _('setup.reminders.macos.title', 'Set “Always Trust”'); },
            get message() { return _('setup.reminders.macos.message', 'Double-click the certificate in Keychain and set trust to “Always Trust”.'); },
            iconName: 'info',
            get iconAlt() { return _('setup.reminders.infoAlt', 'Information'); }
        },
        'linux': {
            type: 'info',
            get title() { return _('setup.reminders.linux.title', 'Run update-ca-certificates'); },
            get message() { return _('setup.reminders.linux.message', 'Make sure you ran: sudo update-ca-certificates (or update-ca-trust on Fedora/RHEL).'); },
            iconName: 'info',
            get iconAlt() { return _('setup.reminders.infoAlt', 'Information'); }
        }
    };

    window.GadnetIcons = {
        buildPngIcon: buildPngIcon,
        buildCountryChip: buildCountryChip,
        PLATFORM_REMINDERS: PLATFORM_REMINDERS
    };
})();
