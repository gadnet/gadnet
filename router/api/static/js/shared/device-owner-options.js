(function () {
    'use strict';

    const NONE = '__none__';
    const t = (key, fallback) => (typeof window._ === 'function' ? window._(key, fallback) : fallback);

    function currentUsername() {
        const probe = window.SharedAuthService && window.SharedAuthService._lastAuthProbeOk;
        return (probe && probe.user && probe.user.username) || null;
    }

    function labelFor(user, me) {
        let label = user.display_name ? `${user.display_name} (${user.username})` : user.username;
        if (me && user.username === me) label += ' - ' + t('devices.owner.me', 'me');
        const roles = Array.isArray(user.policy_roles) ? user.policy_roles : [];
        if (roles.length) label += ' [' + roles.join(', ') + ']';
        if (user.is_active === false) label += ' - ' + t('devices.owner.disabled', 'disabled');
        return label;
    }

    async function load(opts = {}) {
        let users = [];
        try {
            const data = await window.APIClient.get('/users?limit=500', { silentError: true });
            users = (data && data.users) || [];
        } catch (err) {
            if (window.DebugLogger) window.DebugLogger.error('Error loading users:', err);
        }
        if (!users.length) return null;

        const me = currentUsername();
        const sorted = users.slice().sort((a, b) => {
            if (me && a.username === me) return -1;
            if (me && b.username === me) return 1;
            return (a.display_name || a.username).localeCompare(b.display_name || b.username);
        });

        const options = [];
        if (opts.placeholder) {
            options.push({ value: '', label: t('devices.owner.choose', 'Choose a person...') });
        }
        options.push(...sorted.map(u => ({ value: u.username, label: labelFor(u, me) })));
        options.push({ value: NONE, label: t('devices.owner.noneOption', '(Nobody)') });
        return options;
    }

    function toUsername(value) {
        return value === NONE ? null : value;
    }

    async function promptZoneAndOwner(title, zoneOptions, defaultZone = 'guest') {
        const ownerOptions = await load({ placeholder: true });
        if (!ownerOptions) {
            const zone = await window.DOMBuilder.prompt(
                title,
                t('devices.register.prompt', 'Select zone for device:'),
                { type: 'select', options: zoneOptions, defaultValue: defaultZone }
            );
            return zone ? { zone, owner: undefined } : null;
        }
        const result = await window.DOMBuilder.promptFields(title, [
            {
                name: 'zone',
                label: t('devices.register.prompt', 'Select zone for device:'),
                options: zoneOptions,
                defaultValue: defaultZone,
                required: true
            },
            {
                name: 'owner',
                label: t('devices.owner.prompt', 'Whose device is this? Their DNS rules and role apply to it.'),
                options: ownerOptions,
                defaultValue: '',
                required: true
            }
        ]);
        if (!result || !result.zone || !result.owner) return null;
        return { zone: result.zone, owner: toUsername(result.owner) };
    }

    window.DeviceOwnerOptions = { NONE, load, toUsername, promptZoneAndOwner };
})();
