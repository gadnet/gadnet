'use strict';

(() => {
    const locale = document.documentElement.lang || 'en';
    const polish = locale.toLowerCase().startsWith('pl');
    const tr = (pl, en) => polish ? pl : en;
    const byId = id => document.getElementById(id);
    const all = selector => [...document.querySelectorAll(selector)];
    const state = { dashboard: null, devices: null, switchMacs: new Set(), users: [], zones: [], logs: null, routerLogs: null, policies: null, rules: null };
    const dateOptions = { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' };
    const refreshInterval = 30_000;
    const readTimes = {};
    const readFailures = new Set();
    const translations = (key, fallback) => window.t?.(key, fallback) || fallback;
    const labels = {
        desktop: [tr("Komputery", "Computers"), 'monitor'], laptop: [tr("Komputery", "Computers"), 'laptop'],
        computer: [tr("Komputery", "Computers"), 'monitor'], mobile: [tr("Telefony", "Phones"), 'smartphone'],
        phone: [tr("Telefony", "Phones"), 'smartphone'], smartphone: [tr("Telefony", "Phones"), 'smartphone'],
        tablet: [tr("Tablety", "Tablets"), 'tablet'], camera: [tr("Kamery", "Cameras"), 'camera'],
        printer: [tr("Drukarki", "Printers"), 'printer'], tv: [tr("Telewizory", "Televisions"), 'tv'],
        server: [tr("Serwery i dyski sieciowe", "Servers and network storage"), 'server'], network: [tr("Sprzęt sieciowy", "Networking equipment"), 'router'],
        switch: [tr('Przełączniki', 'Switches'), 'network'],
        router: [tr("Sprzęt sieciowy", "Networking equipment"), 'router'], sensor: ['Smart Home', 'activity'],
        iot: ['Smart Home', 'cpu'], lock: ['Smart Home', 'lock'],
    };
    const routerLogLabels = new Map([
        ['update_applied', tr('Zainstalowano aktualizację', 'Update installed')],
        ['update_commit_failed', tr('Nie udało się zakończyć aktualizacji', 'Update could not be completed')],
        ['update_rollback_requested', tr('Zlecono wycofanie aktualizacji', 'Update rollback requested')],
        ['system:reboot', tr('Restart routera', 'Router reboot')],
        ['system:shutdown', tr('Wyłączenie routera', 'Router shutdown')],
        ['system:restart_app:intent', tr('Zlecono restart usługi GADNET', 'GADNET service restart requested')],
        ['system_config:update', tr('Zmieniono ustawienia systemu', 'System settings changed')],
        ['service_restarted', tr('Uruchomiono usługę ponownie', 'Service restarted')],
        ['manual_backup_requested', tr('Zlecono wykonanie kopii zapasowej', 'Backup requested')],
        ['dns_apply_failed', tr('Nie udało się zastosować ustawień DNS', 'DNS settings could not be applied')],
        ['ip_spoof', tr('Wykryto podszywanie się pod adres IP', 'IP spoofing detected')],
        ['device_isolated', tr('Odizolowano urządzenie', 'Device isolated')],
    ]);
    const routineRouterEvents = new Set(['tls_handshake', 'api_access', 'perf:admin_slowlog', 'metric', 'auth_success']);
    const importantRouterLevels = new Set(['high', 'critical', 'error']);
    const actions = {
        'add-person': '/admin/users?action=add',
        'block-domain': '/admin/dns-filter?tab=custom&action=add-domain',
        'guest-wifi': '/admin/wifi',
    };
    let pulseZone = 'all', deviceZone = 'all', grouping = 'type';
    const trail = [];
    const guardianTitle = tr('Prośby o odblokowanie', 'Unblock requests');
    let guardianRequests = null;
    let guardianReadFailed = false;
    let guardianRead;
    const collator = new Intl.Collator(locale, {numeric: true, sensitivity: 'base'});

    function el(tag, className = '', value) {
        const node = document.createElement(tag);
        node.className = className;
        if (value !== undefined) node.textContent = value;
        return node;
    }
    function button(text, className, activate) {
        const node = el('button', className, text);
        node.type = 'button';
        node.addEventListener('click', activate);
        return node;
    }
    function profileCard(className, openProfile) {
        const card = el('article', className);
        card.addEventListener('click', event => {
            if (!event.target.closest('a, button')) openProfile();
        });
        return card;
    }
    function link(text, href, className = 'aura-btn aura-btn-ghost') {
        const node = el('a', className, text);
        node.href = href;
        return node;
    }
    function image(name) {
        const img = el('img');
        img.alt = '';
        img.width = img.height = 22;
        img.src = '/static/images/icons/24/' + name + '.png';
        return img;
    }
    function fact(label, value) {
        const row = el('div', 'aura-fact-row');
        row.append(el('span', '', label), el('strong', '', value ?? '—'));
        return row;
    }
    function deviceMetaRow(label, value, openProfile) {
        const row = el('div', 'aura-live-device-meta-row');
        const detail = el('dd');
        if (openProfile) {
            const control = button(value, 'aura-meta-plain-link', openProfile);
            control.setAttribute('aria-label', label + ': ' + value);
            detail.append(control);
        } else {
            detail.textContent = value;
        }
        row.append(el('dt', '', label), detail);
        return row;
    }
    function dateValue(value) {
        if (!value) return null;
        const date = new Date(value);
        return Number.isFinite(date.getTime()) ? date : null;
    }

    function readingText(time, stale = false) {
        const date = dateValue(time);
        if (!date) return '';
        return (stale ? tr('Ostatni udany odczyt: ', 'Last successful reading: ')
            : tr('Odczyt: ', 'Reading: ')) + window.GadnetFormat.dateTime(date, dateOptions);
    }

    const expiredReading = (time, maxAge = 3 * refreshInterval) => Boolean(time && Date.now() - time > maxAge);
    const staleReading = key => readFailures.has(key) || expiredReading(readTimes[key]);
    function eventRow(item) {
        const type = item.event_type || item.type;
        const label = item.description || (type ? String(type).replaceAll('_', ' ') : tr('Zdarzenie', 'Event'));
        const row = el('div', 'aura-fact-row');
        const date = dateValue(item.timestamp || item.first_timestamp || item.created_at);
        const time = el('time', 'aura-live-event-time', date ? window.GadnetFormat.dateTime(date, dateOptions) : '—');
        if (date) time.dateTime = date.toISOString();
        row.append(el('span', '', label), time);
        return row;
    }
    function uptimeLabel(seconds, fallback) {
        if (!Number.isFinite(seconds) || seconds < 0) {
            const durations = [...String(fallback || '').matchAll(/(\d+)\s*(d(?:ays?)?|h(?:ours?)?|m(?:inutes?)?)\b/gi)];
            if (!durations.length) return '—';
            const scale = {d: 86400, h: 3600, m: 60};
            seconds = durations.reduce((sum, [, count, unit]) => sum + Number(count) * scale[unit[0].toLowerCase()], 0);
        }
        const days = Math.floor(seconds / 86400);
        const hours = Math.floor(seconds % 86400 / 3600);
        const minutes = Math.floor(seconds % 3600 / 60);
        return [['day', days], ['hour', hours], ['minute', minutes]]
            .filter(([unit, value]) => value || unit === 'minute')
            .map(([unit, value]) => window.GadnetFormat.number(value, {style: 'unit', unit, unitDisplay: 'short'}))
            .join(' ');
    }
    function section(title, ...nodes) {
        const result = el('section', 'aura-profile-section');
        result.append(el('h3', '', title), ...nodes);
        return result;
    }
    const format = value => Number.isFinite(value) ? window.GadnetFormat.number(value) : '—';
    const list = value => Array.isArray(value) ? value : [];
    const ratio = (value, total) => Number.isFinite(value) && Number.isFinite(total) && total > 0
        ? Math.max(0, Math.min(100, 100 * value / total))
        : 0;
    const nameOf = device => device.name || device.device_name || device.hostname || device.mac_address || tr("Urządzenie", "Device");
    const ownerOf = key => state.users.find(user => user.username === key)?.display_name || key || tr("Bez właściciela", "Unassigned");
    const zoneOf = key => state.zones.find(zone => (zone.zone_id || zone.id) === key);
    const zoneName = key => zoneOf(key)?.zone_name || zoneOf(key)?.name || key || '—';
    const deviceType = device => state.switchMacs.has(macKey(device.mac_address)) ? 'switch' : device.device_type;
    function typeOf(device) {
        const type = deviceType(device);
        return Object.hasOwn(labels, type) ? labels[type] : [tr('Pozostałe urządzenia', 'Other devices'), 'hard-drive'];
    }
    const profileTypeLabel = device => deviceType(device) === 'switch' ? tr('Przełącznik', 'Switch') : typeOf(device)[0];
    const online = device => device.is_online ?? device.online ?? device.status === 'connected';
    const blocked = device => device.blocked === true || device.status === 'blocked';
    const devicesPath = device => '/admin/devices?mac=' + encodeURIComponent(device.mac_address || '');
    const policyPath = '/admin/internet-access';
    const quarantineZone = 'isolation';
    const viewPaths = new Map([['pulse', 'home'], ['people', 'people'], ['devices', 'devices'], ['shield', 'protection'], ['router', 'router']]);
    const viewTabs = all('.aura-dock [data-aura-view]');
    function viewFromUrl() {
        const tab = new URLSearchParams(window.location.search).get('tab');
        return [...viewPaths].find(([, path]) => path === tab)?.[0] || 'pulse';
    }

    function showView(name, updateUrl = true) {
        if (!viewPaths.has(name)) return;
        if (updateUrl) {
            const url = new URL(window.location.href);
            if (name === 'pulse') url.searchParams.delete('tab');
            else url.searchParams.set('tab', viewPaths.get(name));
            if (url.href !== window.location.href) window.history.pushState(null, '', url);
        }
        viewTabs.forEach(tab => {
            const active = tab.dataset.auraView === name;
            tab.classList.toggle('is-active', active);
            tab.setAttribute('aria-selected', String(active));
            tab.tabIndex = active ? 0 : -1;
        });
        all('.aura-view').forEach(view => { view.hidden = view.id !== 'aura-view-' + name; });
        window.scrollTo(0, 0);
        if (name === 'pulse') {
            refreshGuardianRequests();
            refreshActivity();
        }
        if (name === 'router') refreshRouterActivity();
        if (name === 'shield') {
            loadProtection();
            loadPolicyRules();
            loadConnectionRules();
        }
    }
    const sheet = byId('aura-right-sheet');
    const contents = byId('aura-profile-content');
    function closeSheet() {
        const guardianOpen = trail.at(-1)?.[0] === 'guardian';
        sheet.classList.remove('is-open');
        sheet.setAttribute('aria-hidden', 'true');
        byId('aura-right-backdrop').hidden = true;
        trail.length = 0;
        contents.replaceChildren();
        if (guardianOpen) {
            byId(byId('aura-guardian-attention').hidden ? 'aura-refresh' : 'aura-guardian-open').focus();
        }
    }
    function theme(mode) {
        const dark = mode === 'cosmos';
        const scheme = dark ? 'dark' : 'light';
        document.documentElement.dataset.auraTheme = mode;
        document.documentElement.dataset.theme = scheme;
        const colorScheme = document.querySelector('meta[name="color-scheme"]');
        const themeColor = document.querySelector('meta[name="theme-color"]');
        if (colorScheme) colorScheme.content = scheme;
        if (themeColor) themeColor.content = dark ? '#070c16' : '#f2efe8';
        byId('aura-theme-name').textContent = dark ? tr("Styl: Nocny Kosmos", "Theme: Midnight") : tr("Styl: Piaskowy", "Theme: Sand");
    }
    theme(document.documentElement.dataset.auraTheme);

    function deviceAction(device) {
        const action = button(blocked(device) ? tr("Zarządzaj urządzeniem", "Manage device") : tr("Zablokuj", "Block"), 'aura-mini-action', () => {
            if (blocked(device) || !window.GadnetBottomBar?.showBlockDevice) {
                location.assign(pageLink('/admin/devices', {search: device.mac_address}));
            } else {
                window.GadnetBottomBar.showBlockDevice(device.mac_address, nameOf(device), action);
            }
        });
        action.dataset.variant = blocked(device) ? 'ok' : 'danger';
        return action;
    }

    function deviceCard(device) {
        const openProfile = () => open('device', device);
        const card = profileCard('aura-device-card' + (blocked(device) ? ' is-blocked' : ''), openProfile);
        const header = el('div', 'aura-device-top');
        const icon = el('span', 'aura-device-icon');
        icon.append(image(typeOf(device)[1]));
        const status = blocked(device) ? tr("Zablokowane", "Blocked") : online(device) ? tr("W sieci", "Online") : tr("Poza siecią", "Offline");
        header.append(icon, el('span', 'aura-online-tag' + (blocked(device) ? ' is-blocked' : online(device) ? '' : ' is-offline'), status));
        const meta = el('dl', 'aura-device-meta-clean aura-live-device-meta');
        meta.append(
            deviceMetaRow(tr('Właściciel', 'Owner'), ownerOf(device.owner), device.owner ? () => open('user', device.owner) : null),
            deviceMetaRow(tr('Strefa', 'Zone'), zoneName(device.zone), device.zone ? () => open('zone', device.zone) : null),
        );
        const footer = el('div', 'aura-card-inline-actions');
        footer.append(deviceAction(device), button(tr("Panel urządzenia →", "Device profile →"), 'aura-meta-plain-link', openProfile));
        card.append(header,
            button(nameOf(device), 'aura-device-title', openProfile),
            el('p', 'aura-device-sub', [device.manufacturer, device.model, device.ip_address].filter(Boolean).join(' · ')),
            meta, footer);
        return card;
    }

    function personCard(user) {
        const devices = (state.devices || []).filter(device => device.owner === user.username);
        const openProfile = () => open('user', user.username);
        const card = profileCard('aura-person-card', openProfile);
        const head = el('div', 'aura-person-head');
        const name = ownerOf(user.username);
        const initials = name.split(/\s+/).slice(0, 2).map(part => part[0]).join('');
        head.append(el('span', 'aura-avatar', initials), button(name, 'aura-meta-plain-link', openProfile));
        const footer = el('div', 'aura-card-inline-actions');
        footer.append(link(tr("Dostęp do internetu", "Internet access"), accessPath('user', user.username), 'aura-mini-action'),
            button(tr("Panel osoby →", "Person profile →"), 'aura-meta-plain-link', openProfile));
        card.append(head, el('p', 'aura-sub', state.devices ? tr('Przypisane urządzenia: ', 'Assigned devices: ') + format(devices.length) : '—'), footer);
        return card;
    }

    function zoneCard(zone) {
        const id = zone.zone_id || zone.id;
        const card = button('', 'aura-room-tile', () => open('zone', id));
        const devices = state.devices?.filter(device => device.zone === id);
        const head = el('div', 'aura-room-top');
        head.append(image('network'), internetBadge(zone.internet_effective?.state));
        card.append(head, el('strong', 'aura-room-name', zoneName(id)), el('span', 'aura-room-desc', zone.description || ''),
            el('span', 'aura-room-foot', tr("Urządzenia: ", "Devices: ") + format(devices?.length)));
        return card;
    }

    const inventorySignatures = new Map();
    function renderInventoryCards(id, data, build) {
        const signature = JSON.stringify(data);
        if (signature === inventorySignatures.get(id)) return;
        inventorySignatures.set(id, signature);
        byId(id).replaceChildren(...build());
    }

    const internetLabel = value => ({on: tr("Internet działa", "Internet is online"), online: tr("Internet działa", "Internet is online"), off: tr("Internet zablokowany", "Internet access is blocked"),
        blocked: tr("Internet zablokowany", "Internet access is blocked"), offline: tr("Brak połączenia z internetem", "Internet is offline"), degraded: tr("Internet wymaga sprawdzenia", "Internet needs attention"),
        allowlist: tr("Tylko dozwolone usługi", "Approved services only")})[value] || tr("Stan internetu nieznany", "Internet status is unknown");
    const internetMode = value => ({on: 'on', online: 'on', off: 'off', blocked: 'off', offline: 'off',
        degraded: 'allowlist', allowlist: 'allowlist'})[value] || 'unknown';
    function internetBadge(value) {
        const badge = el('span', 'aura-room-badge', internetLabel(value));
        badge.dataset.mode = internetMode(value);
        return badge;
    }

    function renderDevices() {
        const devices = state.devices || [];
        const query = byId('aura-device-search').value.trim().toLocaleLowerCase(locale);
        const connection = byId('aura-conn-select').value;
        const pulse = devices.filter(device => pulseZone === 'all' || device.zone === pulseZone);
        const full = devices.filter(device => (deviceZone === 'all' || device.zone === deviceZone) &&
            (connection === 'all' || device.connection_type === connection) &&
            [nameOf(device), device.ip_address, device.mac_address, ownerOf(device.owner), device.manufacturer, device.model]
                .some(value => String(value || '').toLocaleLowerCase(locale).includes(query)));
        const empty = state.devices ? tr('Brak urządzeń pasujących do filtrów.', 'No devices match the filters.')
            : readFailures.has('devices') ? tr('Lista urządzeń jest niedostępna.', 'Device list is unavailable.')
                : tr('Wczytywanie urządzeń…', 'Loading devices…');
        for (const [id, rows] of [['aura-pulse-devices-grid', pulse], ['aura-devices-grid', full]]) {
            const keys = rows.map(device => [device.mac_address, nameOf(device), device.manufacturer, device.model,
                device.ip_address, device.owner, ownerOf(device.owner), device.zone, zoneName(device.zone),
                typeOf(device)[1], online(device), blocked(device)]);
            renderInventoryCards(id, rows.length ? keys : empty,
                () => rows.length ? rows.map(deviceCard) : [el('p', 'aura-sub', empty)]);
        }
        byId('aura-devices-count-label').textContent = tr("Urządzenia: ", "Devices: ") + format(state.devices && full.length) + tr(" z ", " of ") + format(state.devices?.length);
        all('[data-pulse-dev-zone="all"], [data-filter-zone="all"]').forEach(node => { node.textContent = tr("Wszystkie (", "All (") + format(state.devices?.length) + ')'; });
    }

    const macKey = value => String(value || '').toLowerCase().replaceAll('-', ':');
    let ruleDevices = new Map();
    let mappedRuleDevices = new Map();
    function indexRuleDevices(devices) {
        const index = new Map();
        for (const device of devices) {
            if (device.mac_address) index.set(macKey(device.mac_address), device);
            if (device.device_uuid) index.set(device.device_uuid.toLowerCase(), device);
        }
        return index;
    }

    function ruleDeviceLabel(rule, side) {
        const mac = rule[side + '_device'];
        const key = [rule[side + '_device_uuid']?.toLowerCase(), macKey(mac),
            ...list(rule[side + '_aliases']).map(macKey)].find(id => ruleDevices.has(id) || mappedRuleDevices.has(id));
        const mapped = mappedRuleDevices.get(key);
        const device = ruleDevices.get(key) || mapped;
        if (!device) return mac || tr('Nieznane urządzenie', 'Unknown device');

        const ip = device.ip_address || mapped?.ip_address;
        const host = device.hostname || mapped?.hostname;
        const hostname = window.GadnetDeviceLabel?.isGenericHostname(host, ip) ? '' : host;
        const name = [device.identity?.name, device.name, device.display_name, device.device_name,
            mapped?.identity?.name, mapped?.name, hostname].find(value =>
            value && value !== ip && macKey(value) !== macKey(device.mac_address) && macKey(value) !== macKey(mac));
        if (!name) return ip || mac || tr('Nieznane urządzenie', 'Unknown device');
        const details = [hostname, ip].filter(value => value && value.toLowerCase() !== name.toLowerCase());
        return details.length ? name + ' (' + details.join(' · ') + ')' : name;
    }

    const connectionActions = {allow: tr('Zezwól', 'Allow'), block: tr('Blokuj', 'Block'), log: tr('Rejestruj', 'Log')};
    const profileDate = value => {
        const date = dateValue(value);
        return date ? window.GadnetFormat.dateTime(date, dateOptions) : '—';
    };
    const pageLink = (path, params) => path + '?' + new URLSearchParams(params);
    const accessPath = (scope, target) => pageLink(policyPath, {scope, target});

    function profileData(panel, load, render, fallback = []) {
        const body = el('div', 'aura-live-profile-data');
        const status = el('p', 'aura-sub', tr('Wczytywanie…', 'Loading…'));
        status.setAttribute('role', 'status');
        body.append(...fallback, status);
        panel.append(body);
        Promise.resolve().then(load).then(result => {
            if (body.isConnected) body.replaceChildren(...render(result));
        }).catch(() => {
            if (body.isConnected) status.textContent = tr('Dane są niedostępne.', 'Data is unavailable.');
        });
    }

    function profileGroup(title, icon, ...sections) {
        const group = el('section', 'aura-live-profile-group');
        const heading = el('h3', 'aura-live-group-heading');
        const marker = el('span', 'aura-live-group-icon');
        marker.append(image(icon));
        heading.append(marker, el('span', '', title));
        const layout = el('div', 'aura-profile-columns aura-live-profile-columns');
        for (const panel of sections) {
            const oldTitle = panel.firstElementChild;
            oldTitle.replaceWith(el('h4', 'aura-live-panel-heading', oldTitle.textContent));
        }
        layout.append(...sections);
        group.append(heading, layout);
        return group;
    }

    function profileToolbar(...items) {
        const panel = el('section', 'aura-live-profile-toolbar');
        panel.append(el('h3', '', tr('Zarządzanie', 'Management')), profileActions(...items));
        return panel;
    }

    function profileActions(...items) {
        const actions = el('div', 'aura-live-profile-links');
        actions.append(...items);
        return actions;
    }

    function profileHistory(kind, id, title) {
        const panel = section(tr('Ostatnie zdarzenia', 'Recent activity'));
        profileData(panel, () => read('/timeline/' + kind + '/' + encodeURIComponent(id) + '?limit=6'), data => {
            if (!Array.isArray(data?.entries)) throw new Error('Timeline unavailable');
            return data.entries.length ? data.entries.map(eventRow)
                : [el('p', 'aura-sub', tr('Brak zdarzeń w historii.', 'No activity recorded.'))];
        });
        if (window.GadnetTimeline) panel.append(profileActions(button(tr('Pełna historia', 'Full history'),
            'aura-btn aura-btn-ghost', () => window.GadnetTimeline.openModal({kind, id, title}))));
        return panel;
    }

    async function readProfileSessions(kind, id) {
        const data = await read('/session-policies/active-sessions');
        if (!Array.isArray(data?.active_sessions)) throw new Error('Sessions unavailable');
        return data.active_sessions.filter(item => item.status === 'active' && (kind === 'device'
            ? item.device_mac && macKey(item.device_mac) === macKey(id)
            : item.username === id));
    }

    function profileSessions(kind, id, load = () => readProfileSessions(kind, id)) {
        const panel = section(tr('Aktywne sesje', 'Active sessions'));
        profileData(panel, load, rows => {
            if (!rows.length) return [el('p', 'aura-sub', tr('Brak aktywnych sesji.', 'No active sessions.'))];
            return rows.map(item => {
                const row = el('div', 'aura-live-session');
                const device = item.device_mac && state.devices?.find(entry => macKey(item.device_mac) === macKey(entry.mac_address));
                const label = kind === 'device' ? ownerOf(item.username)
                    : (device ? nameOf(device) : item.device_name || tr('Panel administracyjny', 'Admin panel'));
                row.append(kind === 'device' && item.username
                    ? button(label, 'aura-meta-plain-link', () => open('user', item.username))
                    : kind === 'user' && device ? button(label, 'aura-meta-plain-link', () => open('device', device))
                    : el('strong', '', label));
                row.append(fact(tr('Adres IP', 'IP address'), item.ip_address),
                    fact(tr('Strefa sesji', 'Session zone'), zoneName(item.zone)),
                    fact(tr('Początek sesji', 'Signed in'), profileDate(item.login_time)));
                return row;
            });
        });
        return panel;
    }

    function profileDns(panel, context) {
        if (!context || !window.PolicySummary) return;
        panel.append(el('h5', 'aura-live-panel-subheading', context.zoneId ? tr('Filtrowanie DNS w strefie', 'Zone DNS filtering') : tr('Filtrowanie DNS', 'DNS filtering')));
        window.PolicySummary.mount(panel, context);
    }

    function accessAction(scope, target) {
        return profileActions(link(tr('Edytuj dostęp i harmonogram', 'Edit access and schedule'),
            accessPath(scope, target)));
    }

    function profileSessionRules(kind, id) {
        const panel = section(tr('Zasady logowania', 'Sign-in policies'));
        const modes = {
            disabled: tr('Bez sesji użytkownika', 'No user session'),
            per_device: tr('Sesja urządzenia', 'Device session'),
            per_user: tr('Sesja użytkownika', 'User session'),
            per_user_with_schedule: tr('Sesja według harmonogramu', 'Scheduled session'),
        };
        profileData(panel, () => loadPolicyRules(), policies => {
            const rows = policies.filter(policy => kind === 'user'
                ? policy.username === id
                : policy.device_mac && macKey(policy.device_mac) === macKey(id));
            if (!rows.length) return [el('p', 'aura-sub', tr('Brak bezpośrednio przypisanych zasad.', 'No directly assigned policies.'))];
            return rows.flatMap(policy => {
                const label = kind === 'user' ? policy.device_name : ownerOf(policy.username);
                const summary = [fact(label, policy.is_active === false ? tr('Wyłączona', 'Disabled') : modes[policy.session_mode])];
                if (policy.allowed_zones?.length) summary.push(fact(tr('Dozwolone strefy', 'Allowed zones'), policy.allowed_zones.map(zoneName).join(', ')));
                return summary;
            });
        });
        panel.append(profileActions(link(tr('Zarządzaj zasadami logowania', 'Manage sign-in policies'),
            pageLink('/admin/session-policies', {[kind]: id}))));
        return panel;
    }

    function profileConnections(device) {
        const panel = section(tr('Reguły połączeń między urządzeniami', 'Device connection rules'));
        const mac = macKey(device.mac_address);
        function matches(ruleMac, uuid, aliases) {
            return mac === macKey(ruleMac) || (device.device_uuid && uuid === device.device_uuid)
                || list(aliases).some(alias => mac === macKey(alias));
        }
        profileData(panel, () => loadConnectionRules(), rules => {
            const rows = rules.filter(rule => matches(rule.from_device, rule.from_device_uuid, rule.from_aliases)
                || matches(rule.to_device, rule.to_device_uuid, rule.to_aliases));
            if (!rows.length) return [el('p', 'aura-sub', tr('Brak reguł dla tego urządzenia.', 'No rules for this device.'))];
            return rows.map(rule => {
                const side = matches(rule.from_device, rule.from_device_uuid, rule.from_aliases) ? 'to' : 'from';
                const status = rule.enforced === false ? tr('Nieegzekwowana', 'Not enforced')
                    : rule.unresolved_peers?.length ? tr('Częściowo egzekwowana', 'Partly enforced') : null;
                return fact(ruleDeviceLabel(rule, side),
                    [connectionActions[rule.effective_action], status].filter(Boolean).join(' · ') || '—');
            });
        });
        panel.append(profileActions(link(tr('Zarządzaj regułami połączeń', 'Manage connection rules'),
            pageLink('/admin/connection-rules', {device: device.mac_address}))));
        return panel;
    }

    function deviceProfile(device, title) {
        const mac = device.mac_address;
        const zone = zoneOf(device.zone);
        const type = fact(tr('Rodzaj sprzętu', 'Device type'), profileTypeLabel(device));
        type.lastElementChild.id = 'aura-profile-device-type';
        const details = section(tr('Identyfikacja i sieć', 'Identification and network'), type);
        details.classList.add('aura-live-hardware');
        const ownerRow = fact(tr('Właściciel', 'Owner'), ownerOf(device.owner));
        if (device.owner) ownerRow.lastElementChild.replaceWith(button(ownerOf(device.owner), 'aura-meta-plain-link', () => open('user', device.owner)));
        const zoneRow = fact(tr('Strefa', 'Zone'), zoneName(device.zone));
        if (zone) zoneRow.lastElementChild.replaceWith(button(zoneName(device.zone), 'aura-meta-plain-link', () => open('zone', device.zone)));
        details.append(ownerRow, zoneRow, fact(tr('Adres IP', 'IP address'), device.ip_address), fact('MAC', mac));
        const connection = {wifi: 'Wi-Fi', wired: 'Ethernet', ethernet: 'Ethernet'}[device.connection_type];
        for (const [label, value] of [
            [tr('Połączenie', 'Connection'), connection],
            [tr('Producent', 'Manufacturer'), device.manufacturer || device.vendor],
            [tr('Model', 'Model'), device.model], [tr('Nazwa hosta', 'Hostname'), device.hostname],
            [tr('System operacyjny', 'Operating system'), device.os || device.os_name],
            [tr('Pierwsze wykrycie', 'First seen'), device.first_seen && profileDate(device.first_seen)],
            [tr('Ostatnia aktywność', 'Last seen'), device.last_seen && profileDate(device.last_seen)],
        ]) {
            if (value && typeof value === 'string') details.append(fact(label, value));
        }

        const access = section(tr('Dostęp i zasady', 'Access and rules'));
        profileData(access, () => {
            if (blocked(device) || zone?.internet_access === false) return {mode: 'block_all'};
            const context = {mac};
            if (device.zone) context.zone_id = device.zone;
            return read(pageLink('/internet-access/preview', context));
        }, data => {
            const mode = {block_all: 'blocked', allowlist: 'allowlist', allow_all: 'on'}[data?.mode];
            const row = fact(tr('Reguła dostępu do internetu', 'Internet access rule'));
            const badge = internetBadge(mode);
            if (mode === 'on') badge.textContent = tr('Dostęp dozwolony', 'Access allowed');
            row.lastElementChild.replaceWith(badge);
            return [row];
        });
        profileDns(access, device.device_uuid ? {deviceUuid: device.device_uuid} : zone ? {zoneId: device.zone} : null);
        access.append(accessAction('device', mac));
        const path = devicesPath(device);
        const links = profileToolbar(deviceAction(device),
            link(tr('Przypisz właściciela', 'Assign owner'), path + '&action=owner'),
            link(tr('Zmień strefę', 'Change zone'), path + '&action=zone'),
            link(tr('Zarządzaj urządzeniem', 'Manage device'), pageLink('/admin/devices', {search: mac})));
        if (device.status === 'discovered') {
            links.lastElementChild.append(link(tr('Dodaj do sieci', 'Register device'), path + '&action=register'));
        }
        contents.append(links,
            profileGroup(tr('Informacje o sprzęcie', 'Device details'), 'info', details),
            profileGroup(tr('Ochrona i dostęp', 'Protection and access'), 'shield', access,
                profileConnections(device), profileSessionRules('device', mac)),
            profileGroup(tr('Sesje i historia', 'Sessions and history'), 'activity',
                profileSessions('device', mac), profileHistory('device', mac, title)));
    }

    function userProfile(username, title) {
        const profile = section(tr('Konto', 'Account'), fact(tr('Nazwa użytkownika', 'Username'), username));
        const known = state.users.find(user => user.username === username);
        const sessions = readProfileSessions('user', username);
        const lastLogin = fact(tr('Ostatnie logowanie', 'Last sign-in'), tr('Wczytywanie…', 'Loading…'));
        const loginTime = el('time');
        lastLogin.lastElementChild.replaceChildren(loginTime);
        profile.append(lastLogin);
        let latestLogin = null;
        function renderLastLogin(values) {
            for (const value of values) {
                const date = dateValue(value);
                if (date && (!latestLogin || date > latestLogin)) latestLogin = date;
            }
            loginTime.textContent = latestLogin ? profileDate(latestLogin) : tr('Brak zapisanej daty', 'No recorded date');
            if (latestLogin) loginTime.dateTime = latestLogin.toISOString();
        }
        if (dateValue(known?.last_login)) renderLastLogin([known.last_login]);
        sessions.then(rows => renderLastLogin(rows.map(row => row.login_time)), () => renderLastLogin([]));
        const accountFields = account => [
            fact(tr('Role', 'Roles'), list(account.roles).join(', ') || '—'),
            ...(account.email ? [fact(tr('Adres e-mail', 'Email'), account.email)] : []),
            ...(typeof account.is_active === 'boolean' ? [fact(tr('Stan konta', 'Account status'),
                account.is_active ? tr('Aktywne', 'Active') : tr('Wyłączone', 'Disabled'))] : []),
        ];
        profileData(profile, async () => {
            const data = await read('/users/' + encodeURIComponent(username));
            if (data?.username !== username) throw new Error('Account unavailable');
            renderLastLogin([data.last_login]);
            return {...known, ...data};
        }, accountFields, known ? accountFields(known) : []);

        const devices = state.devices?.filter(device => device.owner === username);
        const inventory = section(tr('Przypisane urządzenia', 'Assigned devices'));
        const rows = el('div', 'aura-live-profile-devices');
        if (devices?.length) rows.append(...devices.map(deviceCard));
        else rows.append(el('p', 'aura-sub', devices
            ? tr('Brak przypisanych urządzeń.', 'No devices assigned.')
            : tr('Lista urządzeń jest niedostępna.', 'Device list is unavailable.')));
        inventory.append(rows);

        const access = section(tr('Dostęp i zasady', 'Access and rules'));
        profileData(access, () => read('/internet-access'), data => {
            if (!Array.isArray(data?.rules)) throw new Error('Rules unavailable');
            const rules = data.rules.filter(rule => rule.scope === 'user' && rule.target === username);
            const modes = {
                block_all: tr('Blokada internetu', 'Internet blocked'),
                allowlist: tr('Tylko dozwolone usługi', 'Approved services only'),
                allow_all: tr('Pełny dostęp', 'Full access'),
            };
            return rules.length ? rules.map(rule => fact(modes[rule.mode] || tr('Reguła internetu', 'Internet rule'),
                !rule.enabled ? tr('Wyłączona', 'Disabled')
                    : rule.schedule ? tr('Według harmonogramu', 'Scheduled') : tr('Włączona', 'Enabled')))
                : [el('p', 'aura-sub', tr('Brak indywidualnej reguły dostępu do internetu.', 'No individual internet access rule.'))];
        });
        profileDns(access, {username});
        access.append(accessAction('user', username));
        contents.append(profileToolbar(
            link(tr('Edytuj konto', 'Edit account'), pageLink('/admin/users', {search: username, action: 'edit'}), 'aura-btn aura-btn-primary'),
            link(tr('Zarządzaj sesjami', 'Manage sessions'), pageLink('/admin/active-sessions', {user: username}))
        ), profileGroup(tr('Konto i sprzęt', 'Account and devices'), 'user', profile, inventory),
            profileGroup(tr('Ochrona i dostęp', 'Protection and access'), 'shield', access, profileSessionRules('user', username)),
            profileGroup(tr('Sesje i historia', 'Sessions and history'), 'activity',
                profileSessions('user', username, () => sessions), profileHistory('user', username, title)));
    }

    function renderProfile() {
        const entry = trail.at(-1);
        if (!entry) return;
        const [kind, selected] = entry;
        const value = kind === 'device'
            ? state.devices?.find(device => macKey(device.mac_address) === macKey(selected.mac_address)) || selected
            : selected;
        const title = kind === 'guardian' ? guardianTitle
            : kind === 'device' ? nameOf(value) : kind === 'zone' ? zoneName(value) : ownerOf(value);
        const hero = el('header', 'aura-profile-hero');
        const heading = el('h2', '', title);
        heading.id = 'aura-profile-title';
        if (kind === 'zone' || kind === 'guardian') {
            hero.append(heading);
        } else {
            hero.classList.add('aura-live-entity-hero');
            const identity = el('div', 'aura-live-entity-identity');
            const badge = el('span', 'aura-live-entity-icon');
            const label = el('div', 'aura-live-entity-label');
            const isDevice = kind === 'device';
            const icon = image(isDevice ? typeOf(value)[1] : 'user');
            if (isDevice) icon.id = 'aura-profile-device-icon';
            badge.append(icon);
            label.append(el('p', '', isDevice ? tr('Profil urządzenia', 'Device profile') : tr('Profil użytkownika', 'User profile')), heading);
            identity.append(badge, label);
            hero.append(identity);
            if (isDevice) {
                const status = blocked(value)
                    ? el('span', 'aura-online-tag is-blocked', tr('Zablokowane', 'Blocked'))
                    : el('span', 'aura-online-tag' + (online(value) ? '' : ' is-offline'),
                        online(value) ? tr('W sieci', 'Online') : tr('Poza siecią', 'Offline'));
                hero.append(status);
            }
        }
        contents.replaceChildren(hero);
        if (kind === 'device') {
            deviceProfile(value, title);
        } else if (kind === 'user') {
            userProfile(value, title);
        } else if (kind === 'guardian') {
            const requests = el('div');
            requests.id = 'aura-guardian-list';
            contents.append(section(tr('Oczekujące na decyzję', 'Awaiting a decision'), requests,
                profileActions(link(tr('Przejdź do rozpatrywania próśb', 'Go to request review'), '/admin/users#guardian'))));
            renderGuardianList();
        } else {
            const rows = (state.devices || []).filter(device => device.zone === value);
            const columns = el('div', 'aura-profile-columns aura-zone-columns');
            const inventory = section(tr("Urządzenia w tej strefie (", "Devices in this zone (") + format(state.devices && rows.length) + ')');
            const select = el('select', 'aura-btn');
            select.setAttribute('aria-label', tr("Grupuj według", "Group by"));
            select.append(new Option(tr("Rodzaju sprzętu", "Device type"), 'type'), new Option(tr("Właściciela", "Owner"), 'owner'));
            select.value = grouping;
            const groups = el('div', 'aura-zone-device-groups');
            function renderGroups() {
                const sets = new Map();
                rows.forEach(device => {
                    const title = grouping === 'type' ? typeOf(device)[0] : ownerOf(device.owner);
                    if (!sets.has(title)) sets.set(title, []);
                    sets.get(title).push(device);
                });
                groups.replaceChildren(...[...sets].sort(([a], [b]) => collator.compare(a, b)).map(([title, entries]) => {
                    const group = el('section', 'aura-zone-device-group');
                    const list = el('ul', 'aura-zone-device-list');
                    entries.forEach(device => {
                        const item = el('li', 'aura-zone-device');
                        const head = el('div', 'aura-zone-device-head');
                        const badge = el('span', 'aura-device-icon');
                        badge.append(image(typeOf(device)[1]));
                        head.append(badge, button(nameOf(device), 'aura-zone-device-name', () => open('device', device)),
                            el('span', 'aura-online-tag' + (online(device) ? '' : ' is-offline'), online(device) ? tr("W sieci", "Online") : tr("Poza siecią", "Offline")));
                        const details = el('dl', 'aura-zone-device-details');
                        details.append(el('dt', '', tr("Właściciel", "Owner")), el('dd', '', ownerOf(device.owner)), el('dt', '', tr("Adres IP", "IP address")), el('dd', '', device.ip_address || '—'));
                        const action = deviceAction(device);
                        action.classList.add('aura-zone-device-block');
                        item.append(head, details, action);
                        list.append(item);
                    });
                    group.append(el('h4', '', title + ' (' + entries.length + ')'), list);
                    return group;
                }));
                if (!rows.length) groups.append(el('p', 'aura-sub', state.devices ? tr("W tej strefie nie ma urządzeń.", "There are no devices in this zone.") : tr("Lista urządzeń jest niedostępna.", "Device list is unavailable.")));
            }
            const control = el('label', 'aura-sheet-action-btns aura-zone-device-grouping', tr("Grupuj według", "Group by"));
            control.append(select);
            select.addEventListener('change', () => { grouping = select.value; renderGroups(); });
            inventory.append(control, groups);
            renderGroups();
            const owners = [...new Set(rows.map(device => device.owner).filter(Boolean))];
            const sidebar = el('aside', 'aura-zone-sidebar');
            const access = el('div', 'aura-fact-row');
            access.append(el('span', '', 'Internet'), internetBadge(zoneOf(value)?.internet_effective?.state));
            sidebar.append(section(tr("Użytkownicy w strefie", "Users in this zone"), ...owners.map(key => button(ownerOf(key), 'aura-btn aura-btn-ghost', () => open('user', key)))),
                section(tr("Dostęp i zasady", "Access and rules"), access,
                    link(tr("Edytuj strefę", "Edit zone"), '/admin/zones?edit=' + encodeURIComponent(value)),
                    link(tr("Reguły internetu", "Internet access rules"), accessPath('zone', value)),
                    link(tr("Zarządzaj urządzeniami w strefie", "Manage devices in this zone"), pageLink('/admin/devices', {zone: value}))));
            columns.append(inventory, sidebar);
            contents.append(columns);
        }
        byId('aura-profile-breadcrumbs').replaceChildren(el('span', 'is-current-crumb', title));
        byId('aura-sheet-back').hidden = trail.length < 2;
        sheet.classList.add('is-open');
        sheet.setAttribute('aria-hidden', 'false');
        byId('aura-right-backdrop').hidden = false;
    }
    function open(kind, value) {
        trail.push([kind, value]);
        renderProfile();
    }

    function renderGuardianList() {
        const host = byId('aura-guardian-list');
        if (!host) return;
        const rows = [];
        if (guardianReadFailed) {
            rows.push(el('p', 'aura-sub', tr('Nie udało się odświeżyć próśb.', 'Could not refresh requests.')));
        }
        if (guardianRequests?.length) {
            const requests = el('ul', 'aura-guardian-requests');
            for (const request of guardianRequests) {
                const target = request.target_type !== 'domain' && request.target
                    ? `${request.target} (${request.domain})` : request.domain;
                const item = el('li');
                const title = el('div', 'aura-guardian-target');
                title.append(el('span', 'aura-guardian-label', tr('Prośba o dostęp do', 'Requested access to')),
                    el('h4', '', target));
                const date = dateValue(request.created_at);
                const time = el(date ? 'time' : 'span', '',
                    date ? window.GadnetFormat.dateTime(date, dateOptions) : '—');
                if (date) {
                    time.dateTime = date.toISOString();
                }
                const details = el('dl', 'aura-guardian-details');
                for (const [label, value, className] of [
                    [tr('Kto prosi', 'Requested by'), request.username, ''],
                    [tr('Wysłano', 'Submitted'), time, ''],
                    [tr('Powód', 'Reason'), request.reason?.trim() || tr('Bez podanego powodu', 'No reason provided'), 'aura-guardian-reason'],
                ]) {
                    const field = el('div', className);
                    const description = el('dd');
                    description.append(value);
                    field.append(el('dt', 'aura-guardian-label', label), description);
                    details.append(field);
                }
                item.append(title, details);
                requests.append(item);
            }
            rows.push(requests);
        } else if (!guardianReadFailed) {
            rows.push(el('p', 'aura-sub', guardianRequests
                ? tr('Brak oczekujących próśb.', 'No pending requests.')
                : tr('Wczytywanie…', 'Loading…')));
        }
        host.replaceChildren(...rows);
    }

    const actionAlerts = new Set(['wan_switch_pending', 'ports_waiting', 'reboot_pending', 'update_available', 'cert_expiring']);
    const handledAlerts = new Set(['service_restarted', 'guard_reboot', 'ips_isolated']);
    const alertActions = {
        '/admin/dns-filter': 'attention.cta.dns',
        '/admin/anomaly': 'attention.cta.threats',
        '/admin/ports': 'attention.cta.ports',
        '/admin/certificates': 'nextAction.cta.renew',
    };
    let renderedAlerts;

    function renderAttention() {
        const attention = state.dashboard?.attention;
        const time = Number.isFinite(attention?.checked_at) ? attention.checked_at * 1000 : null;
        const old = staleReading('dashboard') || expiredReading(time);
        const alerts = list(attention?.items);
        const incomplete = !time || old || attention?.unavailable ||
            attention?.sources?.dns_filter !== 'ok' ||
            Object.entries(attention?.sources || {}).some(([source, status]) => source !== 'guardian' && status === 'error');
        const pending = guardianRequests?.length;
        const quarantined = state.devices?.filter(device => device.zone === quarantineZone).length;
        const partial = incomplete || pending === undefined || quarantined === undefined ||
            guardianReadFailed || staleReading('guardian') || staleReading('devices');
        const count = alerts.filter(item => !handledAlerts.has(item.id) && item.id !== 'update_installing').length +
            (pending ?? 0) + (quarantined ?? 0);
        byId('aura-todo-count').textContent = partial ? '—' : format(count);
        const note = byId('aura-attention-status');
        note.textContent = partial ? tr('Stan części spraw jest niepotwierdzony.', 'The status of some items is unconfirmed.') : '';
        note.hidden = !partial;
        const statuses = byId('aura-system-attention');
        statuses.hidden = !alerts.length;
        const signature = JSON.stringify([old || !time, alerts]);
        if (signature !== renderedAlerts) {
            renderedAlerts = signature;
            statuses.replaceChildren(...alerts.map(item => {
                const card = el('article', 'aura-surface aura-todo-card');
                card.dataset.severity = item.severity;
                const body = el('div', 'aura-todo-body');
                const category = old || !time ? tr('Z ostatniego odczytu', 'From the last reading')
                    : handledAlerts.has(item.id) ? tr('Router zareagował', 'Router took action')
                    : actionAlerts.has(item.id) ? tr('Do sprawdzenia', 'Review')
                    : item.severity === 'info' ? tr('Informacja', 'Information') : tr('Problem wykryty', 'Issue detected');
                body.append(el('h3', '', translations('attention.title.' + item.id, tr('Stan routera', 'Router status'))),
                    el('p', 'aura-sub', category));
                if (item.id === 'dns_failopen') {
                    body.append(el('p', '', tr('Urządzenia mogą nadal korzystać z internetu bez filtrowania stron.',
                        'Devices can still use the internet without website filtering.')));
                }
                if (typeof item.href === 'string' && /^\/admin\/[a-z][a-z0-9-]*(?:#[a-z0-9-]+)?$/.test(item.href)) {
                    const action = alertActions[item.href.split('#')[0]] ||
                        (item.href.startsWith('/admin/settings#settings-maintenance') ? 'attention.cta.maintenance' : 'attention.cta.updates');
                    body.append(link(translations(action, tr('Pokaż szczegóły', 'View details')), item.href));
                }
                const icon = el('span', 'aura-todo-icon', item.severity === 'info' ? 'i' : '!');
                icon.setAttribute('aria-hidden', 'true');
                card.append(icon, body);
                return card;
            }));
        }

        const dnsOff = alerts.some(item => item.id === 'dns_failopen');
        const lastResult = old || !time;
        const health = byId('aura-protection-state');
        health.parentElement.dataset.state = dnsOff && !lastResult ? 'off' : 'unknown';
        health.textContent = dnsOff
            ? (lastResult ? tr('Ostatni wynik: filtrowanie stron było wstrzymane', 'Last result: website filtering was suspended')
                : tr('Filtrowanie stron chwilowo wstrzymane', 'Website filtering temporarily suspended'))
            : (!time || old || attention?.sources?.dns_filter !== 'ok')
                ? tr('Stan filtrowania stron niepotwierdzony', 'Website filtering status unconfirmed')
                : tr('Brak wykrytej przerwy w filtrowaniu stron', 'No interruption to website filtering detected');
        const stamp = byId('aura-protection-checked');
        stamp.dateTime = time ? new Date(time).toISOString() : '';
        stamp.textContent = readingText(time, old);
    }

    function refreshGuardianRequests() {
        if (guardianRead) return guardianRead;
        guardianRead = read('/guardian/requests?status=pending', {cache: 'no-store'}).then(data => {
            if (!Array.isArray(data?.requests)) throw new Error('Pending requests unavailable');
            guardianRequests = data.requests;
            guardianReadFailed = false;
            readTimes.guardian = Date.now();
        }).catch(() => {
            guardianReadFailed = true;
        }).finally(() => {
            guardianRead = null;
            const note = byId('aura-guardian-reading');
            note.textContent = guardianReadFailed ? (readingText(readTimes.guardian, true) ||
                tr('Nie udało się odczytać próśb.', 'Could not load requests.')) : '';
            note.hidden = !guardianReadFailed;
            byId('aura-guardian-attention').hidden = !guardianRequests?.length && !guardianReadFailed;
            byId('aura-guardian-count').textContent = format(guardianReadFailed ? undefined : guardianRequests?.length);
            renderAttention();
            renderGuardianList();
        });
        return guardianRead;
    }

    function renderRouterHealth(health) {
        const status = health?.overall_status;
        const labelsByStatus = {
            healthy: tr('Sprawny', 'Healthy'),
            degraded: tr('Router wymaga uwagi', 'Router needs attention'),
            unhealthy: tr('Wykryto problemy z usługami', 'Service problems detected'),
        };
        const card = byId('aura-router-self-test');
        const next = Object.hasOwn(labelsByStatus, status) ? status : 'unknown';
        if (card.dataset.health !== next) {
            const icon = card.querySelector('.aura-router-health-icon');
            icon.replaceWith(icon.cloneNode(false));
            card.dataset.health = next;
        }
        const old = health?._stale === true || staleReading('dashboard');
        card.dataset.stale = String(old);
        const label = labelsByStatus[card.dataset.health] || tr('Stan niedostępny', 'Status unavailable');
        byId('aura-router-health-label').textContent = old && next !== 'unknown'
            ? tr('Ostatni wynik: ', 'Last result: ') + label
            : label;
        const rows = Object.entries(health?.checks || {}).map(([name, check]) => {
            const healthy = check?.status === 'healthy';
            const row = fact(name, healthy ? tr('Sprawna', 'Healthy') : check?.status);
            if (healthy) row.lastElementChild.classList.add('aura-service-healthy');
            return row;
        });
        byId('aura-services-list').replaceChildren(...rows);
    }

    function renderQuarantine(quarantine) {
        const old = staleReading('devices');
        const status = old ? (readingText(readTimes.devices, true) ||
            tr('Dane urządzeń są niedostępne.', 'Device data is unavailable.'))
            : quarantine?.length ? tr('Do przejrzenia: ', 'Pending review: ') + format(quarantine.length)
            : quarantine ? tr('Brak urządzeń w kwarantannie.', 'No devices in quarantine.')
            : tr('Trwa odczyt danych urządzeń.', 'Loading device data.');
        const keys = [status, quarantine?.map(device => [device.mac_address, nameOf(device)])];
        renderInventoryCards('aura-quarantine-attention', keys, () => {
            const card = el('article', 'aura-surface aura-todo-card');
            card.dataset.severity = quarantine?.length ? 'warning' : 'info';
            const body = el('div', 'aura-todo-body');
            body.append(el('h3', '', tr('Urządzenia w kwarantannie', 'Quarantined devices')), el('p', '', status));
            if (quarantine?.length) {
                const devices = el('ul', 'aura-quarantine-list');
                for (const device of quarantine) {
                    const item = el('li');
                    item.append(button(nameOf(device), 'aura-meta-plain-link', () => open('device', device)));
                    devices.append(item);
                }
                body.append(devices);
            }
            body.append(link(tr('Otwórz zarządzanie urządzeniami', 'Open device management'), '/admin/devices?zone=' + quarantineZone));
            const icon = el('div', 'aura-todo-icon', old || !quarantine ? '—' : quarantine.length ? '!' : '✓');
            icon.setAttribute('aria-hidden', 'true');
            card.append(icon, body);
            return [card];
        });
    }

    function renderDashboard() {
        const dash = state.dashboard;
        const dns = dash?.dns_summary;
        const ai = dash?.ai_summary;
        const env = dash?.environment;
        const system = dash?.system_info;
        const connect = dash?.internet_connectivity;
        const count = state.devices?.length ?? dash?.device_stats?.total_devices;
        const active = state.devices?.filter(online).length ?? dash?.device_stats?.online_devices;
        const connectionStatus = connect?.unavailable ? null : connect?.status;
        const checkedAt = Number.isFinite(connect?.checked_at) ? connect.checked_at * 1000 : null;
        const oldConnection = !checkedAt || connect?._stale || staleReading('dashboard') || expiredReading(checkedAt);
        const internet = byId('aura-overall-pill');
        internet.dataset.state = oldConnection || !connectionStatus || connectionStatus === 'degraded'
            ? 'attention' : internetMode(connectionStatus);
        const internetResult = connectionStatus === 'online'
            ? tr('Router ma połączenie z internetem', 'Router is connected to the internet') : internetLabel(connectionStatus);
        const status = (oldConnection && connectionStatus ? tr('Ostatni wynik: ', 'Last result: ') : '') + internetResult;
        byId('aura-overall-pill-text').textContent = checkedAt
            ? status + ' · ' + readingText(checkedAt, oldConnection) : status;
        byId('aura-hero-headline').textContent = dash ? tr("Stan Twojej sieci", "Your network status")
            : readFailures.has('dashboard')
            ? tr('Stan routera jest niedostępny.', 'Router status is unavailable.')
            : tr('Sprawdzanie stanu Twojej sieci…', 'Checking your network…');
        byId('aura-ring-score').textContent = Number.isFinite(active) && Number.isFinite(count)
            ? format(active) + ' / ' + format(count) : format(active);
        byId('aura-device-reading').textContent = readingText(readTimes.devices, staleReading('devices')) ||
            (Number.isFinite(count) ? tr('Dane z podsumowania routera', 'From the router summary') : '');
        byId('aura-ring-circle').style.strokeDashoffset = 465 * (1 - ratio(active, count) / 100);
        byId('aura-mini-sessions').textContent = format(dash?.session_stats?.active_sessions);
        const temperature = env?.cpu_temp_c ?? system?.cpu_temperature?.celsius;
        byId('aura-mini-temp').textContent = Number.isFinite(temperature) ? format(temperature) + ' °C' : '—';
        byId('aura-badge-people').textContent = format(readTimes.users ? state.users.length : undefined);
        byId('aura-badge-devices').textContent = format(count);
        const quarantine = state.devices?.filter(device => device.zone === quarantineZone);
        byId('aura-live-quarantine').lastElementChild.textContent = tr("Kwarantanna (", "Quarantine (") + format(quarantine?.length) + ')';
        renderAttention();
        renderQuarantine(quarantine);

        const people = state.users.map(user => [user.username, ownerOf(user.username), state.devices?.filter(device => device.owner === user.username).length]);
        const zones = state.zones.map(zone => {
            const id = zone.zone_id || zone.id;
            return [id, zoneName(id), zone.description, zone.internet_effective?.state,
                state.devices?.filter(device => device.zone === id).length];
        });
        for (const id of ['aura-pulse-people-grid', 'aura-people-full-grid']) renderInventoryCards(id, people, () => state.users.map(personCard));
        for (const id of ['aura-rooms-grid', 'aura-zones-detail']) renderInventoryCards(id, zones, () => state.zones.map(zoneCard));
        for (const id of ['aura-bar-dns-val', 'aura-shield-dns-blocked']) byId(id).textContent = format(dns?.blocked_24h);
        byId('aura-shield-dns-total').textContent = format(dns?.queries_24h);
        byId('aura-live-dns-fill').style.width = ratio(dns?.blocked_24h, dns?.queries_24h) + '%';
        const aiEnabled = ai?.enabled === true && !ai.unavailable;
        const aiNote = !ai || ai.unavailable ? tr('Dane o usługach AI są niedostępne.', 'AI usage data is unavailable.')
            : !aiEnabled ? tr('Monitorowanie użycia AI jest wyłączone.', 'AI usage monitoring is off.')
            : tr('Wykryte próby użycia usług AI dzisiaj, w tym zablokowane.', 'Detected attempts to use AI services today, including blocked requests.');
        for (const id of ['aura-ai-overview-note', 'aura-ai-detail-note']) byId(id).textContent = aiNote;
        for (const id of ['aura-bar-ai-val', 'aura-shield-ai-total']) byId(id).textContent = format(aiEnabled ? ai.queries_today : undefined);
        byId('aura-shield-ai-blocked').textContent = format(aiEnabled ? ai.blocked_today : undefined);
        byId('aura-live-ai-fill').style.width = (aiEnabled ? ratio(ai.blocked_today, ai.queries_today) : 0) + '%';
        byId('aura-top-blocked-list').replaceChildren(...list(dns?.top_blocked).map(item => el('li', '', String(item.domain) + ' · ' + format(item.count))));
        byId('aura-ai-services-list').replaceChildren(...(aiEnabled ? list(ai.top_services).map(item => fact(item.name, format(item.queries))) : []));
        byId('aura-hw-model').textContent = env?.model || env?.hostname || system?.hostname || tr("Router GADNET", "GADNET router");
        byId('aura-hw-uptime').textContent = tr("Czas pracy: ", "Uptime: ") +
            uptimeLabel(system?.uptime?.uptime_seconds, env?.uptime_formatted || system?.uptime?.uptime_formatted);
        byId('aura-hw-meters').replaceChildren(...[[tr("Procesor", "Processor"), system?.cpu?.usage_percent],
            [tr("Pamięć RAM", "Memory"), system?.memory?.usage_percent], [tr("Dysk", "Disk"), system?.disk?.usage_percent]]
            .map(([label, value]) => fact(label, Number.isFinite(value) ? format(value) + '%' : '—')));
        renderRouterHealth(dash?.health_checks);
        renderActivity();
        renderDevices();
    }

    function renderActivity() {
        const logs = state.logs;
        const hint = byId('aura-activity-reading');
        hint.textContent = readingText(readTimes.activity, staleReading('activity')) || (readFailures.has('activity')
            ? tr('Nie udało się odczytać historii.', 'Could not load event history.')
            : tr('Wczytywanie historii…', 'Loading event history…'));
        const rows = logs?.slice(0, 4).map(eventRow) || [];
        if (logs && !rows.length && !staleReading('activity')) {
            rows.push(el('p', 'aura-sub', tr('Brak ostatnich zdarzeń.', 'No recent events.')));
        }
        byId('aura-timeline-short').replaceChildren(...rows);
    }

    function renderRouterActivity() {
        const rows = state.routerLogs;
        const hint = byId('aura-router-activity-reading');
        const old = staleReading('routerActivity');
        hint.textContent = readingText(readTimes.routerActivity, old) || (old
            ? tr('Nie udało się wczytać zdarzeń routera.', 'Router events could not be loaded.')
            : tr('Wczytywanie zdarzeń…', 'Loading events…'));
        const items = rows?.map(eventRow) || [];
        if (rows && !items.length && !old) {
            items.push(el('p', 'aura-sub', tr('Brak ważnych zdarzeń w ostatnich wpisach.', 'No important events in the recent log.')));
        }
        byId('aura-timeline-full').replaceChildren(...items);
    }

    function bindSearch() {
        const form = byId('aura-quick-search-form'), field = byId('aura-quick-search');
        const popup = byId('aura-search-history'), toggle = byId('aura-search-history-toggle');
        const historyList = byId('aura-search-history-list'), clear = byId('aura-search-history-clear');
        const key = 'gadnet-aura-search-history';
        let entries = [];
        try { entries = list(JSON.parse(localStorage.getItem(key))).filter(item => typeof item === 'string').slice(0, 6); } catch {}
        function setOpen(open) {
            popup.hidden = !open;
            toggle.setAttribute('aria-expanded', String(open));
        }
        function paint() {
            historyList.replaceChildren(...entries.map(item => {
                const row = el('li');
                row.append(button(item, '', () => { field.value = item; field.focus(); form.requestSubmit(); }));
                return row;
            }));
            clear.hidden = !entries.length;
            byId('aura-search-history-empty').hidden = !!entries.length;
        }
        function save(next) {
            entries = next;
            try { localStorage.setItem(key, JSON.stringify(entries)); } catch {}
            paint();
        }
        form.addEventListener('submit', event => {
            event.preventDefault();
            const term = field.value.trim(), query = term.toLocaleLowerCase(locale);
            if (!query) return;
            save([term, ...entries.filter(value => value.toLocaleLowerCase(locale) !== query)].slice(0, 6));
            setOpen(false);
            const zone = state.zones.find(item => [item.zone_id, item.name, item.zone_name].some(name => String(name || '').toLocaleLowerCase(locale) === query));
            if (zone) return open('zone', zone.zone_id || zone.id);
            const user = state.users.find(item => [item.username, item.display_name].some(name => String(name || '').toLocaleLowerCase(locale) === query));
            if (user) return open('user', user.username);
            const device = state.devices?.find(item => [nameOf(item), item.ip_address, item.mac_address].some(name => String(name || '').toLocaleLowerCase(locale).includes(query)));
            if (device) return open('device', device);
            deviceZone = 'all';
            all('[data-filter-zone]').forEach(node => node.classList.toggle('is-active', node.dataset.filterZone === 'all'));
            byId('aura-conn-select').value = 'all';
            byId('aura-device-search').value = term;
            showView('devices');
            renderDevices();
        });
        toggle.addEventListener('click', () => setOpen(popup.hidden));
        field.addEventListener('click', () => { if (entries.length) setOpen(true); });
        clear.addEventListener('click', () => { toggle.focus(); save([]); });
        form.addEventListener('keydown', event => {
            if (event.key === 'Escape' && !popup.hidden) {
                event.stopPropagation();
                setOpen(false);
                toggle.focus();
            } else if (event.key === 'ArrowDown' && entries.length && event.target === field) {
                event.preventDefault();
                setOpen(true);
                historyList.querySelector('button').focus();
            }
        });
        document.addEventListener('pointerdown', event => { if (!form.contains(event.target)) setOpen(false); });
        paint();
    }

    all('[data-aura-view], [data-switch-view]').forEach(node => node.addEventListener('click', () => showView(node.dataset.auraView || node.dataset.switchView)));
    viewTabs.forEach((tab, index) => {
        tab.addEventListener('keydown', event => {
            const last = viewTabs.length - 1;
            let next;
            if (event.key === 'ArrowRight') next = (index + 1) % viewTabs.length;
            else if (event.key === 'ArrowLeft') next = index === 0 ? last : index - 1;
            else if (event.key === 'Home') next = 0;
            else if (event.key === 'End') next = last;
            else return;
            event.preventDefault();
            const destination = viewTabs[next];
            showView(destination.dataset.auraView);
            destination.focus();
        });
    });
    function toggleTheme() {
        const mode = document.documentElement.dataset.auraTheme === 'cosmos' ? 'sand' : 'cosmos';
        theme(mode);
        try { localStorage.setItem('gadnet-theme-preference', mode === 'cosmos' ? 'dark' : 'light'); } catch {}
    }
    byId('aura-theme-toggle').addEventListener('click', toggleTheme);
    byId('themeToggle').addEventListener('click', toggleTheme);
    ['aura-profile-close', 'aura-right-backdrop'].forEach(id => byId(id).addEventListener('click', closeSheet));
    byId('aura-sheet-back').addEventListener('click', () => { trail.pop(); renderProfile(); });
    document.addEventListener('keydown', event => {
        if (event.key === 'Escape') {
            if (document.querySelector('dialog[open], .entity-timeline-modal')) return;
            if (sheet.classList.contains('is-open')) closeSheet();
        }
    });
    const voice = byId('aura-agent-dialog');
    byId('aura-agent-toggle').addEventListener('click', () => {
        voice.showModal();
        const composer = byId('voiceCommandInput');
        if (!composer.matches(':disabled') && !composer.readOnly) composer.focus();
        voice.querySelector('[data-voice-pending]')?.focus();
    });
    voice.addEventListener('close', () => byId('aura-agent-toggle').focus());
    all('[data-quick-action]').forEach(node => node.addEventListener('click', () => {
        const action = node.dataset.quickAction;
        if (action === 'add-device') byId('bottomBarAddDevice').click();
        else if (action === 'quick-block') byId('bottomBarBlockDevice').click();
        else if (Object.hasOwn(actions, action)) location.assign(actions[action]);
    }));
    byId('aura-live-quarantine').addEventListener('click', () => open('zone', quarantineZone));
    for (const [selector, key, set] of [['[data-pulse-dev-zone]', 'pulseDevZone', value => { pulseZone = value; }],
        ['[data-filter-zone]', 'filterZone', value => { deviceZone = value; }]]) {
        all(selector).forEach(node => node.addEventListener('click', () => {
            all(selector).forEach(pill => pill.classList.toggle('is-active', pill === node));
            set(node.dataset[key]);
            renderDevices();
        }));
    }
    byId('aura-device-search').addEventListener('input', renderDevices);
    byId('aura-conn-select').addEventListener('change', renderDevices);
    bindSearch();

    const read = (path, options) => window.APIClient.get(path, {silentError: true, cache: 'no-cache', ...options});
    const readOverview = path => read(path, {cache: 'no-store'});
    function statusPill(label, tone) {
        const badge = el('span', 'aura-mini-pill', label);
        badge.dataset.tone = tone;
        return badge;
    }

    function protectionRow(title, detail, badge) {
        const row = el('div', 'aura-fact-row');
        const text = el('div');
        text.append(el('strong', '', title));
        if (detail) text.append(el('span', 'aura-live-protection-detail', detail));
        row.append(text, badge);
        return row;
    }

    function renderDnsPolicies(policies, assignments) {
        const target = byId('aura-dns-policy-list');
        if (!Array.isArray(policies) || !Array.isArray(assignments)) {
            target.replaceChildren(el('p', 'aura-sub', tr('Stan polityk DNS jest niedostępny.', 'DNS policy status is unavailable.')));
            return;
        }
        const rows = policies.flatMap(policy => {
            const categories = list(policy.category_rules).filter(rule => rule.action === 'block').length;
            const domains = list(policy.custom_blacklist).length;
            if (!categories && !domains) return [];
            const assigned = assignments.filter(assignment => assignment.enabled && assignment.policy_id === policy.policy_id);
            const detail = tr('Blokowane kategorie: ', 'Blocked categories: ') + format(categories) +
                ' · ' + tr('Własne blokady domen: ', 'Custom domain blocks: ') + format(domains) +
                ' · ' + tr('Aktywne przypisania: ', 'Enabled assignments: ') + format(assigned.length);
            const badge = policy.enabled
                ? (assigned.length ? statusPill(tr('Włączona i przypisana', 'Enabled and assigned'), 'ok')
                    : statusPill(tr('Bez przypisań', 'Unassigned'), 'warn'))
                : statusPill(tr('Wyłączona', 'Disabled'), 'neutral');
            return [protectionRow(policy.name, detail, badge)];
        });
        target.replaceChildren(...(rows.length ? rows : [el('p', 'aura-sub', tr('Brak polityk z blokadami DNS.', 'No DNS blocking policies are configured.'))]));
    }

    function renderCertificates(certificates) {
        const target = byId('aura-cert-status-list');
        if (!Array.isArray(certificates) || !certificates.length) {
            target.replaceChildren(el('p', 'aura-sub', tr('Brak informacji o certyfikatach.', 'Certificate status is unavailable.')));
            return;
        }
        const displayNames = {server: tr('Certyfikat TLS routera', 'Router TLS certificate'),
            root_ca: 'Root CA', intermediate_ca: 'Intermediate CA', ca: tr('Certyfikat CA', 'CA certificate')};
        const rendered = new Set();
        const rows = certificates.flatMap(certificate => {
            const key = certificate.type || certificate.name;
            if (rendered.has(key)) return [];
            rendered.add(key);
            const expiry = dateValue(certificate.expires_at);
            const detail = expiry ? tr('Ważny do ', 'Expires ') + window.GadnetFormat.dateTime(expiry, dateOptions) : '';
            let badge;
            if (certificate.status === 'expired') badge = statusPill(tr('Wygasł', 'Expired'), 'danger');
            else if (certificate.status === 'missing') badge = statusPill(tr('Brak certyfikatu', 'Missing'), 'danger');
            else if (certificate.status === 'valid') badge = certificate.days_until_expiry <= 14
                ? statusPill(tr('Wkrótce wygasa', 'Expires soon'), 'warn')
                : statusPill(tr('Ważny', 'Valid'), 'ok');
            else badge = statusPill(tr('Stan niedostępny', 'Status unavailable'), 'neutral');
            const title = displayNames[certificate.type] || certificate.name || tr('Certyfikat', 'Certificate');
            return [protectionRow(title, detail, badge)];
        });
        target.replaceChildren(...rows);
    }

    let protectionRequest;
    function loadProtection() {
        if (protectionRequest) return protectionRequest;
        const dns = Promise.allSettled([
            read('/dns-filter/policies?include_templates=false'),
            read('/dns-filter/policy-assignments'),
        ]).then(([policies, assignments]) => {
            renderDnsPolicies(policies.value?.policies, assignments.value?.assignments);
        });
        const certificates = read('/certificates/expiration/status').then(
            result => renderCertificates(result?.certificates),
            () => renderCertificates(null)
        );
        protectionRequest = Promise.allSettled([dns, certificates]).finally(() => { protectionRequest = null; });
        return protectionRequest;
    }
    function loadPolicyRules(force = false) {
        return loadRuleList('policies', '/admin/session-policies/list', {absolute: true},
            result => result?.policies, 'aura-policies-grid', items => {
                byId('aura-policies-grid').replaceChildren(
                    ...items.map(item => fact(item.device_name || ownerOf(item.username), item.session_mode)));
            }, force);
    }

    function renderConnectionRules() {
        if (!state.rules) return;
        const rows = state.rules.map(rule => [
            ruleDeviceLabel(rule, 'from') + ' → ' + ruleDeviceLabel(rule, 'to'),
            connectionActions[rule.effective_action]
        ]);
        renderInventoryCards('aura-conn-rules-list', rows, () => rows.map(([label, action]) => fact(label, action)));
    }

    let mappedRuleDevicesRequest;
    let mappedRuleDevicesLoaded = false;
    async function readRuleDevices() {
        try {
            const devices = await read('/network-map/devices');
            if (Array.isArray(devices)) {
                mappedRuleDevices = indexRuleDevices(devices);
                mappedRuleDevicesLoaded = true;
                renderConnectionRules();
            }
        } catch { }
    }

    function loadConnectionRules(force = false) {
        if (!mappedRuleDevicesRequest && (force || !mappedRuleDevicesLoaded)) {
            mappedRuleDevicesRequest = readRuleDevices().finally(() => { mappedRuleDevicesRequest = null; });
        }
        return loadRuleList('rules', '/network-map/connections', undefined, result => result,
            'aura-conn-rules-list', renderConnectionRules, force).then(async rules => {
                await mappedRuleDevicesRequest;
                return rules;
            });
    }

    const ruleRequests = new Map();
    function loadRuleList(key, path, options, select, id, render, force) {
        if (ruleRequests.has(key)) return ruleRequests.get(key);
        if (state[key] && !force) return Promise.resolve(state[key]);
        const request = read(path, options).then(result => {
            const data = select(result);
            if (!Array.isArray(data)) throw new Error('Rules unavailable');
            state[key] = data;
            render(data);
            return data;
        }).catch(() => {
            if (state[key]) return state[key];
            const error = tr('Dane są niedostępne.', 'Data is unavailable.');
            byId(id).replaceChildren(el('p', 'aura-sub', error));
            return null;
        }).finally(() => ruleRequests.delete(key));
        ruleRequests.set(key, request);
        return request;
    }

    async function readDashboard() {
        const data = await readOverview('/dashboard/aggregated').catch(error => {
            if (error?.status === 401 || error?.status === 403) throw error;
            return null;
        }) || await readOverview('/dashboard');
        if (!data || typeof data !== 'object') throw new Error('Dashboard data unavailable');
        const {device_stats, dns_summary, ai_summary, environment, system_info, internet_connectivity, session_stats,
            health_checks, attention, user, _meta} = data;
        const systemAttention = attention && {...attention, items: list(attention.items).filter(item => item.id !== 'guardian_requests')};
        return {device_stats, dns_summary, ai_summary, environment, system_info, internet_connectivity, session_stats,
            health_checks, attention: systemAttention, user, _meta};
    }
    async function inventory() {
        const rows = [];
        for (let page = 0; page < 100; page++) {
            const result = await readOverview('/devices?limit=500&offset=' + rows.length);
            if (!Array.isArray(result?.devices)) throw new Error('Inventory unavailable');
            rows.push(...result.devices);
            if (!result.has_more) return rows;
            if (!result.devices.length) break;
        }
        throw new Error('Incomplete inventory');
    }
    async function readSwitchMacs() {
        const result = await readOverview('/network/switch');
        if (!Array.isArray(result?.data)) throw new Error('Switch inventory unavailable');
        return result.data.map(row => macKey(row.mac)).filter(mac => /^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(mac));
    }

    function updateOpenDeviceType() {
        const [kind, selected] = trail.at(-1) || [];
        if (kind !== 'device') return;
        const device = state.devices?.find(candidate => macKey(candidate.mac_address) === macKey(selected.mac_address)) || selected;
        byId('aura-profile-device-type').textContent = profileTypeLabel(device);
        byId('aura-profile-device-icon').src = '/static/images/icons/24/' + typeOf(device)[1] + '.png';
    }

    const cacheScope = document.body.dataset.auraCacheScope;
    const cacheOptions = {storage: 'session'};
    const cacheKey = key => 'aura:overview:2:' + cacheScope + ':' + key;
    const refreshButton = byId('aura-refresh');
    const refreshStatus = byId('aura-refresh-error');
    const overview = {
        dashboard: readDashboard,
        devices: inventory,
        users: () => readOverview('/users?limit=500').then(result => result?.users),
        zones: () => readOverview('/zones').then(result => result?.zones),
    };
    const keys = Object.keys(overview);
    let renderFrame = null;
    let refreshRequest;
    let auditRequest;
    let routerAuditRequest;
    let switchRequest;
    let refreshQueued = false;

    function scheduleRender() {
        if (renderFrame !== null) return;
        renderFrame = requestAnimationFrame(() => {
            renderFrame = null;
            renderDashboard();
        });
    }

    function applyOverview(key, data, ts) {
        readFailures.delete(key);
        readTimes[key] = ts;
        if (key === 'dashboard') {
            const updated = dateValue(data._meta?.generated_at || data.system_info?.timestamp);
            readTimes.dashboard = updated?.getTime();
            const stamp = byId('aura-last-updated');
            stamp.dateTime = updated?.toISOString() || '';
            stamp.textContent = updated ? window.GadnetFormat.dateTime(updated, dateOptions) : '—';
        }
        if (key === 'switchMacs') {
            state.switchMacs = new Set(data);
            return;
        }
        state[key] = data;
        if (key === 'devices') {
            ruleDevices = indexRuleDevices(data);
            renderConnectionRules();
        }
        const admin = state.dashboard?.user;
        if (admin?.username && !state.users.some(user => user.username === admin.username)) {
            state.users = [...state.users, admin];
        }
    }

    function refreshActivity() {
        if (auditRequest) return auditRequest;
        auditRequest = read('/audit/logs?limit=20').then(result => {
            if (!Array.isArray(result?.logs)) throw new Error('Events unavailable');
            state.logs = result.logs;
            readTimes.activity = Date.now();
            readFailures.delete('activity');
        }).catch(() => readFailures.add('activity')).finally(() => {
            auditRequest = null;
            renderActivity();
        });
        return auditRequest;
    }

    function refreshRouterActivity() {
        if (routerAuditRequest) return routerAuditRequest;
        const query = new URLSearchParams({limit: '100', exclude_events: [...routineRouterEvents].join(',')});
        routerAuditRequest = read('/audit/logs?' + query).then(result => {
            if (!Array.isArray(result?.logs)) throw new Error('Router events unavailable');
            state.routerLogs = result.logs.filter(item => {
                const type = item.event_type || item.type;
                return type && !routineRouterEvents.has(type) &&
                    (routerLogLabels.has(type) || importantRouterLevels.has(String(item.severity || '').toLowerCase()));
            }).slice(0, 8).map(item => ({
                ...item,
                description: routerLogLabels.get(item.event_type || item.type) || item.description,
            }));
            readFailures.delete('routerActivity');
            readTimes.routerActivity = Date.now();
        }).catch(() => readFailures.add('routerActivity')).finally(() => {
            routerAuditRequest = null;
            renderRouterActivity();
        });
        return routerAuditRequest;
    }

    function refreshSwitchTypes() {
        if (switchRequest) return;
        switchRequest = readSwitchMacs().then(macs => {
            applyOverview('switchMacs', macs);
            if (cacheScope) window.InstantCache?.store(cacheKey('switchMacs'), macs, cacheOptions);
            updateOpenDeviceType();
            scheduleRender();
        }).catch(() => {}).finally(() => { switchRequest = null; });
    }

    function refresh(background = false) {
        if (refreshRequest) return refreshRequest;
        if (!background) {
            refreshButton.disabled = true;
            refreshStatus.textContent = tr('Sprawdzanie w tle…', 'Checking in the background…');
        }
        const view = viewFromUrl();
        const wanted = background ? (view === 'router' ? ['dashboard'] : ['dashboard', 'devices']) : keys;
        const reads = wanted.map(async key => {
            try {
                const data = await overview[key]();
                if (key === 'dashboard' ? !data : !Array.isArray(data)) throw new Error('Data unavailable');
                if (refreshQueued) return;
                applyOverview(key, data, Date.now());
                if (key === 'devices') updateOpenDeviceType();
                if (cacheScope) window.InstantCache?.store(cacheKey(key), data, cacheOptions);
                scheduleRender();
                if (key === 'dashboard' && !data.system_info?.uptime?.uptime_formatted) {
                    readOverview('/dashboard/live-metrics').then(live => {
                        if (!live?.uptime || state.dashboard !== data || refreshQueued) return;
                        state.dashboard = {...data, system_info: {...data.system_info, ...live}};
                        if (cacheScope) window.InstantCache?.store(cacheKey(key), state.dashboard, cacheOptions);
                        scheduleRender();
                    }).catch(() => {});
                }
            } catch {
                readFailures.add(key);
                scheduleRender();
                throw new Error(key + ' unavailable');
            }
        });
        if (view === 'pulse' || trail.at(-1)?.[0] === 'guardian') reads.push(refreshGuardianRequests());
        if (view === 'pulse') reads.push(refreshActivity());
        if (view === 'router') reads.push(refreshRouterActivity());
        if (!background) refreshSwitchTypes();
        if (background && view === 'shield') {
            loadProtection();
        }
        refreshRequest = Promise.allSettled(reads).then(() => {
            refreshStatus.textContent = keys.some(key => readFailures.has(key))
                ? (state.dashboard || state.devices
                    ? tr('Część danych z ostatniego poprawnego odczytu', 'Some data is from the last successful reading')
                    : tr('Nie udało się odświeżyć', 'Refresh failed'))
                : '';
            refreshButton.disabled = false;
            refreshRequest = null;
            if (refreshQueued) {
                refreshQueued = false;
                return refresh();
            }
        });
        return refreshRequest;
    }

    refreshButton.addEventListener('click', () => {
        if (refreshRequest) refreshQueued = true;
        refresh();
        if (viewFromUrl() === 'shield') {
            loadProtection();
            loadPolicyRules(true);
            loadConnectionRules(true);
        }
    });
    byId('aura-guardian-open').addEventListener('click', () => {
        open('guardian');
        byId('aura-profile-close').focus();
        refreshGuardianRequests();
    });
    document.addEventListener('visibilitychange', () => {
        if (!document.hidden) refresh();
    });
    setInterval(() => {
        if (!document.hidden) refresh(true);
    }, refreshInterval);
    document.addEventListener('gadnet:bottom-bar-updated', () => {
        if (cacheScope) {
            for (const key of ['dashboard', 'devices']) window.InstantCache?.invalidate(cacheKey(key), cacheOptions);
        }
        refreshQueued = Boolean(refreshRequest);
        refresh().then(() => { if (trail.length) renderProfile(); });
    });
    window.addEventListener('popstate', () => showView(viewFromUrl(), false));
    let painted = false;
    if (cacheScope) {
        for (const key of [...keys, 'switchMacs']) {
            const restored = window.InstantCache?.hydrate(cacheKey(key),
                (data, meta) => applyOverview(key, data, meta.ts), cacheOptions);
            painted = painted || restored;
        }
    }
    const snapshotNode = byId('aura-initial-snapshot');
    if (snapshotNode) {
        const snapshot = JSON.parse(snapshotNode.textContent);
        const initialTime = dateValue(snapshot._meta?.generated_at);
        const cachedTime = dateValue(state.dashboard?._meta?.generated_at);
        if (!state.dashboard || (initialTime && (!cachedTime || initialTime > cachedTime))) {
            applyOverview('dashboard', snapshot, Date.now());
            painted = true;
        }
    }
    if (painted) renderDashboard();
    refresh();
    showView(viewFromUrl(), false);
})();
