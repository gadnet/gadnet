'use strict';

(() => {
    const byId = id => document.getElementById(id);

    const ZONE_META = {
        trusted: {
            title: 'Domownicy (Zaufane)',
            desc: 'Komputery, telefony i drukarki domowników - pełny dostęp domowy',
            icon: 'home-protection',
        },
        iot: {
            title: 'Smart Home i Kamery',
            desc: 'Telewizory, czujniki, kamery i automatyka - izolowane od komputerów',
            icon: 'cpu',
        },
        guest: {
            title: 'Sieć dla Gości',
            desc: 'Dostęp tylko do Internetu z limitem 50 Mbps i harmonogramem',
            icon: 'users',
        },
        quarantine: {
            title: 'Kwarantanna (Odcięte)',
            desc: 'Nowe lub nieznane urządzenia czekające na Twoją weryfikację',
            icon: 'attention',
        },
        admin: {
            title: 'Administracja',
            desc: 'Urządzenia zarządzające bezpieczeństwem routera',
            icon: 'admin-key',
        },
        dmz: {
            title: 'Strefa Zewnętrzna (DMZ)',
            desc: 'Urządzenia serwisowe i zewnętrzni współpracownicy',
            icon: 'network',
        },
        infrastructure: {
            title: 'Sprzęt Sieciowy',
            desc: 'Punkty dostępowe Wi-Fi, przełączniki i infrastruktura',
            icon: 'router',
        },
        isolation: {
            title: 'Całkowita Izolacja',
            desc: 'Urządzenia z całkowicie zablokowanym ruchem sieciowym',
            icon: 'lock',
        },
    };

    const PEOPLE_CATALOG = {
        admin: {
            username: 'admin',
            name: 'Marek (Administrator)',
            role: 'Główny opiekun domu · Super Admin',
            email: 'admin@gadnet.local',
            initials: 'MA',
            mfa: true,
            paused: false,
            nightSchedule: false,
        },
        jkowalski: {
            username: 'jkowalski',
            name: 'Jan Kowalski',
            role: 'Domownik · Kierownik',
            email: 'j.kowalski@firma.pl',
            initials: 'JK',
            mfa: true,
            paused: false,
            nightSchedule: false,
        },
        anowak: {
            username: 'anowak',
            name: 'Anna Nowak',
            role: 'Domownik · Recepcja i VoIP',
            email: 'a.nowak@firma.pl',
            initials: 'AN',
            mfa: false,
            paused: false,
            nightSchedule: false,
        },
        mwisniewski: {
            username: 'mwisniewski',
            name: 'Marek Wiśniewski',
            role: 'Domownik · Projektant (MacBook)',
            email: 'm.wisniewski@firma.pl',
            initials: 'MW',
            mfa: true,
            paused: false,
            nightSchedule: false,
        },
        kzielinska: {
            username: 'kzielinska',
            name: 'Katarzyna Zielińska',
            role: 'Domownik · Tablet z harmonogramem 06:00-14:00',
            email: 'k.zielinska@firma.pl',
            initials: 'KZ',
            mfa: false,
            paused: false,
            nightSchedule: true,
        },
        guest_default: {
            username: 'guest_default',
            name: 'Konto Gościa',
            role: 'Goście w domu · Izolowany dostęp Wi-Fi',
            email: 'Sieć gościnna (bez konta e-mail)',
            initials: 'GO',
            mfa: false,
            paused: false,
            nightSchedule: true,
        },
        contractor_ext: {
            username: 'contractor_ext',
            name: 'Serwisant Zewnętrzny',
            role: 'Dostęp tymczasowy w strefie DMZ (09:00-17:00)',
            email: 'serwis@external.com',
            initials: 'SZ',
            mfa: false,
            paused: false,
            nightSchedule: true,
        },
        unassigned: {
            username: 'unassigned',
            name: 'Urządzenia wspólne i Smart Home',
            role: 'Kamery, telewizor, drukarka, czujniki i kwarantanna',
            email: 'Sprzęt domowy przypisany do stref',
            initials: 'DOM',
            mfa: false,
            paused: false,
            nightSchedule: false,
        },
    };

    const DEVICE_TYPES = new Map(Object.entries({
        desktop: ['Komputery', 'monitor'],
        laptop: ['Komputery', 'laptop'],
        mobile: ['Telefony', 'smartphone'],
        smartphone: ['Telefony', 'smartphone'],
        phone: ['Telefony', 'smartphone'],
        tablet: ['Tablety', 'tablet'],
        camera: ['Kamery', 'camera'],
        printer: ['Drukarki', 'printer'],
        server: ['Serwery i dyski sieciowe', 'server'],
        tv: ['Telewizory', 'tv'],
        network: ['Sprzęt sieciowy', 'router'],
        router: ['Sprzęt sieciowy', 'router'],
        iot: ['Smart Home', 'cpu'],
        sensor: ['Smart Home', 'activity'],
        lock: ['Smart Home', 'lock'],
    }));
    const deviceType = device => DEVICE_TYPES.get(device.device_type) || ['Pozostałe urządzenia', 'hard-drive'];
    const deviceIcon = device => `/static/images/icons/24/${deviceType(device)[1]}.png`;
    const polishOrder = new Intl.Collator('pl', {numeric: true, sensitivity: 'base'});

    const state = {
        dashboard: {},
        devices: [],
        zones: [],
        users: [],
        sessions: [],
        sessionPolicies: [],
        connectionRules: [],
        internetAccess: { profiles: [], rules: [] },
        dnsFilter: { device_filters: [], policies: [], named_lists: [] },
        auditLogs: [],
        wifi: {},
        filterZone: 'all',
        filterConn: 'all',
        search: '',
        zoneDeviceGrouping: 'type',
        profileHistory: [],
        blockedMacs: new Set(['AA:BB:CC:DD:EE:19']),
        pausedZones: new Set(['quarantine', 'isolation']),
        customBlockedDomains: [
            { domain: 'ads.doubleclick.net', count: 412, reason: 'Reklamy i śledzenie' },
            { domain: 'telemetry.example.com', count: 233, reason: 'Telemetria w tle' },
            { domain: 'tracker.analytics.io', count: 184, reason: 'Profilowanie użytkowników' },
        ],
    };

    let toastTimer = null;
    function showToast(message) {
        const toast = byId('aura-toast');
        if (!toast) return;
        toast.textContent = message;
        toast.hidden = false;
        clearTimeout(toastTimer);
        toastTimer = setTimeout(() => {
            toast.hidden = true;
        }, 3600);
    }

    const savedTheme = localStorage.getItem('gadnet-aura-theme') || 'sand';
    document.documentElement.dataset.auraTheme = savedTheme;
    const updateThemeBtn = mode => {
        const label = byId('aura-theme-name');
        if (label) label.textContent = mode === 'cosmos' ? 'Styl: Nocny Kosmos' : 'Styl: Piaskowy';
    };
    updateThemeBtn(savedTheme);

    byId('aura-theme-toggle')?.addEventListener('click', () => {
        const next = document.documentElement.dataset.auraTheme === 'cosmos' ? 'sand' : 'cosmos';
        document.documentElement.dataset.auraTheme = next;
        try { localStorage.setItem('gadnet-aura-theme', next); } catch (_) {}
        updateThemeBtn(next);
    });

    function switchView(viewName) {
        document.querySelectorAll('.aura-dock-item').forEach(btn => {
            const active = btn.dataset.auraView === viewName;
            btn.classList.toggle('is-active', active);
            btn.setAttribute('aria-selected', String(active));
        });
        document.querySelectorAll('.aura-view').forEach(sec => {
            const active = sec.id === `aura-view-${viewName}`;
            sec.classList.toggle('is-active', active);
            sec.hidden = !active;
        });
        window.scrollTo({ top: 0, behavior: 'smooth' });
    }

    byId('aura-home-logo')?.addEventListener('click', () => switchView('pulse'));
    document.querySelectorAll('[data-aura-view]').forEach(btn => {
        btn.addEventListener('click', () => switchView(btn.dataset.auraView));
    });
    document.querySelectorAll('[data-switch-view]').forEach(btn => {
        btn.addEventListener('click', () => switchView(btn.dataset.switchView));
    });

    function getPersonInfo(username) {
        const key = username && PEOPLE_CATALOG[username] ? username : (username || 'unassigned');
        if (PEOPLE_CATALOG[key]) return PEOPLE_CATALOG[key];
        const u = state.users.find(x => x.username === username);
        return {
            username: key,
            name: u?.display_name || key,
            role: (u?.roles || []).join(', ') || 'Użytkownik',
            email: u?.email || '-',
            initials: String(u?.display_name || key).slice(0, 2).toUpperCase(),
            mfa: Boolean(u?.mfa_enabled),
            paused: false,
            nightSchedule: false,
        };
    }

    function getDeviceByMac(mac) {
        if (!mac) return null;
        const norm = mac.toUpperCase();
        return state.devices.find(d => (d.mac_address || '').toUpperCase() === norm) || null;
    }

    function isDeviceBlocked(mac) {
        if (!mac) return false;
        const norm = mac.toUpperCase();
        const dev = getDeviceByMac(norm);
        return state.blockedMacs.has(norm) || Boolean(dev && hasDeviceGroupBlock(dev));
    }

    function hasDeviceGroupBlock(device) {
        return state.pausedZones.has(device.zone) || Boolean(device.owner && PEOPLE_CATALOG[device.owner]?.paused);
    }

    function getZoneInfo(zoneId) {
        const z = state.zones.find(x => (x.zone_id || x.id) === zoneId);
        const meta = ZONE_META[zoneId] || {
            title: z?.zone_name || z?.name || zoneId || 'Strefa',
            desc: z?.description || '',
            icon: 'network',
        };
        return { ...z, ...meta, zone_id: zoneId };
    }

    function getDevicesForUser(username) {
        if (username === 'unassigned') {
            return state.devices.filter(d => !d.owner);
        }
        return state.devices.filter(d => d.owner === username);
    }

    function getSessionsForUser(username) {
        if (username === 'unassigned') {
            return state.sessions.filter(s => !s.username || s.username === 'unknown' || s.username === 'test_isolated');
        }
        return state.sessions.filter(s => s.username === username);
    }

    function getSessionsForDevice(mac) {
        const norm = (mac || '').toUpperCase();
        return state.sessions.filter(s => (s.device_mac || '').toUpperCase() === norm);
    }

    function getSessionPoliciesForUser(username, userDevices) {
        const macs = new Set((userDevices || []).map(d => (d.mac_address || '').toUpperCase()));
        return state.sessionPolicies.filter(p => {
            if (p.username === username) return true;
            if (p.device_mac && macs.has(p.device_mac.toUpperCase())) return true;
            if (Array.isArray(p.applies_to_devices) && p.applies_to_devices.some(m => macs.has(m.toUpperCase()))) return true;
            return false;
        });
    }

    function getSessionPoliciesForDevice(device) {
        const norm = (device.mac_address || '').toUpperCase();
        return state.sessionPolicies.filter(p => {
            if (p.device_mac && p.device_mac.toUpperCase() === norm) return true;
            if (Array.isArray(p.applies_to_devices) && p.applies_to_devices.some(m => m.toUpperCase() === norm)) return true;
            if (device.owner && p.username === device.owner && !p.device_mac) return true;
            return false;
        });
    }

    function getDnsPolicyForDevice(mac) {
        const norm = (mac || '').toUpperCase();
        const filter = (state.dnsFilter.device_filters || []).find(f => (f.device_mac || '').toUpperCase() === norm);
        if (!filter) return null;
        const pol = (state.dnsFilter.policies || []).find(p => p.policy_id === filter.policy_id);
        const listNames = (filter.lists || []).map(listId => {
            const nl = (state.dnsFilter.named_lists || []).find(x => x.list_id === listId);
            return nl ? nl.name : listId;
        });
        return {
            name: pol?.name || filter.policy_id,
            description: pol?.description || '',
            lists: listNames,
        };
    }

    function getInternetRulesForEntity({ username, mac, zoneId }) {
        const rules = state.internetAccess.rules || [];
        const profilesMap = new Map((state.internetAccess.profiles || []).map(p => [p.profile_id, p]));
        return rules
            .filter(r => {
                if (username && r.scope === 'user' && r.target === username) return true;
                if (mac && r.scope === 'device' && (r.target || '').toUpperCase() === mac.toUpperCase()) return true;
                if (zoneId && r.scope === 'zone' && r.target === zoneId) return true;
                return false;
            })
            .map(r => ({
                ...r,
                resolvedProfiles: (r.profiles || []).map(pid => profilesMap.get(pid)).filter(Boolean),
            }));
    }

    function getConnectionRulesForDevice(mac) {
        const norm = (mac || '').toUpperCase();
        return state.connectionRules.filter(
            r => (r.from_device || '').toUpperCase() === norm || (r.to_device || '').toUpperCase() === norm
        );
    }

    function getHistoryForUser(username, userDevices) {
        const macs = new Set((userDevices || []).map(d => (d.mac_address || '').toUpperCase()));
        const devNames = new Set((userDevices || []).map(d => (d.name || '').toLowerCase()).filter(Boolean));
        const combined = [];

        (state.dashboard.recent_activity || []).forEach(a => {
            const matchUser = a.user === username || (username === 'admin' && (a.event || '').toLowerCase().includes('admin'));
            const matchDev = a.device && devNames.has(a.device.toLowerCase());
            if (matchUser || matchDev || (username === 'unassigned' && a.device === 'Unknown Device')) {
                combined.push({
                    time: a.timestamp || a.time,
                    title: a.event || a.event_type,
                    detail: a.details || a.message || '',
                    severity: a.severity || 'info',
                    deviceMac: userDevices.find(d => (d.name || '').toLowerCase() === (a.device || '').toLowerCase())?.mac_address || null,
                    username: a.user || username,
                });
            }
        });

        state.auditLogs.forEach(log => {
            const det = log.details || {};
            const logMac = (det.mac || det.source_device || det.target_device || '').toUpperCase();
            if (log.username === username || (logMac && macs.has(logMac))) {
                combined.push({
                    time: log.timestamp,
                    title: formatAuditEventTitle(log.event_type),
                    detail: det.summary || log.failure_reason || `Adres IP: ${log.ip_address || '-'}`,
                    severity: log.severity || 'info',
                    deviceMac: logMac || null,
                    username: log.username || username,
                });
            }
        });

        return combined.slice(0, 8);
    }

    function getHistoryForDevice(device) {
        const norm = (device.mac_address || '').toUpperCase();
        const nameLow = (device.name || '').toLowerCase();
        const combined = [];

        (state.dashboard.recent_activity || []).forEach(a => {
            if ((a.device && nameLow.includes(a.device.toLowerCase())) || (a.source && a.source === device.ip_address)) {
                combined.push({
                    time: a.timestamp || a.time,
                    title: a.event || a.event_type,
                    detail: a.details || a.message || '',
                    severity: a.severity || 'info',
                    username: a.user || device.owner || 'unassigned',
                });
            }
        });

        state.auditLogs.forEach(log => {
            const det = log.details || {};
            const macs = [det.mac, det.source_device, det.target_device].filter(Boolean).map(m => m.toUpperCase());
            if (macs.includes(norm) || log.ip_address === device.ip_address) {
                combined.push({
                    time: log.timestamp,
                    title: formatAuditEventTitle(log.event_type),
                    detail: det.summary || `Zdarzenie zarejestrowane dla adresu ${device.ip_address}`,
                    severity: log.severity || 'info',
                    username: log.username || device.owner || 'unassigned',
                });
            }
        });

        if (!combined.length) {
            combined.push({
                time: device.last_seen,
                title: 'Ostatnia aktywność w sieci',
                detail: `Połączono przez ${device.connection_type === 'wifi' ? 'Wi-Fi' : 'Kabel'} z adresem IP ${device.ip_address}`,
                severity: 'info',
                username: device.owner || 'unassigned',
            });
        }
        return combined;
    }

    function formatAuditEventTitle(type) {
        const map = {
            anomaly_detected: 'Wykryto nietypowy ruch sieciowy',
            auth_success: 'Udane logowanie użytkownika',
            auth_failure: 'Nieudana próba logowania',
            admin_login: 'Logowanie administratora (Klucz bezpieczeństwa)',
            device_authorized: 'Autoryzowano urządzenie w strefie',
            threat_enforcement: 'Automatyczna blokada bezpieczeństwa (IPS)',
            firewall_rule_added: 'Dodano regułę komunikacji między urządzeniami',
            cert_issued: 'Wystawiono certyfikat bezpieczeństwa',
        };
        return map[type] || type || 'Zdarzenie systemowe';
    }

    function refreshAllViews() {
        const badgePeople = byId('aura-badge-people');
        if (badgePeople) badgePeople.textContent = String(Object.keys(PEOPLE_CATALOG).length);
        const badgeDevs = byId('aura-badge-devices');
        if (badgeDevs) badgeDevs.textContent = String(state.devices.length);
        const allPulseBtn = document.querySelector('[data-pulse-dev-zone="all"]');
        if (allPulseBtn) allPulseBtn.textContent = `Wszystkie (${state.devices.length})`;
        const allDevBtn = document.querySelector('[data-filter-zone="all"]');
        if (allDevBtn) allDevBtn.textContent = `Wszystkie (${state.devices.length})`;

        renderPeopleDirectory();
        renderHomeRooms();
        renderPulseDevices();
        renderDevicesGrid();
        renderTimeline();
        renderShieldAndRouter();
    }

    function toggleBlockDevice(mac) {
        if (!mac) return;
        const norm = mac.toUpperCase();
        const dev = getDeviceByMac(norm);
        const name = dev?.name || norm;
        if (state.blockedMacs.has(norm)) {
            state.blockedMacs.delete(norm);
            if (dev && dev.zone === 'quarantine') dev.zone = 'trusted';
            showToast(dev && hasDeviceGroupBlock(dev)
                ? `Usunięto blokadę urządzenia ${name}. Nadal obowiązuje blokada osoby lub strefy.`
                : `Odblokowano dostęp do internetu dla urządzenia ${name}.`);
        } else {
            state.blockedMacs.add(norm);
            showToast(`Zablokowano dostęp do internetu dla urządzenia: ${name}`);
        }
        refreshAllViews();
        const cur = state.profileHistory[state.profileHistory.length - 1];
        if (cur && rightSheet?.classList.contains('is-open')) {
            openEntityProfile(cur.type, cur.id, false);
        }
    }

    function togglePauseUser(username) {
        const person = getPersonInfo(username);
        if (!PEOPLE_CATALOG[username]) PEOPLE_CATALOG[username] = person;
        PEOPLE_CATALOG[username].paused = !PEOPLE_CATALOG[username].paused;
        const isPaused = PEOPLE_CATALOG[username].paused;
        showToast(
            isPaused
                ? `Zablokowano dostęp do internetu na wszystkich urządzeniach osoby ${person.name}.`
                : `Przywrócono dostęp do internetu dla osoby ${person.name}.`
        );
        refreshAllViews();
        const cur = state.profileHistory[state.profileHistory.length - 1];
        if (cur && rightSheet?.classList.contains('is-open')) {
            openEntityProfile(cur.type, cur.id, false);
        }
    }

    function togglePauseZone(zoneId) {
        const zInfo = getZoneInfo(zoneId);
        if (state.pausedZones.has(zoneId)) {
            state.pausedZones.delete(zoneId);
            showToast(`Włączono dostęp do internetu w strefie: ${zInfo.title}`);
        } else {
            state.pausedZones.add(zoneId);
            showToast(`Zablokowano dostęp do internetu w całej strefie ${zInfo.title}.`);
        }
        refreshAllViews();
        const cur = state.profileHistory[state.profileHistory.length - 1];
        if (cur && rightSheet?.classList.contains('is-open')) {
            openEntityProfile(cur.type, cur.id, false);
        }
    }

    const rightSheet = byId('aura-right-sheet');
    const rightBackdrop = byId('aura-right-backdrop');
    const backBtn = byId('aura-sheet-back');

    function setRightSheetOpen(open) {
        if (!rightSheet || !rightBackdrop) return;
        rightSheet.classList.toggle('is-open', open);
        rightSheet.setAttribute('aria-hidden', String(!open));
        rightBackdrop.hidden = !open;
        if (!open) {
            state.profileHistory = [];
        }
    }

    byId('aura-profile-close')?.addEventListener('click', () => setRightSheetOpen(false));
    rightBackdrop?.addEventListener('click', () => setRightSheetOpen(false));
    backBtn?.addEventListener('click', () => {
        if (state.profileHistory.length > 1) {
            state.profileHistory.pop();
            const prev = state.profileHistory[state.profileHistory.length - 1];
            openEntityProfile(prev.type, prev.id, false);
        }
    });

    document.addEventListener('keydown', e => {
        if (e.key === 'Escape' && rightSheet?.classList.contains('is-open')) {
            setRightSheetOpen(false);
        }
    });

    function openEntityProfile(type, id, pushHistory = true) {
        if (pushHistory) {
            const last = state.profileHistory[state.profileHistory.length - 1];
            if (!last || last.type !== type || last.id !== id) {
                state.profileHistory.push({ type, id });
                if (state.profileHistory.length > 6) state.profileHistory.shift();
            }
        }
        if (backBtn) {
            backBtn.hidden = state.profileHistory.length <= 1;
        }
        renderProfileBreadcrumbs();
        if (type === 'user') renderUserProfileSheet(id);
        else if (type === 'device') renderDeviceProfileSheet(id);
        else if (type === 'zone') renderZoneProfileSheet(id);
        else if (type === 'action') renderQuickActionSheet(id);

        setRightSheetOpen(true);
    }

    function renderProfileBreadcrumbs() {
        const bar = byId('aura-profile-breadcrumbs');
        if (!bar) return;
        bar.replaceChildren();

        const ACTION_LABELS = {
            'add-device': 'Szybka akcja: Dodaj urządzenie',
            'add-person': 'Szybka akcja: Dodaj domownika',
            'quick-block': 'Szybka akcja: Zablokuj dostęp',
            'block-domain': 'Szybka akcja: Zablokuj stronę (DNS)',
            'guest-wifi': 'Szybka akcja: Sieci Wi-Fi i Goście',
        };

        state.profileHistory.forEach((entry, idx) => {
            if (idx > 0) {
                const sep = document.createElement('span');
                sep.textContent = '→';
                bar.appendChild(sep);
            }
            const btn = document.createElement('button');
            btn.type = 'button';
            btn.className = 'aura-entity-chip';
            let label = entry.id;
            if (entry.type === 'user') label = 'Osoba: ' + getPersonInfo(entry.id).name;
            else if (entry.type === 'device') label = 'Urządzenie: ' + (getDeviceByMac(entry.id)?.name || entry.id);
            else if (entry.type === 'zone') label = 'Strefa: ' + getZoneInfo(entry.id).title;
            else if (entry.type === 'action') label = ACTION_LABELS[entry.id] || 'Szybka akcja';

            if (idx === state.profileHistory.length - 1) {
                btn.classList.add('is-current-crumb');
            }
            btn.textContent = label;
            btn.addEventListener('click', () => {
                state.profileHistory = state.profileHistory.slice(0, idx + 1);
                openEntityProfile(entry.type, entry.id, false);
            });
            bar.appendChild(btn);
        });
    }

    function renderUserProfileSheet(username) {
        const container = byId('aura-profile-content');
        if (!container) return;

        const person = getPersonInfo(username);
        const userDevices = getDevicesForUser(username);
        const sessions = getSessionsForUser(username);
        const policies = getSessionPoliciesForUser(username, userDevices);
        const zonesUsed = [...new Set(userDevices.map(d => d.zone).filter(Boolean))];
        const internetRules = [
            ...getInternetRulesForEntity({ username }),
            ...zonesUsed.flatMap(zId => getInternetRulesForEntity({ zoneId: zId })),
        ];
        const history = getHistoryForUser(username, userDevices);

        container.innerHTML = `
            <div class="aura-profile-hero">
                <div class="aura-profile-hero-left">
                    <div class="aura-profile-avatar">${person.initials}</div>
                    <div>
                        <span class="aura-kicker">PROFIL UŻYTKOWNIKA / DOMOWNIKA</span>
                        <h2 id="aura-profile-title">${person.name}</h2>
                        <p>${person.role} · Konto: <strong>${person.username}</strong> · ${person.email}</p>
                    </div>
                </div>
                <div class="aura-person-badges">
                    <span class="aura-mini-pill" data-tone="${person.paused ? 'danger' : 'ok'}">
                        ${person.paused ? 'Internet zablokowany' : 'Dostęp do internetu aktywny'}
                    </span>
                    <span class="aura-mini-pill" data-tone="${person.mfa ? 'ok' : 'warn'}">
                        ${person.mfa ? 'Klucz bezpieczeństwa / 2FA aktywne' : 'Logowanie standardowe'}
                    </span>
                    <span class="aura-mini-pill" data-tone="accent">
                        Przypisane urządzenia: ${userDevices.length}
                    </span>
                </div>
            </div>

            <!-- QUICK ACTIONS TOOLBAR FOR THIS PERSON -->
            <div class="aura-sheet-action-bar">
                <strong>Szybkie akcje dla osoby ${person.name}:</strong>
                <div class="aura-sheet-action-btns">
                    <button type="button" class="aura-btn ${person.paused ? 'aura-btn-ok' : 'aura-btn-danger'}" id="sheet-user-pause-btn">
                        ${person.paused ? 'Przywróć internet tej osobie' : 'Zablokuj internet tej osobie'}
                    </button>
                    <button type="button" class="aura-btn aura-btn-primary" id="sheet-user-add-dev-btn">
                        + Przypisz nowe urządzenie
                    </button>
                    <button type="button" class="aura-btn aura-btn-ghost" id="sheet-user-night-btn">
                        ${person.nightSchedule ? '✓ Blokada nocna 22:00-06:00 (Włączona)' : 'Włącz blokadę nocną 22:00-06:00'}
                    </button>
                    ${sessions.length ? `<button type="button" class="aura-btn aura-btn-ghost" id="sheet-user-logout-btn">Wyloguj aktywne sesje (${sessions.length})</button>` : ''}
                </div>
            </div>

            <div class="aura-profile-columns">
                <!-- Assigned Devices (Clickable + Inline Block/Unblock) -->
                <section class="aura-profile-section">
                    <h3><span>Przypisane urządzenia (${userDevices.length})</span><small>Kliknij urządzenie lub zablokuj jednym przyciskiem</small></h3>
                    <div id="prof-user-devices"></div>
                </section>

                <!-- Active Sessions & Sign-ins -->
                <section class="aura-profile-section">
                    <h3><span>Aktywne sesje i logowania (${sessions.length})</span></h3>
                    <div id="prof-user-sessions"></div>
                </section>

                <!-- Policies, DNS Filters & Schedules -->
                <section class="aura-profile-section is-full">
                    <h3><span>Polityki bezpieczeństwa, strefy i harmonogramy dostępu</span></h3>
                    <div id="prof-user-policies"></div>
                </section>

                <!-- Action & Audit History -->
                <section class="aura-profile-section is-full">
                    <h3><span>Historia działań i zdarzeń użytkownika (${history.length})</span></h3>
                    <div id="prof-user-history"></div>
                </section>
            </div>
        `;

        byId('sheet-user-pause-btn')?.addEventListener('click', () => togglePauseUser(username));
        byId('sheet-user-add-dev-btn')?.addEventListener('click', () => {
            state.preselectedOwner = username;
            openEntityProfile('action', 'add-device');
        });
        byId('sheet-user-night-btn')?.addEventListener('click', () => {
            if (!PEOPLE_CATALOG[username]) PEOPLE_CATALOG[username] = person;
            PEOPLE_CATALOG[username].nightSchedule = !PEOPLE_CATALOG[username].nightSchedule;
            showToast(
                PEOPLE_CATALOG[username].nightSchedule
                    ? `Włączono blokadę nocną (22:00 - 06:00) dla osoby: ${person.name}`
                    : `Wyłączono blokadę nocną dla osoby: ${person.name}`
            );
            openEntityProfile('user', username, false);
        });
        byId('sheet-user-logout-btn')?.addEventListener('click', () => {
            state.sessions = state.sessions.filter(s => s.username !== username);
            showToast(`Zakończono wszystkie aktywne sesje dla osoby: ${person.name}`);
            refreshAllViews();
            openEntityProfile('user', username, false);
        });

        const devTarget = byId('prof-user-devices');
        if (userDevices.length) {
            userDevices.forEach(d => {
                const online = d.is_online ?? d.online;
                const blocked = isDeviceBlocked(d.mac_address);
                const zInfo = getZoneInfo(d.zone);
                const row = document.createElement('div');
                row.className = 'aura-linked-item';
                row.innerHTML = `
                    <div>
                        <strong>${d.name || d.mac_address} ${blocked ? '· [ZABLOKOWANE]' : ''}</strong>
                        <small>${d.manufacturer || ''} ${d.model || ''} · IP: ${d.ip_address} · ${blocked ? 'Odcięte od internetu' : online ? 'W sieci' : 'Poza siecią'}</small>
                    </div>
                    <div class="aura-event-links">
                        <button type="button" class="aura-mini-action" data-variant="${blocked ? 'ok' : 'danger'}" data-toggle-block="${d.mac_address}">
                            ${blocked ? 'Odblokuj' : 'Zablokuj'}
                        </button>
                        <button type="button" class="aura-entity-chip" data-jump-zone="${d.zone}">Strefa: ${zInfo.title}</button>
                        <button type="button" class="aura-entity-chip" data-jump-device="${d.mac_address}">Profil urządzenia →</button>
                    </div>
                `;
                devTarget.appendChild(row);
            });
        } else {
            devTarget.innerHTML = `<p class="aura-sub">Brak przypisanych na stałe urządzeń.</p>`;
        }

        const sessTarget = byId('prof-user-sessions');
        if (sessions.length) {
            sessions.forEach(s => {
                const row = document.createElement('div');
                row.className = 'aura-linked-item';
                row.innerHTML = `
                    <div>
                        <strong>${s.device_name || s.device_mac} (${s.status === 'active' ? 'Aktywna teraz' : 'Zakończona'})</strong>
                        <small>IP: ${s.ip_address} · Czas trwania: ${s.session_duration_minutes} min · Tryb: ${s.policy_mode}</small>
                    </div>
                    ${s.device_mac ? `<button type="button" class="aura-entity-chip" data-jump-device="${s.device_mac}">Urządzenie →</button>` : ''}
                `;
                sessTarget.appendChild(row);
            });
        } else {
            sessTarget.innerHTML = `<p class="aura-sub">Brak aktywnych sesji w tej chwili.</p>`;
        }

        const polTarget = byId('prof-user-policies');
        policies.forEach(p => {
            const sched = p.schedule
                ? `Harmonogram: ${p.schedule.start_time}-${p.schedule.end_time} (${p.schedule.days.length} dni w tyg.)`
                : 'Dostęp całodobowy (bez limitu godzin)';
            const speed = p.bandwidth_limit_mbps ? `Limit prędkości: ${p.bandwidth_limit_mbps} Mbps` : 'Pełna prędkość łącza';
            const row = document.createElement('div');
            row.className = 'aura-linked-item';
            row.innerHTML = `
                <div>
                    <strong>Polityka sesji: ${p.display_name || p.policy_id} (${p.session_mode})</strong>
                    <small>${sched} · ${speed} · Po przekroczeniu zasad: <b>${p.unauthorized_action}</b></small>
                </div>
                <div class="aura-event-links">
                    ${(p.allowed_zones || []).map(z => `<button type="button" class="aura-entity-chip" data-jump-zone="${z}">Strefa: ${getZoneInfo(z).title}</button>`).join('')}
                </div>
            `;
            polTarget.appendChild(row);
        });

        internetRules.forEach(ir => {
            const profNames = ir.resolvedProfiles.map(pr => `${pr.name} (${(pr.domains || []).join(', ')})`).join(' · ');
            const row = document.createElement('div');
            row.className = 'aura-linked-item';
            row.innerHTML = `
                <div>
                    <strong>Reguła dostępu do Internetu (${ir.scope === 'user' ? 'Dla tej osoby' : 'Dla strefy ' + ir.target}): ${ir.mode === 'allowlist' ? 'Tylko dozwolone usługi' : 'Blokada nocna / harmonogram'}</strong>
                    <small>${profNames || ir.note || 'Zgodnie z harmonogramem strefy'}</small>
                </div>
            `;
            polTarget.appendChild(row);
        });

        userDevices.forEach(d => {
            const dnsPol = getDnsPolicyForDevice(d.mac_address);
            if (dnsPol) {
                const row = document.createElement('div');
                row.className = 'aura-linked-item';
                row.innerHTML = `
                    <div>
                        <strong>Filtr stron DNS na urządzeniu ${d.name}: ${dnsPol.name}</strong>
                        <small>${dnsPol.description} · Aktywne listy blokad: <b>${dnsPol.lists.join(', ')}</b></small>
                    </div>
                    <button type="button" class="aura-entity-chip" data-jump-device="${d.mac_address}">${d.name} →</button>
                `;
                polTarget.appendChild(row);
            }
        });

        const histTarget = byId('prof-user-history');
        history.forEach(h => {
            const row = document.createElement('div');
            row.className = 'aura-linked-item';
            const devObj = h.deviceMac ? getDeviceByMac(h.deviceMac) : null;
            row.innerHTML = `
                <div>
                    <strong>${h.title}</strong>
                    <small>${h.detail} · ${h.time ? new Date(h.time).toLocaleString() : ''}</small>
                </div>
                ${devObj ? `<button type="button" class="aura-entity-chip" data-jump-device="${devObj.mac_address}">Urządzenie: ${devObj.name} →</button>` : ''}
            `;
            histTarget.appendChild(row);
        });

        bindProfileJumpButtons(container);
    }

    function renderDeviceProfileSheet(mac) {
        const container = byId('aura-profile-content');
        if (!container) return;

        const device = getDeviceByMac(mac);
        if (!device) return;

        const ownerKey = device.owner || 'unassigned';
        const owner = getPersonInfo(ownerKey);
        const zone = getZoneInfo(device.zone);
        const online = device.is_online ?? device.online;
        const blocked = isDeviceBlocked(device.mac_address);
        const sessions = getSessionsForDevice(device.mac_address);
        const sessionPolicies = getSessionPoliciesForDevice(device);
        const dnsPol = getDnsPolicyForDevice(device.mac_address);
        const connRules = getConnectionRulesForDevice(device.mac_address);
        const netRules = getInternetRulesForEntity({ mac: device.mac_address, zoneId: device.zone, username: device.owner });
        const history = getHistoryForDevice(device);

        const zoneOptionsHtml = Object.keys(ZONE_META)
            .map(zId => `<option value="${zId}" ${device.zone === zId ? 'selected' : ''}>Strefa: ${ZONE_META[zId].title}</option>`)
            .join('');

        const ownerOptionsHtml = Object.keys(PEOPLE_CATALOG)
            .map(uKey => `<option value="${uKey}" ${ownerKey === uKey ? 'selected' : ''}>Osoba: ${PEOPLE_CATALOG[uKey].name}</option>`)
            .join('');

        container.innerHTML = `
            <div class="aura-profile-hero">
                <div class="aura-profile-hero-left">
                    <div class="aura-profile-avatar">
                        <img src="/static/images/gadnet-home/gadnet-${device.connection_type === 'wifi' ? 'wifi' : 'network'}.svg" alt="" width="30" height="30">
                    </div>
                    <div>
                        <span class="aura-kicker">PROFIL URZĄDZENIA</span>
                        <h2 id="aura-profile-title">${device.name || device.mac_address}</h2>
                        <p>${device.manufacturer || 'Urządzenie'} ${device.model || ''} · IP: <strong>${device.ip_address}</strong> · MAC: <strong>${device.mac_address}</strong></p>
                    </div>
                </div>
                <div class="aura-person-badges">
                    <span class="aura-mini-pill" data-tone="${blocked ? 'danger' : online ? 'ok' : 'warn'}">
                        ${blocked ? 'ZABLOKOWANE (Brak dostępu do sieci)' : online ? 'Włączone · ' + (device.connection_type === 'wifi' ? 'Wi-Fi' : 'Kabel Ethernet') : 'Poza siecią'}
                    </span>
                    <button type="button" class="aura-entity-chip" data-jump-user="${ownerKey}">
                        Właściciel: ${owner.name} →
                    </button>
                    <button type="button" class="aura-entity-chip" data-jump-zone="${device.zone}">
                        Strefa: ${zone.title} →
                    </button>
                </div>
            </div>

            <!-- QUICK ACTIONS TOOLBAR FOR THIS DEVICE -->
            <div class="aura-sheet-action-bar">
                <strong>Szybkie akcje dla urządzenia:</strong>
                <div class="aura-sheet-action-btns">
                    <button type="button" class="aura-btn ${blocked ? 'aura-btn-ok' : 'aura-btn-danger'}" id="sheet-dev-block-btn">
                        ${blocked ? '✓ Odblokuj dostęp do internetu' : '⊘ Zablokuj internet na tym urządzeniu'}
                    </button>
                    ${device.zone === 'quarantine' ? `<button type="button" class="aura-btn aura-btn-primary" id="sheet-dev-approve-btn">✓ Zatwierdź i przenieś do Domowników</button>` : ''}
                    <select id="sheet-dev-zone-select" class="aura-btn aura-btn-ghost" aria-label="Zmień strefę bezpieczeństwa">
                        ${zoneOptionsHtml}
                    </select>
                    <select id="sheet-dev-owner-select" class="aura-btn aura-btn-ghost" aria-label="Przypisz właściciela">
                        ${ownerOptionsHtml}
                    </select>
                </div>
            </div>

            <div class="aura-profile-columns">
                <!-- Who is assigned & Who logged in on this device -->
                <section class="aura-profile-section">
                    <h3><span>Kto jest przypisany i kto się logował</span></h3>
                    <div id="prof-dev-users"></div>
                </section>

                <!-- Zone & Internet Access Policy -->
                <section class="aura-profile-section">
                    <h3><span>Strefa bezpieczeństwa i filtr stron (DNS)</span></h3>
                    <div id="prof-dev-zone-dns"></div>
                </section>

                <!-- Inter-device Connection Rules & Session Policies -->
                <section class="aura-profile-section is-full">
                    <h3><span>Zasady komunikacji z innymi urządzeniami i polityki sesji</span></h3>
                    <div id="prof-dev-rules"></div>
                </section>

                <!-- Device Activity History -->
                <section class="aura-profile-section is-full">
                    <h3><span>Historia zdarzeń na tym urządzeniu (${history.length})</span></h3>
                    <div id="prof-dev-history"></div>
                </section>
            </div>
        `;

        byId('sheet-dev-block-btn')?.addEventListener('click', () => toggleBlockDevice(device.mac_address));
        byId('sheet-dev-approve-btn')?.addEventListener('click', () => {
            device.zone = 'trusted';
            state.blockedMacs.delete(device.mac_address.toUpperCase());
            showToast(`Zatwierdzono urządzenie ${device.name} i przeniesiono do strefy Domownicy`);
            refreshAllViews();
            openEntityProfile('device', device.mac_address, false);
        });
        byId('sheet-dev-zone-select')?.addEventListener('change', e => {
            const newZone = e.target.value;
            device.zone = newZone;
            if (newZone === 'quarantine' || newZone === 'isolation') {
                state.blockedMacs.add(device.mac_address.toUpperCase());
            } else {
                state.blockedMacs.delete(device.mac_address.toUpperCase());
            }
            showToast(`Przeniesiono urządzenie ${device.name} do strefy: ${getZoneInfo(newZone).title}`);
            refreshAllViews();
            openEntityProfile('device', device.mac_address, false);
        });
        byId('sheet-dev-owner-select')?.addEventListener('change', e => {
            const newOwner = e.target.value;
            device.owner = newOwner === 'unassigned' ? null : newOwner;
            showToast(`Przypisano urządzenie ${device.name} do: ${getPersonInfo(newOwner).name}`);
            refreshAllViews();
            openEntityProfile('device', device.mac_address, false);
        });

        const usersTarget = byId('prof-dev-users');
        const ownerRow = document.createElement('div');
        ownerRow.className = 'aura-linked-item';
        ownerRow.innerHTML = `
            <div>
                <strong>Przypisany właściciel: ${owner.name}</strong>
                <small>${owner.role} · Kliknij, aby zobaczyć wszystkie urządzenia tej osoby</small>
            </div>
            <button type="button" class="aura-entity-chip" data-jump-user="${ownerKey}">Profil osoby →</button>
        `;
        usersTarget.appendChild(ownerRow);

        sessions.forEach(s => {
            const sUser = getPersonInfo(s.username);
            const row = document.createElement('div');
            row.className = 'aura-linked-item';
            row.innerHTML = `
                <div>
                    <strong>Logowanie / Sesja: ${sUser.name} (${s.status === 'active' ? 'Aktywna' : s.status})</strong>
                    <small>Konto: ${s.windows_username || s.username} · Czas sesji: ${s.session_duration_minutes} min · Od: ${new Date(s.login_time).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}</small>
                </div>
                <button type="button" class="aura-entity-chip" data-jump-user="${sUser.username}">Profil: ${sUser.name} →</button>
            `;
            usersTarget.appendChild(row);
        });

        const zoneDnsTarget = byId('prof-dev-zone-dns');
        const zRow = document.createElement('div');
        zRow.className = 'aura-linked-item';
        const effMode = zone.internet_effective?.state || (zone.internet_access ? 'on' : 'off');
        zRow.innerHTML = `
            <div>
                <strong>Strefa: ${zone.title} (VLAN ${zone.vlan_id ?? '-'}, podsieć ${zone.subnet || '-'})</strong>
                <small>${zone.desc} · Internet: <b>${effMode === 'on' ? 'Dozwolony' : effMode === 'allowlist' ? 'Tylko wybrane usługi' : 'Zablokowany'}</b></small>
            </div>
            <button type="button" class="aura-entity-chip" data-jump-zone="${device.zone}">Profil strefy →</button>
        `;
        zoneDnsTarget.appendChild(zRow);

        const dnsRow = document.createElement('div');
        dnsRow.className = 'aura-linked-item';
        if (dnsPol) {
            dnsRow.innerHTML = `
                <div>
                    <strong>Filtr stron DNS: ${dnsPol.name}</strong>
                    <small>${dnsPol.description} · Blokowane kategorie: <b>${dnsPol.lists.join(', ')}</b></small>
                </div>
            `;
        } else {
            dnsRow.innerHTML = `
                <div>
                    <strong>Filtr stron DNS: Ochrona domyślna strefy ${zone.title}</strong>
                    <small>Aktywne listy: CERT.pl Malware Domains, AdGuard DNS Filter, StevenBlack Hosts</small>
                </div>
            `;
        }
        zoneDnsTarget.appendChild(dnsRow);

        const rulesTarget = byId('prof-dev-rules');
        sessionPolicies.forEach(sp => {
            const row = document.createElement('div');
            row.className = 'aura-linked-item';
            row.innerHTML = `
                <div>
                    <strong>Polityka sesji: ${sp.display_name} (${sp.session_mode})</strong>
                    <small>Limit czasu: ${sp.timeout_minutes ? sp.timeout_minutes + ' min' : 'Brak limitu'} · Limit pasma: ${sp.bandwidth_limit_mbps ? sp.bandwidth_limit_mbps + ' Mbps' : 'Pełne pasmo'} · Priorytet QoS: ${sp.qos_priority}</small>
                </div>
                ${sp.username && PEOPLE_CATALOG[sp.username] ? `<button type="button" class="aura-entity-chip" data-jump-user="${sp.username}">Osoba: ${getPersonInfo(sp.username).name} →</button>` : ''}
            `;
            rulesTarget.appendChild(row);
        });

        connRules.forEach(cr => {
            const isFrom = (cr.from_device || '').toUpperCase() === (device.mac_address || '').toUpperCase();
            const peerMac = isFrom ? cr.to_device : cr.from_device;
            const peerDev = getDeviceByMac(peerMac);
            const actionLabel = cr.effective_action === 'allow' ? 'DOZWOLONE połączenie' : cr.effective_action === 'block' ? 'ZABLOKOWANE połączenie' : 'Rejestrowanie ruchu (Log)';
            const row = document.createElement('div');
            row.className = 'aura-linked-item';
            row.innerHTML = `
                <div>
                    <strong>${actionLabel} ${isFrom ? 'do' : 'od'} urządzenia: ${peerDev?.name || peerMac}</strong>
                    <small>Porty: ${(cr.ports || []).join(', ') || 'Wszystkie'} · Protokół: ${(cr.protocols || []).join('/')} · Kierunek: ${cr.direction}</small>
                </div>
                ${peerDev ? `<button type="button" class="aura-entity-chip" data-jump-device="${peerDev.mac_address}">Urządzenie: ${peerDev.name} →</button>` : ''}
            `;
            rulesTarget.appendChild(row);
        });

        netRules.forEach(nr => {
            const profNames = nr.resolvedProfiles.map(pr => `${pr.name} (${(pr.domains || []).join(', ')})`).join(' · ');
            const row = document.createElement('div');
            row.className = 'aura-linked-item';
            row.innerHTML = `
                <div>
                    <strong>Zasada dostępu do Internetu (${nr.scope}): ${nr.mode === 'allowlist' ? 'Tylko wybrane serwery' : 'Ograniczenie czasowe'}</strong>
                    <small>${profNames || nr.note || 'Aktywny harmonogram dostępu'}</small>
                </div>
            `;
            rulesTarget.appendChild(row);
        });

        if (!rulesTarget.children.length) {
            rulesTarget.innerHTML = `<p class="aura-sub">Obowiązują standardowe reguły izolacji Zero Trust dla strefy ${zone.title}.</p>`;
        }

        const histTarget = byId('prof-dev-history');
        history.forEach(h => {
            const pInfo = getPersonInfo(h.username);
            const row = document.createElement('div');
            row.className = 'aura-linked-item';
            row.innerHTML = `
                <div>
                    <strong>${h.title}</strong>
                    <small>${h.detail} · ${h.time ? new Date(h.time).toLocaleString() : ''}</small>
                </div>
                <button type="button" class="aura-entity-chip" data-jump-user="${pInfo.username}">Osoba: ${pInfo.name} →</button>
            `;
            histTarget.appendChild(row);
        });

        bindProfileJumpButtons(container);
    }

    function renderZoneDeviceGroups(target, devices) {
        const groups = new Map();
        const byOwner = state.zoneDeviceGrouping === 'owner';
        devices.forEach(device => {
            const owner = device.owner || 'unassigned';
            const key = byOwner ? owner : deviceType(device)[0];
            if (!groups.has(key)) {
                const title = byOwner
                    ? (device.owner ? getPersonInfo(owner).name : 'Bez przypisanego właściciela')
                    : key;
                groups.set(key, {title, devices: []});
            }
            groups.get(key).devices.push(device);
        });

        if (!groups.size) {
            const empty = document.createElement('p');
            empty.className = 'aura-sub';
            empty.textContent = 'W tej strefie nie ma urządzeń.';
            target.replaceChildren(empty);
            return;
        }

        target.replaceChildren(...Array.from(groups.values())
            .sort((a, b) => polishOrder.compare(a.title, b.title))
            .map(({title, devices: members}) => {
                const section = document.createElement('section');
                section.className = 'aura-zone-device-group';
                const heading = document.createElement('h4');
                heading.textContent = `${title} (${members.length})`;
                const list = document.createElement('ul');
                list.className = 'aura-zone-device-list';
                members.sort((a, b) => polishOrder.compare(a.name || a.mac_address, b.name || b.mac_address));
                list.append(...members.map(renderZoneDevice));
                section.append(heading, list);
                return section;
            }));
        bindProfileJumpButtons(target);
    }

    function renderZoneDevice(device) {
        const owner = getPersonInfo(device.owner || 'unassigned');
        const name = device.name || device.mac_address;
        const directBlock = state.blockedMacs.has(device.mac_address.toUpperCase());
        const groupBlock = hasDeviceGroupBlock(device);
        const restricted = directBlock || groupBlock;
        const online = device.is_online ?? device.online;
        const row = document.createElement('li');
        row.className = 'aura-zone-device';
        row.innerHTML = `
            <div class="aura-zone-device-head">
                <span class="aura-device-icon"><img alt="" width="22" height="22"></span>
                <button type="button" class="aura-zone-device-name" data-jump-device></button>
                <span class="aura-online-tag"></span>
            </div>
            <dl class="aura-zone-device-details">
                <dt>Właściciel</dt><dd><button type="button" class="aura-meta-plain-link" data-jump-user></button></dd>
                <dt>Adres IP</dt><dd></dd>
            </dl>
            <button type="button" class="aura-mini-action aura-zone-device-block" data-toggle-block></button>
        `;
        row.querySelector('img').src = deviceIcon(device);
        const title = row.querySelector('[data-jump-device]');
        title.textContent = name;
        title.dataset.jumpDevice = device.mac_address;
        const status = row.querySelector('.aura-online-tag');
        status.textContent = restricted ? 'Internet zablokowany' : online ? 'W sieci' : 'Poza siecią';
        status.classList.toggle('is-blocked', restricted);
        status.classList.toggle('is-offline', !restricted && !online);
        const ownerLink = row.querySelector('[data-jump-user]');
        ownerLink.textContent = device.owner ? owner.name : 'Nieprzypisany';
        ownerLink.dataset.jumpUser = owner.username;
        row.querySelector('dd:last-child').textContent = device.ip_address || 'Brak';
        const block = row.querySelector('[data-toggle-block]');
        const action = groupBlock
            ? (directBlock ? 'Usuń blokadę urządzenia' : 'Dodaj blokadę urządzenia')
            : (directBlock ? 'Odblokuj internet' : 'Zablokuj internet');
        block.textContent = action;
        block.setAttribute('aria-label', `${action} dla urządzenia ${name}`);
        block.dataset.variant = directBlock ? 'ok' : 'danger';
        block.dataset.toggleBlock = device.mac_address;
        return row;
    }
    function renderZoneProfileSheet(zoneId) {
        const container = byId('aura-profile-content');
        if (!container) return;

        const zone = getZoneInfo(zoneId);
        const zoneDevices = state.devices.filter(d => d.zone === zoneId);
        const ownersInZone = [...new Set(zoneDevices.map(d => d.owner || 'unassigned'))];
        const isPaused = state.pausedZones.has(zoneId);
        const effMode = isPaused ? 'off' : (zone.internet_effective?.state || (zone.internet_access ? 'on' : 'off'));
        let peers = [];
        if (Array.isArray(zone.inter_zone_access)) peers = zone.inter_zone_access;
        else if (zone.inter_zone_access && typeof zone.inter_zone_access === 'object') {
            peers = Object.entries(zone.inter_zone_access).filter(([, ok]) => ok).map(([k]) => k);
        }

        container.innerHTML = `
            <div class="aura-profile-hero">
                <div class="aura-profile-hero-left">
                    <div class="aura-profile-avatar">
                        <img src="/static/images/gadnet-home/gadnet-${zone.icon}.svg" alt="" width="30" height="30">
                    </div>
                    <div>
                        <span class="aura-kicker">PROFIL STREFY BEZPIECZEŃSTWA</span>
                        <h2 id="aura-profile-title">${zone.title}</h2>
                        <p>${zone.desc} · Podsieć: <strong>${zone.subnet || '-'}</strong> · VLAN: <strong>${zone.vlan_id ?? '-'}</strong></p>
                    </div>
                </div>
                <div class="aura-person-badges">
                    <span class="aura-mini-pill" data-tone="${effMode === 'on' ? 'ok' : effMode === 'allowlist' ? 'warn' : 'danger'}">
                        Internet: ${effMode === 'on' ? 'Włączony' : effMode === 'allowlist' ? 'Tylko zatwierdzone usługi' : 'Zablokowany'}
                    </span>
                    <span class="aura-mini-pill" data-tone="accent">
                        Urządzenia w strefie: ${zoneDevices.length}
                    </span>
                </div>
            </div>

            <!-- QUICK ACTIONS TOOLBAR FOR THIS ZONE -->
            <div class="aura-sheet-action-bar">
                <strong>Szybkie akcje dla strefy ${zone.title}:</strong>
                <div class="aura-sheet-action-btns">
                    <button type="button" class="aura-btn ${isPaused ? 'aura-btn-ok' : 'aura-btn-danger'}" id="sheet-zone-pause-btn">
                        ${isPaused ? 'Przywróć internet w tej strefie' : 'Zablokuj internet w całej strefie'}
                    </button>
                    <button type="button" class="aura-btn aura-btn-primary" id="sheet-zone-add-dev-btn">
                        + Dodaj urządzenie do tej strefy
                    </button>
                </div>
            </div>

            <div class="aura-profile-columns aura-zone-columns">
                <section class="aura-profile-section" aria-labelledby="prof-zone-devices-title">
                    <div class="aura-zone-devices-header">
                        <h3 id="prof-zone-devices-title">Urządzenia w tej strefie (${zoneDevices.length})</h3>
                        <label class="aura-sheet-action-btns aura-zone-device-grouping" ${zoneDevices.length ? '' : 'hidden'}>
                            Grupuj według
                            <select class="aura-btn" id="prof-zone-group-by">
                                <option value="type">Rodzaju sprzętu</option>
                                <option value="owner">Właściciela</option>
                            </select>
                        </label>
                    </div>
                    <div id="prof-zone-devices" class="aura-zone-device-groups"></div>
                </section>

                <div class="aura-zone-sidebar">
                    <section class="aura-profile-section" aria-labelledby="prof-zone-owners-title">
                        <h3 id="prof-zone-owners-title">Użytkownicy w strefie</h3>
                        <ul class="aura-zone-owners" id="prof-zone-owners"></ul>
                    </section>
                    <section class="aura-profile-section">
                        <h3>Dostęp do innych stref w domu</h3>
                        <div id="prof-zone-peers"></div>
                    </section>
                </div>
            </div>
        `;

        byId('sheet-zone-pause-btn')?.addEventListener('click', () => togglePauseZone(zoneId));
        byId('sheet-zone-add-dev-btn')?.addEventListener('click', () => {
            state.preselectedZone = zoneId;
            openEntityProfile('action', 'add-device');
        });

        const devTarget = byId('prof-zone-devices');
        const grouping = byId('prof-zone-group-by');
        grouping.value = state.zoneDeviceGrouping;
        grouping.addEventListener('change', () => {
            state.zoneDeviceGrouping = grouping.value;
            renderZoneDeviceGroups(devTarget, zoneDevices);
        });

        const ownTarget = byId('prof-zone-owners');
        ownersInZone.forEach(uKey => {
            const pInfo = getPersonInfo(uKey);
            const count = zoneDevices.filter(d => (d.owner || 'unassigned') === uKey).length;
            const row = document.createElement('li');
            row.className = 'aura-zone-owner';
            row.innerHTML = `
                <span class="aura-zone-owner-avatar" aria-hidden="true"></span>
                <div class="aura-zone-owner-info">
                    <button type="button" class="aura-zone-device-name" data-jump-user></button>
                    <small></small>
                </div>
                <span class="aura-zone-owner-count"></span>
            `;
            row.querySelector('.aura-zone-owner-avatar').textContent = pInfo.initials;
            const profileLink = row.querySelector('[data-jump-user]');
            profileLink.textContent = uKey === 'unassigned' ? 'Bez właściciela' : pInfo.name;
            profileLink.dataset.jumpUser = pInfo.username;
            row.querySelector('small').textContent = uKey === 'unassigned' ? 'Sprzęt bez przypisanej osoby' : pInfo.role.split(' · ')[0];
            const counter = row.querySelector('.aura-zone-owner-count');
            counter.textContent = String(count);
            counter.setAttribute('aria-label', `Liczba urządzeń w strefie: ${count}`);
            ownTarget.appendChild(row);
        });
        if (!ownersInZone.length) {
            const empty = document.createElement('li');
            empty.textContent = 'Brak użytkowników w tej strefie.';
            ownTarget.appendChild(empty);
        }

        const peersTarget = byId('prof-zone-peers');
        if (peers.length) {
            peers.forEach(pZoneId => {
                const pz = getZoneInfo(pZoneId);
                const row = document.createElement('div');
                row.className = 'aura-linked-item';
                row.innerHTML = `
                    <div>
                        <strong>Dozwolony ruch do strefy: ${pz.title}</strong>
                        <small>${pz.desc}</small>
                    </div>
                    <button type="button" class="aura-entity-chip" data-jump-zone="${pZoneId}">Otwórz strefę →</button>
                `;
                peersTarget.appendChild(row);
            });
        } else {
            peersTarget.innerHTML = `<div class="aura-linked-item"><div><strong>Pełna izolacja od innych stref domowych</strong><small>Urządzenia z tej strefy nie mogą podglądać ani łączyć się z innymi strefami.</small></div></div>`;
        }

        bindProfileJumpButtons(ownTarget);
        bindProfileJumpButtons(peersTarget);
        renderZoneDeviceGroups(devTarget, zoneDevices);
    }

    function renderQuickActionSheet(actionId) {
        const container = byId('aura-profile-content');
        if (!container) return;

        if (actionId === 'add-device') {
            const defaultOwner = state.preselectedOwner || 'jkowalski';
            const defaultZone = state.preselectedZone || 'trusted';
            state.preselectedOwner = null;
            state.preselectedZone = null;

            const ownerOpts = Object.keys(PEOPLE_CATALOG)
                .map(k => `<option value="${k}" ${k === defaultOwner ? 'selected' : ''}>${PEOPLE_CATALOG[k].name}</option>`)
                .join('');
            const zoneOpts = Object.keys(ZONE_META)
                .map(z => `<option value="${z}" ${z === defaultZone ? 'selected' : ''}>${ZONE_META[z].title}</option>`)
                .join('');

            container.innerHTML = `
                <div class="aura-profile-hero">
                    <div class="aura-profile-hero-left">
                        <div class="aura-profile-avatar">+</div>
                        <div>
                            <span class="aura-kicker">SZYBKA AKCJA · NOWY SPRZĘT</span>
                            <h2 id="aura-profile-title">Dodaj i autoryzuj nowe urządzenie</h2>
                            <p>Przypisz urządzenie do konkretnego domownika i wybierz dla niego bezpieczną strefę w domu.</p>
                        </div>
                    </div>
                </div>

                <form id="qa-add-device-form" class="aura-profile-section">
                    <h3><span>Dane nowego urządzenia</span></h3>
                    <div class="aura-form-grid">
                        <div class="aura-field">
                            <label for="qa-dev-name">Nazwa urządzenia (np. Laptop Zosi, Telewizor Salon)</label>
                            <input type="text" id="qa-dev-name" required placeholder="np. iPhone - Zosia" value="iPad Air - Salon">
                        </div>
                        <div class="aura-field">
                            <label for="qa-dev-owner">Przypisz do osoby (właściciel)</label>
                            <select id="qa-dev-owner">${ownerOpts}</select>
                        </div>
                        <div class="aura-field">
                            <label for="qa-dev-zone">Strefa bezpieczeństwa</label>
                            <select id="qa-dev-zone">${zoneOpts}</select>
                        </div>
                        <div class="aura-field">
                            <label for="qa-dev-conn">Sposób połączenia</label>
                            <select id="qa-dev-conn">
                                <option value="wifi">Sieć bezprzewodowa Wi-Fi</option>
                                <option value="ethernet">Kabel sieciowy Ethernet</option>
                            </select>
                        </div>
                        <div class="aura-field">
                            <label for="qa-dev-vendor">Producent / Model</label>
                            <input type="text" id="qa-dev-vendor" placeholder="np. Apple / Samsung" value="Apple iPad Air M2">
                        </div>
                        <div class="aura-field">
                            <label for="qa-dev-ip">Adres IP (przydzielany automatycznie DHCP)</label>
                            <input type="text" id="qa-dev-ip" value="192.168.10.${Math.floor(40 + Math.random() * 50)}">
                        </div>
                    </div>
                    <div class="aura-sheet-action-btns" style="margin-top:12px">
                        <button type="submit" class="aura-btn aura-btn-primary">✓ Dodaj urządzenie do sieci</button>
                        <button type="button" class="aura-btn aura-btn-ghost" data-switch-qa="quick-block">Przejdź do szybkiego blokowania →</button>
                    </div>
                </form>
            `;

            byId('qa-add-device-form')?.addEventListener('submit', e => {
                e.preventDefault();
                const name = byId('qa-dev-name')?.value.trim() || 'Nowe urządzenie';
                const owner = byId('qa-dev-owner')?.value || 'unassigned';
                const zone = byId('qa-dev-zone')?.value || 'trusted';
                const conn = byId('qa-dev-conn')?.value || 'wifi';
                const vendor = byId('qa-dev-vendor')?.value.trim() || 'Urządzenie domowe';
                const ip = byId('qa-dev-ip')?.value.trim() || '192.168.10.88';
                const randHex = () => Math.floor(16 + Math.random() * 239).toString(16).toUpperCase();
                const newMac = `AA:BB:CC:${randHex()}:${randHex()}:${randHex()}`;

                const newDevice = {
                    mac_address: newMac,
                    name,
                    ip_address: ip,
                    zone,
                    owner: owner === 'unassigned' ? null : owner,
                    connection_type: conn,
                    manufacturer: vendor,
                    model: '',
                    is_online: true,
                    online: true,
                    last_seen: new Date().toISOString(),
                };
                state.devices.unshift(newDevice);
                refreshAllViews();
                showToast(`Dodano nowe urządzenie: ${name} (${getZoneInfo(zone).title})`);
                openEntityProfile('device', newMac);
            });
        } else if (actionId === 'add-person') {
            container.innerHTML = `
                <div class="aura-profile-hero">
                    <div class="aura-profile-hero-left">
                        <div class="aura-profile-avatar">+</div>
                        <div>
                            <span class="aura-kicker">SZYBKA AKCJA · NOWY DOMOWNIK</span>
                            <h2 id="aura-profile-title">Utwórz profil osoby lub dziecka</h2>
                            <p>Skonfiguruj imię, rolę w domu, harmonogram nocny oraz ochronę przed niebezpiecznymi stronami.</p>
                        </div>
                    </div>
                </div>

                <form id="qa-add-person-form" class="aura-profile-section">
                    <h3><span>Ustawienia profilu osoby</span></h3>
                    <div class="aura-form-grid">
                        <div class="aura-field">
                            <label for="qa-person-name">Imię i nazwisko (lub nazwa profilu)</label>
                            <input type="text" id="qa-person-name" required placeholder="np. Zosia Kowalska" value="Zosia Kowalska">
                        </div>
                        <div class="aura-field">
                            <label for="qa-person-role">Rola i opis w domu</label>
                            <input type="text" id="qa-person-role" value="Domownik · Pokój dziecięcy (Ochrona rodzicielska)">
                        </div>
                        <div class="aura-field">
                            <label for="qa-person-night">Harmonogram nocny (22:00 - 06:00)</label>
                            <select id="qa-person-night">
                                <option value="yes" selected>Włącz blokadę nocną internetu (22:00 - 06:00)</option>
                                <option value="no">Dostęp całodobowy bez przerwy nocnej</option>
                            </select>
                        </div>
                        <div class="aura-field">
                            <label for="qa-person-mfa">Zabezpieczenie konta</label>
                            <select id="qa-person-mfa">
                                <option value="yes" selected>Klucz bezpieczeństwa / 2FA aktywne</option>
                                <option value="no">Standardowe logowanie PIN / Hasło</option>
                            </select>
                        </div>
                    </div>
                    <div class="aura-sheet-action-btns" style="margin-top:12px">
                        <button type="submit" class="aura-btn aura-btn-primary">✓ Utwórz profil domownika</button>
                    </div>
                </form>
            `;

            byId('qa-add-person-form')?.addEventListener('submit', e => {
                e.preventDefault();
                const name = byId('qa-person-name')?.value.trim() || 'Nowy Domownik';
                const role = byId('qa-person-role')?.value.trim() || 'Domownik';
                const night = byId('qa-person-night')?.value === 'yes';
                const mfa = byId('qa-person-mfa')?.value === 'yes';
                const slug = name.toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 12) || ('user' + Date.now());
                const initials = name.split(/\s+/).map(w => w[0]).join('').slice(0, 2).toUpperCase() || 'ND';

                PEOPLE_CATALOG[slug] = {
                    username: slug,
                    name,
                    role,
                    email: `${slug}@gadnet.local`,
                    initials,
                    mfa,
                    paused: false,
                    nightSchedule: night,
                };
                refreshAllViews();
                showToast(`Utworzono profil domownika: ${name}`);
                openEntityProfile('user', slug);
            });
        } else if (actionId === 'quick-block') {
            container.innerHTML = `
                <div class="aura-profile-hero">
                    <div class="aura-profile-hero-left">
                        <div class="aura-profile-avatar">⊘</div>
                        <div>
                            <span class="aura-kicker">CENTRUM SZYBKIEGO REAGOWANIA</span>
                            <h2 id="aura-profile-title">Zablokuj dostęp do internetu</h2>
                            <p>Wybierz pojedyncze urządzenie lub osobę. Blokada osoby obejmuje wszystkie przypisane do niej urządzenia. Dostęp możesz przywrócić w tym samym miejscu.</p>
                        </div>
                    </div>
                </div>

                <div class="aura-profile-columns">
                    <section class="aura-profile-section">
                        <h3><span>Blokada internetu dla osoby</span></h3>
                        <div id="qa-block-people-list"></div>
                    </section>
                    <section class="aura-profile-section">
                        <h3><span>Blokada internetu dla urządzenia</span></h3>
                        <div id="qa-block-devices-list"></div>
                    </section>
                </div>
            `;

            const pList = byId('qa-block-people-list');
            Object.keys(PEOPLE_CATALOG).forEach(uKey => {
                const p = getPersonInfo(uKey);
                const devs = getDevicesForUser(uKey);
                const row = document.createElement('div');
                row.className = 'aura-linked-item';
                row.innerHTML = `
                    <div>
                        <strong>${p.name} ${p.paused ? '· Internet zablokowany' : ''}</strong>
                        <small>Urządzenia: ${devs.length} · ${p.role}</small>
                    </div>
                    <div class="aura-event-links">
                        <button type="button" class="aura-btn ${p.paused ? 'aura-btn-ok' : 'aura-btn-danger'}" data-qa-pause-user="${uKey}">
                            ${p.paused ? 'Przywróć internet' : 'Zablokuj internet'}
                        </button>
                        <button type="button" class="aura-entity-chip" data-jump-user="${uKey}">Profil →</button>
                    </div>
                `;
                pList?.appendChild(row);
            });

            const dList = byId('qa-block-devices-list');
            state.devices.slice(0, 12).forEach(d => {
                const blocked = isDeviceBlocked(d.mac_address);
                const owner = getPersonInfo(d.owner || 'unassigned');
                const row = document.createElement('div');
                row.className = 'aura-linked-item';
                row.innerHTML = `
                    <div>
                        <strong>${d.name || d.mac_address} ${blocked ? '· [ZABLOKOWANE]' : ''}</strong>
                        <small>IP: ${d.ip_address} · Osoba: ${owner.name}</small>
                    </div>
                    <div class="aura-event-links">
                        <button type="button" class="aura-btn ${blocked ? 'aura-btn-ok' : 'aura-btn-danger'}" data-toggle-block="${d.mac_address}">
                            ${blocked ? '✓ Odblokuj' : '⊘ Zablokuj'}
                        </button>
                        <button type="button" class="aura-entity-chip" data-jump-device="${d.mac_address}">Profil →</button>
                    </div>
                `;
                dList?.appendChild(row);
            });
        } else if (actionId === 'block-domain') {
            container.innerHTML = `
                <div class="aura-profile-hero">
                    <div class="aura-profile-hero-left">
                        <div class="aura-profile-avatar">⛨</div>
                        <div>
                            <span class="aura-kicker">TARCZA DNS · CZARNA LISTA STRON</span>
                            <h2 id="aura-profile-title">Zablokuj niechcianą stronę lub domenę</h2>
                            <p>Dodaj adres domeny (np. tiktok.com, reklamy.example.com), aby router blokował ją automatycznie na wszystkich urządzeniach w domu.</p>
                        </div>
                    </div>
                </div>

                <form id="qa-block-domain-form" class="aura-profile-section">
                    <h3><span>Dodaj domenę do natychmiastowej blokady DNS</span></h3>
                    <div class="aura-form-grid">
                        <div class="aura-field">
                            <label for="qa-domain-input">Adres domeny do zablokowania</label>
                            <input type="text" id="qa-domain-input" required placeholder="np. casino-ads.example.com" value="tracking-ads.net">
                        </div>
                        <div class="aura-field">
                            <label for="qa-domain-reason">Kategoria / Notatka</label>
                            <input type="text" id="qa-domain-reason" value="Zablokowane ręcznie przez opiekuna domu">
                        </div>
                    </div>
                    <div class="aura-sheet-action-btns" style="margin-top:10px">
                        <button type="submit" class="aura-btn aura-btn-danger">⊘ Zablokuj tę domenę teraz</button>
                    </div>
                </form>

                <section class="aura-profile-section">
                    <h3><span>Aktualnie zablokowane domeny (${state.customBlockedDomains.length})</span></h3>
                    <div id="qa-blocked-domains-items"></div>
                </section>
            `;

            const renderBlockedList = () => {
                const holder = byId('qa-blocked-domains-items');
                if (!holder) return;
                holder.replaceChildren(...state.customBlockedDomains.map((item, idx) => {
                    const row = document.createElement('div');
                    row.className = 'aura-linked-item';
                    row.innerHTML = `
                        <div>
                            <strong>${item.domain}</strong>
                            <small>${item.reason} · Zatrzymane próby: ${item.count}</small>
                        </div>
                        <button type="button" class="aura-mini-action" data-unblock-domain-idx="${idx}">Usuń blokadę</button>
                    `;
                    row.querySelector('[data-unblock-domain-idx]')?.addEventListener('click', () => {
                        const removed = state.customBlockedDomains.splice(idx, 1)[0];
                        showToast(`Odblokowano domenę: ${removed.domain}`);
                        renderBlockedList();
                    });
                    return row;
                }));
            };
            renderBlockedList();

            byId('qa-block-domain-form')?.addEventListener('submit', e => {
                e.preventDefault();
                const dom = byId('qa-domain-input')?.value.trim().toLowerCase();
                const reason = byId('qa-domain-reason')?.value.trim() || 'Blokada ręczna';
                if (!dom) return;
                state.customBlockedDomains.unshift({ domain: dom, count: 1, reason });
                if (state.dashboard?.dns_summary?.top_blocked) {
                    state.dashboard.dns_summary.top_blocked.unshift({ domain: dom, count: 1 });
                }
                showToast(`Dodano domenę ${dom} do czarnej listy DNS routera`);
                refreshAllViews();
                openEntityProfile('action', 'block-domain', false);
            });
        } else if (actionId === 'guest-wifi') {
            const nets = state.wifi?.networks || state.dashboard?.wifi_config?.networks || [
                { ssid: 'GADNET-Dom', zone: 'trusted', band: '5 GHz', security: 'WPA3-Personal', enabled: true, clients: 9 },
                { ssid: 'GADNET-SmartHome', zone: 'iot', band: '2.4 GHz', security: 'WPA2-PSK', enabled: true, clients: 7 },
                { ssid: 'GADNET-Goscie', zone: 'guest', band: '2.4 / 5 GHz', security: 'WPA2-PSK', enabled: true, clients: 2 },
            ];

            container.innerHTML = `
                <div class="aura-profile-hero">
                    <div class="aura-profile-hero-left">
                        <div class="aura-profile-avatar">Wi-Fi</div>
                        <div>
                            <span class="aura-kicker">SIECI BEZPRZEWODOWE I DOSTĘP DLA GOŚCI</span>
                            <h2 id="aura-profile-title">Twoje sieci Wi-Fi w domu</h2>
                            <p>Udostępnij hasło gościom, włącz lub wyłącz wybraną sieć Wi-Fi albo przejdź do profilu strefy.</p>
                        </div>
                    </div>
                </div>

                <section class="aura-profile-section">
                    <h3><span>Aktywne sieci Wi-Fi (${nets.length})</span></h3>
                    <div id="qa-wifi-nets-list"></div>
                </section>
            `;

            const listEl = byId('qa-wifi-nets-list');
            nets.forEach(n => {
                const isOn = n.enabled !== false;
                const row = document.createElement('div');
                row.className = 'aura-linked-item';
                row.innerHTML = `
                    <div>
                        <strong>${n.ssid || 'GADNET-Dom'} (${n.band || '5 GHz'})</strong>
                        <small>Strefa: ${getZoneInfo(n.zone).title} · Zabezpieczenie: ${n.security || 'WPA3'} · Podłączone urządzenia: ${n.clients ?? 0}</small>
                    </div>
                    <div class="aura-event-links">
                        <button type="button" class="aura-mini-action" data-copy-wifi="${n.ssid}">Kopiuj hasło Wi-Fi</button>
                        <button type="button" class="aura-btn ${isOn ? 'aura-btn-ok' : 'aura-btn-danger'}" data-toggle-wifi="${n.ssid}">
                            ${isOn ? 'Włączona' : 'Wyłączona'}
                        </button>
                        ${n.zone ? `<button type="button" class="aura-entity-chip" data-jump-zone="${n.zone}">Strefa →</button>` : ''}
                    </div>
                `;
                row.querySelector('[data-copy-wifi]')?.addEventListener('click', () => {
                    showToast(`Skopiowano hasło do sieci Wi-Fi: ${n.ssid}`);
                });
                row.querySelector('[data-toggle-wifi]')?.addEventListener('click', () => {
                    n.enabled = !isOn;
                    showToast(`${n.enabled ? 'Włączono' : 'Wyłączono'} sieć Wi-Fi: ${n.ssid}`);
                    openEntityProfile('action', 'guest-wifi', false);
                });
                listEl?.appendChild(row);
            });
        }

        bindProfileJumpButtons(container);
    }

    function bindProfileJumpButtons(root) {
        root.querySelectorAll('[data-jump-user]').forEach(btn => {
            btn.addEventListener('click', e => {
                e.stopPropagation();
                openEntityProfile('user', btn.dataset.jumpUser);
            });
        });
        root.querySelectorAll('[data-jump-device]').forEach(btn => {
            btn.addEventListener('click', e => {
                e.stopPropagation();
                openEntityProfile('device', btn.dataset.jumpDevice);
            });
        });
        root.querySelectorAll('[data-jump-zone]').forEach(btn => {
            btn.addEventListener('click', e => {
                e.stopPropagation();
                openEntityProfile('zone', btn.dataset.jumpZone);
            });
        });
        root.querySelectorAll('[data-toggle-block]').forEach(btn => {
            btn.addEventListener('click', e => {
                e.stopPropagation();
                toggleBlockDevice(btn.dataset.toggleBlock);
            });
        });
        root.querySelectorAll('[data-qa-pause-user]').forEach(btn => {
            btn.addEventListener('click', e => {
                e.stopPropagation();
                togglePauseUser(btn.dataset.qaPauseUser);
            });
        });
        root.querySelectorAll('[data-switch-qa]').forEach(btn => {
            btn.addEventListener('click', e => {
                e.stopPropagation();
                openEntityProfile('action', btn.dataset.switchQa);
            });
        });
    }

    function bindGlobalEntityTriggers(root = document) {
        root.querySelectorAll('[data-open-user]').forEach(btn => {
            btn.addEventListener('click', e => {
                e.stopPropagation();
                openEntityProfile('user', btn.dataset.openUser);
            });
        });
        root.querySelectorAll('[data-open-device]').forEach(btn => {
            btn.addEventListener('click', e => {
                e.stopPropagation();
                openEntityProfile('device', btn.dataset.openDevice);
            });
        });
        root.querySelectorAll('[data-open-zone]').forEach(btn => {
            btn.addEventListener('click', e => {
                e.stopPropagation();
                openEntityProfile('zone', btn.dataset.openZone);
            });
        });
        root.querySelectorAll('[data-quick-action]').forEach(btn => {
            btn.addEventListener('click', e => {
                e.stopPropagation();
                openEntityProfile('action', btn.dataset.quickAction);
            });
        });
        root.querySelectorAll('[data-inline-block-dev]').forEach(btn => {
            btn.addEventListener('click', e => {
                e.stopPropagation();
                toggleBlockDevice(btn.dataset.inlineBlockDev);
            });
        });
    }

    function renderPeopleDirectory() {
        const pulseGrid = byId('aura-pulse-people-grid');
        const fullGrid = byId('aura-people-full-grid');
        const keys = Object.keys(PEOPLE_CATALOG);

        const buildCard = key => {
            const person = getPersonInfo(key);
            const devs = getDevicesForUser(key);
            const online = devs.filter(d => (d.is_online ?? d.online) && !isDeviceBlocked(d.mac_address)).length;
            const sessions = getSessionsForUser(key).filter(s => s.status === 'active');
            const policies = getSessionPoliciesForUser(key, devs);

            const card = document.createElement('article');
            card.className = `aura-person-card ${person.paused ? 'is-paused' : ''}`;
            card.innerHTML = `
                <div class="aura-person-head">
                    <div class="aura-avatar">${person.initials}</div>
                    <div class="aura-person-meta">
                        <strong>${person.name}</strong>
                        <span>${person.role}</span>
                    </div>
                </div>
                <div class="aura-person-badges">
                    <span class="aura-mini-pill" data-tone="${person.paused ? 'danger' : online > 0 ? 'ok' : 'neutral'}">
                        ${person.paused ? 'Internet zablokowany' : `Urządzenia: ${online} w sieci (z ${devs.length})`}
                    </span>
                    <span class="aura-mini-pill" data-tone="accent">
                        Polityki: ${policies.length || 1}
                    </span>
                    ${sessions.length ? `<span class="aura-mini-pill" data-tone="ok">Sesja aktywna</span>` : ''}
                </div>
                <div class="aura-card-inline-actions">
                    <div class="aura-inline-btns">
                        <button type="button" class="aura-mini-action" data-variant="${person.paused ? 'ok' : 'danger'}" data-card-pause-user="${key}">
                            ${person.paused ? 'Przywróć internet' : 'Zablokuj internet'}
                        </button>
                        <button type="button" class="aura-mini-action" data-card-add-dev-user="${key}">
                            + Urządzenie
                        </button>
                    </div>
                    <span class="aura-open-hint">Panel osoby →</span>
                </div>
            `;
            card.addEventListener('click', () => openEntityProfile('user', key));
            card.querySelector('[data-card-pause-user]')?.addEventListener('click', e => {
                e.stopPropagation();
                togglePauseUser(key);
            });
            card.querySelector('[data-card-add-dev-user]')?.addEventListener('click', e => {
                e.stopPropagation();
                state.preselectedOwner = key;
                openEntityProfile('action', 'add-device');
            });
            return card;
        };

        if (pulseGrid) pulseGrid.replaceChildren(...keys.slice(0, 6).map(buildCard));
        if (fullGrid) fullGrid.replaceChildren(...keys.map(buildCard));
    }

    function renderHomeRooms() {
        const grid = byId('aura-rooms-grid');
        const detailGrid = byId('aura-zones-detail');

        const buildZoneTile = z => {
            const zId = z.zone_id || z.id;
            const info = getZoneInfo(zId);
            const devs = state.devices.filter(d => d.zone === zId);
            const online = devs.filter(d => (d.is_online ?? d.online) && !isDeviceBlocked(d.mac_address)).length;
            const owners = [...new Set(devs.map(d => getPersonInfo(d.owner || 'unassigned').name))];
            const isPaused = state.pausedZones.has(zId);
            const mode = isPaused ? 'off' : (z.internet_effective?.state || (zId === 'quarantine' || zId === 'isolation' ? 'off' : 'on'));
            const modeLabel = mode === 'on' ? 'Internet włączony' : mode === 'allowlist' ? 'Tylko wybrane usługi' : 'Zablokowana';

            const btn = document.createElement('button');
            btn.type = 'button';
            btn.className = 'aura-room-tile';
            if ((zId === 'quarantine' && devs.length > 0) || isPaused) btn.dataset.alert = 'true';

            btn.innerHTML = `
                <div class="aura-room-top">
                    <div class="aura-room-emoji">
                        <img src="/static/images/gadnet-home/gadnet-${info.icon}.svg" alt="" width="24" height="24">
                    </div>
                    <span class="aura-room-badge" data-mode="${mode}">${modeLabel}</span>
                </div>
                <div>
                    <strong class="aura-room-name">${info.title}</strong>
                    <span class="aura-room-desc">${info.desc}</span>
                </div>
                <div class="aura-room-foot">
                    <span>Urządzenia: ${online}/${devs.length} · Osoby: ${owners.length}</span>
                    <span>Panel strefy →</span>
                </div>
            `;
            btn.addEventListener('click', () => openEntityProfile('zone', zId));
            return btn;
        };

        if (grid) {
            const primaryIds = ['trusted', 'iot', 'guest', 'quarantine'];
            const primaryZones = primaryIds.map(id => state.zones.find(z => (z.zone_id || z.id) === id) || { zone_id: id });
            grid.replaceChildren(...primaryZones.map(buildZoneTile));
        }
        if (detailGrid) {
            detailGrid.replaceChildren(...state.zones.map(buildZoneTile));
        }
    }

    function buildDeviceCardElement(d) {
        const card = document.createElement('article');
        const online = d.is_online ?? d.online;
        const blocked = isDeviceBlocked(d.mac_address);
        card.className = `aura-device-card ${blocked ? 'is-blocked' : ''}`;
        const zInfo = getZoneInfo(d.zone);
        const owner = getPersonInfo(d.owner || 'unassigned');
        const conn = d.connection_type === 'wifi' ? 'Wi-Fi' : 'Kabel';
        const dnsPol = getDnsPolicyForDevice(d.mac_address);

        const tagClass = blocked ? 'is-blocked' : online ? '' : 'is-offline';
        const tagText = blocked ? 'ZABLOKOWANE' : online ? 'W sieci · ' + conn : 'Poza siecią';

        card.innerHTML = `
            <div class="aura-device-top">
                <div class="aura-device-icon">
                    <img src="${deviceIcon(d)}" alt="" width="22" height="22">
                </div>
                <span class="aura-online-tag ${tagClass}">${tagText}</span>
            </div>
            <div>
                <h3 class="aura-device-title">${d.name || d.mac_address}</h3>
                <p class="aura-device-sub">${d.manufacturer || ''} ${d.model || ''} · IP: ${d.ip_address || '-'} · Filtr: ${dnsPol ? dnsPol.name : 'Domyślny'}</p>
            </div>
            <div class="aura-device-meta-clean">
                <button type="button" class="aura-meta-plain-link" data-open-user="${owner.username}">
                    <span>Osoba:</span> <strong>${owner.name}</strong>
                </button>
                <button type="button" class="aura-meta-plain-link" data-open-zone="${d.zone}">
                    <span>Strefa:</span> <strong>${zInfo.title}</strong>
                </button>
            </div>
            <div class="aura-card-inline-actions">
                <div class="aura-inline-btns">
                    <button type="button" class="aura-mini-action" data-variant="${blocked ? 'ok' : 'danger'}" data-card-block-dev="${d.mac_address}">
                        ${blocked ? '✓ Odblokuj' : 'Zablokuj'}
                    </button>
                </div>
                <span class="aura-open-hint">Panel urządzenia →</span>
            </div>
        `;
        card.addEventListener('click', () => openEntityProfile('device', d.mac_address));
        card.querySelector('[data-card-block-dev]')?.addEventListener('click', e => {
            e.stopPropagation();
            toggleBlockDevice(d.mac_address);
        });
        bindGlobalEntityTriggers(card);
        return card;
    }

    let pulseDeviceZone = 'all';
    function renderPulseDevices() {
        const container = byId('aura-pulse-devices-grid');
        if (!container) return;
        const filtered = state.devices.filter(d => pulseDeviceZone === 'all' || d.zone === pulseDeviceZone);
        const sub = byId('aura-pulse-devices-sub');
        if (sub) {
            sub.textContent = `Pokazuję ${filtered.length} z ${state.devices.length} urządzeń · Kliknij dowolne urządzenie, aby wysunąć pełny panel z prawej strony, lub zablokuj je jednym kliknięciem.`;
        }
        container.replaceChildren(...filtered.map(buildDeviceCardElement));
    }

    document.querySelectorAll('[data-pulse-dev-zone]').forEach(pill => {
        pill.addEventListener('click', () => {
            pulseDeviceZone = pill.dataset.pulseDevZone;
            document.querySelectorAll('[data-pulse-dev-zone]').forEach(p => {
                p.classList.toggle('is-active', p.dataset.pulseDevZone === pulseDeviceZone);
            });
            renderPulseDevices();
        });
    });

    function renderDevicesGrid() {
        const container = byId('aura-devices-grid');
        if (!container) return;

        const q = state.search.trim().toLowerCase();
        const filtered = state.devices.filter(d => {
            if (state.filterZone !== 'all' && d.zone !== state.filterZone) return false;
            if (state.filterConn !== 'all' && d.connection_type !== state.filterConn) return false;
            if (q) {
                const ownerName = getPersonInfo(d.owner || 'unassigned').name;
                const hay = `${d.name || ''} ${d.ip_address || ''} ${d.mac_address || ''} ${ownerName} ${d.manufacturer || ''} ${d.model || ''}`.toLowerCase();
                if (!hay.includes(q)) return false;
            }
            return true;
        });

        const countLabel = byId('aura-devices-count-label');
        if (countLabel) {
            countLabel.textContent = `Pokazuję ${filtered.length} z ${state.devices.length} urządzeń · Kliknij kartę urządzenia lub właściciela, aby wysunąć panel z prawej strony`;
        }

        container.replaceChildren(...filtered.map(buildDeviceCardElement));
    }

    function renderTimeline() {
        const shortList = byId('aura-timeline-short');
        const fullList = byId('aura-timeline-full');

        const events = (state.dashboard.recent_activity || []).map(a => {
            const devObj = state.devices.find(d => a.device && (d.name || '').toLowerCase().includes(a.device.toLowerCase()));
            const userKey = a.user || devObj?.owner || (a.event?.toLowerCase().includes('admin') ? 'admin' : null);
            return {
                time: a.timestamp || a.time,
                title: a.event || a.event_type,
                detail: a.details || a.message || '',
                severity: a.severity || 'info',
                userKey,
                deviceMac: devObj?.mac_address || null,
            };
        });

        const buildRow = item => {
            const row = document.createElement('div');
            row.className = 'aura-event-row';
            const sev = item.severity === 'warning' ? 'warning' : 'info';
            const pillLabel = sev === 'warning' ? 'Warto sprawdzić' : 'Informacja';
            const timeStr = item.time ? new Date(item.time).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : '';
            const pInfo = item.userKey ? getPersonInfo(item.userKey) : null;
            const dInfo = item.deviceMac ? getDeviceByMac(item.deviceMac) : null;

            row.innerHTML = `
                <div class="aura-event-left">
                    <span class="aura-event-pill" data-sev="${sev}">${pillLabel}</span>
                    <div class="aura-event-text">
                        <strong>${item.title}</strong>
                        <small>${item.detail} · ${timeStr}</small>
                    </div>
                </div>
                <div class="aura-event-links">
                    ${pInfo ? `<button type="button" class="aura-entity-chip" data-open-user="${pInfo.username}">Osoba: ${pInfo.name}</button>` : ''}
                    ${dInfo ? `<button type="button" class="aura-entity-chip" data-open-device="${dInfo.mac_address}">Urządzenie: ${dInfo.name}</button>` : ''}
                </div>
            `;
            bindGlobalEntityTriggers(row);
            return row;
        };

        if (shortList) shortList.replaceChildren(...events.slice(0, 4).map(buildRow));
        if (fullList) fullList.replaceChildren(...events.map(buildRow));
    }

    function renderShieldAndRouter() {
        const polGrid = byId('aura-policies-grid');
        if (polGrid) {
            polGrid.replaceChildren(...state.sessionPolicies.slice(0, 8).map(p => {
                const card = document.createElement('div');
                card.className = 'aura-fact-row';
                const hasUser = p.username && PEOPLE_CATALOG[p.username];
                const dev = p.device_mac ? getDeviceByMac(p.device_mac) : null;
                const sched = p.schedule ? `${p.schedule.start_time}-${p.schedule.end_time}` : 'Całodobowo';
                card.innerHTML = `
                    <div>
                        <strong style="display:block;font-size:15px">${p.display_name || p.policy_id}</strong>
                        <small style="color:var(--aura-muted)">Tryb: ${p.session_mode} · Czas: ${sched} · Limit: ${p.bandwidth_limit_mbps ? p.bandwidth_limit_mbps + ' Mbps' : 'Brak'}</small>
                    </div>
                    <div class="aura-event-links">
                        ${hasUser ? `<button type="button" class="aura-entity-chip" data-open-user="${p.username}">Osoba: ${getPersonInfo(p.username).name}</button>` : ''}
                        ${dev ? `<button type="button" class="aura-entity-chip" data-open-device="${dev.mac_address}">Urządzenie: ${dev.name}</button>` : ''}
                    </div>
                `;
                bindGlobalEntityTriggers(card);
                return card;
            }));
        }

        const rulesList = byId('aura-conn-rules-list');
        if (rulesList) {
            rulesList.replaceChildren(...state.connectionRules.map(cr => {
                const fromDev = getDeviceByMac(cr.from_device);
                const toDev = getDeviceByMac(cr.to_device);
                const act = cr.effective_action === 'allow' ? 'DOZWOLONE' : cr.effective_action === 'block' ? 'ZABLOKOWANE' : 'REJESTROWANE';
                const row = document.createElement('div');
                row.className = 'aura-fact-row';
                row.innerHTML = `
                    <div>
                        <strong>${act}: ${fromDev?.name || cr.from_device} → ${toDev?.name || cr.to_device}</strong>
                        <small style="display:block;color:var(--aura-muted)">Porty: ${(cr.ports || []).join(', ') || 'Wszystkie'} · Protokół: ${(cr.protocols || []).join('/')}</small>
                    </div>
                    <div class="aura-event-links">
                        ${fromDev ? `<button type="button" class="aura-entity-chip" data-open-device="${fromDev.mac_address}">${fromDev.name}</button>` : ''}
                        ${toDev ? `<button type="button" class="aura-entity-chip" data-open-device="${toDev.mac_address}">${toDev.name}</button>` : ''}
                    </div>
                `;
                bindGlobalEntityTriggers(row);
                return row;
            }));
        }

        const d = state.dashboard;
        const dns = d.dns_summary || {};
        const ai = d.ai_summary || {};
        const sys = d.system_info || {};
        const env = d.environment || {};
        const checks = d.health_checks?.checks || {};

        const topList = byId('aura-top-blocked-list');
        if (topList && Array.isArray(dns.top_blocked)) {
            topList.replaceChildren(...dns.top_blocked.map(item => {
                const li = document.createElement('li');
                li.innerHTML = `<span>${item.domain}</span><strong>${item.count} blokad</strong>`;
                return li;
            }));
        }

        const aiList = byId('aura-ai-services-list');
        if (aiList && Array.isArray(ai.top_services)) {
            aiList.replaceChildren(...ai.top_services.map(srv => {
                const row = document.createElement('div');
                row.className = 'aura-fact-row';
                row.innerHTML = `<strong>${srv.name}</strong><span>${srv.queries} zapytań dzisiaj</span>`;
                return row;
            }));
        }

        const meters = byId('aura-hw-meters');
        if (meters) {
            const cpu = sys.cpu?.usage_percent ?? 23.5;
            const ram = sys.memory?.usage_percent ?? 45.2;
            const disk = sys.disk?.usage_percent ?? 32.1;
            meters.innerHTML = `
                <div class="aura-bar-item">
                    <div class="aura-bar-top"><span>Obciążenie procesora (CPU)</span><strong>${cpu.toFixed(1)}%</strong></div>
                    <div class="aura-bar-track"><div class="aura-bar-fill" style="width:${cpu}%;background:var(--aura-accent)"></div></div>
                </div>
                <div class="aura-bar-item">
                    <div class="aura-bar-top"><span>Użycie pamięci RAM</span><strong>${ram.toFixed(1)}%</strong></div>
                    <div class="aura-bar-track"><div class="aura-bar-fill" style="width:${ram}%;background:var(--aura-accent)"></div></div>
                </div>
                <div class="aura-bar-item">
                    <div class="aura-bar-top"><span>Zajęte miejsce na dysku</span><strong>${disk.toFixed(1)}%</strong></div>
                    <div class="aura-bar-track"><div class="aura-bar-fill" style="width:${disk}%;background:var(--aura-accent)"></div></div>
                </div>
            `;
        }

        const hwMeta = byId('aura-hw-meta');
        if (hwMeta) {
            const temp = env.cpu_temp_c ?? sys.cpu_temperature?.celsius ?? 42.3;
            hwMeta.innerHTML = `
                <div><dt>Temperatura</dt><dd>${temp.toFixed(1)} °C</dd></div>
                <div><dt>Wersja systemu</dt><dd>GADNET ${env.app_version || '0.1.0'}</dd></div>
                <div><dt>System bazowy</dt><dd>Alpine ${env.alpine_version || '3.19.1'}</dd></div>
                <div><dt>Jądro Linux</dt><dd>${env.kernel_version || '6.6.8-0-lts'}</dd></div>
            `;
        }

        const srvList = byId('aura-services-list');
        if (srvList) {
            const LABELS = {
                firewall: 'Zapora sieciowa (Ochrona połączeń)',
                bridges: 'Przełącznik sieci domowej',
                redis: 'Pamięć podręczna szybkiego dostępu',
                wifi: 'Nadajnik sieci Wi-Fi',
                dnsmasq: 'Przydzielanie adresów w domu (DHCP)',
                unbound: 'Filtr stron i bezpieczny DNS',
                security_monitor: 'Strażnik nietypowego ruchu',
            };
            srvList.replaceChildren(...Object.entries(checks).map(([k, v]) => {
                const ok = ['healthy', 'ok', 'pass'].includes(v?.status);
                const row = document.createElement('div');
                row.className = 'aura-fact-row';
                row.innerHTML = `
                    <span>${LABELS[k] || k}</span>
                    <strong style="color:${ok ? 'var(--aura-ok)' : 'var(--aura-amber)'}">${ok ? 'Działa prawidłowo' : 'Wymaga sprawdzenia'}</strong>
                `;
                return row;
            }));
        }
    }

    document.querySelectorAll('[data-filter-zone]').forEach(pill => {
        pill.addEventListener('click', () => {
            state.filterZone = pill.dataset.filterZone;
            document.querySelectorAll('[data-filter-zone]').forEach(p => {
                p.classList.toggle('is-active', p.dataset.filterZone === state.filterZone);
            });
            renderDevicesGrid();
        });
    });

    byId('aura-device-search')?.addEventListener('input', e => {
        state.search = e.target.value;
        renderDevicesGrid();
    });

    byId('aura-conn-select')?.addEventListener('change', e => {
        state.filterConn = e.target.value;
        renderDevicesGrid();
    });

    const quickSearch = byId('aura-quick-search');
    const searchForm = byId('aura-quick-search-form');
    const historyToggle = byId('aura-search-history-toggle');
    const searchHistory = byId('aura-search-history');
    const historyList = byId('aura-search-history-list');
    const historyClear = byId('aura-search-history-clear');
    const historyEmpty = byId('aura-search-history-empty');
    const historyKey = 'gadnet-aura-search-history';
    const historyLimit = 6;
    let recentSearches = [];
    try {
        const stored = JSON.parse(localStorage.getItem(historyKey));
        if (Array.isArray(stored)) {
            recentSearches = stored.filter(value => typeof value === 'string' && value.trim()).slice(0, historyLimit);
        }
    } catch {}

    function setSearchHistoryOpen(open) {
        searchHistory.hidden = !open;
        historyToggle.setAttribute('aria-expanded', String(open));
    }

    function saveSearchHistory(values) {
        recentSearches = values;
        try { localStorage.setItem(historyKey, JSON.stringify(values)); } catch {}
        renderSearchHistory();
    }

    function renderSearchHistory() {
        historyList.replaceChildren(...recentSearches.map(term => {
            const row = document.createElement('li');
            const button = document.createElement('button');
            button.type = 'button';
            button.textContent = term;
            button.addEventListener('click', () => {
                quickSearch.value = term;
                quickSearch.focus();
                searchForm.requestSubmit();
            });
            row.append(button);
            return row;
        }));
        historyClear.hidden = !recentSearches.length;
        historyEmpty.hidden = !!recentSearches.length;
    }

    searchForm.addEventListener('submit', event => {
        event.preventDefault();
        const term = quickSearch.value.trim();
        if (!term) return;
        const query = term.toLowerCase();
        saveSearchHistory([term, ...recentSearches.filter(value => value.toLowerCase() !== query)].slice(0, historyLimit));
        setSearchHistoryOpen(false);

        const zones = state.zones.map(zone => getZoneInfo(zone.zone_id || zone.id));
        const exactZone = zones.find(zone => zone.title.toLowerCase() === query);
        if (exactZone) {
            openEntityProfile('zone', exactZone.zone_id);
            return;
        }
        const people = Object.values(PEOPLE_CATALOG);
        const matchedUser = people.find(
            person => person.name.toLowerCase().includes(query) || person.username.toLowerCase() === query
        );
        if (matchedUser) {
            openEntityProfile('user', matchedUser.username);
            return;
        }
        const matchedDevice = state.devices.find(
            device => (device.name || '').toLowerCase().includes(query) || (device.ip_address || '').includes(query)
        );
        if (matchedDevice) {
            openEntityProfile('device', matchedDevice.mac_address);
            return;
        }
        const matchedZone = zones.find(zone => zone.zone_id === query || zone.title.toLowerCase().includes(query));
        if (matchedZone) {
            openEntityProfile('zone', matchedZone.zone_id);
            return;
        }
        const partialUsername = people.find(person => person.username.toLowerCase().includes(query));
        if (partialUsername) {
            openEntityProfile('user', partialUsername.username);
            return;
        }
        state.search = term;
        const devSearch = byId('aura-device-search');
        if (devSearch) devSearch.value = term;
        renderDevicesGrid();
        switchView('devices');
    });

    renderSearchHistory();
    quickSearch.addEventListener('click', () => {
        if (recentSearches.length) setSearchHistoryOpen(true);
    });
    historyToggle.addEventListener('click', () => setSearchHistoryOpen(searchHistory.hidden));
    historyClear.addEventListener('click', () => {
        historyToggle.focus();
        saveSearchHistory([]);
    });
    searchForm.addEventListener('keydown', event => {
        if (event.key === 'Enter' && event.target === quickSearch && !event.isComposing) {
            event.preventDefault();
            searchForm.requestSubmit();
        }
        if (event.key === 'Escape' && !searchHistory.hidden) {
            event.preventDefault();
            event.stopPropagation();
            if (searchHistory.contains(event.target)) historyToggle.focus();
            setSearchHistoryOpen(false);
        }
        if (event.key === 'ArrowDown' && event.target === quickSearch && recentSearches.length) {
            event.preventDefault();
            setSearchHistoryOpen(true);
            historyList.querySelector('button').focus();
        }
    });
    searchForm.addEventListener('focusout', event => {
        if (event.relatedTarget && !searchForm.contains(event.relatedTarget)) setSearchHistoryOpen(false);
    });
    document.addEventListener('pointerdown', event => {
        if (!searchForm.contains(event.target)) setSearchHistoryOpen(false);
    });

    const leftDrawer = byId('aura-left-drawer');
    const drawerBackdrop = byId('aura-drawer-backdrop');
    const menuTrigger = byId('aura-menu-trigger');
    const railToggle = byId('aura-rail-toggle');
    const drawerClose = byId('aura-drawer-close');
    const dock = byId('aura-bottom-dock');
    new ResizeObserver(() => {
        leftDrawer.style.setProperty('--aura-dock-height', `${dock.getBoundingClientRect().height}px`);
    }).observe(dock);

    const agentToggle = byId('aura-agent-toggle');
    const agentDialog = byId('aura-agent-dialog');
    const agentFrame = byId('aura-agent-frame');
    agentToggle.addEventListener('click', () => {
        const theme = document.documentElement.dataset.auraTheme;
        const source = `/admin/agent-preview?theme=${encodeURIComponent(theme)}`;
        if (agentFrame.getAttribute('src') !== source) agentFrame.src = source;
        agentDialog.showModal();
    });
    agentFrame.addEventListener('load', () => {
        const frameDocument = agentFrame.contentDocument;
        if (!frameDocument?.body.matches('.aura-agent-page')) return;
        const resizeFrame = () => {
            const expanded = frameDocument.querySelector('dialog[open], #voiceHistoryMenu[open]');
            const height = expanded ? 480 : Math.ceil(frameDocument.body.getBoundingClientRect().height);
            if (height) agentFrame.style.height = `${height}px`;
        };
        const resizeObserver = new ResizeObserver(resizeFrame);
        resizeObserver.observe(frameDocument.body);
        const openObserver = new MutationObserver(resizeFrame);
        openObserver.observe(frameDocument.body, {subtree: true, attributes: true, attributeFilter: ['open']});
        agentFrame.contentWindow.addEventListener('pagehide', () => {
            resizeObserver.disconnect();
            openObserver.disconnect();
        }, {once: true});
        frameDocument.addEventListener('keydown', event => {
            if (event.key === 'Escape' && !frameDocument.querySelector('dialog[open]')) {
                event.preventDefault();
                agentDialog.close();
            }
        });
    });
    agentDialog.addEventListener('close', () => agentToggle.focus());

    function setLeftDrawer(open) {
        if (!leftDrawer || !drawerBackdrop) return;
        leftDrawer.classList.toggle('is-open', open);
        leftDrawer.setAttribute('aria-expanded', String(open));
        menuTrigger?.setAttribute('aria-expanded', String(open));
        railToggle?.setAttribute('aria-expanded', String(open));
        drawerBackdrop.hidden = !open;
    }

    menuTrigger?.addEventListener('click', () => setLeftDrawer(!leftDrawer?.classList.contains('is-open')));
    railToggle?.addEventListener('click', () => setLeftDrawer(!leftDrawer?.classList.contains('is-open')));
    drawerClose?.addEventListener('click', () => setLeftDrawer(false));
    drawerBackdrop?.addEventListener('click', () => setLeftDrawer(false));
    document.addEventListener('keydown', e => {
        if (e.key === 'Escape' && leftDrawer?.classList.contains('is-open')) {
            setLeftDrawer(false);
        }
    });

    async function loadAllData() {
        const fetchJson = url => fetch(url, { credentials: 'same-origin' }).then(r => (r.ok ? r.json() : {})).catch(() => ({}));
        const [
            dashRes,
            devRes,
            zonesRes,
            usersRes,
            sessRes,
            polRes,
            rulesRes,
            netRes,
            dnsRes,
            auditRes,
            wifiRes,
        ] = await Promise.all([
            fetchJson('/admin/api/dashboard'),
            fetchJson('/admin/api/devices'),
            fetchJson('/admin/api/zones'),
            fetchJson('/admin/api/users'),
            fetchJson('/admin/api/active-sessions'),
            fetchJson('/admin/api/session-policies'),
            fetchJson('/admin/api/connection-rules'),
            fetchJson('/admin/api/internet-access'),
            fetchJson('/admin/api/dns-filter'),
            fetchJson('/admin/api/audit/logs'),
            fetchJson('/admin/api/wifi/config'),
        ]);

        state.dashboard = dashRes || {};
        state.devices = Array.isArray(devRes.devices) ? devRes.devices : [];
        state.zones = Array.isArray(zonesRes.zones) ? zonesRes.zones : [];
        state.users = Array.isArray(usersRes.users) ? usersRes.users : [];
        state.sessions = Array.isArray(sessRes.sessions) ? sessRes.sessions : [];
        state.sessionPolicies = Array.isArray(polRes.policies) ? polRes.policies : [];
        state.connectionRules = Array.isArray(rulesRes.rules) ? rulesRes.rules : [];
        state.internetAccess = netRes || { profiles: [], rules: [] };
        state.dnsFilter = dnsRes || { device_filters: [], policies: [], named_lists: [] };
        state.auditLogs = Array.isArray(auditRes.logs) ? auditRes.logs : [];
        state.wifi = wifiRes || {};

        refreshAllViews();
        bindGlobalEntityTriggers(document);
    }

    loadAllData();
})();
