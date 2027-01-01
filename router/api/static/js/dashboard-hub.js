'use strict';

(() => {
    const lang = (document.documentElement.lang || 'pl').toLowerCase();
    const isPl = lang.startsWith('pl');
    const isPreview = document.body?.dataset?.hubPreview === 'true';
    const tr = (pl, en) => (isPl ? pl : en);
    const byId = id => document.getElementById(id);
    const all = sel => [...document.querySelectorAll(sel)];
    const collator = new Intl.Collator(lang, { numeric: true, sensitivity: 'base' });

    const DEFAULT_ZONE_NAMES = new Set([
        'Admin', 'Trusted (LAN)', 'Guest Network', 'IoT Devices',
        'DMZ', 'Quarantine', 'Infrastructure', 'Isolated',
    ]);
    const DEFAULT_ZONE_DESCS = new Set([
        'Strefa administracyjna - pełna kontrola nad siecią',
        'Zaufana sieć lokalna - pełny dostęp wewnętrzny',
        'Sieć gościnna - ograniczony dostęp tylko do internetu',
        'Strefa IoT - izolowane urządzenia inteligentne',
        'Strefa zdemilitaryzowana - serwisy publiczne i zewnętrzni',
        'Kwarantanna - urządzenia podejrzane lub niezidentyfikowane',
        'Infrastruktura sieciowa - routery, switche, AP',
        'Całkowicie izolowane urządzenia - brak dostępu do sieci',
    ]);

    function normalizeZoneId(id) {
        const v = String(id || '').trim();
        if (!v) return '';
        const stripped = v.startsWith('zone-') ? v.slice(5) : v;
        return stripped === 'isolated' ? 'isolation' : stripped;
    }

    const ZONE_LABELS = {
        trusted: ['Strefa domowa', 'Home zone', 'Komputery i telefony rodziny · pełny dostęp domowy', 'Family laptops & phones · full home access', '#2f8c58'],
        iot: ['Smart Home i Kamery', 'Smart Home & Cameras', 'Telewizory, kamery, czujniki · izolowane od komputerów', 'TVs, cameras, sensors · isolated from PCs', '#c07a10'],
        guest: ['Sieć dla Gości', 'Guest Network', 'Tylko internet · bez dostępu do domu', 'Internet only · no access to the home', '#4470d6'],
        quarantine: ['Kwarantanna', 'Quarantine', 'Nowe lub nieznane urządzenia czekające na decyzję', 'New or unknown devices awaiting review', '#d2473a'],
        admin: ['Administracja', 'Admin', 'Sprzęt zarządzający bezpieczeństwem sieci', 'Router administration devices', '#9566c7'],
        dmz: ['Zewnętrzne (DMZ)', 'External (DMZ)', 'Usługi publiczne i serwis zewnętrzny', 'Public services and contractors', '#2a8a8a'],
        infrastructure: ['Infrastruktura', 'Infrastructure', 'Punkty dostępowe Wi-Fi i przełączniki', 'Wi-Fi access points and switches', '#5e7896'],
        isolation: ['Całkowita Izolacja', 'Isolated', 'Urządzenia odcięte od całej sieci', 'Completely blocked devices', '#7c879b'],
    };

    const Guide = window.GadnetHubGuide;

    const ADVANCED_TOOLS = [
        { groupPl: 'Ustawienia', groupEn: 'Settings', titlePl: 'Ustawienia ogólne i zasilanie', titleEn: 'General settings & power', descPl: 'Podstawowe opcje routera, restart i wyłączenie', descEn: 'Basic router options, restart and power off', href: '/admin/settings', icon: 'settings' },
        { groupPl: 'Ustawienia', groupEn: 'Settings', titlePl: 'Aktualizacje', titleEn: 'Updates', descPl: 'Nowe wersje systemu i stan pakietów', descEn: 'System releases and package status', href: '/admin/settings#updates', icon: 'refresh' },
        { groupPl: 'Ustawienia', groupEn: 'Settings', titlePl: 'Bezpieczeństwo i SSH', titleEn: 'Security & SSH', descPl: 'Logowanie administratora i dostęp SSH', descEn: 'Administrator sign-in and SSH access', href: '/admin/settings#security', icon: 'shield' },
        { groupPl: 'Ustawienia', groupEn: 'Settings', titlePl: 'Sieć i dostęp', titleEn: 'Network & access', descPl: 'Ustawienia sieci i dostępu do routera', descEn: 'Network and router access settings', href: '/admin/settings#network', icon: 'network' },
        { groupPl: 'Ustawienia', groupEn: 'Settings', titlePl: 'Blokada krajów', titleEn: 'Geo-blocking', descPl: 'Blokowanie ruchu według kraju', descEn: 'Block traffic by country', href: '/admin/settings#geoblock', icon: 'globe' },
        { groupPl: 'Ustawienia', groupEn: 'Settings', titlePl: 'Prywatność i dzienniki', titleEn: 'Privacy & logs', descPl: 'Zakres i czas przechowywania danych', descEn: 'What is logged and for how long', href: '/admin/settings#privacy', icon: 'eye' },
        { groupPl: 'Ustawienia', groupEn: 'Settings', titlePl: 'Powiadomienia', titleEn: 'Notifications', descPl: 'Kanały i rodzaje powiadomień', descEn: 'Notification channels and alert types', href: '/admin/settings#notifications', icon: 'bell' },
        { groupPl: 'Sieć i sprzęt', groupEn: 'Network & hardware', titlePl: 'Mapa sieci', titleEn: 'Network map', descPl: 'Wizualny podgląd połączeń między urządzeniami', descEn: 'Visual map of connected devices', href: '/admin/network-map', icon: 'map' },
        { groupPl: 'Sieć i sprzęt', groupEn: 'Network & hardware', titlePl: 'Urządzenia', titleEn: 'Devices', descPl: 'Wszystkie urządzenia, strefy i adresy', descEn: 'All devices, their zones and addresses', href: '/admin/devices', icon: 'monitor' },
        { groupPl: 'Sieć i sprzęt', groupEn: 'Network & hardware', titlePl: 'Konfiguracja Wi-Fi', titleEn: 'Wi-Fi configuration', descPl: 'Hasła, pasma 2.4/5 GHz i kanały radiowe', descEn: 'SSIDs, bands, passwords and channels', href: '/admin/wifi', icon: 'wifi' },
        { groupPl: 'Sieć i sprzęt', groupEn: 'Network & hardware', titlePl: 'Porty sieciowe i WAN', titleEn: 'Network ports & WAN', descPl: 'Fizyczne gniazda Ethernet i łącze internetowe', descEn: 'Physical Ethernet ports and WAN failover', href: '/admin/ports', icon: 'link' },
        { groupPl: 'Sieć i sprzęt', groupEn: 'Network & hardware', titlePl: 'Dostęp zdalny (WireGuard / DDNS)', titleEn: 'Remote access (WireGuard / DDNS)', descPl: 'Bezpieczne połączenie z domem spoza sieci', descEn: 'Encrypted remote access when away', href: '/admin/remote-network', icon: 'lock' },
        { groupPl: 'Sieć i sprzęt', groupEn: 'Network & hardware', titlePl: 'Smart Home / mDNS', titleEn: 'Smart Home / mDNS', descPl: 'Odkrywanie Chromecast, AirPlay i urządzeń między strefami', descEn: 'Cross-zone Chromecast and AirPlay discovery', href: '/admin/smart-home', icon: 'home' },
        { groupPl: 'Sieć i sprzęt', groupEn: 'Network & hardware', titlePl: 'Drukowanie', titleEn: 'Printing', descPl: 'Bezpieczne udostępnianie drukarek', descEn: 'AirPrint proxy and printer isolation', href: '/admin/printing', icon: 'printer' },
        { groupPl: 'Sieć i sprzęt', groupEn: 'Network & hardware', titlePl: 'Kamery', titleEn: 'Cameras', descPl: 'Izolacja i udostępnianie kamer IP', descEn: 'IP camera isolation and sharing', href: '/admin/cameras', icon: 'camera' },
        { groupPl: 'Ochrona i reguły', groupEn: 'Protection & rules', titlePl: 'Reguły połączeń między urządzeniami', titleEn: 'Connection rules', descPl: 'Kto może łączyć się np. z drukarką lub NAS', descEn: 'Control device-to-device LAN access', href: '/admin/connection-rules', icon: 'shield' },
        { groupPl: 'Ochrona i reguły', groupEn: 'Protection & rules', titlePl: 'Dostęp do internetu', titleEn: 'Internet access', descPl: 'Profile i reguły dla stref, osób i urządzeń', descEn: 'Profiles and rules for zones, people and devices', href: '/admin/internet-access', icon: 'globe' },
        { groupPl: 'Ochrona i reguły', groupEn: 'Protection & rules', titlePl: 'Filtrowanie domen (DNS) — pełne', titleEn: 'Full DNS filtering', descPl: 'Listy zewnętrzne, DoH/DoT i filtry warunkowe', descEn: 'Blocklists, DoH/DoT and conditional rules', href: '/admin/dns-filter', icon: 'filter' },
        { groupPl: 'Ochrona i reguły', groupEn: 'Protection & rules', titlePl: 'Dostęp do usług AI', titleEn: 'AI services access', descPl: 'Reguły dla ChatGPT, Claude, Gemini i Copilot', descEn: 'Control usage of AI tools at home', href: '/admin/ai-access', icon: 'cpu' },
        { groupPl: 'Ochrona i reguły', groupEn: 'Protection & rules', titlePl: 'Zarządzanie strefami (VLAN)', titleEn: 'Zone manager (VLAN)', descPl: 'Podsieci, QoS i macierz ruchu między strefami', descEn: 'Subnets, QoS and inter-zone matrix', href: '/admin/zones', icon: 'network' },
        { groupPl: 'Monitorowanie', groupEn: 'Monitoring', titlePl: 'Wykrywanie anomalii (ML/IPS)', titleEn: 'Anomaly detection (ML/IPS)', descPl: 'Automatyczne wykrywanie nietypowego ruchu', descEn: 'Behavioral anomaly and IPS engine', href: '/admin/anomaly', icon: 'alert-triangle' },
        { groupPl: 'Monitorowanie', groupEn: 'Monitoring', titlePl: 'Cele ruchu sieciowego', titleEn: 'Traffic destinations', descPl: 'Dokąd urządzenia wysyłają dane i ile GB pobierają', descEn: 'Per-device destination and traffic stats', href: '/admin/traffic-destinations', icon: 'target' },
        { groupPl: 'Monitorowanie', groupEn: 'Monitoring', titlePl: 'Obserwacja SNI i odciski TLS', titleEn: 'SNI & TLS fingerprinting', descPl: 'Analiza szyfrowanych połączeń wychodzących', descEn: 'JA3/JA4 and SNI connection inspection', href: '/admin/sni-mode', icon: 'eye' },
        { groupPl: 'Monitorowanie', groupEn: 'Monitoring', titlePl: 'Pełny dziennik audytu', titleEn: 'Full audit log', descPl: 'Kryptograficzny łańcuch wszystkich zdarzeń', descEn: 'Tamper-evident system audit trail', href: '/admin/audit-logs', icon: 'activity' },
        { groupPl: 'Domownicy i dostęp', groupEn: 'People & access', titlePl: 'Użytkownicy', titleEn: 'Users', descPl: 'Konta domowników i ich urządzenia', descEn: 'Household accounts and their devices', href: '/admin/users', icon: 'users' },
        { groupPl: 'Domownicy i dostęp', groupEn: 'People & access', titlePl: 'Role i uprawnienia', titleEn: 'Roles & permissions', descPl: 'Szczegółowe uprawnienia grup domowników', descEn: 'Role templates and permissions', href: '/admin/roles', icon: 'user-check' },
        { groupPl: 'Domownicy i dostęp', groupEn: 'People & access', titlePl: 'Aktywne sesje', titleEn: 'Active sessions', descPl: 'Kto jest teraz zalogowany', descEn: 'Who is signed in now', href: '/admin/active-sessions', icon: 'clock' },
        { groupPl: 'Domownicy i dostęp', groupEn: 'People & access', titlePl: 'Polityki sesji', titleEn: 'Session policies', descPl: 'Kiedy wygasa logowanie', descEn: 'When sign-ins expire', href: '/admin/session-policies', icon: 'calendar' },
        { groupPl: 'Domownicy i dostęp', groupEn: 'People & access', titlePl: 'Klucze bezpieczeństwa (WebAuthn)', titleEn: 'Security keys (WebAuthn)', descPl: 'Zarządzanie kluczami FIDO2 i passkeys', descEn: 'Passkey and hardware token credentials', href: '/admin/credentials', icon: 'key' },
        { groupPl: 'Domownicy i dostęp', groupEn: 'People & access', titlePl: 'Powiadomienia Push', titleEn: 'Push alerts', descPl: 'Alerty w przeglądarce i ich ochrona', descEn: 'Web Push alerts and their protection', href: '/admin/push-protection', icon: 'bell' },
        { groupPl: 'Domownicy i dostęp', groupEn: 'People & access', titlePl: 'Strona domowników', titleEn: 'Household onboarding', descPl: 'Strona, na której domownicy dołączają urządzenia', descEn: 'Page where household members enrol devices', href: '/admin/onboarding-page', icon: 'external-link' },
        { groupPl: 'System i kryptografia', groupEn: 'System & crypto', titlePl: 'Certyfikaty PKI', titleEn: 'PKI certificates', descPl: 'Wewnętrzne CA i certyfikaty urządzeń', descEn: 'Internal CA and device certificates', href: '/admin/certificates', icon: 'certificate' },
        { groupPl: 'System i kryptografia', groupEn: 'System & crypto', titlePl: 'Serwer EST', titleEn: 'EST server', descPl: 'Automatyczne wydawanie certyfikatów', descEn: 'Automatic certificate enrolment', href: '/admin/est', icon: 'key' },
        { groupPl: 'System i kryptografia', groupEn: 'System & crypto', titlePl: 'Tożsamość routera i floty', titleEn: 'Router identity and fleets', descPl: 'Zaufane routery i floty, podpisy postkwantowe', descEn: 'Trusted routers and fleets, post-quantum signatures', href: '/admin/federation', icon: 'router' },
        { groupPl: 'System i kryptografia', groupEn: 'System & crypto', titlePl: 'Status PQC', titleEn: 'PQC status', descPl: 'Ochrona postkwantowa połączeń (ML-KEM)', descEn: 'Post-quantum TLS protection (ML-KEM)', href: '/admin/pqc-status', icon: 'zap' },
        { groupPl: 'System i kryptografia', groupEn: 'System & crypto', titlePl: 'Pluginy', titleEn: 'Plugins', descPl: 'Zarządzanie pluginami routera i agentami WordPress', descEn: 'Manage router plugins and WordPress security agents', href: '/admin/plugins', icon: 'grid' },
        { groupPl: 'System i kryptografia', groupEn: 'System & crypto', titlePl: 'Dostęp sieciowy API', titleEn: 'API network access', descPl: 'Skąd można łączyć się z interfejsem API', descEn: 'Where the API can be reached from', href: '/admin/network-access', icon: 'server' },
        { groupPl: 'System i kryptografia', groupEn: 'System & crypto', titlePl: 'Prywatność i RODO', titleEn: 'Privacy & GDPR', descPl: 'Eksport i usuwanie danych osobowych', descEn: 'Personal data export and erasure', href: '/admin/privacy', icon: 'user-shield' },
        { groupPl: 'System i kryptografia', groupEn: 'System & crypto', titlePl: 'Odzyskiwanie i depozyt kluczy', titleEn: 'Recovery & key escrow', descPl: 'Klucze awaryjne OpenPGP i odtworzenie po awarii', descEn: 'Emergency OpenPGP recovery procedures', href: '/admin/recovery', icon: 'hard-drive' },
    ];

    const state = {
        dashboard: null,
        dashboardLive: false,
        wanProbe: null,
        updates: null,
        updatesAt: 0,
        switches: null,
        switchesAt: 0,
        startupUntil: 0,
        devices: [],
        zones: [],
        users: [],
        dns: null,
        dnsStats: null,
        access: null,
        guardian: [],
        notifications: null,
        wifi: null,
        metrics: null,
        audit: [],
        sessions: [],
        connectionRules: [],
        trafficDestinations: null,
        lastRefreshedAt: null,
        degradedEndpoints: [],
        expandedHealthService: null,
        activeView: 'start',
        homeMode: 'board',
        homeFilter: 'all',
        homeDeviceType: 'all',
        homeSearch: '',
        rulesCatScope: 'global:',
        logFilter: 'all',
        logShown: 8,
        hudFilter: 'all',
        homeGoal: null,
        diagnoseMode: null,
        backup: null,
        backupAt: 0,
        homeMapOnlineOnly: true,
        sheetTrail: [],
        lastTrigger: null,
    };

    function el(tag, className = '', ...children) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        for (const child of children) {
            if (child === undefined || child === null || child === false) continue;
            if (child instanceof Node) node.append(child);
            else node.append(document.createTextNode(String(child)));
        }
        return node;
    }

    function btn(text, className, onClick) {
        const b = el('button', className, text);
        b.type = 'button';
        b.addEventListener('click', onClick);
        return b;
    }

    function pill(text, tone = 'neutral') {
        const p = el('span', 'hub-pill-tag', text);
        if (tone !== 'neutral') p.dataset.tone = tone;
        return p;
    }

    function hinted(node, key) {
        if (node?.dataset && key) node.dataset.hubHint = key;
        return node;
    }

    function svgIcon(kind) {
        const ns = 'http://www.w3.org/2000/svg';
        const svg = document.createElementNS(ns, 'svg');
        svg.setAttribute('width', '14');
        svg.setAttribute('height', '14');
        svg.setAttribute('viewBox', '0 0 24 24');
        svg.setAttribute('fill', 'none');
        svg.setAttribute('stroke', 'currentColor');
        svg.setAttribute('stroke-width', '1.8');
        svg.setAttribute('stroke-linecap', 'round');
        svg.setAttribute('stroke-linejoin', 'round');
        svg.setAttribute('aria-hidden', 'true');

        const add = (tag, attrs) => {
            const node = document.createElementNS(ns, tag);
            for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
            svg.append(node);
        };

        if (kind === 'pause') {
            add('circle', { cx: '12', cy: '12', r: '9' });
            add('path', { d: 'M10 9v6M14 9v6' });
        } else if (kind === 'shield') {
            add('path', { d: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z' });
            add('path', { d: 'm9 12 2 2 4-4' });
        } else if (kind === 'wifi') {
            add('path', { d: 'M5 12.55a11 11 0 0 1 14.08 0M8.53 16.11a6 6 0 0 1 6.95 0' });
            add('circle', { cx: '12', cy: '19.5', r: '1' });
        } else if (kind === 'check') {
            add('path', { d: 'M20 6 9 17l-5-5' });
        } else if (kind === 'x') {
            add('path', { d: 'M18 6 6 18M6 6l12 12' });
        } else if (kind === 'bell') {
            add('path', { d: 'M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9' });
            add('path', { d: 'M13.73 21a2 2 0 0 1-3.46 0' });
        } else if (kind === 'search') {
            add('circle', { cx: '11', cy: '11', r: '8' });
            add('path', { d: 'm21 21-4.35-4.35' });
        } else if (kind === 'users') {
            add('path', { d: 'M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2' });
            add('circle', { cx: '9', cy: '7', r: '4' });
            add('path', { d: 'M22 21v-2a4 4 0 0 0-3-3.87' });
            add('path', { d: 'M16 3.13a4 4 0 0 1 0 7.75' });
        } else if (kind === 'chevron') {
            add('path', { d: 'm9 18 6-6-6-6' });
        } else if (kind === 'user') {
            add('path', { d: 'M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2' });
            add('circle', { cx: '12', cy: '7', r: '4' });
        } else if (kind === 'router') {
            add('rect', { x: '2', y: '14', width: '20', height: '6', rx: '2' });
            add('path', { d: 'M6 14V9M12 14V6M18 14V9' });
            add('circle', { cx: '12', cy: '4.5', r: '1.2' });
        }
        return svg;
    }

    function buildDeviceTypeSvg(dev, size = 20) {
        const ns = 'http://www.w3.org/2000/svg';
        const svg = document.createElementNS(ns, 'svg');
        svg.setAttribute('width', String(size));
        svg.setAttribute('height', String(size));
        svg.setAttribute('viewBox', '0 0 24 24');
        svg.setAttribute('fill', 'none');
        svg.setAttribute('stroke', 'currentColor');
        svg.setAttribute('stroke-width', '1.7');
        svg.setAttribute('stroke-linecap', 'round');
        svg.setAttribute('stroke-linejoin', 'round');
        svg.setAttribute('aria-hidden', 'true');
        const shapes = deviceTypeGroup(dev).icon || [];
        for (const [tag, attrs] of shapes) {
            const node = document.createElementNS(ns, tag);
            for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, String(v));
            svg.append(node);
        }
        return svg;
    }

    function isExpertMode() {
        return document.documentElement.dataset.hubDensity === 'expert';
    }

    const TECH_ZONE_IDS = new Set(['dmz', 'admin', 'infrastructure', 'isolation']);

    function humanizeUptime(raw) {
        const text = String(raw || '');
        const num = re => Number((text.match(re) || [])[1] || 0);
        const days = num(/(\d+)\s*day/i);
        const hours = num(/(\d+)\s*hour/i);
        const minutes = num(/(\d+)\s*min/i);
        if (!days && !hours && !minutes) return text || '—';
        const parts = [];
        if (days) parts.push(tr(`${days} ${plForm(days, 'dzień', 'dni', 'dni')}`, `${days} ${days === 1 ? 'day' : 'days'}`));
        if (hours) parts.push(tr(`${hours} godz.`, `${hours} h`));
        if (!days && minutes) parts.push(tr(`${minutes} min`, `${minutes} min`));
        return tr(`Działa od ${parts.join(', ')}`, `Up ${parts.join(', ')}`);
    }

    const hubEvents = window.GadnetHubEvents;
    const EVENT_TITLE_RULES = [
        [/c2 beacon/i, 'Podejrzane połączenia z urządzenia w kwarantannie', 'Suspicious connections from a quarantined device'],
        [/auto-?blocked by ips/i, 'Router sam zablokował podejrzane urządzenie', 'The router blocked a suspicious device'],
        [/signed in via webauthn/i, 'Administrator zalogował się', 'Administrator signed in'],
        [/moved to guest zone/i, 'Urządzenie przeniesiono do sieci gości', 'Device moved to the guest network'],
        [/connection rule created/i, 'Dodano regułę połączeń', 'Connection rule added'],
    ];

    function humanEventTitle(raw, code = '') {
        const text = String(raw || '').trim();
        const asCode = hubEvents.describe(text);
        const info = [hubEvents.describe(code), asCode].find(item => item?.known) || hubEvents.describe(code) || asCode;
        const textIsCode = !text || Boolean(asCode);
        if (info?.known && textIsCode) return tr(info.title[0], info.title[1]);
        for (const [re, pl, en] of EVENT_TITLE_RULES) {
            if (re.test(text)) return tr(pl, en);
        }
        if (!textIsCode) return text;
        return info ? tr(info.title[0], info.title[1]) : tr('Zdarzenie', 'Event');
    }

    // What a household admin should read when a router service is not healthy.
    function friendlyHealthMessage(key, label) {
        const fixes = {
            security_monitor: tr(
                'Monitor zagrożeń przestał odpowiadać, więc router może nie zauważyć nowych ataków. Uruchom aplikację ponownie w Ustawieniach (Zasilanie).',
                'The threat monitor stopped responding, so new attacks may go unnoticed. Restart the app in Settings (Power).'
            ),
            unbound: tr(
                'Filtr stron działa wolniej lub z przerwami. Strony mogą się wczytywać dłużej. Jeśli to potrwa, uruchom router ponownie.',
                'The website filter is slow or intermittent. If it persists, restart the router.'
            ),
            unbound_resolver: tr(
                'Wyszukiwanie adresów stron (DNS) odpowiada z opóźnieniem lub nie działa. Strony mogą się nie otwierać. Sprawdź połączenie lub uruchom router ponownie.',
                'Website lookup (DNS) is slow or not responding. Websites may fail to open. Check the connection or restart the router.'
            ),
            firewall: tr(
                'Zapora sieciowa wymaga uwagi — część blokad lub izolacja stref może nie działać. Otwórz kondycję routera i w razie potrzeby uruchom router ponownie.',
                'The firewall needs attention — some blocks or zone isolation may not be active. Open router health and restart the router if needed.'
            ),
            wifi: tr(
                'Moduł Wi-Fi nie działa poprawnie, więc urządzenia bezprzewodowe mogą tracić połączenie. Sprawdź ustawienia Wi-Fi lub uruchom router ponownie.',
                'The Wi-Fi radio is not working properly, so wireless devices may lose connection. Check Wi-Fi settings or restart the router.'
            ),
            dnsmasq: tr(
                'Przydzielanie adresów (DHCP) wymaga uwagi — nowe urządzenia mogą nie dostać dostępu do sieci. Jeśli problem nie zniknie, uruchom router ponownie.',
                'Address assignment (DHCP) needs attention — new devices may not get onto the network. If it persists, restart the router.'
            ),
            redis: tr(
                'Pamięć stanu routera nie odpowiada. Panel może nie zapisywać zmian. Uruchom router ponownie w Ustawieniach (Zasilanie).',
                'The router state store is not responding. The panel may not save changes. Restart the router in Settings (Power).'
            ),
            bridges: tr(
                'Strefy sieciowe wymagają uwagi — część urządzeń może nie mieć dostępu. Sprawdź kondycję routera i uruchom go ponownie, jeśli problem trwa.',
                'Network zones need attention — some devices may lose access. Check router health and restart the router if the issue persists.'
            ),
        };
        return fixes[key] || tr(
            `${label} wymaga sprawdzenia. Jeśli problem nie zniknie w ciągu kilku minut, uruchom router ponownie.`,
            `${label} needs attention. If it does not clear within a few minutes, restart the router.`
        );
    }

    const isStudyProfile = id => (state.access?.profiles || []).some(p => p.profile_id === id && p.template_id === window.GadnetHubWizards.STUDY_TEMPLATE_ID);

    const isShield = rule => rule.mode !== 'always' && (rule.trigger_domains || []).length > 0;
    const bankingShield = () => (state.dns?.conditional_rules || []).find(r => isShield(r) && String(r.name || '').toLowerCase().includes('bank'));
    const householdDevices = () => state.devices.filter(d => !d.switch_only && !d.awaiting);
    const macKey = mac => String(mac || '').trim().toLowerCase();

    function shieldScope(rule) {
        if (!rule?.enabled) return { everyone: false, people: new Set(), devices: new Set() };
        const people = new Set(rule.usernames || []);
        const devices = new Set((rule.device_ids || []).map(macKey));
        if (people.size || devices.size) return { everyone: false, people, devices };
        return {
            everyone: true,
            people: new Set(state.users.filter(u => u.status !== 'disabled').map(u => u.username)),
            devices: new Set(householdDevices().filter(d => !d.owner).map(d => macKey(d.mac_address))),
        };
    }

    function shieldSummary(rule) {
        const { everyone, people, devices } = shieldScope(rule);
        if (everyone) return tr('Włączona dla każdej osoby, osobno', 'On for each person, separately');
        const names = [...people].map(ownerLabel);
        if (names.length > 3) names.splice(2, names.length, tr(`i jeszcze ${people.size - 2}`, `and ${people.size - 2} more`));
        if (devices.size) names.push(tr(`urządzenia: ${devices.size}`, `devices: ${devices.size}`));
        return names.length ? `${tr('Włączona dla', 'On for')}: ${names.join(', ')}` : tr('Wyłączona dla wszystkich', 'Off for everyone');
    }

    async function saveShield(rule, body) {
        if (rule?.rule_id) await api.put(`/dns-filter/conditional/rules/${encodeURIComponent(rule.rule_id)}`, body);
        else if (body.enabled) await api.post('/dns-filter/conditional/from-preset/banking_protection', { usernames: body.usernames, device_ids: body.device_ids });
        await refreshAll();
    }

    async function toggleShieldFor(rule, kind, id, on) {
        const scope = shieldScope(rule);
        if (on) scope[kind].add(id);
        else scope[kind].delete(id);
        const usernames = [...scope.people];
        const deviceIds = [...scope.devices];
        await saveShield(rule, usernames.length || deviceIds.length
            ? { enabled: true, usernames, device_ids: deviceIds }
            : { enabled: false });
        const who = kind === 'people' ? ownerLabel(id) : deviceLabelByMac(id);
        toast(on ? tr(`Tarcza włączona: ${who}`, `Shield on: ${who}`) : tr(`Tarcza wyłączona: ${who}`, `Shield off: ${who}`));
    }

    function openShields() {
        switchView('rules');
        requestAnimationFrame(() => byId('hub-shields-title')?.scrollIntoView({ behavior: 'smooth', block: 'start' }));
    }

    function switchButton(on, label, onToggle) {
        const sw = el('button', 'hub-switch', el('span', 'hub-switch-track', el('span', 'hub-switch-thumb')));
        sw.type = 'button';
        sw.setAttribute('role', 'switch');
        sw.setAttribute('aria-checked', String(on));
        sw.setAttribute('aria-label', label);
        sw.addEventListener('click', () => runAction(sw, onToggle));
        return sw;
    }

    const openShieldLists = new Set();

    function buildShieldCard(rule) {
        const meta = formatConditionalRuleMeta(rule);
        const scope = shieldScope(rule);
        const devices = householdDevices();
        const row = (kind, id, name, note, extra) => {
            const on = scope[kind].has(id);
            return el('div', 'hub-shield-row',
                el('div', '', el('strong', '', name), note ? el('small', '', note) : null, extra),
                switchButton(on, `${meta.title}: ${name}`, () => toggleShieldFor(rule, kind, id, !on)));
        };
        const ownedBy = u => devices.filter(d => d.owner === u.username).length;
        const users = state.users.filter(u => u.status !== 'disabled' || scope.people.has(u.username));
        const people = users.filter(ownedBy).map(u =>
            row('people', u.username, u.display_name || u.username, `${tr('Urządzenia', 'Devices')}: ${ownedBy(u)}`));
        const idle = users.filter(u => !ownedBy(u)).map(u =>
            row('people', u.username, u.display_name || u.username, '',
                btn(tr('Przypisz urządzenie', 'Assign a device'), 'hub-btn hub-btn-xs hub-btn-ghost', () => openSheet({ type: 'user', id: u.username }))));
        const single = devices.filter(d => !d.owner || (!scope.everyone && scope.devices.has(macKey(d.mac_address))))
            .map(d => row('devices', macKey(d.mac_address), d.name || d.mac_address, d.owner ? ownerLabel(d.owner) : ''));
        const fold = (kind, title, rows) => {
            if (!rows.length) return null;
            const box = el('details', 'hub-shield-devices', el('summary', '', `${title} (${rows.length})`), ...rows);
            const key = `${kind}:${rule.rule_id || 'new'}`;
            box.open = openShieldLists.has(key);
            box.addEventListener('toggle', () => (box.open ? openShieldLists.add(key) : openShieldLists.delete(key)));
            return box;
        };
        const zones = (rule.zone_ids || []).map(z => zoneLabel(normalizeZoneId(z)));
        return el('div', 'hub-cat-card' + (rule.enabled ? ' is-on' : ''),
            el('div', 'hub-cat-card-head',
                el('div', '', el('strong', '', meta.title), el('small', '', meta.desc),
                    el('span', 'hub-expert-block hub-tech-meta', `ID: ${rule.rule_id || '—'} · ${tr('wyzwalacze', 'triggers')}: ${(rule.trigger_domains || []).length} · timeout: ${rule.timeout_minutes || 30} min`))),
            el('div', 'hub-cat-impact',
                pill(shieldSummary(rule), rule.enabled ? 'ok' : 'neutral'),
                zones.length ? pill(`${tr('Tylko w strefach', 'Only in zones')}: ${zones.join(', ')}`, 'info') : null,
                scope.everyone ? null : btn(tr('Włącz każdej osobie', 'Turn on for each person'), 'hub-btn hub-btn-xs hub-btn-ghost',
                    e => runAction(e.currentTarget, () => saveShield(rule, { enabled: true, usernames: [], device_ids: [] }))),
                rule.enabled ? btn(tr('Wyłącz wszystkim', 'Turn off for everyone'), 'hub-btn hub-btn-xs hub-btn-ghost',
                    e => runAction(e.currentTarget, () => saveShield(rule, { enabled: false }))) : null),
            el('div', 'hub-shield-people', ...people),
            fold('people', tr('Osoby bez urządzeń, tarcza nie ma czego chronić', 'People without devices, nothing to protect'), idle),
            fold('devices', tr('Urządzenia bez właściciela', 'Devices without an owner'), single));
    }

    function formatConditionalRuleMeta(item) {
        const raw = String(item?.name || item?.rule_name || '').toLowerCase();
        if (raw.includes('bank')) {
            const activePl = dom => `Ochrona bankowości aktywna: wykryto ${dom} — zdalny pulpit tymczasowo zablokowany`;
            const activeEn = dom => `Banking shield active: ${dom} detected — remote desktop tools temporarily blocked`;
            return {
                title: tr('Ochrona bankowości', 'Banking shield'),
                desc: tr(
                    'Blokuje zdalny pulpit (AnyDesk, TeamViewer) na urządzeniach osoby, która otworzyła stronę banku. Chroni przed oszustwami telefonicznymi.',
                    'Blocks remote desktop tools (AnyDesk, TeamViewer) on the devices of the person who opened a bank page.'
                ),
                activePl,
                activeEn,
                activeText: dom => tr(activePl(dom), activeEn(dom)),
            };
        }
        if (raw.includes('invest') || raw.includes('crypto')) {
            const activePl = dom => `Ochrona inwestycji aktywna: wykryto ${dom} — zdalny pulpit zablokowany`;
            const activeEn = dom => `Investment shield active: ${dom} detected — remote desktop blocked`;
            return {
                title: tr('Ochrona inwestycji', 'Investment shield'),
                desc: tr(
                    'Blokuje zdalny pulpit na urządzeniach osoby, która korzysta z giełdy lub platformy inwestycyjnej.',
                    'Blocks remote desktop tools on the devices of the person using an investment or crypto platform.'
                ),
                activePl,
                activeEn,
                activeText: dom => tr(activePl(dom), activeEn(dom)),
            };
        }
        if (raw.includes('office') || raw.includes('meeting')) {
            const activePl = dom => `Ochrona spotkań aktywna (${dom})`;
            const activeEn = dom => `Meeting shield active (${dom})`;
            return {
                title: tr('Ochrona spotkań', 'Meeting shield'),
                desc: tr(
                    'Blokuje narzędzia zdalnego pulpitu podczas wideokonferencji.',
                    'Blocks remote desktop tools during sensitive meetings.'
                ),
                activePl,
                activeEn,
                activeText: dom => tr(activePl(dom), activeEn(dom)),
            };
        }
        const fallbackTitle = item?.name || item?.rule_name || tr('Tarcza warunkowa', 'Conditional shield');
        return {
            title: fallbackTitle,
            desc: item?.description || '',
            activePl: dom => `${fallbackTitle}: ${dom}`,
            activeEn: dom => `${fallbackTitle}: ${dom}`,
            activeText: dom => `${fallbackTitle}: ${dom}`,
        };
    }

    function zoneLabel(id) {
        const nid = normalizeZoneId(id);
        const z = state.zones.find(item => normalizeZoneId(item.zone_id || item.id) === nid);
        const customName = String(z?.zone_name || z?.name || '').trim();
        if (customName && !DEFAULT_ZONE_NAMES.has(customName)) return customName;
        const meta = ZONE_LABELS[nid];
        if (meta) return tr(meta[0], meta[1]);
        return customName || nid || '—';
    }

    function zoneHint(id) {
        const nid = normalizeZoneId(id);
        const z = state.zones.find(item => normalizeZoneId(item.zone_id || item.id) === nid);
        const customDesc = String(z?.description || '').trim();
        if (customDesc && !DEFAULT_ZONE_DESCS.has(customDesc)) return customDesc;
        const meta = ZONE_LABELS[nid];
        if (meta) return tr(meta[2], meta[3]);
        return customDesc;
    }

    function zoneColor(id) {
        const nid = normalizeZoneId(id);
        return ZONE_LABELS[nid]?.[4] || state.zones.find(z => normalizeZoneId(z.zone_id || z.id) === nid)?.color || '#7c879b';
    }

    function ownerLabel(username) {
        if (!username) return tr('Wspólne / brak właściciela', 'Shared / no owner');
        const u = state.users.find(user => user.username === username);
        return u?.display_name || username;
    }

    function deviceLabelByMac(mac) {
        const norm = String(mac || '').trim().toLowerCase();
        if (!norm) return '—';
        const d = state.devices.find(item => String(item.mac_address || '').toLowerCase() === norm);
        return d?.name || mac;
    }

    function csrfToken() {
        const hostMatch = document.cookie.match(/(?:^|;\s*)__Host-csrf_token=([^;]+)/);
        if (hostMatch) return decodeURIComponent(hostMatch[1]);
        const m = document.cookie.match(/(?:^|;\s*)csrf_token=([^;]+)/);
        if (m) return decodeURIComponent(m[1]);
        if (typeof window.GADNET_CSRF_TOKEN === 'string' && window.GADNET_CSRF_TOKEN) {
            return window.GADNET_CSRF_TOKEN;
        }
        return isPreview ? 'local-preview-csrf-token-0000' : '';
    }

    async function runAction(triggerEl, fn, fallbackErr) {
        if (triggerEl && triggerEl.disabled) return null;
        if (triggerEl) triggerEl.disabled = true;
        try {
            return await fn();
        } catch (err) {
            toast(err?.message || fallbackErr || tr('Operacja nie powiodła się.', 'Action failed.'));
            return null;
        } finally {
            if (triggerEl && triggerEl.isConnected) triggerEl.disabled = false;
        }
    }

    // The session ended: renew it, or leave for the sign-in page and come back.
    async function sessionRenewed(data, retried) {
        const auth = window.SharedAuthService;
        const renewed = auth && !retried ? await auth.getInstance().recoverSession() : false;
        if (renewed === true) return true;
        if (renewed === 'indeterminate') throw new Error(tr('Router nie odpowiada. Spróbuj za chwilę.', 'The router is not responding. Try again in a moment.'));
        const login = new URL(data.verify_url || '/auth/login', window.location.origin);
        if (!data.verify_url) login.searchParams.set('reason', 'session_expired');
        login.searchParams.set('redirect', window.location.pathname + window.location.search);
        window.location.assign(login.toString());
        throw new Error(tr('Sesja wygasła. Zaloguj się ponownie.', 'Your session has expired. Sign in again.'));
    }

    async function request(method, path, body, retried = false) {
        const headers = { Accept: 'application/json' };
        if (method !== 'GET') {
            headers['Content-Type'] = 'application/json';
            headers['X-CSRF-Token'] = csrfToken();
        }
        if (path === '/admin/generate-recovery-seed') {
            headers['X-Request-Nonce'] = Array.from(crypto.getRandomValues(new Uint8Array(16)), b => b.toString(16).padStart(2, '0')).join('');
            headers['X-Request-Timestamp'] = new Date().toISOString();
        }
        const res = await fetch('/admin/api' + path, {
            method,
            headers,
            credentials: 'same-origin',
            body: body !== undefined ? JSON.stringify(body) : undefined,
        });
        const data = await res.json().catch(() => ({}));
        const stepUp = (data.detail || data).step_up_required === true;
        const signedOut = (res.status === 401 && !stepUp) || (res.status === 403 && Boolean(data.login_url || data.verify_url));
        if (signedOut && !isPreview && await sessionRenewed(data, retried)) return request(method, path, body, true);
        if (!res.ok) {
            const detail = typeof data.detail === 'object' && data.detail ? data.detail.message : data.detail;
            const error = new Error(detail || `HTTP ${res.status}`);
            error.code = data.detail?.error_code || data.detail?.code || (typeof data.error === 'string' ? data.error : null);
            if (stepUp) error.stepUp = String((data.detail || data).username || '');
            throw error;
        }
        return data;
    }

    const api = {
        get: path => request('GET', path),
        post: (path, body) => request('POST', path, body),
        put: (path, body) => request('PUT', path, body),
        patch: (path, body) => request('PATCH', path, body),
        del: path => request('DELETE', path),
    };

    const enc = encodeURIComponent;
    const cleanDomain = raw => String(raw || '').trim().toLowerCase()
        .replace(/^[a-z]+:\/\//, '').split(/[/?#:]/)[0].replace(/^www\./, '');

    function splitScope(scopeKey) {
        const key = String(scopeKey || '');
        const cut = key.indexOf(':');
        const scope = cut < 0 ? key : key.slice(0, cut);
        const target = cut < 0 ? '' : key.slice(cut + 1);
        if (scope === 'global') return { scope, target: null };
        if (['zone', 'user', 'device'].includes(scope) && target) return { scope, target };
        throw new Error(tr('Wybierz, kogo ma dotyczyć ta zasada.', 'Choose who this rule applies to.'));
    }

    const PERSONAL_LIST = /^Home Hub: (blocked|allowed) (user|device) (.+)$/;
    const personalListName = (listType, scope, target) =>
        `Home Hub: ${listType === 'whitelist' ? 'allowed' : 'blocked'} ${scope} ${scope === 'device' ? String(target).toLowerCase() : target}`;

    async function readPersonalList(listType, scope, target) {
        const name = personalListName(listType, scope, target);
        const res = await api.get('/dns-filter/lists?per_page=200');
        return (res.lists || []).find(l => l.name === name) || null;
    }

    async function dropFromPersonalList(list, domain) {
        const domains = (list.domains || []).filter(d => d !== domain);
        if (domains.length === (list.domains || []).length) return;
        if (domains.length) await api.put(`/dns-filter/lists/${enc(list.list_id)}`, { domains });
        else await api.del(`/dns-filter/lists/${enc(list.list_id)}`);
    }

    async function addPersonalSite(domain, listType, scope, target) {
        const refused = () => new Error(tr('Wpisz poprawny adres strony, np. tiktok.com.', 'Enter a valid website address, e.g. tiktok.com.'));
        if (!domain) throw refused();
        let list = await readPersonalList(listType, scope, target);
        if (!list) {
            list = (await api.post('/dns-filter/lists', { name: personalListName(listType, scope, target), list_type: listType, domains: [domain] })).list;
        } else if (!(list.domains || []).includes(domain)) {
            list = (await api.put(`/dns-filter/lists/${enc(list.list_id)}`, { domains: [...(list.domains || []), domain] })).list;
        }
        if ((list.rejected_domains || []).length) {
            if (!(list.domains || []).length) await api.del(`/dns-filter/lists/${enc(list.list_id)}`);
            throw refused();
        }
        const assigned = (await api.get('/dns-filter/list-assignments')).assignments || [];
        if (!assigned.some(a => a.list_id === list.list_id && a.enabled !== false)) {
            await api.post('/dns-filter/list-assignments', {
                list_id: list.list_id,
                scope,
                action: listType === 'whitelist' ? 'allow' : 'block',
                username: scope === 'user' ? target : null,
                device_uuid: scope === 'device' ? target : null,
                enabled: true,
            });
        }
        const opposite = await readPersonalList(listType === 'whitelist' ? 'blacklist' : 'whitelist', scope, target);
        if (opposite) await dropFromPersonalList(opposite, domain);
        return { success: true, domain: { domain, list_type: listType, scope, target, username: scope === 'user' ? target : null, zone_id: null, list_id: list.list_id } };
    }

    function personalSiteRules(namedLists, assignments) {
        return (namedLists || []).flatMap(list => {
            const [, direction, scope, target] = PERSONAL_LIST.exec(list.name || '') || [];
            if (!scope || !(assignments || []).some(a => a.list_id === list.list_id && a.enabled !== false)) return [];
            return (list.domains || []).map(domain => ({
                domain, scope, target, zone_id: null, username: scope === 'user' ? target : null,
                list_type: direction === 'allowed' ? 'whitelist' : 'blacklist', list_id: list.list_id,
            }));
        });
    }

    // Who a rule really covers, in words.
    function siteRuleScopeText(rule) {
        if (rule?.scope === 'user') return ownerLabel(rule.username || rule.target);
        if (rule?.scope === 'device') return deviceLabelByMac(rule.target);
        const zone = rule?.zone_id || (rule?.scope === 'zone' ? rule.target : null);
        return zone ? `${tr('strefa', 'zone')} ${zoneLabel(zone)}` : tr('cały dom', 'whole home');
    }

    function siteRuleToast(res, listType = 'blacklist') {
        const rule = res?.domain || {};
        const who = siteRuleScopeText(rule);
        const idle = rule.scope === 'user' && !state.devices.some(d => d.owner === rule.target);
        toast((listType === 'whitelist'
            ? tr(`Odblokowano ${rule.domain} (${who})`, `Allowed ${rule.domain} (${who})`)
            : tr(`Zablokowano ${rule.domain} (${who})`, `Blocked ${rule.domain} (${who})`))
            + (idle ? tr('. Zadziała, gdy przypiszesz tej osobie urządzenie.', '. It takes effect once this person has a device.') : ''));
    }

    const deviceByMac = mac => state.devices.find(d => String(d.mac_address).toLowerCase() === String(mac).toLowerCase());
    const hubApi = {
        blockDevice(mac, { duration = 'permanent', reason = 'policy' } = {}) {
            return api.post('/devices/block', { mac_address: mac, reason, duration });
        },
        assignZone(mac, zoneId) {
            const dev = deviceByMac(mac);
            return api.post(`/devices/${enc(mac)}/assign-zone`, { device_mac: mac, device_name: dev?.name || mac, zone_id: zoneId });
        },
        unblockDevice(mac) {
            const dev = deviceByMac(mac);
            const prev = normalizeZoneId(dev?.previous_zone || '');
            return hubApi.assignZone(mac, prev && !['isolation', 'quarantine'].includes(prev) ? prev : 'trusted');
        },
        renameDevice(mac, name) {
            return api.put(`/devices/${enc(mac)}/name?name=${enc(name)}`);
        },
        setOwner(mac, username) {
            return api.put(`/devices/${enc(mac)}/owner`, { username: username || null });
        },
        authorizeDevice(mac, zone, owner = null) {
            const body = { mac_address: mac, zone };
            if (owner) body.owner_username = owner;
            return api.post('/devices/authorize', body);
        },
        listConnectionRules() {
            return api.get('/network-map/connections');
        },
        createConnectionRule(body) {
            return api.post('/network-map/connection-rules', body);
        },
        deleteConnectionRule(ruleId) {
            return api.del(`/network-map/connection-rules/${enc(ruleId)}`);
        },
        createPerson({ displayName, preset }) {
            const base = String(displayName || '')
                .normalize('NFKD').replace(/[\u0300-\u036f]/g, '').replace(/ł/g, 'l').replace(/Ł/g, 'L')
                .toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '');
            let username = /^[a-z]/.test(base) ? base.slice(0, 40) : `osoba-${base}`.slice(0, 40);
            if (username.length < 3) username = `${username}-dom`;
            const taken = new Set(state.users.map(u => u.username));
            for (let i = 2; taken.has(username); i += 1) username = `${username.replace(/-\d+$/, '')}-${i}`;
            return api.post('/users', {
                username,
                display_name: displayName,
                roles: ['user'],
                policy_roles: PRESET_POLICY_ROLES[preset] || [],
            });
        },
        updatePerson(username, { displayName, preset }) {
            const body = { display_name: displayName };
            if (preset in PRESET_POLICY_ROLES) body.policy_roles = PRESET_POLICY_ROLES[preset];
            return api.patch(`/users/${enc(username)}`, body);
        },
        async addSiteRule(rawDomain, listType, scopeKey, comment = undefined) {
            const { scope, target } = splitScope(scopeKey);
            const domain = cleanDomain(rawDomain);
            if (scope === 'user' || scope === 'device') return addPersonalSite(domain, listType, scope, target);
            const body = { domain, list_type: listType };
            if (scope === 'zone') body.zone_id = target;
            if (comment) body.comment = comment;
            return api.post('/dns-filter/domains', body);
        },
        async removeSiteRule(rule) {
            if (!rule.list_id) return api.del(`/dns-filter/domains/${enc(rule.domain_id || rule.domain)}`);
            const list = await readPersonalList(rule.list_type, rule.scope, rule.target);
            return list ? dropFromPersonalList(list, rule.domain) : null;
        },
        setPersonEnabled(username, enabled) {
            return enabled
                ? api.post(`/users/${enc(username)}/enable`, {})
                : api.post(`/users/${enc(username)}/disable`, {});
        },
    };

    const PRESET_POLICY_ROLES = { member: [], child: ['child'], assisted: ['assisted'] };

    let toastTimer = null;
    let pendingUndo = null;
    function toast(message, undoFn = null) {
        const box = byId('hub-toast');
        const text = byId('hub-toast-text');
        const undoBtn = byId('hub-toast-undo');
        text.textContent = message;
        pendingUndo = undoFn;
        undoBtn.hidden = !undoFn;
        box.hidden = false;
        if (toastTimer) clearTimeout(toastTimer);
        toastTimer = setTimeout(() => {
            box.hidden = true;
            pendingUndo = null;
        }, undoFn ? 6500 : 3800);
    }

    byId('hub-toast-undo').addEventListener('click', async () => {
        if (!pendingUndo) return;
        const fn = pendingUndo;
        pendingUndo = null;
        byId('hub-toast').hidden = true;
        await fn();
        toast(tr('Cofnięto ostatnią zmianę', 'Reverted last change'));
    });

    function normalizeDomainEntry(dom) {
        if (!dom || typeof dom !== 'object') return dom;
        let scope = String(dom.scope || '').trim();
        let target = dom.target || null;
        let username = dom.username || null;
        let zoneId = dom.zone_id ? normalizeZoneId(dom.zone_id) : null;
        if (scope.includes(':')) {
            const [prefix, rest] = scope.split(':', 2);
            scope = prefix;
            target = target || rest || null;
        }
        if (!scope) {
            if (username) scope = 'user';
            else if (zoneId) scope = 'zone';
            else scope = 'global';
        }
        if (scope === 'zone') {
            zoneId = normalizeZoneId(zoneId || target);
            target = zoneId;
        } else if (scope === 'user') {
            username = username || target;
            target = username;
            zoneId = null;
        } else {
            scope = 'global';
            target = null;
            zoneId = null;
            username = null;
        }
        return { ...dom, scope, target, zone_id: zoneId, username };
    }

    function normalizeDnsDoc(raw) {
        const doc = raw && typeof raw === 'object' ? { ...raw } : {};
        doc.domains = (doc.domains || []).map(normalizeDomainEntry);
        doc.list_assignments = (doc.list_assignments || []).map(a => {
            const scope = a.scope === 'all' ? 'global' : (a.scope || (a.zone_id ? 'zone' : a.username ? 'user' : 'global'));
            const zoneId = scope === 'zone' ? normalizeZoneId(a.zone_id || a.target) : null;
            const target = scope === 'zone' ? zoneId : (a.target || a.username || a.device_uuid || null);
            return { ...a, scope, zone_id: zoneId, target };
        });
        doc.domains.push(...personalSiteRules(doc.named_lists, doc.list_assignments));
        doc.conditional_rules = doc.conditional_rules || [];
        doc.conditional_activations = (doc.conditional_activations || []).map(act => ({
            ...act,
            zone_id: act.zone_id ? normalizeZoneId(act.zone_id) : act.zone_id,
        }));
        return doc;
    }

    async function loadDnsState() {
        const [domRes, asgnRes, condRulesRes, condActRes, srcRes, listRes] = await Promise.allSettled([
            api.get('/dns-filter/domains?per_page=200'),
            api.get('/dns-filter/list-assignments'),
            api.get('/dns-filter/conditional/rules'),
            api.get('/dns-filter/conditional/activations'),
            api.get('/dns-filter/sources?per_page=200'),
            api.get('/dns-filter/lists?per_page=200'),
        ]);
        const sources = srcRes.status === 'fulfilled' ? (srcRes.value.sources || []) : [];
        const zoneConfigs = sources.some(isCategorySource) ? await loadZoneDnsConfigs().catch(() => []) : [];
        const anyOk = [domRes, asgnRes, condRulesRes].some(r => r.status === 'fulfilled');
        if (!anyOk) throw new Error('DNS filter unavailable');
        return normalizeDnsDoc({
            domains: domRes.status === 'fulfilled' ? (domRes.value.domains || []) : [],
            list_assignments: asgnRes.status === 'fulfilled' ? (asgnRes.value.assignments || []) : [],
            conditional_rules: condRulesRes.status === 'fulfilled' ? (condRulesRes.value.rules || []) : [],
            conditional_activations: condActRes.status === 'fulfilled' ? (condActRes.value.activations || []) : [],
            sources,
            named_lists: listRes.status === 'fulfilled' ? (listRes.value.lists || []) : [],
            zone_configs: zoneConfigs,
        });
    }

    function readLocalReadNotifs() {
        try {
            const raw = localStorage.getItem('gadnet-hub-read-notifs');
            return new Set(raw ? JSON.parse(raw) : []);
        } catch (_) {
            return new Set();
        }
    }

    function writeLocalReadNotifs(ids) {
        try {
            localStorage.setItem('gadnet-hub-read-notifs', JSON.stringify([...ids].slice(-200)));
        } catch (_) {}
    }

    function synthesizeNotifications() {
        const readSet = readLocalReadNotifs();
        const items = [];
        for (const dev of state.devices) {
            if (dev.awaiting) {
                const nid = `quarantine:${dev.mac_address}`;
                items.push({
                    id: nid,
                    category: 'decision',
                    kind: 'quarantine_device',
                    severity: 'warning',
                    title_pl: `Nieznane urządzenie: ${dev.name || dev.mac_address}`,
                    title_en: `Unknown device: ${dev.name || dev.mac_address}`,
                    summary_pl: `Czeka na zatwierdzenie (${dev.ip_address || '—'}). Wybierz strefę lub zablokuj.`,
                    summary_en: `Waiting for approval (${dev.ip_address || '—'}). Assign a zone or block.`,
                    mac_address: dev.mac_address,
                    device_name: dev.name || dev.mac_address,
                    ip_address: dev.ip_address,
                    timestamp: dev.first_seen || new Date().toISOString(),
                    read: readSet.has(nid),
                    detail_target: { type: 'device', id: dev.mac_address, label_pl: 'Szczegóły urządzenia →', label_en: 'Device details →' },
                });
            }
        }
        for (const req of state.guardian || []) {
            if (req.status && req.status !== 'pending') continue;
            const nid = `guardian:${req.request_id}`;
            const targetName = req.domain || req.target || '';
            items.push({
                id: nid,
                category: 'decision',
                kind: 'guardian_request',
                severity: 'warning',
                title_pl: `${ownerLabel(req.username)} prosi o dostęp do ${targetName}`,
                title_en: `${ownerLabel(req.username)} requests access to ${targetName}`,
                summary_pl: req.reason || 'Prośba o czasowe odblokowanie strony.',
                summary_en: req.reason || 'Request to temporarily allow this site.',
                request_id: req.request_id,
                username: req.username,
                domain: targetName,
                timestamp: req.created_at || new Date().toISOString(),
                read: readSet.has(nid),
                detail_target: { type: 'user', id: req.username, label_pl: 'Profil domownika →', label_en: 'Person profile →' },
            });
        }
        for (const [svcKey, svcVal] of Object.entries(isStartingUp() ? {} : (state.dashboard?.health_checks?.checks || {}))) {
            if (svcVal && svcVal.status && svcVal.status !== 'healthy' && !isAbsentOptional(svcKey, svcVal)) {
                const nid = `health:${svcKey}`;
                items.push({
                    id: nid,
                    category: 'security',
                    kind: 'service_degraded',
                    severity: 'warning',
                    title_pl: `Usługa wymaga uwagi: ${serviceName(svcKey)}`,
                    title_en: `Service needs attention: ${serviceName(svcKey)}`,
                    summary_pl: svcVal.message || svcVal.reason || 'Sprawdź stan usługi w Statystykach.',
                    summary_en: svcVal.message || svcVal.reason || 'Check service status in Statistics.',
                    timestamp: new Date().toISOString(),
                    read: readSet.has(nid),
                    detail_target: { type: 'view', id: 'stats', anchor: 'hub-stats-services', label_pl: 'Stan usług →', label_en: 'Service health →' },
                });
            }
        }
        for (const cert of state.dashboard?.crypto_summary?.cert_expiry_soon || []) {
            if ((cert.days ?? 999) <= 14) {
                const nid = `cert:${cert.name}`;
                items.push({
                    id: nid,
                    category: 'security',
                    kind: 'cert_expiring',
                    severity: 'info',
                    title_pl: `Certyfikat ${cert.name} wygasa za ${cert.days} dni`,
                    title_en: `Certificate ${cert.name} expires in ${cert.days} days`,
                    summary_pl: 'Możesz go odnowić w narzędziach certyfikatów PKI.',
                    summary_en: 'Renew it in the PKI certificates tool.',
                    timestamp: new Date().toISOString(),
                    read: readSet.has(nid),
                    detail_target: { type: 'advanced', id: 'certyfikat', label_pl: 'Certyfikaty PKI →', label_en: 'PKI certificates →' },
                });
            }
        }
        const setupWifi = setupWifiText();
        if (setupWifi) {
            const nid = `setup-wifi:${state.wifi.setup_ap.ssid}`;
            items.push({
                id: nid,
                category: 'security',
                kind: 'setup_wifi',
                severity: 'warning',
                title_pl: setupWifi.short,
                title_en: setupWifi.short,
                summary_pl: setupWifi.full,
                summary_en: setupWifi.full,
                timestamp: new Date().toISOString(),
                read: readSet.has(nid),
                detail_target: { type: 'setting', id: 'wifi-settings', label_pl: 'Skonfiguruj Wi-Fi →', label_en: 'Set up Wi-Fi →' },
            });
        }
        for (const dev of state.devices.filter(d => d.switch?.vlan && !d.switch.connected)) {
            const nid = `switch:${dev.mac_address}:${dev.switch.ip ? 'login' : 'address'}`;
            const text = switchText(dev.switch);
            items.push({
                id: nid,
                category: 'info',
                kind: 'switch_found',
                severity: 'info',
                title_pl: `Znaleziono switch: ${dev.name}`,
                title_en: `Switch found: ${dev.name}`,
                summary_pl: `${text.vlan}. ${text.next}`,
                summary_en: `${text.vlan}. ${text.next}`,
                timestamp: new Date().toISOString(),
                read: readSet.has(nid),
                detail_target: { type: 'link', id: '/admin/ports', label_pl: 'Porty sieciowe →', label_en: 'Network ports →' },
            });
        }
        const updateServer = updateServerText();
        if (updateServer) {
            const nid = `update-server:${updateServer.status}`;
            items.push({
                id: nid,
                category: 'security',
                kind: 'update_server',
                severity: 'warning',
                title_pl: updateServer.short,
                title_en: updateServer.short,
                summary_pl: updateServer.full,
                summary_en: updateServer.full,
                timestamp: new Date().toISOString(),
                read: readSet.has(nid),
                detail_target: { type: 'setting', id: 'updates', label_pl: 'Aktualizacje →', label_en: 'Updates →' },
            });
        }
        items.push(...attentionNotifications(readSet));
        const urgent_count = items.filter(i => i.category === 'decision').length;
        const unread_count = items.filter(i => !i.read).length;
        return { items, urgent_count, unread_count };
    }

    function i18nText(key, fallback, params) {
        const t = window.i18n && typeof window.i18n.t === 'function' ? window.i18n.t.bind(window.i18n) : null;
        if (!t) return fallback;
        const out = t(key, fallback, params || {});
        return out && out !== key ? out : fallback;
    }

    const ATTENTION_COVERED = new Set(['pending_devices', 'guardian_requests', 'service_down', 'failing_checks', 'cert_expiring']);

    function attentionNotifications(readSet) {
        const items = [];
        for (const a of state.dashboard?.attention?.items || []) {
            if (!a?.id || ATTENTION_COVERED.has(a.id)) continue;
            const nid = `attention:${a.id}:${JSON.stringify(a.params || {})}`;
            const title = i18nText(`attention.title.${a.id}`, tr('Sprawa do sprawdzenia', 'Something to check'), a.params);
            const summary = i18nText(`attention.${a.id}`, '', a.params);
            items.push({
                id: nid,
                category: a.severity === 'critical' ? 'security' : 'info',
                kind: `attention_${a.id}`,
                severity: a.severity === 'critical' ? 'danger' : a.severity === 'warning' ? 'warning' : 'info',
                title_pl: title,
                title_en: title,
                summary_pl: summary,
                summary_en: summary,
                timestamp: new Date().toISOString(),
                read: readSet.has(nid),
                detail_target: a.href ? { type: 'link', id: a.href, label_pl: 'Otwórz →', label_en: 'Open →' } : null,
            });
        }
        return items;
    }

    function updateFreshnessIndicator() {
        const timeStr = state.lastRefreshedAt ? formatTimeShort(state.lastRefreshedAt.toISOString()) : '—';
        const degraded = state.degradedEndpoints.length;
        const text = degraded
            ? tr(
                `Odczyt ${timeStr} · część danych niedostępna (${degraded})`,
                `Updated ${timeStr} · partial data (${degraded})`
            )
            : tr(`Odczyt: ${timeStr}`, `Updated: ${timeStr}`);
        const tone = degraded ? 'warn' : 'ok';
        for (const id of ['hub-freshness', 'hub-home-freshness']) {
            const node = byId(id);
            if (!node) continue;
            node.textContent = text;
            node.dataset.state = tone;
        }
        const homeRefresh = byId('hub-home-refresh-btn');
        if (homeRefresh) {
            homeRefresh.title = tr(`Odśwież odczyt (${timeStr})`, `Refresh data (${timeStr})`);
        }
    }

    function scheduleActiveNow(schedule) {
        if (!schedule || typeof schedule !== 'object') return false;
        const tz = String(schedule.timezone || window.GADNET_TIMEZONE || 'Europe/Warsaw');
        let parts;
        try {
            parts = new Intl.DateTimeFormat('en-GB', { timeZone: tz, weekday: 'long', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }).formatToParts(new Date());
        } catch (_) {
            parts = new Intl.DateTimeFormat('en-GB', { weekday: 'long', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }).formatToParts(new Date());
        }
        const get = type => parts.find(p => p.type === type)?.value || '';
        const day = get('weekday').toLowerCase();
        const now = `${get('hour')}:${get('minute')}`;
        if (Array.isArray(schedule.days)) {
            const days = schedule.days.map(d => String(d).toLowerCase());
            if (!days.includes(day) && !days.includes(day.slice(0, 3))) return false;
            const start = String(schedule.start || '');
            const end = String(schedule.end || '');
            if (!start || !end) return false;
            return start <= end ? start <= now && now <= end : now >= start || now <= end;
        }
        const slots = schedule[day];
        return Array.isArray(slots) && slots.some(slot => slot && slot.start && slot.end && slot.start <= now && now <= slot.end);
    }

    function normalizeDevice(d) {
        const named = [d.name, d.hostname].find(v => v && String(v).toLowerCase() !== 'unknown');
        const maker = d.manufacturer || d.vendor || d.nic_vendor || null;
        const zone = d.zone || 'isolation';
        const zoneId = normalizeZoneId(zone);
        const awaiting = zoneId === 'quarantine' || (d.status === 'discovered' && zoneId === 'isolation');
        return {
            ...d,
            zone,
            awaiting,
            online: Boolean(d.online ?? d.is_online ?? d.observed_online ?? false),
            blocked: Boolean(d.blocked ?? (!awaiting && zoneId === 'isolation')),
            manufacturer: maker,
            owner: d.owner || d.username || null,
            name: named || maker || d.mac_address || d.ip_address,
        };
    }

    function withSwitches(devices, overview) {
        const rows = devices.filter(d => !d.switch_only);
        const vlanMode = Boolean(overview?.vlan_mode);
        const found = [...(overview?.switches || []), ...(overview?.observed_switches || [])];
        for (const s of found) {
            const caps = s.capabilities;
            const info = {
                ip: s.ip || null,
                ports: s.ports ?? null,
                router_port: s.router_port?.name || (typeof s.router_port === 'string' ? s.router_port : null),
                connected: Boolean(s.connected),
                vlan: s.vlan_capable ?? (Array.isArray(caps) ? caps.includes('vlan_802_1q') || null : s.ports != null || null),
                vlan_mode: vlanMode,
            };
            const mac = String(s.mac || '').toLowerCase();
            const name = s.name || [s.manufacturer, s.model].filter(Boolean).join(' ') || s.mac;
            const known = rows.findIndex(d => String(d.mac_address || '').toLowerCase() === mac);
            if (known >= 0) {
                rows[known] = { ...rows[known], device_type: 'switch', switch: info };
                continue;
            }
            rows.push({
                mac_address: s.mac, name, ip_address: info.ip, device_type: 'switch',
                zone: 'infrastructure', status: 'switch', connection_type: 'ethernet',
                online: Boolean(info.connected || info.router_port),
                awaiting: false, blocked: false, owner: null,
                switch: info, switch_only: true,
            });
        }
        return rows;
    }

    // What the switch can do and the one thing that comes next.
    function switchText(info) {
        const vlan = info.vlan === true ? tr('Obsługuje VLAN (802.1Q)', 'Supports VLANs (802.1Q)')
            : tr('Obsługa VLAN nieznana', 'VLAN support unknown');
        let next;
        if (!info.ip) {
            next = tr('Switch nie dostał jeszcze adresu od routera, więc router nie może się z nim połączyć ani ustawić VLAN-ów.',
                'The switch has no address from the router yet, so the router cannot connect to it or set up VLANs.');
        } else if (!info.connected) {
            next = tr('Podaj hasło switcha w „Portach sieciowych”, a router odczyta jego porty i VLAN-y.',
                'Enter the switch password in Network ports and the router will read its ports and VLANs.');
        } else if (!info.vlan_mode) {
            next = tr('Sieć działa teraz bez VLAN-ów. Tryb VLAN włączasz na stronie Strefy.',
                'The network runs without VLANs now. You turn VLAN mode on in Zones.');
        } else {
            next = tr('Porty przypisujesz do stref w „Portach sieciowych”.', 'You assign its ports to zones in Network ports.');
        }
        return { vlan, next };
    }

    function switchSection(info) {
        const text = switchText(info);
        const sec = el('section', 'hub-sheet-section',
            el('h3', '', tr('Switch', 'Switch')),
            el('dl', 'hub-facts hub-facts-inline',
                el('dt', '', 'VLAN'), el('dd', '', text.vlan),
                el('dt', '', tr('Liczba portów', 'Ports')), el('dd', '', info.ports ? String(info.ports) : '—'),
                el('dt', '', tr('Port routera', 'Router port')), el('dd', '', info.router_port || '—')),
            el('p', 'hub-muted', text.next));
        const link = el('a', 'hub-btn hub-btn-sm hub-btn-primary', tr('Porty sieciowe →', 'Network ports →'));
        link.href = '/admin/ports';
        sec.append(link);
        return sec;
    }

    function normalizeUser(u) {
        return { ...u, status: u.status || (u.is_active === false ? 'disabled' : 'active') };
    }

    // internet_paused / has_schedule / devices_count are derived here from the
    function deriveUserFlags(users, devices, rules) {
        return users.map(u => {
            const own = (rules || []).filter(r => r.scope === 'user' && r.target === u.username && r.enabled !== false);
            return {
                ...u,
                devices_count: devices.filter(d => d.owner === u.username).length,
                internet_paused: own.some(r => r.mode === 'block_all' && (!r.schedule || scheduleActiveNow(r.schedule))),
                has_schedule: own.some(r => Boolean(r.schedule)),
            };
        });
    }

    function normalizeWifi(cfg, stations, statusPayload) {
        const live = statusPayload?.status && typeof statusPayload.status === 'object' ? statusPayload.status : statusPayload;
        const setupAp = live?.mode === 'setup_ap' ? { ssid: live.ssid || 'GADNET-Setup' } : null;
        const serving = live?.mode === 'production' && Boolean(live.service_active);
        const config = cfg?.configured || serving ? (cfg?.config || null) : null;
        const clients = (stations?.stations || []).map(st => ({
            mac: st.mac,
            network: setupAp ? setupAp.ssid : (config?.ssid || st.ssid),
            signal_dbm: st.signal_dbm,
            rx_rate_mbps: st.rx_rate_mbps,
            tx_rate_mbps: st.tx_rate_mbps,
        }));
        const networks = config ? [{
            id: 'wifi-main',
            ssid: config.ssid,
            band: config.band,
            hidden: Boolean(config.hidden),
            security_mode: config.security_mode,
            zone: 'trusted',
            status: {
                active: !setupAp && (live?.mode === 'production' && live.service_state !== 'unknown' ? serving : Boolean(cfg.configured)),
                connected_clients: setupAp ? 0 : clients.length,
            },
        }] : [];
        return { configured: Boolean(cfg?.configured), config, networks, setup_ap: setupAp, connected_clients: clients };
    }

    function wifiWording(nets) {
        const guest = nets.length > 1 ? nets.find(n => normalizeZoneId(n.zone) === 'guest') || null : null;
        if (nets.length > 1) {
            return {
                guest,
                title: tr('Sieci Wi-Fi', 'Wi-Fi networks'),
                desc: nets.map(n => n.ssid).filter(Boolean).join(' · '),
                count: nets.length,
                rowName: n => `${n.ssid} (${zoneLabel(n.zone)})`,
            };
        }
        return {
            guest,
            title: 'Wi-Fi',
            desc: tr('Kod QR, hasło i ustawienia', 'QR code, password and settings'),
            count: nets.length,
            rowName: n => n.ssid,
        };
    }

    const CACHE_SCOPE = document.body?.dataset?.hubCacheScope || '';
    const CACHE_KEY = CACHE_SCOPE ? `gadnet-hub-state-v1:${CACHE_SCOPE}` : '';
    const CACHE_MAX_AGE_MS = 30 * 60 * 1000;
    const CACHED_KEYS = [
        'dashboard', 'devices', 'zones', 'users', 'dns', 'dnsStats', 'access', 'guardian',
        'wifi', 'wifiStations', 'wifiStatus', 'metrics', 'audit', 'sessions', 'connectionRules',
        'trafficDestinations', 'switches', 'updates',
    ];
    const FIRST_SCREEN = new Set(['dashboard', 'devices', 'zones', 'users', 'guardian', 'wifi', 'wifiStations', 'wifiStatus']);
    const CRITICAL_KEYS = new Set(['dashboard', 'devices', 'zones', 'users']);

    async function loadUpdateStatus() {
        if (state.updates && Date.now() - state.updatesAt < 60000) return state.updates;
        const status = await api.get('/updates/status');
        state.updatesAt = Date.now();
        return status;
    }

    async function loadSwitches() {
        if (state.switches && Date.now() - state.switchesAt < 60000) return state.switches;
        const data = await api.get('/network/switches/overview');
        state.switchesAt = Date.now();
        return data;
    }

    function refreshSpecs() {
        return [
            ['dashboard', () => api.get('/dashboard/aggregated')],
            ['devices', () => api.get('/devices?limit=1000')],
            ['zones', () => api.get('/zones')],
            ['users', () => api.get('/users')],
            ['guardian', () => api.get('/guardian/requests?status=pending')],
            ['wifi', () => api.get('/wifi/config')],
            ['wifiStations', () => api.get('/wifi/stations')],
            ['wifiStatus', () => api.get('/wifi/status')],
            ['access', () => api.get('/internet-access')],
            ['dns', loadDnsState],
            ['dnsStats', () => api.get('/dns/stats?top_n=10&hours=24')],
            ['metrics', () => api.get('/metrics/history?series=cpu_temp,dns_qps,threats_blocked,dns_blocked_per_min')],
            ['sessions', () => api.get('/session-policies/active-sessions')],
            ['connectionRules', () => api.get('/network-map/connections')],
            ['trafficDestinations', () => api.get('/traffic-destinations?types=internet&hours=24')],
            ['audit', () => api.get('/audit/logs')],
            ['updates', loadUpdateStatus],
            ['switches', loadSwitches],
        ];
    }

    async function settleSpecs(specs) {
        const settled = await Promise.allSettled(specs.map(([, fn]) => fn()));
        const byKey = {};
        const failed = [];
        settled.forEach((res, idx) => {
            const key = specs[idx][0];
            if (res.status === 'fulfilled') byKey[key] = res.value;
            else failed.push(key);
        });
        return { byKey, failed };
    }

    function applyResults(byKey) {
        if (byKey.dashboard) {
            state.dashboard = byKey.dashboard;
            state.dashboardLive = true;
            state.startupUntil = Date.now() + (Number(byKey.dashboard._meta?.startup?.remaining_seconds) || 0) * 1000;
        }
        if (byKey.devices) state.devices = (byKey.devices.devices || []).map(normalizeDevice);
        if (byKey.zones) state.zones = (byKey.zones.zones || []).map(z => ({ ...z, name: z.name ?? z.zone_name }));
        if (byKey.users) state.users = (byKey.users.users || []).map(normalizeUser);
        if (byKey.dns) state.dns = byKey.dns;
        if (byKey.dnsStats) state.dnsStats = byKey.dnsStats;
        if (byKey.access) state.access = byKey.access;
        if (byKey.guardian) state.guardian = byKey.guardian.requests || [];
        if (byKey.wifi) state.wifi = normalizeWifi(byKey.wifi, byKey.wifiStations, byKey.wifiStatus);
        if (byKey.metrics) state.metrics = byKey.metrics;
        if (byKey.audit) state.audit = byKey.audit.logs || [];
        if (byKey.sessions) state.sessions = byKey.sessions.active_sessions || [];
        if (byKey.connectionRules) {
            state.connectionRules = Array.isArray(byKey.connectionRules)
                ? byKey.connectionRules
                : (byKey.connectionRules.rules || []);
        }
        if (byKey.updates) state.updates = byKey.updates;
        if (byKey.switches) state.switches = byKey.switches;
        if (byKey.trafficDestinations) state.trafficDestinations = byKey.trafficDestinations;
    }

    function publish(degraded) {
        state.devices = withSwitches(state.devices, state.switches);
        state.users = deriveUserFlags(state.users, state.devices, state.access?.rules || []);
        state.notifications = synthesizeNotifications();
        state.lastRefreshedAt = new Date();
        state.degradedEndpoints = degraded;
        noticeChanges();
        updateFreshnessIndicator();
        renderAll();
        announceNews();
        scheduleWanRecheck();
    }

    let wanRecheckTimer = 0;
    function scheduleWanRecheck() {
        clearTimeout(wanRecheckTimer);
        const before = { wan: wanState(), starting: isStartingUp() };
        if (!state.dashboardLive || (before.wan === 'online' && !before.starting)) return;
        const wait = before.wan === 'online' ? 10000 : !state.wanProbe ? 0 : before.wan === 'offline' ? 20000 : 5000;
        wanRecheckTimer = setTimeout(async () => {
            if (!document.hidden) {
                const reads = [];
                if (before.wan !== 'online') {
                    reads.push(api.get('/settings/network-diagnostics').then(res => {
                        if (res?.internet?.status) state.wanProbe = { ...res.internet, at: Date.now() };
                    }));
                }
                if (before.starting) reads.push(api.get('/dashboard/aggregated').then(dashboard => applyResults({ dashboard })));
                await Promise.allSettled(reads);
                if (!state.wanProbe) state.wanProbe = { status: 'unknown', unavailable: true, at: Date.now() };
            }
            if (wanState() !== before.wan || isStartingUp() !== before.starting) publish(state.degradedEndpoints);
            else scheduleWanRecheck();
        }, wait);
    }

    function saveCachedState() {
        if (!CACHE_KEY) return;
        try {
            const snapshot = { savedAt: Date.now() };
            for (const key of CACHED_KEYS) snapshot[key] = state[key];
            window.sessionStorage.setItem(CACHE_KEY, JSON.stringify(snapshot));
        } catch (_) {}
    }

    const HOME_READY_FALLBACK_MS = 4000;
    let homeReadyTimer = 0;
    function armHomeReadyFallback() {
        if (homeReadyTimer) return;
        homeReadyTimer = setTimeout(() => {
            if (state.homeReady) return;
            state.homeReady = true;
            if (state.dashboard) renderAll();
        }, HOME_READY_FALLBACK_MS);
    }

    function restoreCachedState() {
        if (!CACHE_KEY) return false;
        try {
            const snapshot = JSON.parse(window.sessionStorage.getItem(CACHE_KEY) || 'null');
            if (!snapshot || Date.now() - snapshot.savedAt > CACHE_MAX_AGE_MS || !snapshot.dashboard) return false;
            for (const key of CACHED_KEYS) {
                if (snapshot[key] !== undefined) state[key] = snapshot[key];
            }
            state.notifications = synthesizeNotifications();
            state.lastRefreshedAt = new Date(snapshot.savedAt);
            state.homeReady = true;
            updateFreshnessIndicator();
            renderAll();
            return true;
        } catch (_) {
            return false;
        }
    }

    async function refreshAll() {
        backgroundAt = Date.now();
        const specs = refreshSpecs();
        const first = await settleSpecs(specs.filter(([key]) => FIRST_SCREEN.has(key)));
        if (first.byKey.wifi && !first.byKey.wifiStations) first.byKey.wifiStations = null;
        applyResults(first.byKey);
        const degraded = first.failed.filter(key => CRITICAL_KEYS.has(key));
        if (Object.keys(first.byKey).length) publish(degraded);
        if (!state.homeReady) armHomeReadyFallback();
        const rest = await settleSpecs(specs.filter(([key]) => !FIRST_SCREEN.has(key)));
        applyResults(rest.byKey);
        state.homeReady = true;
        publish(degraded);
        if (!degraded.length) saveCachedState();
        if (!Object.keys(first.byKey).length && !Object.keys(rest.byKey).length) {
            throw new Error(tr('Router nie odpowiada.', 'The router is not responding.'));
        }
    }

    function internetRulePayload(rule, overrides = {}) {
        const scope = overrides.scope ?? rule.scope;
        const rawTarget = overrides.target ?? rule.target;
        const target = scope === 'device' ? String(rawTarget || '').toLowerCase() : rawTarget;
        const mode = overrides.mode ?? rule.mode ?? 'block_all';
        return {
            scope,
            target,
            mode,
            profiles: mode === 'allowlist' || mode === 'games_vod' ? (overrides.profiles ?? rule.profiles ?? []) : [],
            services: mode === 'games_vod' ? (overrides.services ?? rule.services ?? []) : [],
            schedule: overrides.schedule !== undefined ? overrides.schedule : (rule.schedule ?? null),
            learn: Boolean(overrides.learn !== undefined ? overrides.learn : rule.learn),
            enabled: Boolean(overrides.enabled !== undefined ? overrides.enabled : rule.enabled),
            note: String(overrides.note !== undefined ? overrides.note : (rule.note || '')).slice(0, 200),
        };
    }

    async function toggleUserInternet(user, pause, durationMinutes = null) {
        if (pause) {
            let schedule = null;
            let note = tr(`Wstrzymano internet (${user.display_name || user.username})`, `Internet paused (${user.display_name || user.username})`);
            if (durationMinutes && window.GadnetHubWizards?.buildTimedPauseSchedule) {
                const timed = window.GadnetHubWizards.buildTimedPauseSchedule(durationMinutes);
                schedule = timed.schedule;
                note = tr(
                    `Pauza do ${timed.untilLabel} (${user.display_name || user.username})`,
                    `Paused until ${timed.untilLabel} (${user.display_name || user.username})`
                );
            }
            await api.put('/internet-access/rules', internetRulePayload({
                scope: 'user',
                target: user.username,
                mode: 'block_all',
                schedule,
                note,
                enabled: true,
            }));
            toast(
                durationMinutes
                    ? tr(`Wstrzymano internet dla: ${user.display_name || user.username} (${durationMinutes} min)`, `Paused internet for: ${user.display_name || user.username} (${durationMinutes} min)`)
                    : tr(`Wstrzymano internet dla: ${user.display_name || user.username}`, `Paused internet for: ${user.display_name || user.username}`)
            );
        } else {
            const matching = (state.access?.rules || []).filter(
                r => r.scope === 'user' && r.target === user.username && r.mode === 'block_all' && r.enabled
                    && (!r.schedule || String(r.note || '').startsWith('Pauza do ') || String(r.note || '').startsWith('Paused until '))
            );
            for (const rule of matching) {
                await api.del(`/internet-access/rules/${encodeURIComponent(rule.rule_id)}`);
            }
            toast(tr(`Przywrócono internet dla: ${user.display_name || user.username}`, `Resumed internet for: ${user.display_name || user.username}`));
        }
        await refreshAll();
    }

    const VIEW_LIST = ['start', 'home', 'rules', 'stats'];
    const HOME_MODES = ['board', 'people', 'devices'];
    const HOME_GOALS = ['decisions', 'control', 'wifi', 'diagnose', 'people', 'safety', 'router', 'map'];
    let activeDrag = null;

    function syncUrl(push = false) {
        const url = new URL(window.location.href);
        url.searchParams.set('view', 'hub');
        url.searchParams.set('tab', state.activeView);
        if (state.activeView === 'home') {
            url.searchParams.set('sub', state.homeMode);
        } else {
            url.searchParams.delete('sub');
        }
        if (state.activeView === 'start' && state.homeGoal) url.searchParams.set('goal', state.homeGoal);
        else url.searchParams.delete('goal');
        url.searchParams.delete('mode');
        const nextHref = url.toString();
        const historyState = { tab: state.activeView, sub: state.homeMode };
        if (push && nextHref !== window.location.href) {
            window.history.pushState(historyState, '', url);
        } else {
            window.history.replaceState(historyState, '', url);
        }
    }

    function switchView(view, updateUrl = true) {
        if (!VIEW_LIST.includes(view)) view = 'start';
        closePerchChat();
        state.activeView = view;
        all('[data-hub-view]').forEach(node => {
            const active = node.dataset.hubView === view;
            node.classList.toggle('is-active', active);
            if (node.getAttribute('role') === 'tab') {
                node.setAttribute('aria-selected', String(active));
                node.tabIndex = active ? 0 : -1;
            }
        });
        all('.hub-view').forEach(panel => {
            panel.hidden = panel.id !== `hub-view-${view}`;
        });
        if (updateUrl) syncUrl(true);
        if (state.hintsReady) syncGuideDock(true);
    }

    all('[data-hub-view]').forEach(node => {
        node.addEventListener('click', () => switchView(node.dataset.hubView));
    });

    function openSetting(id) {
        openSheet({ type: 'wizard', id });
    }
    const openWifiSettings = () => openSetting('wifi-settings');

    function setupWifiText() {
        const ssid = state.wifi?.setup_ap?.ssid;
        if (!ssid) return null;
        return {
            short: tr('Ustaw domowe Wi-Fi', 'Set up your home Wi-Fi'),
            full: tr(
                `Router nadal nadaje tymczasową sieć „${ssid}”. Ustaw własną nazwę i hasło Wi-Fi.`,
                `The router is still broadcasting the temporary “${ssid}” network. Set your own Wi-Fi name and password.`
            ),
            after: tr(
                'Po zapisaniu sieć instalacyjna zniknie. Urządzenia połączone przez Wi-Fi trzeba wtedy podłączyć do nowej sieci.',
                'After you save, the setup network disappears. Devices on Wi-Fi then need to join the new network.'
            ),
        };
    }

    function updateServerText() {
        const reg = state.updates?.enrollment || {};
        if (!state.updates?.enabled) return null;
        const key = reg.fingerprint ? ` ${tr('Odcisk klucza routera', 'Router key fingerprint')}: ${reg.fingerprint}` : '';
        const texts = {
            disconnected: [
                tr('Router nie dostaje aktualizacji', 'The router gets no updates'),
                tr('Nie jest zarejestrowany na serwerze aktualizacji. Połącz go i podaj kod dostępu.', 'It is not registered with the update server. Connect it and type the access code.'),
            ],
            pending: [
                tr('Rejestracja routera czeka na zgodę', 'Router registration awaits approval'),
                tr('Zgłoszenie dotarło do serwera aktualizacji. Router nie dostaje aktualizacji, dopóki nie podasz kodu dostępu albo ktoś go nie zatwierdzi.', 'The update server has the request. The router gets no updates until you type the access code or someone approves it.') + key,
            ],
            rejected: [
                tr('Odrzucono rejestrację routera', 'Router registration was rejected'),
                tr('Serwer aktualizacji odrzucił ten router, więc nie dostaje on aktualizacji.', 'The update server rejected this router, so it gets no updates.') + key,
            ],
            error: [
                tr('Nie udało się zarejestrować routera', 'Router registration failed'),
                tr('Router nie dostaje aktualizacji. Spróbuj połączyć go ponownie.', 'The router gets no updates. Try connecting it again.'),
            ],
        };
        const found = texts[reg.status];
        return found ? { status: reg.status, short: found[0], full: found[1] } : null;
    }

    // Opens Router health on the given service, scrolls to its advice and flashes it.
    function showServiceFix(key) {
        if (key) state.expandedHealthService = key;
        switchView('stats');
        renderStatsView();
        requestAnimationFrame(() => {
            const box = byId('hub-stats-service-detail');
            if (!box) return;
            const smooth = !window.matchMedia('(prefers-reduced-motion: reduce)').matches;
            box.scrollIntoView({ behavior: smooth ? 'smooth' : 'auto', block: 'center' });
            box.classList.remove('is-highlight');
            void box.offsetWidth;
            box.classList.add('is-highlight');
        });
    }

    const topTabs = all('.hub-tabs [role="tab"]');
    topTabs.forEach((tab, idx) => {
        tab.addEventListener('keydown', e => {
            let next = null;
            if (e.key === 'ArrowRight') next = (idx + 1) % topTabs.length;
            else if (e.key === 'ArrowLeft') next = (idx - 1 + topTabs.length) % topTabs.length;
            else if (e.key === 'Home') next = 0;
            else if (e.key === 'End') next = topTabs.length - 1;
            if (next === null) return;
            e.preventDefault();
            switchView(topTabs[next].dataset.hubView);
            topTabs[next].focus();
        });
    });

    all('[data-jump-view]').forEach(node => {
        node.addEventListener('click', () => {
            if (node.dataset.homeMode) setHomeMode(node.dataset.homeMode);
            switchView(node.dataset.jumpView);
        });
    });

    const sheetEl = byId('hub-sheet');
    const sheetBackdrop = byId('hub-sheet-backdrop');
    const sheetBody = byId('hub-sheet-body');

    function wizardContext() {
        return {
            body: sheetBody,
            tr,
            state,
            api,
            refreshAll,
            toast,
            zoneLabel,
            zoneHint,
            openProfile: (kind, id, opts = {}) => openSheet({ type: kind, id }, opts),
            closeSheet,
            toggleUserInternet,
            hubApi,
            siteRuleToast,
            expert: isExpertMode(),
            isTechZone: zid => TECH_ZONE_IDS.has(normalizeZoneId(zid)),
            userPreset: resolveUserPreset,
            householdDevices,
            normalizeZoneId,
            switchButton,
            openPanelPage,
            setOpenEvents,
            formatWhen: formatDateTimeShort,
            openSetting,
            csrfToken,
            updateSummary,
            backupSummary,
            setAssistant: on => { assistant.available = on; },
        };
    }

    function openSheet(entry, options = {}) {
        closePerchChat();
        if (!options.replace && !sheetEl.classList.contains('is-open')) {
            state.lastTrigger = document.activeElement;
        }
        if (options.replace && state.sheetTrail.length) {
            state.sheetTrail[state.sheetTrail.length - 1] = entry;
        } else {
            state.sheetTrail.push(entry);
        }
        renderSheetEntry();
        sheetEl.classList.add('is-open');
        sheetEl.setAttribute('aria-hidden', 'false');
        sheetBackdrop.hidden = false;
        byId('hub-sheet-close').focus();
    }

    function closeSheet() {
        state.sheetTrail.length = 0;
        sheetEl.classList.remove('is-open');
        sheetEl.setAttribute('aria-hidden', 'true');
        sheetBackdrop.hidden = true;
        sheetBody.replaceChildren();
        if (state.lastTrigger && typeof state.lastTrigger.focus === 'function') {
            state.lastTrigger.focus();
            state.lastTrigger = null;
        }
        if (state.hintsReady) restoreBaseHint();
    }

    byId('hub-sheet-close').addEventListener('click', closeSheet);
    sheetBackdrop.addEventListener('click', closeSheet);
    byId('hub-sheet-back').addEventListener('click', () => {
        if (state.sheetTrail.length > 1) {
            state.sheetTrail.pop();
            renderSheetEntry();
        }
    });

    function renderSheetEntry() {
        const entry = state.sheetTrail.at(-1);
        if (!entry) return;
        byId('hub-sheet-back').hidden = state.sheetTrail.length < 2;
        const kicker = byId('hub-sheet-kicker');
        const title = byId('hub-sheet-title');

        if (entry.type === 'wizard') {
            const titles = {
                'add-device': [tr('KROK PO KROKU', 'STEP BY STEP'), tr('Dodaj urządzenie do sieci', 'Add device to network')],
                'add-person': [tr('KROK PO KROKU', 'STEP BY STEP'), tr('Dodaj nowego domownika', 'Add household person')],
                'move-zone': [tr('KROK PO KROKU', 'STEP BY STEP'), tr('Przenieś urządzenie do strefy', 'Move device to zone')],
                'block-site': [tr('KROK PO KROKU', 'STEP BY STEP'), tr('Zablokuj stronę lub usługę', 'Block a website or service')],
                'policy-recipe': [tr('GOTOWY PRZEPIS', 'GUIDED POLICY'), tr('Utwórz politykę dostępu', 'Create access policy')],
                'safe-search': [tr('OCHRONA', 'PROTECTION'), tr('Bezpieczne wyszukiwanie i YouTube', 'Safe search and YouTube')],
                'ai-access': [tr('OCHRONA', 'PROTECTION'), tr('ChatGPT i inne usługi AI', 'ChatGPT and other AI services')],
                'network-events': [tr('BEZPIECZEŃSTWO', 'SECURITY'), tr('Nietypowe zdarzenia w sieci', 'Unusual network events')],
                'quick-pause': [tr('SZYBKA KONTROLA', 'QUICK CONTROL'), tr('Wstrzymaj lub wznów internet', 'Pause or resume internet')],
            };
            const setting = window.GadnetHubSettings.SHEETS[entry.id];
            const [k, t] = setting ? [tr(...setting.kicker), tr(...setting.title)] : titles[entry.id] || [tr('AKCJA', 'ACTION'), entry.id];
            kicker.textContent = k;
            title.textContent = t;
            const W = window.GadnetHubWizards;
            const ctx = wizardContext();
            if (entry.id === 'add-device') W.renderAddDeviceWizard(ctx, entry.prefill || {});
            else if (entry.id === 'add-person') W.renderAddPersonWizard(ctx);
            else if (entry.id === 'move-zone') W.renderMoveZoneWizard(ctx, entry.mac || null);
            else if (entry.id === 'block-site') W.renderBlockSiteWizard(ctx, entry.scope || null, entry.prefill || {});
            else if (entry.id === 'policy-recipe') W.renderPolicyRecipeWizard(ctx, entry.recipeId || 'night_quiet');
            else if (entry.id === 'quick-pause') W.renderQuickPauseWizard(ctx);
            else if (entry.id === 'safe-search') W.renderSafeSearchSheet(ctx);
            else if (entry.id === 'ai-access') W.renderAiAccessSheet(ctx);
            else if (entry.id === 'network-events') W.renderNetworkEventsSheet(ctx);
            else if (setting) setting.render(ctx);
            return;
        }

        if (entry.type === 'notifications') {
            kicker.textContent = tr('SKRZYNKA POWIADOMIEŃ', 'NOTIFICATION CENTER');
            title.textContent = tr('Powiadomienia i decyzje', 'Notifications & decisions');
            renderNotificationsSheet();
            return;
        }

        if (entry.type === 'advanced') {
            kicker.textContent = tr('NARZĘDZIA ZAAWANSOWANE', 'ADVANCED TOOLS');
            title.textContent = tr('Wszystkie moduły techniczne routera', 'All technical router modules');
            renderAdvancedDrawer(entry.query || '');
            return;
        }

        if (entry.type === 'device') {
            renderDeviceProfile(entry.id);
            return;
        }
        if (entry.type === 'wifi') {
            renderWifiShareSheet(entry.id);
            return;
        }

        if (entry.type === 'user') {
            renderUserProfile(entry.id);
            return;
        }
        if (entry.type === 'edit-rule') {
            kicker.textContent = tr('EDYCJA POLITYKI', 'EDIT POLICY');
            title.textContent = tr('Edytuj harmonogram lub regułę', 'Edit schedule or policy');
            window.GadnetHubWizards.renderEditRuleWizard(wizardContext(), entry.id);
            return;
        }

        if (entry.type === 'zone') {
            renderZoneProfile(entry.id, entry.edit);
        }
        injectSheetTip(entry);
    }

    function wifiSecurityLabel(mode) {
        const key = String(mode || '').toLowerCase();
        const map = {
            wpa3_enterprise: 'WPA3-Enterprise',
            wpa3: 'WPA3',
            wpa2_wpa3: 'WPA2/WPA3',
            wpa2: 'WPA2',
            open: tr('Otwarta (brak hasła)', 'Open (no password)'),
        };
        return map[key] || String(mode || 'WPA2').toUpperCase();
    }

    async function copyText(text, successMsg) {
        try {
            if (navigator.clipboard && navigator.clipboard.writeText) {
                await navigator.clipboard.writeText(text);
                toast(successMsg);
                return;
            }
        } catch (_) {}
        toast(tr('Skopiuj ręcznie: ', 'Copy manually: ') + text);
    }

    function renderWifiShareSheet(networkId) {
        const setup = setupWifiText();
        if (setup || (state.wifi && !state.wifi.networks.length)) {
            byId('hub-sheet-kicker').textContent = tr('SIEĆ WI-FI', 'WI-FI');
            byId('hub-sheet-title').textContent = tr('Ustaw domowe Wi-Fi', 'Set up your home Wi-Fi');
            const sec = el('section', 'hub-sheet-section',
                el('p', '', setup ? setup.full : tr('Wi-Fi nie jest jeszcze skonfigurowane.', 'Wi-Fi is not configured yet.')),
                setup ? el('p', 'hub-muted', setup.after) : null,
                el('div', 'hub-list-row-actions', btn(tr('Skonfiguruj Wi-Fi', 'Set up Wi-Fi'), 'hub-btn hub-btn-sm hub-btn-primary', openWifiSettings))
            );
            sheetBody.replaceChildren(sec);
            return;
        }
        const netHint = (state.wifi?.networks || []).find(n => n.id === networkId || n.ssid === networkId);
        byId('hub-sheet-kicker').textContent = tr('SIEĆ WI-FI · UDOSTĘPNIANIE', 'WI-FI · SHARE ACCESS');
        byId('hub-sheet-title').textContent = netHint?.ssid || networkId;
        sheetBody.replaceChildren(el('p', 'hub-muted', tr('Wczytywanie danych sieci Wi-Fi…', 'Loading Wi-Fi network details…')));

        Promise.resolve()
            .then(async () => {
                const [qrRes, pwRes] = await Promise.all([
                    api.get('/wifi/qr-code').catch(() => null),
                    api.get('/wifi/password').catch(() => null),
                ]);
                if (!netHint && !qrRes) throw new Error('Wi-Fi share unavailable');
                return {
                    network: netHint || { id: networkId, ssid: qrRes?.ssid || networkId, security_mode: qrRes?.security_mode || 'wpa2', status: { active: true } },
                    has_password: Boolean(pwRes?.password),
                    password: pwRes?.password || null,
                    qr_image: qrRes?.qr_image || null,
                    wifi_qr_payload: null,
                    auth_note: qrRes ? null : tr('Sprawdź hasło Wi-Fi w module konfiguracji Wi-Fi.', 'Manage Wi-Fi credentials in Wi-Fi settings.'),
                };
            })
            .then(data => {
                const net = data.network || netHint;
                if (!net) return;
                byId('hub-sheet-title').textContent = net.ssid || networkId;
                const isOn = Boolean(net.status?.active);
                const wrap = el('div', 'hub-clean-list');

                const topSec = el('section', 'hub-sheet-section');
                const head = el('div', 'hub-section-head');
                head.style.marginBottom = '0';
                const info = el('div');
                const badges = el('div');
                badges.style.display = 'flex';
                badges.style.flexWrap = 'wrap';
                badges.style.gap = '6px';
                badges.style.marginBottom = '6px';
                badges.append(
                    isOn ? pill(tr('Aktywna', 'Active'), 'ok') : pill(tr('Wyłączona', 'Off'), 'neutral'),
                    net.zone ? pill(zoneLabel(net.zone), 'info') : '',
                    net.hidden ? pill(tr('Ukryta sieć', 'Hidden SSID'), 'warn') : ''
                );
                info.append(badges, el('p', 'hub-muted', `${tr('Zabezpieczenia', 'Security')}: ${wifiSecurityLabel(net.security_mode)}`));

                const toggleBtn = btn(tr('Ustawienia Wi-Fi', 'Wi-Fi settings'), 'hub-btn hub-btn-ghost', openWifiSettings);
                head.append(info, toggleBtn);
                topSec.append(head);

                const statsStrip = renderProfileStatsStrip([
                    [tr('Pasmo', 'Band'), net.band === 'dual' ? '2.4 + 5 GHz' : (net.band || 'Dual')],
                    [tr('Kanał', 'Channel'), String(net.channel || 'Auto')],
                    [tr('Klienci', 'Clients'), String(net.status?.connected_clients ?? 0)],
                    [tr('Limit pasma', 'Speed cap'), net.bandwidth_limit_mbps ? `${net.bandwidth_limit_mbps} Mb/s` : tr('Bez limitu', 'Unlimited')],
                ]);

                const shareSec = el('section', 'hub-sheet-section');
                shareSec.append(el('h3', '', tr('Kod QR i hasło dostępu', 'QR code & Wi-Fi password')));
                if (data.has_password) {
                    const qrCard = el('div', 'hub-wifi-qr-card');
                    const qrFrame = el('div', 'hub-wifi-qr-frame');
                    if (typeof window.QRCode === 'function' && data.wifi_qr_payload) {
                        new window.QRCode(qrFrame, {
                            text: data.wifi_qr_payload,
                            width: 184,
                            height: 184,
                            colorDark: '#172426',
                            colorLight: '#ffffff',
                            correctLevel: window.QRCode.CorrectLevel.M,
                        });
                    } else if (data.qr_image) {
                        const img = document.createElement('img');
                        img.src = data.qr_image;
                        img.alt = net.ssid || 'Wi-Fi QR';
                        img.width = 184;
                        img.height = 184;
                        qrFrame.append(img);
                    } else {
                        qrFrame.append(el('span', 'hub-mono', data.wifi_qr_payload || net.ssid));
                    }
                    qrCard.append(
                        qrFrame,
                        el('p', 'hub-muted', tr(`Zeskanuj aparatem telefonu, aby połączyć się z „${net.ssid}”`, `Scan with your phone camera to join "${net.ssid}"`))
                    );
                    shareSec.append(qrCard);

                    let revealed = false;
                    const masked = '•'.repeat(Math.max(8, Math.min(16, (data.password || '').length)));
                    const secretRow = el('div', 'hub-wifi-secret-row');
                    const secretVal = el('span', 'hub-wifi-secret-val', masked);
                    const secretActions = el('div', 'hub-list-row-actions');
                    const revealBtn = btn(tr('Pokaż hasło', 'Show password'), 'hub-btn hub-btn-sm hub-btn-ghost', () => {
                        revealed = !revealed;
                        secretVal.textContent = revealed ? data.password : masked;
                        revealBtn.textContent = revealed ? tr('Ukryj hasło', 'Hide password') : tr('Pokaż hasło', 'Show password');
                    });
                    const copyPwBtn = btn(tr('Kopiuj hasło', 'Copy password'), 'hub-btn hub-btn-sm hub-btn-primary', () => {
                        copyText(data.password, tr(`Skopiowano hasło do ${net.ssid}`, `Copied password for ${net.ssid}`));
                    });
                    const copySsidBtn = btn(tr('Kopiuj nazwę (SSID)', 'Copy SSID'), 'hub-btn hub-btn-sm hub-btn-ghost', () => {
                        copyText(net.ssid, tr(`Skopiowano nazwę sieci: ${net.ssid}`, `Copied SSID: ${net.ssid}`));
                    });
                    secretActions.append(revealBtn, copyPwBtn, copySsidBtn);
                    secretRow.append(secretVal, secretActions);
                    shareSec.append(secretRow);
                } else {
                    shareSec.append(
                        el('p', 'hub-muted', data.auth_note || tr('Ta sieć używa indywidualnych kont i certyfikatów (802.1X).', 'This network uses individual accounts and certificates (802.1X).')),
                        el('div', 'hub-list-row-actions',
                            btn(tr('Kopiuj nazwę (SSID)', 'Copy SSID'), 'hub-btn hub-btn-sm hub-btn-ghost', () => {
                                copyText(net.ssid, tr(`Skopiowano nazwę sieci: ${net.ssid}`, `Copied SSID: ${net.ssid}`));
                            })
                        )
                    );
                }

                wrap.append(topSec, statsStrip, shareSec);
                sheetBody.replaceChildren(wrap);
            })
            .catch(() => {
                sheetBody.replaceChildren(el('p', 'hub-muted', tr('Nie udało się pobrać szczegółów sieci Wi-Fi.', 'Unable to load Wi-Fi network details.')));
            });
    }

    function formatDateTimeShort(iso) {
        if (!iso) return tr('Brak danych', 'No data');
        const dt = new Date(iso);
        if (!Number.isFinite(dt.getTime())) return tr('Brak danych', 'No data');
        if (window.GadnetFormat && typeof window.GadnetFormat.dateTime === 'function') {
            return window.GadnetFormat.dateTime(dt);
        }
        const opts = { dateStyle: 'medium', timeStyle: 'short', hour12: false };
        if (typeof window.GADNET_TIMEZONE === 'string' && window.GADNET_TIMEZONE.trim()) {
            opts.timeZone = window.GADNET_TIMEZONE.trim();
        }
        const bcp = lang === 'en' ? 'en-US' : lang === 'pl' ? 'pl-PL' : lang;
        return new Intl.DateTimeFormat(bcp, opts).format(dt);
    }

    function resolveUserPreset(user) {
        if (!user) return 'member';
        const policy = Array.isArray(user.policy_roles) ? user.policy_roles.map(r => String(r).toLowerCase()) : [];
        if (policy.includes('child')) return 'child';
        if (policy.includes('assisted')) return 'assisted';
        if (user.preset) return user.preset;
        const roles = Array.isArray(user.roles) ? user.roles.map(r => String(r).toLowerCase()) : [];
        if (roles.includes('admin') || roles.includes('super_admin') || roles.includes('it_admin')) return 'admin';
        if (roles.includes('guest')) return 'guest';
        if (roles.includes('child')) return 'child';
        if (roles.includes('contractor')) return 'contractor';
        return 'member';
    }

    function presetBadgeLabel(preset) {
        const map = {
            child: tr('Dziecko', 'Child'),
            member: tr('Domownik', 'Member'),
            guest: tr('Gość', 'Guest'),
            contractor: tr('Zewnętrzny', 'Contractor'),
            admin: tr('Administrator', 'Admin'),
        };
        return map[preset] || tr('Domownik', 'Member');
    }

    function renderProfileStatsStrip(items) {
        const grid = el('div', 'hub-profile-stats');
        for (const [label, value] of items) {
            const card = el('div', 'hub-profile-stat');
            card.append(el('small', '', label), el('strong', '', value));
            grid.append(card);
        }
        return grid;
    }

    function renderTimelineSection(kind, entityId, title) {
        const sec = el('section', 'hub-sheet-section');
        sec.append(el('h3', '', title));
        const host = el('div', 'hub-timeline-list');
        host.append(el('p', 'hub-muted', tr('Wczytywanie historii aktywności…', 'Loading activity history…')));
        sec.append(host);

        api.get(`/timeline/${encodeURIComponent(kind)}/${encodeURIComponent(entityId)}?limit=10`)
            .then(data => {
                const entries = data?.entries || [];
                if (!entries.length) {
                    host.replaceChildren(el('p', 'hub-muted', tr('Brak zarejestrowanych zdarzeń.', 'No recorded events yet.')));
                    return;
                }
                host.replaceChildren(...entries.map(entry => {
                    const row = el('div', 'hub-timeline-item');
                    row.dataset.severity = entry.severity || 'info';
                    const head = el('div', 'hub-timeline-head');
                    const timeEl = el('time', '', formatDateTimeShort(entry.timestamp));
                    if (entry.timestamp) {
                        const parsed = new Date(entry.timestamp);
                        if (Number.isFinite(parsed.getTime())) timeEl.dateTime = parsed.toISOString();
                    }
                    const titleText = humanEventTitle(entry.title || entry.event_type, entry.event_type);
                    const detailText = entry.detail || [entry.actor, entry.ip_address, entry.outcome].filter(Boolean).join(' · ');
                    head.append(
                        el('strong', '', titleText),
                        timeEl
                    );
                    row.append(el('span', 'hub-timeline-dot'), head);
                    if (detailText) row.append(el('p', 'hub-timeline-detail', detailText));
                    return row;
                }));
            })
            .catch(() => {
                host.replaceChildren(el('p', 'hub-muted', tr('Nie udało się pobrać historii.', 'Unable to load activity history.')));
            });

        return sec;
    }

    function signalQualityLabel(dbm) {
        const val = Number(dbm);
        if (!Number.isFinite(val)) return '';
        if (val >= -55) return tr('Bardzo dobry', 'Very good');
        if (val >= -67) return tr('Dobry', 'Good');
        if (val >= -75) return tr('Średni', 'Fair');
        return tr('Słaby', 'Weak');
    }

    function renderDeviceProfile(mac) {
        const dev = state.devices.find(d => d.mac_address === mac);
        if (!dev) {
            byId('hub-sheet-title').textContent = tr('Nie znaleziono urządzenia', 'Device not found');
            sheetBody.replaceChildren(el('p', 'hub-muted', mac));
            return;
        }
        byId('hub-sheet-kicker').textContent = tr('PROFIL URZĄDZENIA', 'DEVICE PROFILE');
        byId('hub-sheet-title').textContent = dev.name || dev.mac_address;

        const wrap = el('div', 'hub-clean-list');
        if (dev.switch_only) {
            wrap.append(
                el('section', 'hub-sheet-section',
                    el('div', '', dev.online ? pill(tr('W sieci', 'Online'), 'ok') : pill(tr('Poza siecią', 'Offline'))),
                    el('dl', 'hub-facts hub-facts-inline',
                        el('dt', '', 'IP'), el('dd', '', dev.ip_address || '—'),
                        el('dt', '', 'MAC'), el('dd', '', dev.mac_address))),
                switchSection(dev.switch));
            sheetBody.replaceChildren(wrap);
            return;
        }

        const topSec = el('section', 'hub-sheet-section');
        const statusRow = el('div', 'hub-section-head');
        statusRow.style.marginBottom = '0';
        const expertDev = isExpertMode();
        const statusInfo = el('div', 'hub-dev-status');
        statusInfo.append(
            el('div', '', dev.blocked ? pill(tr('Zablokowane', 'Blocked'), 'danger')
                : dev.online ? pill(tr('W sieci', 'Online'), 'ok')
                : pill(tr('Poza siecią', 'Offline'))),
            el('dl', 'hub-facts hub-facts-inline' + (expertDev ? '' : ' hub-expert-block'),
                el('dt', '', 'IP'), el('dd', '', dev.ip_address || '—'),
                el('dt', '', 'MAC'), el('dd', '', dev.mac_address))
        );
        const blockBtn = btn(
            dev.blocked ? tr('Odblokuj dostęp', 'Unblock device') : tr('Zablokuj urządzenie', 'Block device'),
            'hub-btn ' + (dev.blocked ? 'hub-btn-ok' : 'hub-btn-danger'),
            e => runAction(e.currentTarget, async () => {
                await (dev.blocked ? hubApi.unblockDevice(dev.mac_address) : hubApi.blockDevice(dev.mac_address));
                await refreshAll();
                toast(dev.blocked ? tr('Odblokowano urządzenie', 'Device unblocked') : tr('Zablokowano urządzenie', 'Device blocked'));
                renderDeviceProfile(mac);
            })
        );
        statusRow.append(statusInfo, blockBtn);
        topSec.append(statusRow);

        const macLower = String(mac || '').toLowerCase();
        const wifiClient = (state.wifi?.connected_clients || []).find(c => String(c.mac || '').toLowerCase() === macLower);
        const wifiNet = wifiClient ? (state.wifi?.networks || []).find(n => n.id === wifiClient.network || n.ssid === wifiClient.network) : null;
        const linkDetail = wifiClient
            ? (expertDev
                ? `${wifiNet?.ssid || 'Wi-Fi'} · ${wifiClient.signal_dbm} dBm`
                : `${wifiNet?.ssid || 'Wi-Fi'} · ${signalQualityLabel(wifiClient.signal_dbm)}`)
            : dev.connection_type === 'ethernet' ? tr('Kabel sieciowy', 'Ethernet') : 'Wi-Fi';

        const statsStrip = renderProfileStatsStrip([
            [tr('Status', 'Status'), dev.blocked ? tr('Zablokowane', 'Blocked') : dev.online ? tr('W sieci', 'Online') : tr('Poza siecią', 'Offline')],
            [tr('Połączenie', 'Link'), linkDetail],
            [tr('Strefa', 'Zone'), zoneLabel(dev.zone)],
            [tr('Ostatnio widziane', 'Last seen'), formatDateTimeShort(dev.last_seen)],
        ]);

        const devZoneObj = state.zones.find(z => normalizeZoneId(z.zone_id || z.id) === normalizeZoneId(dev.zone));
        const zonePeers = Array.isArray(devZoneObj?.inter_zone_access)
            ? devZoneObj.inter_zone_access
            : Object.entries(devZoneObj?.inter_zone_access || {}).filter(([, v]) => v).map(([k]) => k);
        const lanPeersForStrip = (state.connectionRules || []).filter(r =>
            String(r.from_device || '').toLowerCase() === macLower || String(r.to_device || '').toLowerCase() === macLower
        );
        const peerOf = r => (String(r.from_device || '').toLowerCase() === macLower ? r.to_device : r.from_device);
        const reachZones = [...new Set([dev.zone, ...zonePeers].map(normalizeZoneId).filter(Boolean))];
        const zoneChips = el('dd', 'hub-chip-row');
        for (const zid of reachZones) {
            const chip = btn(zoneLabel(zid), 'hub-chip hub-chip-zone', () => openSheet({ type: 'zone', id: zid }));
            chip.prepend(el('span', 'hub-zone-dot'));
            chip.firstChild.style.background = zoneColor(zid);
            if (zid === normalizeZoneId(dev.zone)) chip.title = tr('Własna strefa urządzenia', 'The device\'s own zone');
            zoneChips.append(chip);
        }
        if (!reachZones.length) zoneChips.append(el('span', 'hub-muted', tr('Tylko internet', 'Internet only')));
        const exceptionChips = el('dd', 'hub-chip-row');
        for (const r of lanPeersForStrip.filter(r => r.effective_action === 'allow' || r.effective_action === 'block')) {
            const allow = r.effective_action === 'allow';
            const peer = String(peerOf(r)).toUpperCase();
            const chip = btn('', 'hub-chip hub-chip-exception', () => openSheet({ type: 'device', id: peer }));
            chip.dataset.tone = allow ? 'ok' : 'danger';
            chip.append(el('span', '', deviceLabelByMac(peer)), el('small', '', allow ? tr('dozwolone', 'allowed') : tr('zablokowane', 'blocked')));
            exceptionChips.append(chip);
        }
        const ztStrip = el('div', 'hub-zt-neighbors');
        const reachList = el('dl', 'hub-facts',
            el('dt', '', tr('Ma dostęp do stref', 'Can reach zones')), zoneChips);
        if (exceptionChips.childElementCount) {
            reachList.append(el('dt', '', tr('Wyjątki dla urządzeń', 'Device exceptions')), exceptionChips);
        }
        ztStrip.append(
            el('strong', '', tr('Z czym może się łączyć w sieci domowej', 'What it can connect to at home')),
            reachList,
            el('div', 'hub-zt-actions',
                btn(tr('Zmień strefę', 'Change zone'), 'hub-btn hub-btn-xs hub-btn-ghost', () => zoneSec.scrollIntoView({ behavior: 'smooth', block: 'start' })),
                btn(tr('Reguły połączeń', 'Connection rules'), 'hub-btn hub-btn-xs hub-btn-ghost', () => lanSec.scrollIntoView({ behavior: 'smooth', block: 'start' })))
        );

        const editSec = el('section', 'hub-sheet-section');
        editSec.append(el('h3', '', tr('Nazwa i właściciel', 'Name & owner')));
        const nameForm = el('form', 'hub-inline-form');
        nameForm.style.margin = '0';
        const nameGrow = el('div', 'hub-field-grow');
        const nameInput = el('input');
        nameInput.type = 'text';
        nameInput.value = dev.name || '';
        nameInput.setAttribute('aria-label', tr('Nazwa urządzenia', 'Device name'));
        nameGrow.append(nameInput);
        const saveName = el('button', 'hub-btn hub-btn-ghost', tr('Zapisz nazwę', 'Save name'));
        saveName.type = 'submit';
        nameForm.append(nameGrow, saveName);
        nameForm.addEventListener('submit', async e => {
            e.preventDefault();
            if (!nameInput.value.trim()) return;
            await hubApi.renameDevice(mac, nameInput.value.trim());
            await refreshAll();
            toast(tr('Zmieniono nazwę urządzenia', 'Device renamed'));
            renderDeviceProfile(mac);
        });

        const ownerField = el('div', 'hub-field');
        const ownerLbl = el('label', '', tr('Przypisana osoba (właściciel)', 'Assigned owner'));
        const ownerSel = el('select');
        ownerSel.append(new Option(tr('Wspólne / brak właściciela', 'Shared / unassigned'), ''));
        for (const u of state.users) {
            ownerSel.append(new Option(u.display_name || u.username, u.username));
        }
        ownerSel.value = dev.owner || '';
        ownerSel.addEventListener('change', async () => {
            await hubApi.setOwner(mac, ownerSel.value || null);
            await refreshAll();
            toast(tr('Zaktualizowano właściciela urządzenia', 'Updated device owner'));
            renderDeviceProfile(mac);
        });
        ownerField.append(ownerLbl, ownerSel);
        if (dev.owner) {
            ownerField.append(btn(tr('Otwórz profil osoby', 'Open person profile'), 'hub-link-btn', () => openSheet({ type: 'user', id: dev.owner })));
        }
        editSec.append(nameForm, ownerField);

        const zoneSec = el('section', 'hub-sheet-section');
        zoneSec.append(
            el('h3', '', tr('Strefa bezpieczeństwa', 'Security zone')),
            el('p', 'hub-muted', zoneHint(dev.zone))
        );
        const zoneCards = el('div', 'hub-option-cards');
        const zoneChoices = isExpertMode()
            ? state.zones
            : state.zones.filter(z => !TECH_ZONE_IDS.has(normalizeZoneId(z.zone_id || z.id)) || (z.zone_id || z.id) === dev.zone);
        for (const z of zoneChoices) {
            const zid = z.zone_id || z.id;
            const card = btn('', 'hub-option-card' + (dev.zone === zid ? ' is-selected' : ''), async () => {
                if (dev.zone === zid) return;
                const previousZone = dev.zone;
                await hubApi.assignZone(mac, zid);
                await refreshAll();
                toast(
                    tr(`Przeniesiono do strefy: ${zoneLabel(zid)}`, `Moved to zone: ${zoneLabel(zid)}`),
                    async () => {
                        await hubApi.assignZone(mac, previousZone);
                        await refreshAll();
                    }
                );
                renderDeviceProfile(mac);
            });
            card.append(el('strong', '', zoneLabel(zid)), el('small', '', zoneHint(zid)));
            zoneCards.append(card);
        }
        zoneSec.append(zoneCards);

        const facts = [
            [tr('Producent', 'Manufacturer'), dev.manufacturer],
            [tr('Model', 'Model'), dev.model],
            [tr('Nazwa w sieci', 'Hostname'), dev.hostname],
            [tr('Adres IP', 'IP address'), dev.ip_address],
            [tr('Adres MAC', 'MAC address'), dev.mac_address],
            [tr('Połączenie', 'Connection'), `${dev.connection_type === 'ethernet' ? tr('Kabel Ethernet', 'Wired Ethernet') : 'Wi-Fi'}${wifiClient ? (expertDev ? ` (${wifiClient.rx_rate_mbps ?? '—'}/${wifiClient.tx_rate_mbps ?? '—'} Mb/s, ${wifiClient.signal_dbm} dBm)` : ` (${signalQualityLabel(wifiClient.signal_dbm)})`) : ''}`],
            [tr('Pierwsze wykrycie', 'First seen'), formatDateTimeShort(dev.first_seen)],
        ];
        const factList = el('dl', 'hub-facts');
        for (const [label, value] of facts) factList.append(el('dt', '', label), el('dd', '', value || '—'));
        if (Array.isArray(dev.tags) && dev.tags.length) {
            const tagRow = el('dd', 'hub-tag-list');
            for (const tg of dev.tags) tagRow.append(pill(tg, 'neutral'));
            factList.append(el('dt', '', tr('Etykiety', 'Tags')), tagRow);
        }
        const rawLanSec = renderDeviceLanRules(dev, macLower);
        let infoSec;
        let lanSec;
        if (expertDev) {
            infoSec = el('section', 'hub-sheet-section', el('h3', '', tr('Informacje techniczne', 'Technical details')), factList);
            lanSec = rawLanSec;
        } else {
            infoSec = el('details', 'hub-sheet-section hub-collapsible',
                el('summary', '', tr('Szczegóły techniczne (IP, MAC, model)', 'Technical details (IP, MAC, model)')),
                factList);
            lanSec = el('details', 'hub-sheet-section hub-collapsible',
                el('summary', '', tr('Reguły połączeń z innymi urządzeniami (zaawansowane)', 'Connection rules with other devices (advanced)')),
                rawLanSec);
        }
        const historySec = renderTimelineSection('device', mac, tr('Historia aktywności urządzenia', 'Device activity history'));

        const trafficSec = window.GadnetHubWizards?.renderDeviceTrafficSection?.(wizardContext(), mac);
        wrap.append(topSec, statsStrip, ...(trafficSec ? [trafficSec] : []), ...(dev.switch ? [switchSection(dev.switch)] : []), ztStrip, editSec, zoneSec, infoSec, lanSec, historySec);
        sheetBody.replaceChildren(wrap);
    }

    const CONN_RULE_TYPES = {
        allow: 'allow_communication',
        block: 'block_communication',
        log: 'log_only',
    };

    async function recreateConnectionRule(rule, overrides) {
        await hubApi.createConnectionRule({
            from_device: rule.from_device,
            to_device: rule.to_device,
            rule_type: rule.rule_type,
            direction: rule.direction,
            ports: rule.ports || [],
            protocols: rule.protocols || ['tcp'],
            ...overrides,
        });
        await hubApi.deleteConnectionRule(rule.rule_id);
    }

    function renderDeviceLanRules(dev, macLower) {
        const mac = dev.mac_address;
        const sec = el('section', 'hub-sheet-section');
        const rules = (state.connectionRules || []).filter(r =>
            String(r.from_device || '').toLowerCase() === macLower
            || String(r.to_device || '').toLowerCase() === macLower
        );
        sec.append(
            el('h3', '', `${tr('Reguły połączeń w sieci domowej', 'Home network connection rules')} (${rules.length})`),
            el('p', 'hub-muted', tr(
                'Pozwalają temu urządzeniu łączyć się z jednym konkretnym urządzeniem albo blokują takie połączenie, niezależnie od strefy.',
                'Let this device talk to one specific device, or block that link, regardless of zones.'
            ))
        );
        const actionLabel = a => a === 'allow' ? tr('Zezwolone', 'Allowed') : a === 'log' ? tr('Tylko zapis', 'Log only') : tr('Zablokowane', 'Blocked');
        const actionTone = a => a === 'allow' ? 'ok' : a === 'log' ? 'info' : 'danger';
        for (const r of rules) {
            const isFrom = String(r.from_device || '').toLowerCase() === macLower;
            const peerMac = isFrom ? r.to_device : r.from_device;
            const dirText = r.direction === 'bidirectional'
                ? tr('W obie strony', 'Both ways')
                : isFrom ? tr('Tylko połączenia wychodzące stąd', 'Only connections from this device') : tr('Tylko połączenia przychodzące tutaj', 'Only connections to this device');
            const nPorts = Array.isArray(r.ports) ? r.ports.length : 0;
            const portsTxt = nPorts
                ? `${nPorts === 1 ? tr('port', 'port') : tr('porty', 'ports')} ${r.ports.join(', ')}`
                : tr('wszystkie porty', 'all ports');
            const row = el('div', 'hub-list-row');
            const main = el('div', 'hub-list-row-main');
            const peerBtn = btn(deviceLabelByMac(peerMac), 'hub-link-btn hub-rule-peer', () => openSheet({ type: 'device', id: String(peerMac).toUpperCase() }));
            main.append(peerBtn, el('small', '', `${dirText} · ${portsTxt}`));
            const flipTo = r.effective_action === 'allow' ? 'block' : 'allow';
            const actions = el('div', 'hub-list-row-actions',
                pill(actionLabel(r.effective_action), actionTone(r.effective_action)),
                btn(flipTo === 'allow' ? tr('Zezwól', 'Allow') : tr('Zablokuj', 'Block'), 'hub-btn hub-btn-xs hub-btn-ghost', e => runAction(e.currentTarget, async () => {
                    await recreateConnectionRule(r, { rule_type: CONN_RULE_TYPES[flipTo] });
                    await refreshAll();
                    toast(flipTo === 'allow' ? tr('Połączenie jest teraz dozwolone', 'Connection is now allowed') : tr('Połączenie jest teraz zablokowane', 'Connection is now blocked'));
                    renderDeviceProfile(mac);
                })),
                btn(tr('Usuń', 'Delete'), 'hub-btn hub-btn-xs hub-btn-ghost', e => runAction(e.currentTarget, async () => {
                    await hubApi.deleteConnectionRule(r.rule_id);
                    await refreshAll();
                    toast(tr('Usunięto regułę połączenia', 'Connection rule deleted'));
                    renderDeviceProfile(mac);
                }))
            );
            row.append(main, actions);
            sec.append(row);
        }

        const form = el('form', 'hub-rule-form');
        const peerSel = el('select');
        peerSel.required = true;
        peerSel.setAttribute('aria-label', tr('Drugie urządzenie', 'Other device'));
        peerSel.append(new Option(tr('Wybierz urządzenie…', 'Choose a device…'), ''));
        for (const d of [...state.devices].filter(d => d.mac_address !== mac).sort((a, b) => String(a.name || '').localeCompare(String(b.name || ''), lang))) {
            peerSel.append(new Option(`${d.name || d.mac_address} · ${zoneLabel(d.zone)}`, d.mac_address));
        }
        const actionSel = el('select');
        actionSel.setAttribute('aria-label', tr('Co zrobić z połączeniem', 'What to do with the connection'));
        actionSel.append(
            new Option(tr('Zezwól na połączenie', 'Allow the connection'), 'allow'),
            new Option(tr('Zablokuj połączenie', 'Block the connection'), 'block'),
            new Option(tr('Tylko zapisuj w historii', 'Only record it'), 'log')
        );
        const dirSel = el('select');
        dirSel.setAttribute('aria-label', tr('Kierunek', 'Direction'));
        dirSel.append(
            new Option(tr('W obie strony', 'Both ways'), 'bidirectional'),
            new Option(tr('Tylko z tego urządzenia', 'Only from this device'), 'from_to')
        );
        const portsInput = el('input');
        portsInput.type = 'text';
        portsInput.inputMode = 'numeric';
        portsInput.placeholder = tr('Porty, np. 445, 5000 (puste = wszystkie)', 'Ports, e.g. 445, 5000 (empty = all)');
        portsInput.setAttribute('aria-label', tr('Porty', 'Ports'));
        if (!isExpertMode()) portsInput.hidden = true;
        const errSlot = el('div');
        const submit = el('button', 'hub-btn hub-btn-sm hub-btn-primary', tr('Dodaj regułę', 'Add rule'));
        submit.type = 'submit';
        form.append(
            el('strong', '', tr('Nowa reguła dla tego urządzenia', 'New rule for this device')),
            el('div', 'hub-rule-form-grid', peerSel, actionSel, dirSel, portsInput),
            errSlot,
            submit
        );
        form.addEventListener('submit', e => {
            e.preventDefault();
            errSlot.replaceChildren();
            const ports = portsInput.value.split(/[\s,;]+/).filter(Boolean).map(Number);
            if (ports.some(n => !Number.isInteger(n) || n < 1 || n > 65535)) {
                errSlot.append(el('p', 'hub-form-error', tr('Porty to liczby od 1 do 65535, oddzielone przecinkami.', 'Ports are numbers 1-65535 separated by commas.')));
                return;
            }
            runAction(submit, async () => {
                await hubApi.createConnectionRule({
                    from_device: mac,
                    to_device: peerSel.value,
                    rule_type: CONN_RULE_TYPES[actionSel.value],
                    direction: dirSel.value,
                    ports,
                    protocols: ['tcp', 'udp'],
                });
                await refreshAll();
                toast(tr('Dodano regułę połączenia', 'Connection rule added'));
                renderDeviceProfile(mac);
            }, tr('Nie udało się dodać reguły.', 'Could not add the rule.'));
        });
        sec.append(form);
        return sec;
    }

    const enrolLinks = new Map();

    function buildSignInSection(user) {
        const sec = el('section', 'hub-sheet-section', el('h3', '', tr('Logowanie', 'Sign-in')));
        const host = el('div', 'hub-clean-list');
        const draw = () => {
            let link = enrolLinks.get(user.username);
            if (link && new Date(link.expiresAt).getTime() <= Date.now()) {
                enrolLinks.delete(user.username);
                link = null;
            }
            const create = btn(link ? tr('Utwórz nowy kod', 'Create a new code') : tr('Daj dostęp do logowania', 'Give sign-in access'),
                'hub-btn hub-btn-sm ' + (link || user.credential_count ? 'hub-btn-ghost' : 'hub-btn-primary'),
                e => runAction(e.currentTarget, async () => {
                    const res = await api.post(`/users/${enc(user.username)}/enrol-link`);
                    const url = res.enrol_guided_url || res.enrol_url || res.setup_url;
                    if (!url) throw new Error(tr('Router nie zwrócił linku.', 'The router returned no link.'));
                    enrolLinks.set(user.username, { url, expiresAt: res.enrol_expires_at });
                    draw();
                }, tr('Nie udało się utworzyć kodu.', 'Could not create the code.')));
            if (!link) {
                host.replaceChildren(
                    el('p', 'hub-muted', user.credential_count
                        ? tr('Ta osoba może się już logować. Nowy kod doda klucz dostępu na kolejnym telefonie.', 'This person can already sign in. A new code adds a passkey on another phone.')
                        : tr('Ta osoba nie ma jeszcze sposobu logowania. Pokaż jej kod, a utworzy klucz dostępu na swoim telefonie.', 'This person has no way to sign in yet. Show them a code and they create a passkey on their phone.')),
                    create);
                return;
            }
            const frame = el('div', 'hub-wifi-qr-frame');
            if (typeof window.QRCode === 'function') {
                new window.QRCode(frame, { text: link.url, width: 220, height: 220, colorDark: '#172426', colorLight: '#ffffff', correctLevel: window.QRCode.CorrectLevel.M });
            } else frame.append(el('span', 'hub-mono', link.url));
            host.replaceChildren(
                el('div', 'hub-wifi-qr-card', frame,
                    el('p', 'hub-muted', tr('Zeskanuj kod telefonem tej osoby. Telefon musi być w domowym Wi-Fi i zatwierdzony.', 'Scan the code with this person’s phone. The phone must be on the home Wi-Fi and approved.')),
                    el('p', 'hub-muted', tr(`Ważny do ${formatDateTimeShort(link.expiresAt)}. Nowy kod unieważnia poprzedni.`, `Valid until ${formatDateTimeShort(link.expiresAt)}. A new code voids the previous one.`))),
                el('div', 'hub-list-row-actions',
                    btn(tr('Kopiuj link', 'Copy the link'), 'hub-btn hub-btn-sm hub-btn-ghost', () => copyText(link.url, tr('Skopiowano link', 'Link copied'))),
                    create));
        };
        draw();
        sec.append(host);
        return sec;
    }

    function renderUserProfile(username) {
        const user = state.users.find(u => u.username === username);
        if (!user) {
            byId('hub-sheet-title').textContent = tr('Nie znaleziono osoby', 'Person not found');
            return;
        }
        byId('hub-sheet-kicker').textContent = tr('PROFIL DOMOWNIKA', 'PERSON PROFILE');
        byId('hub-sheet-title').textContent = user.display_name || user.username;

        const wrap = el('div', 'hub-clean-list');
        const paused = Boolean(user.internet_paused);
        const owned = state.devices.filter(d => d.owner === username);
        const onlineOwned = owned.filter(d => d.online && !d.blocked);
        const activeSessions = state.sessions.filter(s => s.username === username && s.status === 'active');
        const nightRule = (state.access?.rules || []).find(
            r => r.scope === 'user' && r.target === username && r.mode === 'block_all' && Boolean(r.schedule) && r.enabled
        );
        const userRules = (state.access?.rules || []).filter(r => r.scope === 'user' && r.target === username);
        const userDomains = (state.dns?.domains || []).filter(
            d => d.scope === `user:${username}` || (d.scope === 'user' && (d.target === username || d.username === username))
        );
        const userPreset = resolveUserPreset(user);

        const topSec = el('section', 'hub-sheet-section');
        const head = el('div', 'hub-section-head');
        head.style.marginBottom = '0';
        const info = el('div');
        const badges = el('div', 'hub-inline-badges');
        badges.style.display = 'flex';
        badges.style.flexWrap = 'wrap';
        badges.style.gap = '6px';
        badges.style.marginBottom = '6px';
        badges.append(
            paused ? pill(tr('Internet wstrzymany', 'Internet paused'), 'danger')
                : pill(tr('Internet aktywny', 'Internet active'), 'ok'),
            pill(presetBadgeLabel(userPreset), 'info'),
            user.status === 'disabled' ? pill(tr('Konto wyłączone', 'Disabled'), 'danger')
                : user.status === 'inactive' ? pill(tr('Konto nieaktywne', 'Inactive'), 'warn') : ''
        );
        info.append(
            badges,
            el('p', 'hub-muted', `@${user.username} · ${user.email || tr('brak e-mail', 'no email')} · ${user.has_schedule ? tr('Aktywny harmonogram', 'Schedule active') : tr('Bez limitu godzin', 'No time limits')}`)
        );
        const actions = el('div', 'hub-list-row-actions');
        actions.append(
            btn(paused ? tr('Wznów internet', 'Resume internet') : tr('Wstrzymaj internet', 'Pause internet'),
                'hub-btn ' + (paused ? 'hub-btn-ok' : 'hub-btn-danger'),
                e => runAction(e.currentTarget, async () => {
                    await toggleUserInternet(user, !paused, paused ? null : 60);
                    renderUserProfile(username);
                })),
            btn(nightRule ? tr('Cisza nocna: Wł.', 'Night quiet: On') : tr('Cisza nocna: Wył.', 'Night quiet: Off'),
                'hub-btn ' + (nightRule ? 'hub-btn-primary' : 'hub-btn-ghost'),
                e => runAction(e.currentTarget, async () => {
                    if (nightRule) {
                        await api.del(`/internet-access/rules/${encodeURIComponent(nightRule.rule_id)}`);
                        toast(tr('Wyłączono ciszę nocną dla osoby', 'Night quiet disabled for person'));
                    } else {
                        const allDays = new Set(window.GadnetHubWizards.WEEKDAYS.map(w => w[0]));
                        await api.put('/internet-access/rules', internetRulePayload({
                            scope: 'user',
                            target: username,
                            mode: 'block_all',
                            schedule: window.GadnetHubWizards.buildWeeklySchedule(allDays, '22:00', '07:00'),
                            note: tr(`Cisza nocna (${user.display_name || username})`, `Night quiet (${user.display_name || username})`),
                            enabled: true,
                        }));
                        toast(tr('Włączono ciszę nocną 22:00–07:00', 'Night quiet 22:00–07:00 enabled'));
                    }
                    await refreshAll();
                    renderUserProfile(username);
                })),
            btn(tr('+ Dodaj urządzenie', '+ Add device'), 'hub-btn hub-btn-ghost', () => {
                openSheet({ type: 'wizard', id: 'add-device', prefill: { owner: username, skipQuarantine: true } });
            })
        );
        head.append(info, actions);
        topSec.append(head);

        const statsStrip = renderProfileStatsStrip([
            [tr('Urządzenia', 'Devices'), `${onlineOwned.length} / ${owned.length} online`],
            [tr('Aktywne sesje', 'Active sessions'), `${activeSessions.length}`],
            [tr('Ostatnie logowanie', 'Last login'), formatDateTimeShort(user.last_login)],
            [tr('Logowanie i reguły', 'Sign-in & rules'), `${user.credential_count ?? 0} ${tr('kluczy dostępu', 'passkeys')} · ${userRules.length + userDomains.length} ${tr('reguł', 'rules')}`],
        ]);

        const editDetails = document.createElement('details');
        editDetails.className = 'hub-sheet-section hub-collapsible';
        const editSummary = document.createElement('summary');
        editSummary.textContent = tr('Edytuj dane i rolę domownika', 'Edit person details & role');
        editDetails.append(editSummary);

        const editForm = el('form', 'hub-clean-list');
        editForm.style.marginTop = '10px';
        const fName = el('div', 'hub-field');
        fName.append(el('label', '', tr('Wyświetlana nazwa', 'Display name')));
        const nameInput = el('input');
        nameInput.type = 'text';
        nameInput.value = user.display_name || user.username;
        fName.append(nameInput);

        const fEmail = user.email ? el('div', 'hub-field') : null;
        if (fEmail) {
            const emailInput = el('input');
            emailInput.type = 'email';
            emailInput.value = user.email;
            emailInput.readOnly = true;
            fEmail.append(el('label', '', tr('Adres e-mail (tylko do odczytu)', 'Email address (read only)')), emailInput);
        }

        const fRow = el('div', 'hub-inline-form');
        fRow.style.margin = '0';
        const fPreset = el('div', 'hub-field hub-field-grow');
        fPreset.append(el('label', '', tr('Profil ochrony', 'Protection preset')));
        const presetSel = el('select');
        const accountPreset = !(userPreset in PRESET_POLICY_ROLES);
        const presetChoices = [
            ['member', tr('Domownik (standardowy)', 'Member (standard)')],
            ['child', tr('Dziecko (bezpieczne filtry)', 'Child (safe filtering)')],
            ['assisted', tr('Osoba wspierana (prostsze zasady)', 'Assisted person (simpler rules)')],
        ];
        if (accountPreset) presetChoices.unshift([userPreset, userPreset === 'admin' ? tr('Administrator', 'Administrator') : presetBadgeLabel(userPreset)]);
        for (const [val, lbl] of presetChoices) presetSel.append(new Option(lbl, val));
        presetSel.value = userPreset;
        presetSel.disabled = accountPreset;
        fPreset.append(presetSel);

        const fStatus = el('div', 'hub-field hub-field-grow');
        fStatus.append(el('label', '', tr('Status konta', 'Account status')));
        const statusSel = el('select');
        statusSel.append(
            new Option(tr('Aktywne', 'Active'), 'active'),
            new Option(tr('Wyłączone', 'Disabled'), 'disabled')
        );
        const wasEnabled = user.status !== 'disabled' && user.enabled !== false && user.is_active !== false;
        statusSel.value = wasEnabled ? 'active' : 'disabled';
        fStatus.append(statusSel);
        fRow.append(fPreset, fStatus);

        const saveBtn = el('button', 'hub-btn hub-btn-primary', tr('Zapisz profil domownika', 'Save profile changes'));
        saveBtn.type = 'submit';
        editForm.append(...[fName, fEmail, fRow, saveBtn].filter(Boolean));
        editForm.addEventListener('submit', e => {
            e.preventDefault();
            runAction(saveBtn, async () => {
                await hubApi.updatePerson(username, {
                    displayName: nameInput.value.trim(),
                    preset: presetSel.disabled ? null : presetSel.value,
                });
                const wantEnabled = statusSel.value === 'active';
                if (wantEnabled !== wasEnabled) await hubApi.setPersonEnabled(username, wantEnabled);
                await refreshAll();
                toast(tr('Zapisano zmiany w profilu domownika', 'Saved profile updates'));
                renderUserProfile(username);
            }, tr('Nie udało się zapisać profilu.', 'Could not save the profile.'));
        });
        editDetails.append(editForm);

        const canEnrol = !accountPreset && wasEnabled;
        const signInSec = canEnrol ? buildSignInSection(user) : null;
        const removeSec = accountPreset ? null : el('section', 'hub-sheet-section',
            panelRow(tr('Usuń osobę', 'Remove this person'), { text: tr('Na stronie Użytkownicy, w menu osoby. Tego nie da się cofnąć.', 'On the Users page, in the person’s menu. This cannot be undone.') }, tr('Otwórz Użytkowników', 'Open Users'), '/admin/users'));

        const devSec = el('section', 'hub-sheet-section');
        devSec.append(el('h3', '', `${tr('Przypisane urządzenia', 'Assigned devices')} (${owned.length})`));
        if (!owned.length) {
            devSec.append(el('p', 'hub-muted', tr('Brak przypisanych urządzeń.', 'No devices assigned yet.')));
        } else {
            for (const d of owned) {
                const row = el('div', 'hub-list-row');
                const main = el('div', 'hub-list-row-main');
                const statusTxt = d.blocked ? tr('zablokowane', 'blocked') : d.online ? tr('online', 'online') : tr('offline', 'offline');
                main.append(el('strong', '', d.name || d.mac_address), el('small', '', `${zoneLabel(d.zone)} · ${d.ip_address || '—'} · ${statusTxt}`));
                const rowActions = el('div', 'hub-list-row-actions');
                rowActions.append(
                    btn(tr('Odepnij', 'Unassign'), 'hub-btn hub-btn-sm hub-btn-ghost', async () => {
                        await hubApi.setOwner(d.mac_address, null);
                        await refreshAll();
                        toast(tr('Odpięto urządzenie od osoby', 'Unassigned device'));
                        renderUserProfile(username);
                    }),
                    btn(tr('Otwórz →', 'Open →'), 'hub-btn hub-btn-sm hub-btn-ghost', () => openSheet({ type: 'device', id: d.mac_address }))
                );
                row.append(main, rowActions);
                devSec.append(row);
            }
        }

        const unassigned = state.devices.filter(d => !d.owner && !d.switch_only);
        if (unassigned.length) {
            const assignRow = el('div', 'hub-inline-form');
            assignRow.style.margin = '4px 0 0';
            const sel = el('select');
            for (const d of unassigned) sel.append(new Option(`${d.name || d.mac_address} (${d.ip_address || ''})`, d.mac_address));
            const assignBtn = btn(tr('Przypisz wybrane', 'Assign selected'), 'hub-btn hub-btn-sm hub-btn-primary', async () => {
                await hubApi.setOwner(sel.value, username);
                await refreshAll();
                toast(tr('Przypisano urządzenie do osoby', 'Assigned device to person'));
                renderUserProfile(username);
            });
            assignRow.append(sel, assignBtn);
            devSec.append(assignRow);
        }

        const ruleSec = el('section', 'hub-sheet-section');
        ruleSec.append(el('h3', '', tr('Polityki i blokady stron', 'Policies & site blocks')));
        if (!userRules.length && !userDomains.length) {
            ruleSec.append(el('p', 'hub-muted', tr('Brak indywidualnych harmonogramów i blokad.', 'No personal schedules or blocked sites configured.')));
        } else {
            for (const r of userRules) {
                const row = el('div', 'hub-list-row');
                const main = el('div', 'hub-list-row-main');
                const schedTxt = window.GadnetHubWizards.formatScheduleSummary(r.schedule, tr);
                main.append(el('strong', '', r.note || r.mode), el('small', '', schedTxt));
                const rActions = el('div', 'hub-list-row-actions',
                    btn(tr('Edytuj', 'Edit'), 'hub-btn hub-btn-sm hub-btn-ghost', () => openSheet({ type: 'edit-rule', id: r.rule_id })),
                    btn(tr('Usuń', 'Remove'), 'hub-btn hub-btn-sm hub-btn-ghost', async () => {
                        await api.del(`/internet-access/rules/${encodeURIComponent(r.rule_id)}`);
                        await refreshAll();
                        renderUserProfile(username);
                    })
                );
                row.append(main, rActions);
                ruleSec.append(row);
            }
            for (const dom of userDomains) {
                const row = el('div', 'hub-list-row');
                const main = el('div', 'hub-list-row-main');
                main.append(el('strong', '', dom.domain), el('small', '', dom.list_type === 'whitelist' ? tr('Wyjątek (dozwolone)', 'Allowed exception') : tr('Zablokowana domena', 'Blocked domain')));
                row.append(main, btn(tr('Usuń', 'Remove'), 'hub-btn hub-btn-sm hub-btn-ghost', e => runAction(e.currentTarget, async () => {
                    await hubApi.removeSiteRule(dom);
                    await refreshAll();
                    toast(tr(`Usunięto regułę dla ${dom.domain}`, `Removed rule for ${dom.domain}`));
                    renderUserProfile(username);
                })));
                ruleSec.append(row);
            }
        }
        const quickDomForm = el('form', 'hub-inline-form');
        quickDomForm.style.margin = '4px 0 0';
        const quickDomGrow = el('div', 'hub-field-grow');
        const quickDomInput = el('input');
        quickDomInput.type = 'text';
        quickDomInput.placeholder = tr('np. tiktok.com (zablokuj dla tej osoby)', 'e.g. tiktok.com (block for person)');
        quickDomGrow.append(quickDomInput);
        const quickDomBtn = el('button', 'hub-btn hub-btn-sm hub-btn-ghost', tr('Zablokuj stronę', 'Block site'));
        quickDomBtn.type = 'submit';
        quickDomForm.append(quickDomGrow, quickDomBtn);
        quickDomForm.addEventListener('submit', e => {
            e.preventDefault();
            const dval = quickDomInput.value.trim().toLowerCase();
            if (!dval) return;
            runAction(quickDomBtn, async () => {
                const res = await hubApi.addSiteRule(dval, 'blacklist', `user:${username}`);
                await refreshAll();
                siteRuleToast(res);
                renderUserProfile(username);
            });
        });
        ruleSec.append(
            quickDomForm,
            btn(tr('Otwórz kreator blokad i wyjątków →', 'Open blocklist & exception wizard →'), 'hub-btn hub-btn-sm hub-btn-ghost', () => {
                openSheet({ type: 'wizard', id: 'block-site', scope: `user:${username}` });
            })
        );

        const historySec = renderTimelineSection('user', username, tr('Historia aktywności domownika', 'Person activity history'));

        const daySec = el('section', 'hub-sheet-section');
        const dayHead = el('div', 'hub-section-head');
        dayHead.style.marginBottom = '0';
        dayHead.append(el('h3', '', tr('Plan dnia (dziś 00:00–24:00)', 'Today’s schedule (00:00–24:00)')));
        const bonusTargetRule = findEveningBlockRule(userRules);
        if (bonusTargetRule) {
            dayHead.append(
                btn(tr('+30 min bonusu dziś', '+30 min bonus today'), 'hub-btn hub-btn-xs hub-btn-ghost', e => runAction(e.currentTarget, async () => {
                    await bonus30MinutesToday(bonusTargetRule);
                    renderUserProfile(username);
                }))
            );
        }
        const dayChartHost = el('div');
        daySec.append(dayHead, dayChartHost);
        const editableProfileRule = userRules.length === 1 && userRules[0]?.schedule ? userRules[0] : null;
        window.GadnetHubCharts?.renderDayTimeline24h?.(dayChartHost, userRules, editableProfileRule ? {
            tr,
            editable: true,
            onSaveRange: (startHHMM, endHHMM, btnEl) => runAction(btnEl, async () => {
                await saveRuleScheduleHours(editableProfileRule, startHHMM, endHHMM);
                renderUserProfile(username);
            }),
        } : { tr });

        wrap.append(...[topSec, statsStrip, signInSec, daySec, editDetails, devSec, ruleSec, historySec, removeSec].filter(Boolean));
        sheetBody.replaceChildren(wrap);
    }

    function zoneIsolationLabel(zone, zoneId) {
        if (zoneId === 'quarantine' || zoneId === 'isolation') return tr('Pełna izolacja', 'Full isolation');
        const access = zone?.inter_zone_access;
        const reaches = Array.isArray(access) ? access.length > 0 : Object.values(access || {}).some(Boolean);
        return reaches ? tr('Ma dostęp do innych stref', 'Can reach other zones') : tr('Izolowana', 'Isolated');
    }

    function renderZoneProfile(zoneId, startEditing = false) {
        const nid = normalizeZoneId(zoneId);
        const zone = state.zones.find(z => normalizeZoneId(z.zone_id || z.id) === nid);
        byId('hub-sheet-kicker').textContent = tr('STREFA BEZPIECZEŃSTWA', 'SECURITY ZONE');
        byId('hub-sheet-title').textContent = zoneLabel(nid);

        const wrap = el('div', 'hub-clean-list');
        const netState = zone?.internet_effective?.state || 'on';
        const isOff = netState === 'off';
        const devs = state.devices.filter(d => normalizeZoneId(d.zone) === nid);
        const onlineDevs = devs.filter(d => d.online && !d.blocked);

        const topSec = el('section', 'hub-sheet-section');
        topSec.append(
            el('p', 'hub-muted', zoneHint(nid) || zone?.description || ''),
            el('div', 'hub-list-row-actions',
                btn(
                    isOff ? tr('Włącz internet w tej strefie', 'Enable internet for zone') : tr('Wstrzymaj internet w całej strefie', 'Pause internet for zone'),
                    'hub-btn ' + (isOff ? 'hub-btn-ok' : 'hub-btn-danger'),
                    e => runAction(e.currentTarget, async () => {
                        if (isOff) {
                            const rules = (state.access?.rules || []).filter(r => r.scope === 'zone' && r.target === nid && r.mode === 'block_all');
                            for (const r of rules) await api.del(`/internet-access/rules/${encodeURIComponent(r.rule_id)}`);
                        } else {
                            await api.put('/internet-access/rules', internetRulePayload({
                                scope: 'zone',
                                target: nid,
                                mode: 'block_all',
                                schedule: null,
                                note: tr(`Wstrzymano strefę: ${zoneLabel(nid)}`, `Zone paused: ${zoneLabel(nid)}`),
                                enabled: true,
                            }));
                        }
                        await refreshAll();
                        renderZoneProfile(nid);
                    })
                ),
                btn(tr('+ Zablokuj stronę w strefie', '+ Block site in zone'), 'hub-btn hub-btn-ghost', () => {
                    openSheet({ type: 'wizard', id: 'block-site', scope: `zone:${nid}` });
                })
            )
        );

        const statsStrip = renderProfileStatsStrip([
            [tr('Urządzenia', 'Devices'), `${onlineDevs.length} / ${devs.length} online`],
            [tr('Dostęp sieciowy', 'Network status'), isOff ? tr('Wstrzymany', 'Paused') : netState === 'allowlist' ? tr('Tylko wybrane', 'Allowlist') : tr('Aktywny', 'Active')],
            [tr('Limit pasma', 'Bandwidth limit'), zone?.bandwidth_limit_mbps ? `${zone.bandwidth_limit_mbps} Mb/s` : tr('Bez limitu', 'Unlimited')],
            [tr('Izolacja', 'Isolation'), zoneIsolationLabel(zone, nid)],
        ]);

        const netMetaSec = el('section', 'hub-sheet-section');
        netMetaSec.append(
            el('h3', '', tr('Dostęp między strefami', 'Access between zones')),
            el('p', 'hub-muted hub-expert-block', `${tr('Podsieć', 'Subnet')}: ${zone?.subnet || '—'} · VLAN: ${zone?.vlan_id ?? '—'} · DHCP: ${zone?.dhcp_enabled === false ? tr('Wył.', 'Off') : tr('Wł.', 'On')}`)
        );
        const interPeers = Array.isArray(zone?.inter_zone_access)
            ? zone.inter_zone_access
            : Object.entries(zone?.inter_zone_access || {}).filter(([, v]) => v).map(([k]) => k);
        const peerRow = el('div', 'hub-tag-list');
        if (interPeers.length) {
            peerRow.append(el('span', 'hub-muted', tr('Może łączyć się ze strefami:', 'Can reach zones:')));
            for (const p of interPeers) peerRow.append(pill(zoneLabel(p), 'info'));
        } else {
            peerRow.append(pill(tr('Brak dostępu do innych stref (izolacja)', 'No cross-zone access (isolated)'), 'neutral'));
        }
        netMetaSec.append(peerRow);

        const editDetails = document.createElement('details');
        editDetails.className = 'hub-sheet-section hub-collapsible';
        const editSummary = document.createElement('summary');
        editSummary.textContent = tr('Edytuj strefę: nazwa i limity prędkości', 'Edit zone: name and speed limits');
        editDetails.append(editSummary);
        editDetails.open = Boolean(startEditing);

        const editForm = el('form', 'hub-clean-list');
        editForm.style.marginTop = '10px';
        const fZoneName = el('div', 'hub-field');
        fZoneName.append(el('label', '', tr('Nazwa strefy', 'Zone name')));
        const zNameInput = el('input');
        zNameInput.type = 'text';
        zNameInput.value = zone?.name || zoneLabel(zoneId);
        fZoneName.append(zNameInput);


        const fBw = el('div', 'hub-field');
        fBw.append(el('label', '', tr('Limit pobierania (Mb/s, puste = bez limitu)', 'Download limit (Mbps, blank = unlimited)')));
        const zBwInput = el('input');
        zBwInput.type = 'number';
        zBwInput.min = '1';
        zBwInput.max = '10000';
        zBwInput.value = zone?.bandwidth_limit_mbps ?? '';
        fBw.append(zBwInput);

        const fUp = el('div', 'hub-field');
        fUp.append(el('label', '', tr('Limit wysyłania (Mb/s, puste = bez limitu)', 'Upload limit (Mbps, blank = unlimited)')));
        const zUpInput = el('input');
        zUpInput.type = 'number';
        zUpInput.min = '1';
        zUpInput.max = '10000';
        zUpInput.value = zone?.upload_bandwidth_limit_mbps ?? '';
        fUp.append(zUpInput);

        for (const [input, id] of [[zNameInput, 'name'], [zBwInput, 'down'], [zUpInput, 'up']]) {
            input.id = `hub-zone-edit-${id}`;
            input.parentElement.querySelector('label').htmlFor = input.id;
        }
        zNameInput.minLength = 2;
        zNameInput.maxLength = 64;

        const zSaveBtn = el('button', 'hub-btn hub-btn-primary', tr('Zapisz ustawienia strefy', 'Save zone settings'));
        zSaveBtn.type = 'submit';
        const fullEditor = el('a', 'hub-btn hub-btn-ghost', tr('Podsieć, DHCP i dostęp między strefami →', 'Subnet, DHCP and access between zones →'));
        fullEditor.href = '/admin/zones';
        editForm.append(fZoneName, fBw, fUp, el('div', 'hub-list-row-actions', zSaveBtn, fullEditor));
        editForm.addEventListener('submit', e => {
            e.preventDefault();
            const limit = input => (String(input.value || '').trim() ? Number(input.value) : null);
            const changes = {};
            const newName = zNameInput.value.trim();
            if (newName && newName !== (zone?.name || zoneLabel(zoneId))) changes.zone_name = newName;
            if (limit(zBwInput) !== (zone?.bandwidth_limit_mbps ?? null)) changes.bandwidth_limit_mbps = limit(zBwInput);
            if (limit(zUpInput) !== (zone?.upload_bandwidth_limit_mbps ?? null)) changes.upload_bandwidth_limit_mbps = limit(zUpInput);
            if (!Object.keys(changes).length) {
                toast(tr('Nic nie zmieniono.', 'Nothing was changed.'));
                return;
            }
            runAction(zSaveBtn, async () => {
                await api.put(`/zones/${encodeURIComponent(zone?.zone_id || zoneId)}`, changes);
                await refreshAll();
                toast(tr('Zapisano ustawienia strefy', 'Saved zone settings'));
                renderZoneProfile(zoneId);
            });
        });
        editDetails.append(editForm);

        const listSec = el('section', 'hub-sheet-section');
        listSec.append(el('h3', '', `${tr('Urządzenia w strefie', 'Devices in zone')} (${devs.length})`));
        if (!devs.length) {
            listSec.append(el('p', 'hub-muted', tr('W tej strefie nie ma obecnie żadnych urządzeń.', 'No devices currently in this zone.')));
        } else {
            for (const d of devs) {
                const row = el('div', 'hub-list-row');
                const main = el('div', 'hub-list-row-main');
                main.append(el('strong', '', d.name || d.mac_address), el('small', '', `${ownerLabel(d.owner)} · ${d.ip_address || ''}`));
                row.append(
                    main,
                    btn(tr('Przenieś', 'Move'), 'hub-btn hub-btn-sm hub-btn-ghost', () => openSheet({ type: 'wizard', id: 'move-zone', mac: d.mac_address })),
                    btn(tr('Profil →', 'Profile →'), 'hub-btn hub-btn-sm hub-btn-ghost', () => openSheet({ type: 'device', id: d.mac_address }))
                );
                listSec.append(row);
            }
        }

        const historySec = renderTimelineSection('zone', zoneId, tr('Historia zdarzeń strefy', 'Zone activity history'));

        wrap.append(topSec, statsStrip, netMetaSec, editDetails, listSec, historySec);
        sheetBody.replaceChildren(wrap);
        if (startEditing) {
            requestAnimationFrame(() => {
                editDetails.scrollIntoView({ block: 'nearest' });
                zNameInput.focus({ preventScroll: true });
            });
        }
    }

    function formatTimeShort(iso) {
        if (!iso) return tr('Teraz', 'Now');
        const dt = new Date(iso);
        if (!Number.isFinite(dt.getTime())) return tr('Teraz', 'Now');
        if (window.GadnetFormat && typeof window.GadnetFormat.time === 'function') {
            return window.GadnetFormat.time(dt);
        }
        const opts = { timeStyle: 'short', hour12: false };
        if (typeof window.GADNET_TIMEZONE === 'string' && window.GADNET_TIMEZONE.trim()) {
            opts.timeZone = window.GADNET_TIMEZONE.trim();
        }
        const bcp = lang === 'en' ? 'en-US' : lang === 'pl' ? 'pl-PL' : lang;
        return new Intl.DateTimeFormat(bcp, opts).format(dt);
    }

    function openNotificationDetail(item) {
        if (!item) return;
        if (item.id && !item.read) {
            item.read = true;
            const localRead = readLocalReadNotifs();
            localRead.add(item.id);
            writeLocalReadNotifs(localRead);
            if (state.notifications?.items) {
                state.notifications.unread_count = state.notifications.items.filter(i => !i.read).length;
            }
            renderTopbarAndBadges();
        }
        const target = item.detail_target || (
            item.mac_address ? { type: 'device', id: item.mac_address }
            : item.username ? { type: 'user', id: item.username }
            : { type: 'view', id: 'stats', anchor: 'hub-audit-title' }
        );
        if (target.type === 'device' || target.type === 'user' || target.type === 'zone') {
            openSheet({ type: target.type, id: target.id });
            return;
        }
        if (target.type === 'advanced') {
            openSheet({ type: 'advanced', query: target.id || '' });
            return;
        }
        if (target.type === 'setting') {
            openSetting(target.id);
            return;
        }
        if (target.type === 'link') {
            if (isPreview) toast(tr(`Na routerze otworzy się: ${target.id}`, `On the router this opens: ${target.id}`));
            else window.location.assign(target.id);
            return;
        }
        closeSheet();
        switchView(target.id || 'stats');
        if (target.anchor) {
            requestAnimationFrame(() => byId(target.anchor)?.scrollIntoView({ behavior: 'smooth', block: 'start' }));
        }
    }

    function buildDecisionCard(item) {
        const card = el('article', 'hub-triage-item');
        card.dataset.severity = item.severity || 'warning';
        card.dataset.kind = item.kind || 'info';

        const tagLabel = item.kind === 'quarantine_device'
            ? tr('Kwarantanna · Nowy sprzęt', 'Quarantine · New device')
            : item.kind === 'guardian_request'
            ? tr('Prośba o dostęp', 'Access request')
            : tr('Powiadomienie', 'Notification');

        const meta = el('div', 'hub-notif-meta',
            el('span', 'hub-notif-tag', el('span', 'hub-notif-pulse'), tagLabel),
            el('span', 'hub-notif-time', formatTimeShort(item.timestamp))
        );

        card.append(
            meta,
            el('h3', '', tr(item.title_pl, item.title_en)),
            el('p', '', tr(item.summary_pl, item.summary_en))
        );

        const primaryGroup = el('div', 'hub-notif-primary-group');
        const footer = el('div', 'hub-notif-footer', primaryGroup);

        if (item.kind === 'quarantine_device') {
            primaryGroup.append(
                hinted(btn(tr('Wpuść do strefy domowej', 'Allow into home zone'), 'hub-btn hub-btn-xs hub-btn-primary', e => runAction(e.currentTarget, async () => {
                    await hubApi.authorizeDevice(item.mac_address, 'trusted');
                    await refreshAll();
                    toast(tr('Przeniesiono urządzenie do strefy domowej', 'Device approved into the home zone'));
                })), 'decision:approve'),
                hinted(btn(tr('Do Gości', 'Move to Guests'), 'hub-btn hub-btn-xs hub-btn-ghost', e => runAction(e.currentTarget, async () => {
                    await hubApi.authorizeDevice(item.mac_address, 'guest');
                    await refreshAll();
                    toast(tr('Przeniesiono do sieci Gości', 'Moved to Guest network'));
                })), 'decision:guests')
            );
            footer.append(
                el('div', 'hub-list-row-actions',
                    hinted(btn(tr('Szczegóły →', 'Details →'), 'hub-btn hub-btn-xs hub-btn-ghost', () => openNotificationDetail(item)), 'decision:details'),
                    hinted(btn(tr('Zablokuj', 'Block'), 'hub-btn hub-btn-xs hub-btn-danger-soft', e => runAction(e.currentTarget, async () => {
                        await hubApi.blockDevice(item.mac_address, { reason: 'unknown' });
                        await refreshAll();
                        toast(tr('Urządzenie zostało zablokowane', 'Device blocked'));
                    })), 'decision:block')
                )
            );
        } else if (item.kind === 'guardian_request') {
            primaryGroup.append(
                hinted(btn(tr('Zezwól 1 godz.', 'Allow 1h'), 'hub-btn hub-btn-xs hub-btn-primary', e => runAction(e.currentTarget, async () => {
                    await api.post(`/guardian/requests/${encodeURIComponent(item.request_id)}/approve`, { minutes: 60 });
                    await refreshAll();
                    toast(tr(`Odblokowano ${item.domain} na 1 godzinę`, `Allowed ${item.domain} for 1 hour`));
                })), 'decision:allow-1h'),
                hinted(btn(tr('Na stałe', 'Always'), 'hub-btn hub-btn-xs hub-btn-ghost', e => runAction(e.currentTarget, async () => {
                    await api.post(`/guardian/requests/${encodeURIComponent(item.request_id)}/approve`, {});
                    await refreshAll();
                    toast(tr(`Odblokowano ${item.domain}`, `Allowed ${item.domain}`));
                })), 'decision:allow-always')
            );
            footer.append(
                el('div', 'hub-list-row-actions',
                    hinted(btn(tr('Profil →', 'Profile →'), 'hub-btn hub-btn-xs hub-btn-ghost', () => openNotificationDetail(item)), 'decision:details'),
                    hinted(btn(tr('Odrzuć', 'Deny'), 'hub-btn hub-btn-xs hub-btn-danger-soft', e => runAction(e.currentTarget, async () => {
                        await api.post(`/guardian/requests/${encodeURIComponent(item.request_id)}/deny`, {});
                        await refreshAll();
                        toast(tr('Odrzucono prośbę o dostęp', 'Access request denied'));
                    })), 'decision:deny')
                )
            );
        } else {
            footer.append(
                hinted(btn(tr(item.detail_target?.label_pl || 'Szczegóły →', item.detail_target?.label_en || 'Details →'), 'hub-btn hub-btn-xs hub-btn-ghost', () => openNotificationDetail(item)), 'decision:details')
            );
        }
        card.append(footer);
        return card;
    }

    function renderNotificationsSheet() {
        const notifs = state.notifications || { items: [] };
        const wrap = el('div', 'hub-clean-list');

        const headBar = el('div', 'hub-section-head');
        headBar.style.marginBottom = '0';
        headBar.append(
            el('p', 'hub-muted', tr('Najważniejsze sprawy czekające na decyzję są zawsze na samej górze.', 'Items needing your decision always appear first.')),
            btn(tr('Oznacz wszystkie jako przeczytane', 'Mark all as read'), 'hub-btn hub-btn-sm hub-btn-ghost', e => runAction(e.currentTarget, async () => {
                const localRead = readLocalReadNotifs();
                for (const item of notifs.items || []) {
                    item.read = true;
                    if (item.id) localRead.add(item.id);
                }
                writeLocalReadNotifs(localRead);
                if (state.notifications) state.notifications.unread_count = 0;
                renderTopbarAndBadges();
                renderNotificationsSheet();
            }))
        );
        wrap.append(headBar);

        const groups = [
            ['decision', tr('Wymagają Twojej decyzji', 'Needs your decision')],
            ['security', tr('Zatrzymane przez ochronę i alerty', 'Security & alerts')],
            ['info', tr('Informacje i zmiany w domu', 'Home updates')],
        ];
        for (const [cat, label] of groups) {
            const rows = (notifs.items || []).filter(i => i.category === cat);
            const sec = el('section', 'hub-sheet-section');
            sec.append(el('h3', '', `${label} (${rows.length})`));
            if (!rows.length) {
                sec.append(el('p', 'hub-muted', tr('Brak wpisów w tej kategorii.', 'Nothing in this category.')));
            } else if (cat === 'decision') {
                for (const item of rows) sec.append(buildDecisionCard(item));
            } else {
                for (const item of rows) {
                    const row = el('div', 'hub-list-row');
                    const main = el('div', 'hub-list-row-main');
                    const summaryTxt = tr(item.summary_pl, item.summary_en);
                    const timeTxt = formatDateTimeShort(item.timestamp);
                    main.append(
                        el('strong', '', tr(item.title_pl, item.title_en)),
                        el('small', '', summaryTxt ? `${summaryTxt} · ${timeTxt}` : timeTxt)
                    );
                    const detailLabel = item.detail_target
                        ? tr(item.detail_target.label_pl, item.detail_target.label_en)
                        : tr('Szczegóły →', 'Details →');
                    const rowActions = el('div', 'hub-list-row-actions',
                        item.read ? pill(tr('Przeczytane', 'Read')) : pill(tr('Nowe', 'New'), 'info'),
                        btn(detailLabel, 'hub-btn hub-btn-xs hub-btn-ghost', () => openNotificationDetail(item))
                    );
                    row.append(main, rowActions);
                    sec.append(row);
                }
            }
            wrap.append(sec);
        }
        sheetBody.replaceChildren(wrap);
    }

    function renderAdvancedDrawer(initialQuery = '') {
        const wrap = el('div', 'hub-clean-list');
        const info = el('section', 'hub-sheet-section');
        info.append(
            el('p', 'hub-muted', isPreview
                ? tr(
                    'Tu znajdują się zaawansowane moduły routera dla osób technicznych. W lokalnej wersji testowej pokazujemy ich mapę i przejście do starszego widoku porównawczego.',
                    'Advanced technical router modules live here. In this local test preview you can search them or compare with the previous AURA layout.'
                )
                : tr(
                    'Moduły techniczne i szczegółowa konfiguracja routera GADNET.',
                    'Technical modules and detailed router configuration.'
                )
            )
        );
        if (isPreview) {
            info.append(
                el('div', 'hub-list-row-actions',
                    btn(tr('Porównaj z poprzednim widokiem AURA', 'Compare with previous AURA'), 'hub-btn hub-btn-sm hub-btn-ghost', () => {
                        window.location.assign('/admin?view=alternative');
                    }),
                    btn(tr('Resetuj dane demo', 'Reset demo data'), 'hub-btn hub-btn-sm hub-btn-danger', e => runAction(e.currentTarget, async () => {
                        await api.post('/preview/reset', {});
                        await refreshAll();
                        closeSheet();
                        toast(tr('Przywrócono początkowe dane testowe', 'Restored initial test data'));
                    }))
                )
            );
        }
        wrap.append(info);

        const searchInput = el('input');
        searchInput.type = 'search';
        searchInput.placeholder = tr('Szukaj narzędzia (np. Wi-Fi, certyfikaty, porty, VPN)…', 'Search tool (e.g. Wi-Fi, certs, ports, VPN)…');
        wrap.append(searchInput);

        const listBox = el('div', 'hub-clean-list');
        wrap.append(listBox);

        function paint(q = '') {
            const needle = q.trim().toLocaleLowerCase(lang);
            const filtered = ADVANCED_TOOLS.filter(t => !needle || [t.titlePl, t.titleEn, t.descPl, t.descEn, t.groupPl, t.groupEn].some(s => s.toLocaleLowerCase(lang).includes(needle)));
            const grouped = new Map();
            for (const item of filtered) {
                const g = tr(item.groupPl, item.groupEn);
                if (!grouped.has(g)) grouped.set(g, []);
                grouped.get(g).push(item);
            }
            const sections = [];
            for (const [gName, items] of grouped) {
                const sec = el('section', 'hub-sheet-section');
                sec.append(el('h3', '', gName));
                for (const item of items) {
                    const row = el('a', 'hub-list-row hub-adv-link');
                    row.href = item.href;
                    if (isPreview) {
                        row.addEventListener('click', e => {
                            e.preventDefault();
                            toast(tr(`Moduł „${item.titlePl}” otwiera się na pełnym routerze.`, `Module "${item.titleEn}" opens on the full router.`));
                        });
                    }
                    if (item.href === '/admin/onboarding-page') { row.target = '_blank'; row.rel = 'noopener'; }
                    const icon = el('span', 'hub-adv-icon');
                    const img = document.createElement('img');
                    img.src = `/static/images/icons/24/${item.icon}.png`;
                    img.alt = '';
                    img.width = 22;
                    img.height = 22;
                    icon.append(img);
                    const main = el('div', 'hub-list-row-main');
                    main.append(el('strong', '', tr(item.titlePl, item.titleEn)), el('small', '', tr(item.descPl, item.descEn)));
                    row.append(icon, main, el('span', 'hub-adv-chevron', '›'));
                    sec.append(row);
                }
                sections.push(sec);
            }
            listBox.replaceChildren(...(sections.length ? sections : [el('p', 'hub-muted', tr('Brak pasujących modułów.', 'No matching tools.'))]));
        }

        searchInput.value = initialQuery;
        searchInput.addEventListener('input', () => paint(searchInput.value));
        paint(initialQuery);
        sheetBody.replaceChildren(wrap);
    }

    const isStartingUp = () => Date.now() < state.startupUntil;

    const WAN_PROOF_MS = 90000;
    function wanState() {
        const net = state.dashboard?.internet_connectivity || {};
        const probe = state.wanProbe;
        const works = r => Boolean(r) && !r.unavailable && (r.status === 'online' || r.status === 'degraded');
        const fresh = Boolean(probe) && Date.now() - probe.at < WAN_PROOF_MS;
        if (fresh && works(probe)) return 'online';
        const deniedSince = fresh && probe.status === 'offline' && probe.at / 1000 > Number(net.checked_at || 0);
        if (works(net) && !deniedSince) return 'online';
        return fresh && probe.status === 'offline' && !isStartingUp() ? 'offline' : 'checking';
    }

    const OPTIONAL_SERVICES = new Set(['wifi', 'unbound_resolver']);
    const isAbsentOptional = (key, val) => OPTIONAL_SERVICES.has(key) && (val.status === 'not_available' || val.status === 'disabled');

    function serviceName(key) {
        const names = {
            security_monitor: tr('Monitor zagrożeń', 'The threat monitor'),
            unbound: tr('Filtr stron', 'The website filter'),
            unbound_resolver: tr('Wyszukiwanie adresów stron (DNS)', 'Website lookup (DNS)'),
            firewall: tr('Zapora sieciowa', 'The firewall'),
            wifi: 'Wi-Fi',
            dnsmasq: tr('Przydzielanie adresów', 'Address assignment'),
            redis: tr('Pamięć stanu', 'The state store'),
            bridges: tr('Strefy sieci', 'Network zones'),
        };
        return names[key] || key;
    }

    const PROTECTION_SERVICES = new Set(['firewall', 'security_monitor', 'redis']);
    function serviceLevel(check) {
        if (['down', 'error', 'unhealthy', 'not_available'].includes(check.status)) return 'alert';
        return check.status === 'degraded' && PROTECTION_SERVICES.has(check.key) ? 'alert' : 'decision';
    }

    const OPEN_EVENTS_TTL_MS = 180000;
    let openEvents = null;
    function openEventCount() {
        if (openEvents && Date.now() - openEvents.at < OPEN_EVENTS_TTL_MS) return openEvents.count;
        return Number(state.dashboard?.security_summary?.anomaly_active || 0);
    }
    function setOpenEvents(count) {
        openEvents = { count, at: Date.now() };
        renderAll();
    }

    function showNetworkEvents() {
        if (isExpertMode()) openPanelPage('/admin/anomaly');
        else openSheet({ type: 'wizard', id: 'network-events' });
    }

    function getHealthSummary() {
        const checks = isStartingUp() ? {} : (state.dashboard?.health_checks?.checks || {});
        const degradedChecks = Object.entries(checks)
            .filter(([key, val]) => val && val.status && val.status !== 'healthy' && !isAbsentOptional(key, val))
            .map(([key, val]) => ({ key, ...val }));
        const wan = wanState();
        const wanOffline = wan === 'offline';
        const wanChecking = wan === 'checking';
        const anomalies = openEventCount();
        const urgent = state.notifications?.urgent_count || 0;
        return { degradedChecks, wanOffline, wanChecking, anomalies, urgent };
    }

    function renderTopbarAndBadges() {
        const notifs = state.notifications || { urgent_count: 0, unread_count: 0 };
        const { degradedChecks, wanOffline, wanChecking, anomalies, urgent } = getHealthSummary();
        const badge = byId('hub-notif-badge');
        const bellCount = isExpertMode() ? notifs.unread_count : urgent;
        badge.hidden = !bellCount;
        badge.textContent = String(bellCount);

        const pillBtn = byId('hub-status-pill');
        const pillText = byId('hub-status-pill-text');
        if (wanOffline) {
            pillBtn.dataset.state = 'danger';
            pillText.textContent = tr('Brak internetu (WAN offline)', 'Internet offline (WAN)');
        } else if (wanChecking) {
            pillBtn.dataset.state = 'attention';
            pillText.textContent = tr('Sprawdzam połączenie z internetem…', 'Checking the internet connection…');
        } else if (urgent > 0) {
            pillBtn.dataset.state = 'attention';
            pillText.textContent = degradedChecks.length
                ? tr(`Online · ${urgent} do decyzji · ${degradedChecks.length} alert`, `Online · ${urgent} to review · ${degradedChecks.length} alert`)
                : tr(`Sieć online · ${urgent} do decyzji`, `Online · ${urgent} to review`);
        } else if (setupWifiText()) {
            pillBtn.dataset.state = 'attention';
            pillText.textContent = `Online · ${setupWifiText().short}`;
        } else if (degradedChecks.length > 0 || anomalies > 0) {
            pillBtn.dataset.state = 'attention';
            const issueCount = degradedChecks.length + (anomalies > 0 ? 1 : 0);
            pillText.textContent = tr(
                `Online · ${issueCount} ${plForm(issueCount, 'usługa wymaga uwagi', 'usługi wymagają uwagi', 'usług wymaga uwagi')}`,
                `Online · ${issueCount} ${issueCount === 1 ? 'service needs check' : 'services need check'}`
            );
        } else {
            pillBtn.dataset.state = 'ok';
            pillText.textContent = tr('Sieć bezpieczna i online', 'Network safe & online');
        }

        const devBadge = byId('hub-badge-devices');
        devBadge.textContent = String(state.devices.length);
        devBadge.title = tr(`Wszystkich urządzeń: ${state.devices.length}`, `Total devices: ${state.devices.length}`);
        devBadge.setAttribute('aria-label', tr(`Liczba wszystkich urządzeń: ${state.devices.length}`, `Total devices count: ${state.devices.length}`));
        const activeRules = (state.access?.rules || []).filter(r => r.enabled).length + (state.dns?.domains || []).length;
        const rulesBadge = byId('hub-badge-rules');
        rulesBadge.textContent = String(activeRules);
        rulesBadge.title = tr(`Aktywnych zasad i reguł stron: ${activeRules}`, `Active policies and site rules: ${activeRules}`);
        rulesBadge.setAttribute('aria-label', tr(`Liczba aktywnych zasad: ${activeRules}`, `Active rules count: ${activeRules}`));
    }

    function plForm(n, one, few, many) {
        const abs = Math.abs(Number(n)) || 0;
        const mod10 = abs % 10;
        const mod100 = abs % 100;
        if (abs === 1) return one;
        if (mod10 >= 2 && mod10 <= 4 && (mod100 < 12 || mod100 > 14)) return few;
        return many;
    }

    function currentWeekdayKey() {
        const tz = (typeof window !== 'undefined' && window.GADNET_TIMEZONE) || 'Europe/Warsaw';
        const parts = new Intl.DateTimeFormat('en-US', { timeZone: tz, weekday: 'long' }).formatToParts(new Date());
        const wk = parts.find(p => p.type === 'weekday')?.value || 'monday';
        return wk.toLowerCase();
    }

    function findEveningBlockRule(rules) {
        const dayKey = currentWeekdayKey();
        return (rules || []).find(r => {
            if (r.enabled === false || r.mode !== 'block_all' || !r.schedule) return false;
            const slots = r.schedule[dayKey];
            return Array.isArray(slots) && slots.some(s => String(s.start || '') >= '17:00');
        }) || null;
    }

    function shiftTimeMinutes(hhmm, deltaMins) {
        const [h, m] = String(hhmm || '21:30').split(':').map(n => parseInt(n, 10) || 0);
        const total = Math.max(0, Math.min(23 * 60 + 55, h * 60 + m + deltaMins));
        const nh = String(Math.floor(total / 60)).padStart(2, '0');
        const nm = String(total % 60).padStart(2, '0');
        return `${nh}:${nm}`;
    }

    async function bonus30MinutesToday(rule) {
        if (!rule || !rule.schedule) return;
        const dayKey = currentWeekdayKey();
        const prevSchedule = JSON.parse(JSON.stringify(rule.schedule));
        const nextSchedule = JSON.parse(JSON.stringify(rule.schedule));
        const slots = Array.isArray(nextSchedule[dayKey]) ? nextSchedule[dayKey] : [];
        let shiftedTo = null;
        for (const slot of slots) {
            if (String(slot.start || '') >= '17:00') {
                slot.start = shiftTimeMinutes(slot.start, 30);
                shiftedTo = slot.start;
            }
        }
        if (!shiftedTo) {
            toast(tr('Ta reguła nie ma dziś wieczornej blokady.', 'No evening block slot today for this rule.'));
            return;
        }
        await api.put('/internet-access/rules', internetRulePayload(rule, { schedule: nextSchedule }));
        await refreshAll();
        toast(
            tr(`Przesunięto dzisiejszą blokadę o +30 min (od ${shiftedTo})`, `Extended today’s access by +30 min (blocks at ${shiftedTo})`),
            async () => {
                await api.put('/internet-access/rules', internetRulePayload(rule, { schedule: prevSchedule }));
                await refreshAll();
            }
        );
    }

    async function saveRuleScheduleHours(rule, startHHMM, endHHMM) {
        if (!rule) return;
        const prevSchedule = rule.schedule ? JSON.parse(JSON.stringify(rule.schedule)) : null;
        const nextSchedule = prevSchedule ? JSON.parse(JSON.stringify(prevSchedule)) : { timezone: 'Europe/Warsaw' };
        const slotsForRange = startHHMM < endHHMM
            ? [{ start: startHHMM, end: endHHMM }]
            : [{ start: '00:00', end: endHHMM }, { start: startHHMM, end: '23:59' }];

        if (Array.isArray(nextSchedule.days)) {
            nextSchedule.start = startHHMM;
            nextSchedule.end = endHHMM;
        } else {
            const weekdays = ['monday', 'tuesday', 'wednesday', 'thursday', 'friday', 'saturday', 'sunday'];
            const activeDays = weekdays.filter(wd => Array.isArray(nextSchedule[wd]) && nextSchedule[wd].length > 0);
            const targetDays = activeDays.length ? activeDays : weekdays;
            for (const wd of weekdays) {
                if (!Array.isArray(nextSchedule[wd])) nextSchedule[wd] = [];
            }
            for (const wd of targetDays) {
                nextSchedule[wd] = slotsForRange.map(s => ({ ...s }));
            }
        }

        await api.put('/internet-access/rules', internetRulePayload(rule, { schedule: nextSchedule }));
        await refreshAll();
        toast(
            tr(`Zapisano godziny: ${startHHMM}–${endHHMM}`, `Saved hours: ${startHHMM}–${endHHMM}`),
            async () => {
                await api.put('/internet-access/rules', internetRulePayload(rule, { schedule: prevSchedule }));
                await refreshAll();
            }
        );
    }

    function parseEventClock(timestamp) {
        const d = new Date(timestamp || '');
        if (Number.isNaN(d.getTime())) return { minutes: 600, timeLabel: '10:00' };
        const tz = (typeof window !== 'undefined' && window.GADNET_TIMEZONE) || 'Europe/Warsaw';
        const parts = new Intl.DateTimeFormat('en-US', {
            timeZone: tz,
            hour: '2-digit',
            minute: '2-digit',
            hourCycle: 'h23',
        }).formatToParts(d);
        const byType = Object.fromEntries(parts.map(p => [p.type, p.value]));
        const hh = Number(byType.hour === '24' ? '0' : byType.hour || 0);
        const mm = Number(byType.minute || 0);
        return {
            minutes: Math.max(0, Math.min(1439, hh * 60 + mm)),
            timeLabel: `${String(hh).padStart(2, '0')}:${String(mm).padStart(2, '0')}`,
        };
    }

    function collectHudTimelineEvents() {
        const out = [];
        const seen = new Set();
        const pushEv = ev => {
            const key = `${ev.timeLabel}|${ev.cat}|${ev.title}`;
            if (seen.has(key)) return;
            seen.add(key);
            out.push(ev);
        };

        for (const l of (state.audit || []).slice(0, 24)) {
            const et = String(l.event_type || '').toLowerCase();
            const clk = parseEventClock(l.timestamp);
            let cat = 'auth';
            if (hubEvents.isRoutine(et)) continue;
            let title = humanEventTitle(l.details?.summary || l.description || l.event_type, et);
            if (et === 'admin_login' || et === 'auth_success') {
                cat = 'auth';
                title = `${tr('Logowanie', 'Login')}: ${l.username || 'admin'}`;
            } else if (et === 'auth_failure') {
                cat = 'block';
                title = `${tr('Nieudane logowanie', 'Failed login')}: ${l.username || l.ip_address || ''}`;
            } else if (et === 'anomaly_detected' || et === 'threat_enforcement') {
                cat = 'block';
                title = l.details?.summary || tr('Alert IPS / blokada', 'IPS alert / block');
            } else if (et === 'device_authorized') {
                cat = 'device';
                title = l.details?.device_name
                    ? `${tr('Autoryzacja', 'Authorized')}: ${l.details.device_name}`
                    : tr('Autoryzacja urządzenia', 'Device authorized');
            }
            pushEv({
                ...clk,
                timestamp: l.timestamp || '',
                cat,
                title,
                detail: [l.ip_address, l.details?.zone].filter(Boolean).join(' · '),
                mac: l.details?.mac || resolveEventDeviceMac({ device: l.details?.device_name, source: l.ip_address }),
                username: l.username || null,
                actionLabel: (l.details?.mac ? tr('Urządzenie →', 'Device →') : l.username ? tr('Profil →', 'Profile →') : tr('Dziennik →', 'Audit log →')),
            });
        }

        for (const act of (state.dns?.conditional_log || []).slice(0, 12)) {
            const clk = parseEventClock(act.timestamp);
            const meta = formatConditionalRuleMeta(act);
            pushEv({
                ...clk,
                timestamp: act.timestamp || '',
                cat: 'shield',
                title: `${meta.title}: ${act.trigger_domain}`,
                detail: [zoneLabel(act.zone_id), act.source_ip].filter(Boolean).join(' · '),
                targetView: 'rules',
                actionLabel: tr('Tarcze →', 'Shields →'),
            });
        }

        for (const ev of (state.dashboard?.recent_activity || []).slice(0, 12)) {
            const raw = String(ev.event || ev.event_type || '').toLowerCase();
            const clk = parseEventClock(ev.timestamp || ev.time);
            let cat = 'device';
            if (ev.severity === 'warning' || ev.severity === 'danger' || raw.includes('zablok') || raw.includes('alert') || raw.includes('block')) {
                cat = 'block';
            } else if (raw.includes('sesja') || raw.includes('login') || raw.includes('logow')) {
                cat = 'auth';
            }
            pushEv({
                ...clk,
                timestamp: ev.timestamp || ev.time || '',
                cat,
                title: humanEventTitle(ev.event || ev.message, ev.event_type),
                detail: [ev.device || ev.user || ev.source, ev.details].filter(Boolean).join(' · '),
                mac: resolveEventDeviceMac(ev),
                username: ev.user || null,
                actionLabel: ev.user ? tr('Profil →', 'Profile →') : tr('Dziennik →', 'Audit log →'),
            });
        }

        return out.sort((a, b) => String(b.timestamp || '').localeCompare(String(a.timestamp || '')));
    }

    function renderStartHudTimeline() {
        const host = byId('hub-start-hud-timeline');
        if (!host || !window.GadnetHubCharts?.renderActivityHudTimeline) return;
        const allEvs = collectHudTimelineEvents();
        const filtered = state.hudFilter === 'all'
            ? allEvs
            : allEvs.filter(ev => ev.cat === state.hudFilter);

        window.GadnetHubCharts.renderActivityHudTimeline(host, filtered, {
            tr,
            scheduleRules: state.access?.rules || [],
            onAction: ev => {
                if (ev.mac) {
                    openSheet({ type: 'device', id: ev.mac });
                } else if (ev.targetView === 'rules') {
                    switchView('rules');
                } else if (ev.username) {
                    openSheet({ type: 'user', id: ev.username });
                } else {
                    switchView('stats');
                    requestAnimationFrame(() => byId('hub-audit-title')?.scrollIntoView({ behavior: 'smooth', block: 'start' }));
                }
            },
            onOpenLog: () => {
                switchView('stats');
                requestAnimationFrame(() => byId('hub-audit-title')?.scrollIntoView({ behavior: 'smooth', block: 'start' }));
            },
        });
    }

    function computeShieldBaseline() {
        const tl = state.dnsStats?.timeline;
        if (!Array.isArray(tl) || tl.length < 6) return null;
        const avgAll = tl.reduce((s, p) => s + Number(p.blocked || 0), 0) / tl.length;
        if (avgAll <= 0) return null;
        const recent = tl.slice(-4);
        const avgRecent = recent.reduce((s, p) => s + Number(p.blocked || 0), 0) / recent.length;
        const diffPct = Math.round(((avgRecent - avgAll) / avgAll) * 100);
        if (Math.abs(diffPct) <= 12) {
            return { text: tr('W normie (vs 24h)', 'Normal (vs 24h)'), tone: 'ok' };
        }
        if (diffPct > 12) {
            return { text: tr(`+${diffPct}% vs średnia`, `+${diffPct}% vs avg`), tone: 'warn' };
        }
        return { text: tr(`${diffPct}% vs średnia`, `${diffPct}% vs avg`), tone: 'ok' };
    }

    const reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)');
    const mascotApi = window.GadnetHubMascot;
    mascotApi.setGazeSpots(() => [byId('hub-home-goals'), document.querySelector('.hub-welcome-actions') || byId('hub-home-stage')]);
    const buildMascot = variant => mascotApi.build(variant);
    const ensureMascotGaze = () => mascotApi.ensureGaze();
    const wakeMascot = () => mascotApi.wake();
    const setMascotMood = mood => mascotApi.setMood(mood);
    const celebrateMascot = () => mascotApi.celebrate();

    const CHAMELEON_FACTS = [
        ['Kameleon obraca każdym okiem osobno. Ja tak samo pilnuję naraz wszystkich urządzeń w domu.',
            'A chameleon moves each eye on its own. I watch every device at home the same way.'],
        ['Język kameleona wystrzeliwuje szybciej, niż mrugniesz. Podejrzane połączenie blokuję równie szybko.',
            'A chameleon’s tongue strikes faster than a blink. I block a suspicious connection just as fast.'],
        ['Kameleony zmieniają kolor, żeby się porozumieć. Ja też: zielony to spokój, turkusowy to nowe powiadomienie, żółty to sprawa do sprawdzenia, a czerwony to zagrożenie lub awaria.',
            'Chameleons change colour to communicate. So do I: green means calm, turquoise a new notification, yellow something to check, and red a threat or a failure.'],
        ['Kameleon trzyma się gałęzi ogonem i łapami. Ja trzymam się zasady: nowe urządzenie najpierw czeka na Twoją zgodę.',
            'A chameleon grips the branch with tail and feet. I keep one rule: a new device waits for your approval first.'],
    ];

    function welcomeGreeting() {
        const hour = new Date().getHours();
        if (hour < 5 || hour >= 22) return tr('Dobry wieczór! Ja nie śpię, pilnuję sieci.', 'Good evening! I stay awake and watch the network.');
        if (hour < 12) return tr('Dzień dobry!', 'Good morning!');
        if (hour < 18) return tr('Cześć!', 'Hi there!');
        return tr('Dobry wieczór!', 'Good evening!');
    }

    function welcomeLines({ urgent, onSelect }) {
        if (!state.homeReady) {
            return [{ kind: 'loading', text: tr('Sprawdzam, co dzieje się w Twojej sieci…', 'Checking what is happening on your network…'), actions: [] }];
        }
        const lines = [];
        const { degradedChecks, wanOffline, anomalies } = getHealthSummary();
        if (hubNews.item && Date.now() - hubNews.item.at < NEWS_TTL_MS) lines.push(hubNews.item);
        if (wanOffline) {
            lines.push({ kind: 'alert', text: tr('Nie ma połączenia z internetem. Sprawdźmy razem, co się stało.', 'The internet connection is down. Let’s check what happened.'),
                actions: [[tr('Sprawdź połączenie', 'Check the connection'), () => openDiagnose('internet'), true]] });
        }
        const setupWifi = setupWifiText();
        if (setupWifi) {
            lines.push({ kind: 'decision', text: setupWifi.full,
                actions: [[tr('Skonfiguruj Wi-Fi', 'Set up Wi-Fi'), openWifiSettings, true]] });
        }
        for (const check of degradedChecks.slice(0, 2)) {
            const name = serviceName(check.key);
            const fixActions = [[tr('Przejdź do kondycji routera', 'Open router health'), () => showServiceFix(check.key)]];
            if (check.key === 'security_monitor') {
                fixActions.push([tr('Otwórz zasilanie', 'Open power'), () => openSetting('power')]);
            }
            lines.push({ kind: serviceLevel(check), text: tr(`${name} nie działa jak trzeba. Pokażę Ci, co zrobić.`, `${name} is not working properly. I’ll show you what to do.`),
                actions: [[tr('Pokaż, co zrobić', 'Show what to do'), ctx => ctx.explain({
                    message: friendlyHealthMessage(check.key, name),
                    actions: fixActions,
                }), true]] });
        }
        if (urgent > 0) {
            lines.push({ kind: 'decision', text: tr(`${urgent} ${plForm(urgent, 'sprawa czeka', 'sprawy czekają', 'spraw czeka')} na Twoją decyzję. Zajmie to chwilę.`, `${urgent} ${urgent === 1 ? 'item is' : 'items are'} waiting for your decision. It only takes a moment.`),
                actions: [[tr('Pokaż sprawy', 'Show them'), () => onSelect('decisions'), true]] });
        }
        const updateServer = updateServerText();
        if (updateServer) {
            lines.push({ kind: 'decision', text: updateServer.full,
                actions: [[tr('Otwórz aktualizacje', 'Open updates'), () => openSetting('updates'), true]] });
        }
        if (anomalies > 0) {
            lines.push({ kind: 'decision', text: tr(
                `${anomalies} ${plForm(anomalies, 'nietypowe zdarzenie w sieci wymaga', 'nietypowe zdarzenia w sieci wymagają', 'nietypowych zdarzeń w sieci wymaga')} sprawdzenia.`,
                `${anomalies} unusual network ${anomalies === 1 ? 'event needs' : 'events need'} a look.`
            ), actions: [[tr('Pokaż zdarzenia', 'Show events'), showNetworkEvents, true]] });
        }
        if (state.backup && (state.backup.run_error || state.backup.nightly?.ok === false)) {
            lines.push({ kind: 'decision', text: tr('Ostatnia kopia zapasowa się nie udała. Warto sprawdzić ustawienia kopii.', 'The last backup failed. Check the backup settings.'),
                actions: [[tr('Otwórz kopie zapasowe', 'Open backups'), () => openSetting('backup'), false]] });
        }
        if (state.updates?.pending) {
            lines.push({ kind: 'news', text: tr('Jest dostępna nowa wersja systemu routera.', 'A new router system update is available.'),
                actions: [[tr('Sprawdź aktualizację', 'Check the update'), () => openSetting('updates'), false]] });
        }
        const fresh = (state.notifications?.items || [])
            .filter(i => !i.read && i.category !== 'decision' && i.kind !== 'service_degraded' && i.kind !== 'setup_wifi')
            .slice(0, 2);
        for (const item of fresh) {
            lines.push({ kind: 'news', text: tr(`Nowe powiadomienie: ${item.title_pl}.`, `New notification: ${item.title_en}.`),
                actions: [[tr('Szczegóły', 'Details'), () => openNotificationDetail(item), false]] });
        }
        if (malwareOff()) {
            lines.push({ kind: 'question', text: tr('Ochrona przed wirusami i phishingiem nie jest włączona. Wystarczy jedno kliknięcie.', 'Malware & phishing protection is not on. It takes one click.'),
                actions: [[tr('Pokaż ochronę', 'Show protection'), () => switchView('rules'), true]] });
        }
        const busiest = busiestDevice();
        if (busiest) {
            lines.push({ kind: 'fact', text: tr(`Najwięcej danych zużywa ${busiest.name}: ${formatBytesShort(busiest.bytes)}.`, `${busiest.name} uses the most data: ${formatBytesShort(busiest.bytes)}.`),
                actions: busiest.mac ? [[tr('Pokaż urządzenie', 'Show the device'), () => openSheet({ type: 'device', id: busiest.mac }), false]] : [] });
        }
        const guestNet = wifiWording(state.wifi?.networks || []).guest;
        if (guestNet && !guestNet.status?.active) {
            lines.push({ kind: 'question', text: tr('Spodziewasz się dziś gości? Włącz im osobne Wi-Fi i pokaż kod QR.', 'Expecting guests today? Turn on their own Wi-Fi and show a QR code.'),
                actions: [[tr('Otwórz Wi-Fi', 'Open Wi-Fi'), () => onSelect('wifi'), true]] });
        }
        const hasKids = state.users.some(u => resolveUserPreset(u) === 'child');
        const hasNightRule = (state.access?.rules || []).some(r => r.enabled && r.mode === 'block_all' && r.schedule);
        const hasStudyRule = (state.access?.rules || []).some(r => r.enabled && r.mode === 'allowlist' && (r.profiles || []).some(isStudyProfile));
        const hour = new Date().getHours();
        if (hasKids && !hasNightRule && (hour >= 20 || hour < 5)) {
            lines.push({ kind: 'question', text: tr('Robi się późno. Ustawić ciszę nocną dla urządzeń dzieci?', 'It’s getting late. Set a quiet night for the kids’ devices?'),
                actions: [[tr('Ustaw ciszę nocną', 'Set quiet night'), () => openSheet({ type: 'wizard', id: 'policy-recipe', recipeId: 'night_quiet' }), true]] });
        } else if (hasKids && !hasStudyRule && hour >= 13 && hour < 18) {
            lines.push({ kind: 'question', text: tr('Pora na lekcje? Mogę zostawić dzieciom tylko strony do nauki.', 'Homework time? I can leave the kids only learning websites.'),
                actions: [[tr('Włącz tryb nauki', 'Turn on study mode'), () => openSheet({ type: 'wizard', id: 'policy-recipe', recipeId: 'study_mode' }), true]] });
        }
        const dns = state.dashboard?.dns_summary || {};
        const top = (dns.top_blocked || state.dnsStats?.top_blocked || [])[0];
        if (dns.blocked_24h) {
            lines.push({ kind: 'fact', text: top
                ? tr(`Ciekawostka: przez dobę zatrzymałem ${dns.blocked_24h} niechcianych połączeń. Najczęściej próbowała ${top.domain} (${top.count} razy).`,
                    `Fun fact: I stopped ${dns.blocked_24h} unwanted connections in a day. ${top.domain} tried most often (${top.count} times).`)
                : tr(`Ciekawostka: przez dobę zatrzymałem ${dns.blocked_24h} niechcianych połączeń.`, `Fun fact: I stopped ${dns.blocked_24h} unwanted connections in a day.`),
                actions: [[tr('Pokaż statystyki', 'Show statistics'), () => switchView('stats'), false]] });
        }
        const online = state.devices.filter(d => d.online && !d.blocked).length;
        if (online) {
            lines.push({ kind: 'fact', text: tr(`Teraz w sieci jest ${online} ${plForm(online, 'urządzenie', 'urządzenia', 'urządzeń')}. Chcesz zobaczyć, kto jest z kim połączony?`, `${online} devices are online right now. Want to see who connects to whom?`),
                actions: [[tr('Pokaż mapę sieci', 'Show the network map'), () => onSelect('map'), false]] });
        }
        const fact = CHAMELEON_FACTS[new Date().getDate() % CHAMELEON_FACTS.length];
        lines.push({ kind: 'fact', text: tr(fact[0], fact[1]), actions: [] });
        return lines;
    }

    let welcomeTimer = 0;
    const assistant = { conversationId: null, available: null };
    const welcomeState = { idx: 0, answer: null, draft: '' };
    const ANSWER_TTL_MS = 120000;

    function newConversationId() {
        if (window.crypto?.randomUUID) return window.crypto.randomUUID();
        const hex = [...window.crypto.getRandomValues(new Uint8Array(16))].map(b => b.toString(16).padStart(2, '0')).join('');
        return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-4${hex.slice(13, 16)}-a${hex.slice(17, 20)}-${hex.slice(20, 32)}`;
    }

    function openDiagnose(mode = null, { domain = '', target = '' } = {}) {
        state.diagnoseMode = mode;
        state.diagnosePrefill = { domain, target };
        delete byId('hub-home-stage').dataset.diagnose;
        openGoal('diagnose', mode);
    }

    function openPanelPage(path) {
        if (isPreview) toast(tr(`Na routerze otworzy się ${path}`, `On the router this opens ${path}`));
        else window.location.assign(path);
    }

    function openGoal(id, mode = null) {
        state.diagnoseMode = mode;
        state.homeGoal = id;
        if (state.hintsReady) clearPendingHint();
        switchView('start');
        renderHomeGuidedView();
    }

    const LEVEL_RANK = { alert: 0, decision: 1, news: 2 };
    function statusReasons() {
        const { degradedChecks, wanOffline, anomalies, urgent } = getHealthSummary();
        const out = [];
        const add = (level, text, more, action, go) => out.push({ level, text, more, action, go });
        if (wanOffline) {
            add('alert', isExpertMode() ? tr('Brak połączenia z internetem (WAN)', 'Internet connection (WAN) is offline') : tr('Brak połączenia z internetem', 'No internet connection'), '',
                tr('Sprawdź połączenie', 'Check the connection'), () => openDiagnose('internet'));
        }
        for (const check of degradedChecks) {
            const level = serviceLevel(check);
            const name = serviceName(check.key);
            add(level, level === 'alert'
                ? tr(`${name}: nie działa jak trzeba`, `${name}: not working properly`)
                : tr(`${name}: do sprawdzenia`, `${name}: needs a check`), '',
            tr('Pokaż, co zrobić', 'Show what to do'), () => showServiceFix(check.key));
        }
        if (urgent > 0) {
            add('decision', tr(
                `${urgent} ${plForm(urgent, 'sprawa czeka', 'sprawy czekają', 'spraw czeka')} na Twoją decyzję`,
                `${urgent} ${urgent === 1 ? 'item' : 'items'} awaiting decision`
            ), '', tr('Pokaż sprawy', 'Show them'), () => openGoal('decisions'));
        }
        const setupWifi = setupWifiText();
        if (setupWifi) add('decision', setupWifi.short, setupWifi.full, tr('Skonfiguruj Wi-Fi', 'Set up Wi-Fi'), openWifiSettings);
        const updateServer = updateServerText();
        if (updateServer) add('decision', updateServer.short, '', tr('Aktualizacje', 'Updates'), () => openSetting('updates'));
        if (anomalies > 0) {
            add('decision', tr(
                `${anomalies} ${plForm(anomalies, 'nietypowe zachowanie', 'nietypowe zachowania', 'nietypowych zachowań')} w sieci do sprawdzenia`,
                `${anomalies} unusual ${anomalies === 1 ? 'event' : 'events'} on the network to check`
            ), '', tr('Pokaż', 'Show'), showNetworkEvents);
        }
        const covered = new Set(['service_degraded', 'setup_wifi', 'update_server']);
        for (const item of state.notifications?.items || []) {
            if (item.read || item.category === 'decision' || covered.has(item.kind)) continue;
            const level = item.severity === 'danger' ? 'alert' : item.severity === 'warning' ? 'decision' : 'news';
            add(level, tr(item.title_pl, item.title_en), '', tr('Szczegóły', 'Details'), () => openNotificationDetail(item));
        }
        if (hubNews.item?.kind === 'news' && Date.now() - hubNews.item.at < NEWS_TTL_MS) add('news', hubNews.item.text, '', '', null);
        return out.sort((a, b) => LEVEL_RANK[a.level] - LEVEL_RANK[b.level]);
    }

    const restingMood = () => statusReasons()[0]?.level || 'idle';

    const levelName = level => ({
        alert: tr('Zagrożenie lub awaria', 'Threat or failure'),
        decision: tr('Wymaga uwagi', 'Needs attention'),
        news: tr('Nowe powiadomienie', 'New notification'),
    }[level] || tr('Wszystko w porządku', 'All is well'));

    function statusBadge(level) {
        const badge = el('span', 'hub-state-badge', levelName(level));
        badge.dataset.level = level;
        badge.dataset.hubHint = 'status:badge';
        return badge;
    }

    const blockedToday = () => Number(state.dashboard?.dns_summary?.blocked_24h ?? state.dnsStats?.blocked_24h ?? 0);
    const topBlocked = () => (state.dashboard?.dns_summary?.top_blocked || state.dnsStats?.top_blocked || [])[0] || null;
    const malwareOff = () => Boolean(state.dns) && !categoryActiveFor(QUICK_CATEGORIES.find(c => c.id === 'malware'), { scope: 'global' });

    function busiestDevice() {
        const top = (state.trafficDestinations?.top_talkers || []).find(t => t.total_bytes > 0);
        if (!top) return null;
        const mac = String(top.device_id || '').toLowerCase();
        const dev = state.devices.find(d => String(d.mac_address || '').toLowerCase() === mac);
        return { name: dev?.name || top.identity?.name || top.device_id, bytes: top.total_bytes, mac: dev?.mac_address || null };
    }

    const weakWifiClient = () => (state.wifi?.connected_clients || []).find(c => Number(c.signal_dbm) < -75) || null;

    const QUICK_QUESTIONS = [
        {
            id: 'safe',
            label: () => tr('Czy w domu jest bezpiecznie?', 'Is my home safe?'),
            answer() {
                const { degradedChecks, wanOffline, wanChecking, anomalies, urgent } = getHealthSummary();
                const issues = [];
                if (wanOffline) issues.push(tr('nie ma internetu', 'the internet is down'));
                else if (wanChecking) issues.push(tr('jeszcze sprawdzam internet', 'I am still checking the internet'));
                if (degradedChecks.length) issues.push(tr(`${degradedChecks.length} ${plForm(degradedChecks.length, 'usługa wymaga', 'usługi wymagają', 'usług wymaga')} uwagi`, `${degradedChecks.length} ${degradedChecks.length === 1 ? 'service needs' : 'services need'} attention`));
                if (anomalies) issues.push(tr('widzę nietypowy ruch', 'I see unusual traffic'));
                if (urgent) issues.push(tr(`${urgent} ${plForm(urgent, 'sprawa czeka', 'sprawy czekają', 'spraw czeka')} na Ciebie`, `${urgent} ${urgent === 1 ? 'item is' : 'items are'} waiting for you`));
                if (setupWifiText()) issues.push(tr('działa jeszcze sieć instalacyjna', 'the setup network is still on'));
                if (updateServerText()) issues.push(tr('router nie dostaje aktualizacji', 'the router gets no updates'));
                if (malwareOff()) issues.push(tr('ochrona przed wirusami i phishingiem jest wyłączona', 'malware & phishing protection is off'));
                if (!issues.length) {
                    return {
                        message: tr(`Tak. Internet i usługi działają, a przez dobę zatrzymałem ${blockedToday()} niechcianych połączeń.`, `Yes. The internet and services work, and I stopped ${blockedToday()} unwanted connections in a day.`),
                        happy: true,
                    };
                }
                const action = urgent ? [tr('Pokaż sprawy', 'Show them'), () => openGoal('decisions')]
                    : malwareOff() ? [tr('Włącz ochronę', 'Turn protection on'), () => switchView('rules')]
                    : [tr('Stan ochrony', 'Protection status'), () => openGoal('safety')];
                return { message: `${tr('Prawie. Zwróć uwagę', 'Almost. Please note')}: ${issues.join(', ')}.`, actions: [action] };
            },
        },
        {
            id: 'blocked',
            label: () => tr('Co dziś zablokowałeś?', 'What did you block today?'),
            answer() {
                const count = blockedToday();
                if (!count) return { message: tr('Przez ostatnią dobę nie musiałem niczego blokować.', 'I had nothing to block in the last day.') };
                const top = topBlocked();
                const often = top ? ` ${tr(`Najczęściej próbowała ${top.domain}: ${top.count} razy.`, `${top.domain} tried most often: ${top.count} times.`)}` : '';
                return {
                    message: tr(`Liczba zatrzymanych połączeń: ${count}.`, `Connections stopped: ${count}.`) + often,
                    actions: [[tr('Pokaż statystyki', 'Show statistics'), () => switchView('stats')]],
                };
            },
        },
        {
            id: 'usage',
            label: () => tr('Kto pobiera najwięcej?', 'Who uses the most data?'),
            answer() {
                const top = busiestDevice();
                if (!top) return { message: tr('Nie mam jeszcze pomiarów ruchu. Zajrzyj za chwilę.', 'I have no traffic measurements yet. Check back in a moment.') };
                return {
                    message: tr(`Najwięcej danych zużywa ${top.name}: ${formatBytesShort(top.bytes)}.`, `${top.name} uses the most data: ${formatBytesShort(top.bytes)}.`),
                    actions: top.mac ? [[tr('Pokaż urządzenie', 'Show the device'), () => openSheet({ type: 'device', id: top.mac })]] : [],
                };
            },
        },
        {
            id: 'online',
            label: () => tr('Kto jest teraz w sieci?', 'Who is online now?'),
            answer() {
                const on = state.devices.filter(d => d.online && !d.blocked);
                if (!on.length) return { message: tr('Teraz nikogo nie widzę w sieci.', 'I see nobody online right now.') };
                const names = on.slice(0, 5).map(d => (d.owner ? `${d.name} (${ownerLabel(d.owner)})` : d.name)).join(', ');
                const more = on.length > 5 ? tr(` i jeszcze ${on.length - 5}`, ` and ${on.length - 5} more`) : '';
                return { message: `${tr('W sieci', 'Online')}: ${names}${more}.`, actions: [[tr('Pokaż listę', 'Show the list'), () => openGoal('people')]] };
            },
        },
    ];

    function goTo(go) {
        if (go.href) return openPanelPage(go.href);
        if (go.view) return switchView(go.view);
        if (go.diagnose) return openDiagnose(go.diagnose);
        if (go.goal) return openGoal(go.goal);
        if (go.wizard) return openSheet({ type: 'wizard', id: go.wizard, ...(go.recipeId ? { recipeId: go.recipeId } : {}) });
        return showTopic(Guide.HOME_TOPICS.find(topic => topic.id === go.quick));
    }

    function topicAnswer(topic) {
        if (topic.quick) return QUICK_QUESTIONS.find(q => q.id === topic.quick).answer();
        return {
            message: tr(...topic.answer),
            actions: topic.actions.map(action => [tr(...action.label), () => goTo(action.go)]),
        };
    }

    function showTopic(topic) {
        welcomeState.answer = { ...topicAnswer(topic), at: Date.now() };
        state.homeGoal = null;
        switchView('start');
        renderHomeGuidedView();
    }

    function blockSiteAnswer(text) {
        const site = Guide.siteToBlock(text);
        if (!site) return null;
        const user = findUserInTokens(site.rest);
        const zone = user ? null : findZoneInTokens(site.rest);
        const scope = user ? `user:${user.username}` : zone ? `zone:${normalizeZoneId(zone.zone_id || zone.id)}` : site.rest ? '?' : 'global:';
        return {
            message: tr(`Przygotowałem blokadę ${site.domain}. Sprawdź, kogo ma dotyczyć, i zatwierdź.`, `I prepared a block for ${site.domain}. Check who it applies to and confirm.`),
            actions: [[tr('Otwórz blokadę', 'Open the block'), () => openSheet({ type: 'wizard', id: 'block-site', scope, prefill: { domain: site.domain } })]],
        };
    }

    function unblockSiteAnswer(text) {
        const site = Guide.siteToUnblock(text);
        if (!site) return null;
        const user = findUserInTokens(site.rest);
        return {
            message: tr(`Sprawdzę, co blokuje ${site.domain}, i pokażę przycisk zdjęcia blokady.`, `I will check what blocks ${site.domain} and show the button to remove the block.`),
            actions: [[tr('Sprawdź i odblokuj', 'Check and unblock'), () => openDiagnose('site', { domain: site.domain, target: user ? `user:${user.username}` : '' })]],
        };
    }

    function siteDownAnswer(text) {
        const domain = Guide.siteNotWorking(text);
        if (!domain) return null;
        const user = findUserInTokens(text);
        return {
            message: tr(`Sprawdzę, czy router blokuje ${domain}. Wskaż, komu nie działa.`, `I will check whether the router blocks ${domain}. Say who it fails for.`),
            actions: [[tr('Sprawdź stronę', 'Check the website'), () => openDiagnose('site', { domain, target: user ? `user:${user.username}` : '' })]],
        };
    }

    function localAnswer(text, withAssistant) {
        const block = blockSiteAnswer(text) || unblockSiteAnswer(text) || siteDownAnswer(text);
        if (block) return block;
        const [best] = Guide.matchTopics(text);
        if (!best || best.cover < (withAssistant ? 0.6 : 0.5)) return null;
        if (withAssistant && (findUserInTokens(text) || namesDevice(text))) return null;
        return topicAnswer(best.topic);
    }

    function namesDevice(text) {
        const said = ` ${Guide.fold(text)} `;
        return state.devices.some(d => {
            const name = Guide.fold(d.name);
            return name.length >= 3 && said.includes(` ${name} `);
        });
    }

    const topicButtons = text => Guide.nearestTopics(text).map(topic => [tr(...topic.title), () => showTopic(topic)]);

    function goalRemark(goalId) {
        const { degradedChecks } = getHealthSummary();
        if (goalId === 'decisions') {
            const first = (state.notifications?.items || []).find(i => i.category === 'decision');
            return first
                ? tr(`Zacznij od góry: ${first.title_pl}. Jeśli nie znasz urządzenia, zablokuj je. Zawsze możesz to cofnąć.`, `Start at the top: ${first.title_en}. If you don’t know a device, block it. You can undo that any time.`)
                : tr('Nic tu nie czeka. Dam znać, gdy pojawi się nowe urządzenie albo prośba.', 'Nothing is waiting. I’ll tell you when a new device or a request shows up.');
        }
        if (goalId === 'control') {
            const paused = state.users.filter(u => u.internet_paused).map(u => u.display_name || u.username);
            return paused.length
                ? tr(`Wstrzymany internet: ${paused.join(', ')}.`, `Internet is paused for: ${paused.join(', ')}.`)
                : tr('Nikt nie ma teraz wstrzymanego internetu.', 'Nobody is paused right now.');
        }
        if (goalId === 'wifi') {
            const setup = setupWifiText();
            if (setup) return setup.full;
            const weak = weakWifiClient();
            if (weak) {
                const name = deviceLabelByMac(weak.mac);
                const sig = (typeof isExpertMode === 'function' && isExpertMode()) ? ` (${weak.signal_dbm} dBm)` : '';
                return tr(`${name} ma słaby sygnał Wi-Fi${sig}. Pomoże bliżej routera albo pasmo 2,4 GHz.`, `${name} has a weak Wi-Fi signal${sig}. Moving closer or using 2.4 GHz helps.`);
            }
            return tr('Pokaż komuś kod QR, a połączy się bez wpisywania hasła.', 'Show someone the QR code and they join without typing a password.');
        }
        if (goalId === 'diagnose') {
            const top = topBlocked();
            return top
                ? tr(`Wpisz stronę, a powiem, co ją blokuje. Najczęściej zatrzymuję dziś ${top.domain}.`, `Type a site and I’ll tell you what blocks it. Today I stop ${top.domain} most often.`)
                : tr('Wpisz stronę, a powiem, czy blokuje ją lista, harmonogram czy pauza.', 'Type a site and I’ll tell you whether a list, a schedule or a pause blocks it.');
        }
        if (goalId === 'people') {
            const orphans = state.devices.filter(d => !d.owner && !d.awaiting && !d.switch_only).length;
            return orphans
                ? tr(`Urządzenia bez właściciela: ${orphans}. Przypisz go w „Szczegółach”, a zasady osoby obejmą też sprzęt.`, `Devices without an owner: ${orphans}. Set one in Details and that person’s rules cover the device too.`)
                : tr('Każde urządzenie ma właściciela. Tak trzymaj!', 'Every device has an owner. Nicely done!');
        }
        if (goalId === 'router') {
            return tr('Każde ustawienie otworzy się tutaj, z boku. Restart i aktualizację zatwierdzasz dopiero tam.', 'Each setting opens here, at the side. You confirm a restart or an update there.');
        }
        if (goalId === 'map') {
            return tr('Mapa pokazuje podłączone urządzenia i ich strefy. Kliknij urządzenie, żeby sprawdzić szczegóły lub je przenieść.', 'The map shows connected devices and their zones. Click any device to inspect details or move it.');
        }
        if (goalId === 'safety') {
            if (degradedChecks.length) return tr('Coś wymaga uwagi. Szczegóły są niżej.', 'Something needs attention. The details are below.');
            if (malwareOff()) return tr('Ochrona przed wirusami i phishingiem jest wyłączona. Włączysz ją w zakładce Zasady.', 'Malware & phishing protection is off. Turn it on in the Rules tab.');
            return tr(`Wszystko działa. Zatrzymane dziś połączenia: ${blockedToday()}.`, `All is well. Connections stopped today: ${blockedToday()}.`);
        }
        return welcomeGreeting();
    }

    function loadWebAuthn() {
        if (window.WebAuthnUtils) return Promise.resolve();
        return new Promise((resolve, reject) => {
            const script = document.createElement('script');
            script.src = '/static/js/webauthn-utils.js';
            script.addEventListener('load', resolve);
            script.addEventListener('error', () => reject(new Error(tr('Nie udało się przygotować potwierdzenia.', 'Could not prepare the confirmation.'))));
            document.head.append(script);
        });
    }

    async function proveWithPasskey() {
        const failed = new Error(tr('Nie potwierdzono kluczem dostępu. Nic nie zmieniłem.', 'Not confirmed with your passkey. Nothing was changed.'));
        const username = state.dashboard?.user?.username;
        await loadWebAuthn();
        if (!username || !window.WebAuthnUtils.isSupported()) throw failed;
        const send = async (path, body) => {
            const res = await fetch(path, { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body });
            const data = await res.json().catch(() => ({}));
            if (!res.ok || data.success === false) throw failed;
            return data;
        };
        const begun = await send(`/auth/webauthn/authenticate/begin?username=${enc(username)}`);
        const publicKey = begun.options || begun;
        window.WebAuthnUtils.prepareAuthenticationOptions(publicKey);
        const credential = await navigator.credentials.get({ publicKey }).catch(() => { throw failed; });
        await send('/auth/webauthn/authenticate/complete', JSON.stringify(window.WebAuthnUtils.processAuthenticationResponse(credential)));
    }

    const REPLY_PATHS = new Set([
        '/admin/?tab=start', '/admin/?tab=home', '/admin/?tab=rules', '/admin/?tab=stats',
        '/admin/?view=aura', '/admin/onboarding-page?view=signin', '/auth/emergency-recovery',
    ]);
    function replyLink(details) {
        const to = details?.navigation;
        const path = String(to?.path || '');
        if (typeof to?.label !== 'string' || !(REPLY_PATHS.has(path) || /^\/admin(?:\/[a-z][a-z-]*)?(?:#[a-z][a-z0-9_-]*)?$/.test(path))) return [];
        const tab = path.startsWith('/admin/?tab=') ? path.slice('/admin/?tab='.length) : null;
        return [[to.label, () => (tab ? switchView(tab) : openPanelPage(path))]];
    }

    function replyResults(details, message) {
        const lines = (Array.isArray(details?.results) ? details.results : [])
            .map(r => (typeof r?.message === 'string' ? r.message.trim() : ''))
            .filter(line => line && !String(message || '').includes(line));
        return lines.slice(0, 8);
    }

    function replySources(details) {
        return (Array.isArray(details?.sources) ? details.sources : []).flatMap(source => {
            if (typeof source?.label !== 'string' || typeof source?.url !== 'string') return [];
            let url;
            try { url = new URL(source.url); } catch (_) { return []; }
            if (url.protocol !== 'https:' || url.username || url.password) return [];
            return [{ label: source.label, href: url.href }];
        }).slice(0, 12);
    }

    function createConversation({ root, say, onBack, backLabel }) {
        const input = el('input');
        input.type = 'text';
        input.maxLength = 500;
        input.value = welcomeState.draft;
        input.placeholder = tr('Np. jak zmienić hasło Wi-Fi?', 'E.g. how do I change the Wi-Fi password?');
        input.setAttribute('aria-label', tr('Pytanie do kameleona', 'Question for the chameleon'));
        input.addEventListener('input', () => { welcomeState.draft = input.value; });
        const send = el('button', 'hub-btn hub-btn-primary', tr('Zapytaj', 'Ask'));
        send.type = 'submit';
        const form = el('form', 'hub-welcome-ask', input, send);

        const assistantLang = lang === 'en' ? 'en' : 'pl';
        const run = async (path, body) => {
            root.classList.add('is-thinking');
            setMascotMood('thinking');
            send.disabled = true;
            try {
                return await api.post(path, { conversation_id: assistant.conversationId, ...body });
            } finally {
                root.classList.remove('is-thinking');
                setMascotMood(restingMood());
                send.disabled = false;
            }
        };

        const planAnswer = (res, prompt) => (res.requires_confirmation && res.confirmation_token
            ? { message: res.message, steps: res.steps || [], token: res.confirmation_token, prompt }
            : { message: res.message || tr('Nie mam na to odpowiedzi.', 'I don’t have an answer to that.'), actions: replyLink(res.details), results: replyResults(res.details, res.message), sources: replySources(res.details) });

        const confirmPlan = async ans => {
            try {
                return await run('/voice/assistant/confirm', { confirmation_token: ans.token });
            } catch (err) {
                if (err.code !== 'VOICE_STEP_UP_REQUIRED') throw err;
            }
            await proveWithPasskey();
            const again = planAnswer(await run('/voice/assistant/plan', { prompt: ans.prompt, language: assistantLang }), ans.prompt);
            if (again.token && again.message === ans.message && JSON.stringify(again.steps) === JSON.stringify(ans.steps)) {
                return run('/voice/assistant/confirm', { confirmation_token: again.token });
            }
            render(again);
            return null;
        };

        let shown = null;
        const render = ans => {
            welcomeState.answer = { ...ans, at: ans.at || Date.now() };
            shown = welcomeState.answer;
            root.classList.add('is-answer');
            const extra = [];
            if (ans.token) {
                if ((ans.steps || []).length) extra.push(el('ul', 'hub-welcome-steps', ...ans.steps.map(step => el('li', '', step))));
                extra.push(el('div', 'hub-welcome-actions',
                    btn(tr('Potwierdź', 'Confirm'), 'hub-btn hub-btn-primary', e => runAction(e.currentTarget, async () => {
                        const done = await confirmPlan(ans);
                        if (!done) return;
                        render({ message: done.message || tr('Gotowe.', 'Done.'), actions: replyLink(done.details) });
                        if (done.success !== false) celebrateMascot();
                        await refreshAll();
                    }, tr('Nie udało się wykonać polecenia.', 'Could not run the command.'))),
                    btn(tr('Anuluj', 'Cancel'), 'hub-btn hub-btn-ghost', e => runAction(e.currentTarget, async () => {
                        await run('/voice/assistant/cancel', { confirmation_token: ans.token }).catch(() => null);
                        render({ message: tr('Dobrze, nic nie zmieniam.', 'All right, I won’t change anything.') });
                    }))));
            }
            if ((ans.results || []).length) extra.push(el('ul', 'hub-welcome-steps', ...ans.results.map(line => el('li', '', line))));
            if ((ans.sources || []).length) {
                extra.push(el('ul', 'hub-welcome-steps', ...ans.sources.map(source => {
                    const link = el('a', '', source.label);
                    link.href = source.href;
                    link.target = '_blank';
                    link.rel = 'noopener noreferrer';
                    return el('li', '', link);
                })));
            }
            if ((ans.actions || []).length) {
                extra.push(el('div', 'hub-welcome-actions', ...ans.actions.map(([label, act], i) =>
                    btn(label, i && !ans.choices ? 'hub-btn hub-btn-ghost' : 'hub-btn hub-btn-primary', act))));
            }
            const back = btn(backLabel, 'hub-link-btn', () => {
                root.classList.remove('is-answer');
                welcomeState.answer = null;
                onBack();
            });
            say.replaceChildren(el('p', 'hub-welcome-line', ans.message), ...extra, el('div', 'hub-welcome-actions', back));
        };

        form.addEventListener('submit', async e => {
            e.preventDefault();
            const prompt = input.value.trim();
            if (!prompt) return;
            await assistantStatus;
            const clear = () => { input.value = ''; welcomeState.draft = ''; };
            const own = localAnswer(prompt, assistant.available === true);
            if (own) {
                clear();
                render(own);
                return;
            }
            const near = topicButtons(prompt);
            const offer = { actions: near, choices: true };
            if (!assistant.available) {
                clear();
                render({
                    message: near.length > 1
                        ? tr('Nie mam na to gotowej odpowiedzi. Może chodzi o jedną z tych spraw?', 'I have no ready answer to that. Is it one of these?')
                        : tr('Nie mam na to gotowej odpowiedzi. Spróbuj napisać to krócej albo zobacz:', 'I have no ready answer to that. Try shorter words, or see:'),
                    ...offer,
                });
                return;
            }
            assistant.conversationId = assistant.conversationId || newConversationId();
            render({ message: tr('Chwilka, sprawdzam…', 'One moment, checking…') });
            try {
                const res = await run('/voice/assistant/plan', { prompt, language: assistantLang });
                clear();
                const ans = planAnswer(res, prompt);
                render(res.success === false && !res.needs_clarification && !(ans.actions || []).length ? { ...ans, ...offer } : ans);
            } catch (err) {
                render({ message: err.message || tr('Asystent nie odpowiada. Spróbuj za chwilę.', 'The assistant is not responding. Try again shortly.'), ...offer });
            }
        });

        const chips = el('div', 'hub-chip-group hub-welcome-questions', ...QUICK_QUESTIONS.map(q => btn(q.label(), 'hub-chip', () => {
            const ans = q.answer();
            render(ans);
            if (ans.happy) celebrateMascot();
            else wakeMascot();
        })));

        const off = btn(tr('Włącz asystenta AI, żeby pytać o wszystko →', 'Turn on the AI assistant to ask about anything →'), 'hub-link-btn hub-welcome-ai-off', () => openSetting('assistant'));
        off.hidden = assistant.available !== false;
        let assistantStatus = null;
        if (assistant.available === null) {
            assistantStatus = api.get('/voice/status').then(st => { assistant.available = Boolean(st?.enabled); })
                .catch(() => { assistant.available = false; })
                .finally(() => {
                    off.hidden = assistant.available;
                });
        }
        return { render, chips, form, off, shown: () => shown };
    }

    const TICKLE_PRESSES = 4;
    function mascotButton(variant, onPress) {
        const button = btn('', `hub-mascot-btn hub-mascot-btn--${variant}`, () => {
            const now = Date.now();
            presses = presses.filter(at => now - at < 1500).concat(now);
            const tickled = presses.length >= TICKLE_PRESSES;
            if (tickled) {
                presses = [];
                mascotApi.react('belly');
                wakeMascot();
            }
            onPress(tickled ? tr('Hi hi, to łaskocze! Sieci i tak pilnuję.', 'Hee hee, that tickles! I’m still watching the network.') : null);
        });
        let presses = [];
        button.replaceChildren(buildMascot(variant));
        button.setAttribute('aria-label', tr('Porozmawiaj z kameleonem', 'Talk to the chameleon'));
        button.dataset.hubHint = variant === 'perch' ? 'mascot:perch' : 'mascot:stand';
        return button;
    }

    const perchChat = { panel: null, goal: null, cleanup: null, trigger: null };
    function closePerchChat(refocus = false) {
        if (!perchChat.panel) return;
        perchChat.cleanup?.();
        perchChat.cleanup = null;
        perchChat.panel.remove();
        perchChat.panel = null;
        const button = perchChat.trigger || document.querySelector('.hub-mascot-btn--perch');
        button?.setAttribute('aria-expanded', 'false');
        perchChat.trigger = null;
        if (refocus) button?.focus();
    }

    function openPerchChat(headCard, message = null, actions = [], triggerOverride = null) {
        closePerchChat();
        const panel = el('div', 'hub-mascot-chat');
        panel.setAttribute('role', 'region');
        panel.setAttribute('aria-label', tr('Rozmowa z kameleonem', 'Chat with the chameleon'));
        const say = el('div', 'hub-welcome-say');
        say.setAttribute('aria-live', 'polite');
        const remark = () => say.replaceChildren(el('p', 'hub-welcome-line', state.activeView === 'start' && state.homeGoal ? goalRemark(state.homeGoal) : baseContextHint().body));
        const talk = createConversation({ root: panel, say, onBack: remark, backLabel: tr('Wróć', 'Back') });
        const close = btn('×', 'hub-mascot-chat-close', () => closePerchChat(true));
        close.setAttribute('aria-label', tr('Zamknij rozmowę', 'Close chat'));
        panel.append(close, say, talk.chips, talk.form, talk.off);
        const trigger = triggerOverride || headCard.querySelector('.hub-mascot-btn--perch') || byId('hub-guide-dock-ask');
        const onKey = e => {
            if (e.key !== 'Escape') return;
            e.stopPropagation();
            closePerchChat(true);
        };
        const onOutside = e => {
            if (!(e.target instanceof Node) || panel.contains(e.target) || trigger?.contains(e.target)) return;
            closePerchChat();
        };
        document.addEventListener('keydown', onKey);
        document.addEventListener('pointerdown', onOutside);
        perchChat.cleanup = () => {
            document.removeEventListener('keydown', onKey);
            document.removeEventListener('pointerdown', onOutside);
        };
        headCard.append(panel);
        if (message) talk.render({ message, actions });
        else remark();
        perchChat.panel = panel;
        perchChat.goal = state.homeGoal;
        perchChat.trigger = trigger || null;
        trigger?.setAttribute('aria-expanded', 'true');
    }

    const hubNews = { seen: null, item: null };
    const NEWS_TTL_MS = 600000;
    function changeNews(was, now) {
        const arrived = [...now.waiting.values()].find(i => !was.waiting.has(i.id));
        if (arrived) {
            return { kind: 'decision', text: tr(`Coś nowego! ${arrived.title_pl}.`, `Something new! ${arrived.title_en}.`), actions: [[tr('Pokaż', 'Show me'), () => openGoal('decisions'), true]] };
        }
        if (was.wan === 'online' && now.wan === 'offline') {
            return { kind: 'alert', text: tr('Właśnie zniknął internet. Będę sprawdzać, czy wrócił.', 'The internet just went down. I’ll keep checking whether it is back.'), actions: [[tr('Sprawdź połączenie', 'Check the connection'), () => openDiagnose('internet'), true]] };
        }
        if (was.wan === 'offline' && now.wan === 'online') return { kind: 'news', happy: true, text: tr('Internet wrócił!', 'The internet is back!'), actions: [] };
        if (was.broken && !now.broken) return { kind: 'news', happy: true, text: tr('Wszystkie usługi routera znowu działają.', 'All router services work again.'), actions: [] };
        if (was.waiting.size && !now.waiting.size) return { kind: 'news', happy: true, text: tr('Wszystkie sprawy załatwione. Dzięki!', 'All sorted. Thank you!'), actions: [] };
        return null;
    }

    function noticeChanges() {
        if (!state.dashboardLive || isStartingUp()) return;
        const waiting = (state.notifications?.items || []).filter(i => i.category === 'decision');
        const was = hubNews.seen;
        const wan = wanState();
        const now = {
            waiting: new Map(waiting.map(i => [i.id, i])),
            broken: getHealthSummary().degradedChecks.length,
            wan: wan === 'checking' && was ? was.wan : wan,
        };
        hubNews.seen = now;
        const news = was && changeNews(was, now);
        if (!news) return;
        hubNews.item = { ...news, at: Date.now() };
        welcomeState.idx = 0;
        welcomeState.answer = null;
    }

    function announceNews() {
        const news = hubNews.item;
        if (!news || news.told) return;
        news.told = true;
        if (news.happy) celebrateMascot();
        else wakeMascot();
        const headCard = document.querySelector('.hub-guided-head');
        if (state.homeGoal && headCard?.offsetParent && window.innerWidth > 880 && !perchChat.panel?.contains(document.activeElement)) {
            openPerchChat(headCard, news.text, news.actions);
        }
    }

    let welcomeStage = null;
    function buildWelcomeStage({ urgent, onSelect }) {
        const WELCOME_CYCLE_MS = 12000;
        const WELCOME_TICK_MS = 200;
        let autoEnabled = !reduceMotion.matches;
        try {
            const savedAuto = localStorage.getItem('gadnet-hub-welcome-auto');
            if (savedAuto === 'off') autoEnabled = false;
            else if (savedAuto === 'on') autoEnabled = true;
        } catch (_) {}
        const wrap = el('div', 'hub-welcome');
        const bubble = el('div', 'hub-welcome-bubble');
        const heading = el('h2', '', welcomeGreeting());
        const say = el('div', 'hub-welcome-say');
        say.setAttribute('aria-live', 'polite');
        const dots = el('div', 'hub-welcome-dots');
        let lines = welcomeLines({ urgent, onSelect });
        let idx = welcomeState.idx % lines.length;
        let paused = false;
        let elapsedMs = 0;
        let showingHover = false;
        const progressBar = el('span', 'hub-welcome-progress-bar');
        const progress = el('div', 'hub-welcome-progress', progressBar);
        progress.setAttribute('aria-hidden', 'true');
        const pageCount = el('span', 'hub-welcome-page-count', '');
        const countdown = el('span', 'hub-welcome-countdown', '');
        const hover = { item: null, pages: [], at: 0 };
        const prevBtn = btn('←', 'hub-welcome-page-btn', () => (showingHover ? turnHint(-1) : show(idx - 1, true)));
        prevBtn.setAttribute('aria-label', tr('Poprzednia podpowiedź', 'Previous tip'));
        const nextBtn = btn('→', 'hub-welcome-page-btn', () => (showingHover ? turnHint(1) : show(idx + 1, true)));
        nextBtn.setAttribute('aria-label', tr('Następna podpowiedź', 'Next tip'));
        const autoBtn = btn('', 'hub-link-btn hub-welcome-auto-btn', () => {
            autoEnabled = !autoEnabled;
            elapsedMs = 0;
            try { localStorage.setItem('gadnet-hub-welcome-auto', autoEnabled ? 'on' : 'off'); } catch (_) {}
            resetWelcomeTimer();
            syncNavUi();
        });
        const isAutoTicking = () => autoEnabled && lines.length > 1 && !paused && !showingHover
            && !bubble.classList.contains('is-answer')
            && !bubble.classList.contains('is-thinking')
            && !document.hidden;
        let lastBarPct = 0;
        const setProgressPct = pct => {
            const nextPct = Number(pct);
            if (nextPct < lastBarPct) {
                progressBar.style.transition = 'none';
                progressBar.style.width = `${nextPct}%`;
                void progressBar.offsetWidth;
                progressBar.style.transition = '';
            } else {
                progressBar.style.width = `${nextPct}%`;
            }
            lastBarPct = nextPct;
        };
        const syncNavUi = () => {
            const hintPaged = showingHover && hover.pages.length > 1;
            pageCount.textContent = showingHover ? `${hover.at + 1} / ${hover.pages.length || 1}` : `${idx + 1} / ${lines.length}`;
            prevBtn.disabled = showingHover ? !hintPaged : lines.length <= 1;
            nextBtn.disabled = showingHover ? !hintPaged : lines.length <= 1;
            autoBtn.style.visibility = lines.length <= 1 ? 'hidden' : '';
            autoBtn.setAttribute('aria-hidden', String(lines.length <= 1));
            autoBtn.tabIndex = lines.length <= 1 ? -1 : 0;
            autoBtn.setAttribute('aria-pressed', String(autoEnabled));
            autoBtn.textContent = autoEnabled ? tr('Pauza', 'Pause') : tr('Auto', 'Auto');
            const pct = Number(Math.min(100, (elapsedMs / WELCOME_CYCLE_MS) * 100).toFixed(1));
            const rem = Math.max(1, Math.ceil((WELCOME_CYCLE_MS - elapsedMs) / 1000));
            if (showingHover) {
                countdown.textContent = tr('O tym, co wskazujesz', 'About what you point at');
                progress.classList.add('is-paused');
                setProgressPct(0);
            } else if (bubble.classList.contains('is-answer') || bubble.classList.contains('is-thinking') || lines.length <= 1) {
                countdown.textContent = '';
                progress.classList.add('is-paused');
                setProgressPct(0);
            } else if (!autoEnabled) {
                countdown.textContent = tr('Przewijanie wyłączone', 'Scrolling off');
                progress.classList.add('is-paused');
                setProgressPct(0);
            } else if (paused || document.hidden) {
                countdown.textContent = tr(`Wstrzymano (${rem} s)`, `Paused (${rem} s)`);
                progress.classList.add('is-paused');
                setProgressPct(pct);
            } else {
                countdown.textContent = tr(`Następna za ${rem} s`, `Next in ${rem} s`);
                progress.classList.remove('is-paused');
                setProgressPct(pct);
            }
        };
        const pill = el('span', 'hub-welcome-dots-pill');
        pill.setAttribute('aria-hidden', 'true');
        let dotBtns = [];
        let pillAt = -1;
        const WELCOME_MAX_DOTS = 6;
        const buildDots = () => {
            dotBtns = lines.map((_, k) => {
                const dot = btn('', 'hub-welcome-dot', () => show(k, true));
                dot.setAttribute('aria-label', tr(`Wiadomość ${k + 1} z ${lines.length}`, `Message ${k + 1} of ${lines.length}`));
                return dot;
            });
            pillAt = -1;
            dots.replaceChildren(pill, ...dotBtns);
            dots.hidden = lines.length > WELCOME_MAX_DOTS;
        };
        buildDots();
        let pillTimer = 0;
        const placePill = (tries = 0) => {
            const target = dotBtns[idx];
            if (!target.offsetWidth) {
                if (tries < 30) requestAnimationFrame(() => placePill(tries + 1));
                return;
            }
            const PILL_W = 20;
            const x = k => dotBtns[k].offsetLeft + (dotBtns[k].offsetWidth - PILL_W) / 2;
            const from = pillAt;
            pillAt = idx;
            clearTimeout(pillTimer);
            pill.style.top = `${target.offsetTop + (target.offsetHeight - 8) / 2}px`;
            const settle = () => {
                pill.style.left = `${x(idx)}px`;
                pill.style.width = `${PILL_W}px`;
            };
            const sameRow = from >= 0 && dotBtns[from].offsetTop === target.offsetTop;
            const isWrap = from >= 0 && lines.length > 2 && ((from === lines.length - 1 && idx === 0) || (from === 0 && idx === lines.length - 1));
            if (!sameRow || from === idx || isWrap || reduceMotion.matches) {
                pill.style.transition = 'none';
                settle();
                void pill.offsetWidth;
                pill.style.transition = '';
                return;
            }
            const a = Math.min(x(from), x(idx));
            pill.style.left = `${a}px`;
            pill.style.width = `${Math.max(x(from), x(idx)) - a + PILL_W}px`;
            pillTimer = setTimeout(settle, 170);
        };

        const markDot = () => {
            dotBtns.forEach((dot, k) => {
                dot.classList.toggle('is-active', k === idx);
                if (k === idx) dot.setAttribute('aria-current', 'true');
                else dot.removeAttribute('aria-current');
            });
            placePill();
        };
        const lineKey = line => JSON.stringify([line.kind, line.text, line.actions.map(([label, , primary]) => [label, Boolean(primary)])]);
        let shownKey = '';
        const show = (i, byUser = false) => {
            if (byUser) {
                wakeMascot();
                resetWelcomeTimer();
            }
            idx = (i + lines.length) % lines.length;
            elapsedMs = 0;
            welcomeState.idx = idx;
            welcomeState.answer = null;
            const line = lines[idx];
            shownKey = lineKey(line);
            bubble.dataset.kind = line.kind;
            const actions = el('div', 'hub-welcome-actions');
            const ctx = { explain: ans => renderAnswer(ans) };
            line.actions.forEach(([label, , primary], n) => {
                actions.append(btn(label, primary ? 'hub-btn hub-btn-primary' : 'hub-btn hub-btn-ghost', () => lines[idx].actions[n][1](ctx)));
            });
            const sayChildren = [el('p', 'hub-welcome-line', line.text)];
            if (line.actions.length) sayChildren.push(actions);
            say.replaceChildren(...sayChildren);
            markDot();
            syncNavUi();
        };
        const resetWelcomeTimer = () => {
            clearInterval(welcomeTimer);
            welcomeTimer = 0;
            welcomeTimer = setInterval(() => {
                if (!wrap.isConnected) {
                    clearInterval(welcomeTimer);
                    welcomeTimer = 0;
                    return;
                }
                if (isAutoTicking()) {
                    elapsedMs += WELCOME_TICK_MS;
                    if (elapsedMs >= WELCOME_CYCLE_MS) {
                        elapsedMs = 0;
                        show(idx + 1, false);
                        return;
                    }
                }
                syncNavUi();
            }, WELCOME_TICK_MS);
        };
        bubble.addEventListener('mouseenter', () => { paused = true; syncNavUi(); });
        bubble.addEventListener('mouseleave', () => { paused = false; syncNavUi(); });
        bubble.addEventListener('focusin', () => { paused = true; syncNavUi(); });
        bubble.addEventListener('focusout', () => { paused = false; syncNavUi(); });
        resetWelcomeTimer();

        const pager = el('div', 'hub-welcome-pager', prevBtn, pageCount, dots, nextBtn);
        const autoControls = el('div', 'hub-welcome-auto-controls', countdown, autoBtn);
        const nav = el('div', 'hub-welcome-nav', pager, autoControls);

        const talk = createConversation({ root: bubble, say, onBack: () => show(idx), backLabel: tr('Wróć do podpowiedzi', 'Back to tips') });
        const renderAnswer = talk.render;

        bubble.append(heading, say, progress, nav, talk.chips, talk.form, talk.off);
        const kept = welcomeState.answer;
        if (kept && Date.now() - kept.at < ANSWER_TTL_MS) {
            renderAnswer(kept);
            syncNavUi();
        } else {
            show(idx);
        }
        wrap.append(bubble, el('div', 'hub-mascot-col', mascotButton('stand', tickled => {
            if (tickled) {
                renderAnswer({ message: tickled });
                return;
            }
            bubble.classList.remove('is-answer');
            show(idx + 1, true);
        })));

        const update = next => {
            const was = lines[idx];
            const count = lines.length;
            lines = welcomeLines(next);
            const greeting = welcomeGreeting();
            if (heading.textContent !== greeting) heading.textContent = greeting;
            const first = lines[0];
            const wasLoading = was?.kind === 'loading';
            const jump = wasLoading || (first.kind === 'alert' && first.text !== was?.text);
            const same = lines.findIndex(line => line.text === was.text);
            const keepSameKind = was && lines[idx] && lines[idx].kind === was.kind;
            idx = jump ? 0 : same >= 0 ? same : keepSameKind ? idx : Math.min(idx, lines.length - 1);
            welcomeState.idx = idx;
            if (lines.length !== count) buildDots();
            const answer = welcomeState.answer;
            if (answer && (Date.now() - answer.at < ANSWER_TTL_MS || bubble.classList.contains('is-thinking'))) {
                if (answer !== talk.shown()) renderAnswer(answer);
                markDot();
                syncNavUi();
                return;
            }
            const answered = bubble.classList.contains('is-answer');
            bubble.classList.remove('is-answer');
            if (answered || lineKey(lines[idx]) !== shownKey) {
                if (!showingHover) show(idx);
                else syncNavUi();
            } else {
                markDot();
                syncNavUi();
            }
        };
        const paintHint = () => {
            const box = say.querySelector('.hub-welcome-hint-text');
            if (!box) return;
            renderHintPage(box, hover.pages[hover.at] || []);
            syncNavUi();
        };
        const turnHint = delta => {
            const total = hover.pages.length;
            if (total <= 1) return;
            hover.at = (hover.at + delta + total) % total;
            paintHint();
        };
        const showHoverHint = (item, keepPage = false) => {
            const typing = document.activeElement && bubble.querySelector('.hub-welcome-ask')?.contains(document.activeElement);
            const answering = bubble.classList.contains('is-answer') || bubble.classList.contains('is-thinking');
            if (typing || answering) return;
            const samePage = keepPage || (showingHover && hover.item?.key === item.key);
            showingHover = true;
            say.setAttribute('aria-live', 'off');
            const box = el('div', 'hub-welcome-hint-text');
            say.replaceChildren(el('span', 'hub-welcome-hover-kicker', `${tr('Podpowiedź', 'Tip')} · ${item.title}`), box);
            hover.item = item;
            hover.pages = paginateHint(box, item);
            hover.at = samePage ? Math.min(hover.at, hover.pages.length - 1) : 0;
            paintHint();
        };
        const relayoutHint = () => {
            if (showingHover && hover.item) showHoverHint(hover.item, true);
        };
        const clearHoverHint = () => {
            if (!showingHover) return;
            showingHover = false;
            hover.item = null;
            say.setAttribute('aria-live', 'polite');
            if (!bubble.classList.contains('is-answer') && !bubble.classList.contains('is-thinking')) {
                show(idx);
            } else {
                syncNavUi();
            }
        };
        bubble.dataset.hintSurface = 'welcome';
        bubble.addEventListener('keydown', e => {
            if (!showingHover || (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight')) return;
            e.preventDefault();
            turnHint(e.key === 'ArrowLeft' ? -1 : 1);
        });
        const titleFrom = (node, key, part = 'todo') => {
            const hint = Guide.getUiHint?.(key, isPl);
            if (hint) node.title = hint[part];
        };
        titleFrom(prevBtn, 'mascot:pager');
        titleFrom(nextBtn, 'mascot:pager');
        titleFrom(autoBtn, 'mascot:auto');
        welcomeStage = { wrap, update, showHoverHint, clearHoverHint, relayoutHint };
        return wrap;
    }

    function renderBlockedSparkline(host) {
        const timeline = (state.dnsStats?.timeline || []).map(pt => ({ t: pt.t, v: pt.gap ? null : Number(pt.blocked ?? 0) }));
        const metric = (state.metrics?.series?.threats_blocked || []).map(pt => ({ t: pt.t, v: Number(pt.v ?? 0) }));
        const points = (timeline.length >= 2 ? timeline : metric).map(pt => ({
            v: pt.v,
            label: pt.t ? formatTimeShort(new Date(pt.t * 1000).toISOString()) : '',
        }));
        window.GadnetHubCharts?.renderSparkline?.(host, points, {
            color: 'var(--chart-green)',
            peakLabel: tr('Szczyt', 'Peak'),
            nowLabel: tr('Teraz', 'Now'),
            gapText: tr('brak danych', 'no data'),
            emptyText: tr('Za mało danych na wykres.', 'Not enough data for a chart yet.'),
            ariaLabel: tr('Zatrzymane próby w ciągu ostatnich 24 godzin', 'Blocked requests over the last 24 hours'),
        });
    }

    function renderHomeGuidedView() {
        const goalsHost = byId('hub-home-goals');
        const stageHost = byId('hub-home-stage');
        const headlineEl = byId('hub-home-headline');
        const dotEl = byId('hub-home-status-dot');
        if (!goalsHost || !stageHost) return;

        const dns = state.dashboard?.dns_summary || {};
        const { degradedChecks, wanOffline, wanChecking, anomalies, urgent } = getHealthSummary();
        const onlineCount = state.devices.filter(d => d.online && !d.blocked).length;
        const activePeople = state.users.filter(u => u.status === 'active');
        const pausedPeople = state.users.filter(u => u.internet_paused);
        const nets = state.wifi?.networks || [];
        const wifi = wifiWording(nets);
        const triageItems = (state.notifications?.items || []).filter(i => i.category === 'decision');
        const bankingRule = bankingShield();

        const setupWifi = setupWifiText();
        const ready = Boolean(state.homeReady);

        if (dotEl && ready) {
            const top = restingMood();
            dotEl.dataset.state = top === 'alert' ? 'danger' : (wanChecking || top === 'decision') ? 'attention' : 'ok';
        }
        const reasons = statusReasons();
        const level = reasons[0]?.level || 'idle';
        if (headlineEl && ready) {
            if (!wanOffline && level !== 'alert' && wanChecking) {
                headlineEl.textContent = tr('Sprawdzam połączenie z internetem…', 'Checking the internet connection…');
            } else if (level === 'alert') {
                headlineEl.textContent = reasons[0].text;
            } else if (level === 'decision') {
                headlineEl.textContent = tr(`Sieć działa · ${reasons[0].text}`, `Network online · ${reasons[0].text}`);
            } else {
                headlineEl.textContent = tr(
                    `Twój dom jest chroniony · dziś zatrzymano ${dns.blocked_24h ?? 0} niechcianych prób`,
                    `Your home is protected · ${dns.blocked_24h ?? 0} blocked today`
                );
            }
        }

        const sublineEl = byId('hub-home-subline');
        if (sublineEl && ready) {
            const reasonsLine = count => {
                const shown = reasons.slice(0, count);
                const parts = shown.map((r, i) => {
                    const said = i === 0 && level !== 'news' && (level === 'alert' || !wanChecking);
                    const text = said ? r.more : [r.text, r.more].filter(Boolean).join('. ');
                    return hinted(el('span', 'hub-status-reason', text ? el('span', '', text) : null, r.go ? btn(`${r.action} →`, 'hub-link-btn', r.go) : null), 'status:reason');
                });
                if (reasons.length > shown.length) {
                    const n = reasons.length - shown.length;
                    parts.push(hinted(btn(tr(`Pokaż jeszcze ${n}`, `Show ${n} more`), 'hub-link-btn', () => {
                        state.allReasons = true;
                        renderStartView();
                        sublineEl.querySelectorAll('button')[shown.length]?.focus();
                    }), 'status:more'));
                }
                sublineEl.replaceChildren(statusBadge(level), ...parts);
            };
            sublineEl.hidden = false;
            if (state.allReasons) {
                reasonsLine(reasons.length);
            } else {
                const room = parseFloat(getComputedStyle(sublineEl.parentElement).minHeight) || 0;
                let count = Math.min(3, reasons.length);
                reasonsLine(count);
                while (room && count > 1 && sublineEl.offsetHeight > room) {
                    count -= 1;
                    reasonsLine(count);
                }
            }
        }

        const goals = [
            {
                id: 'decisions',
                icon: 'bell',
                tone: urgent > 0 ? 'warn' : 'ok',
                title: tr('Sprawy do decyzji', 'Items to review'),
                desc: tr('Zatwierdź nowe urządzenia i prośby domowników', 'Approve new devices and household requests'),
                badge: urgent > 0 ? { text: String(urgent), tone: 'warn' } : { text: 'OK', tone: 'ok' },
            },
            {
                id: 'control',
                icon: 'pause',
                tone: pausedPeople.length ? 'danger' : 'accent',
                title: tr('Zatrzymaj lub ogranicz internet', 'Pause or limit internet'),
                desc: tr('Przerwa rodzinna, pauza dla osoby lub blokada strony', 'Family break, person pause or website block'),
                badge: pausedPeople.length ? { text: tr('Pauza', 'Paused'), tone: 'danger' } : null,
            },
            {
                id: 'wifi',
                icon: 'wifi',
                tone: setupWifi ? 'warn' : 'info',
                title: setupWifi ? setupWifi.short : wifi.title,
                desc: !ready
                    ? tr('Kod QR, hasło i ustawienia', 'QR code, password and settings')
                    : setupWifi
                        ? tr('Nadal działa tymczasowa sieć instalacyjna', 'The temporary setup network is still on')
                        : wifi.desc,
                badge: setupWifi ? { text: tr('Do zrobienia', 'To do'), tone: 'warn' } : wifi.count > 1 ? { text: String(wifi.count), tone: 'neutral' } : null,
            },
            {
                id: 'diagnose',
                icon: 'search',
                tone: 'purple',
                title: tr('Coś nie działa', 'Something is not working'),
                desc: tr('Internet, strona albo jedno urządzenie', 'The internet, a website or one device'),
                badge: null,
            },
            {
                id: 'people',
                icon: 'users',
                tone: 'info',
                title: tr('Domownicy i urządzenia', 'People & devices'),
                desc: tr('Kto jest w sieci, dodaj nowy sprzęt lub osobę', 'Who is online, add a device or person'),
                badge: { text: `${onlineCount} ${tr('w sieci', 'online')}`, tone: 'neutral' },
            },
            {
                id: 'safety',
                icon: 'shield',
                tone: 'accent',
                title: tr('Sprawdź stan ochrony', 'Check protection status'),
                desc: tr('Blokady z 24h, tarcza bankowości i stan routera', '24h blocks, banking shield & router health'),
                badge: null,
            },
            {
                id: 'router',
                icon: 'router',
                tone: state.updates?.pending || updateServerText() ? 'warn' : 'info',
                title: tr('Router i ustawienia', 'Router and settings'),
                desc: tr('Aktualizacje, kopia, hasło Wi-Fi, restart', 'Updates, backup, Wi-Fi password, restart'),
                badge: state.updates?.pending ? { text: tr('Nowa wersja', 'New version'), tone: 'warn' } : null,
            },
            {
                id: 'map',
                icon: 'shield',
                tone: 'info',
                title: tr('Mapa sieci', 'Network map'),
                desc: tr('Podgląd podłączonych urządzeń w strefach', 'Overview of connected devices by zone'),
                badge: null,
            },
        ];

        const ALWAYS_BADGED = { decisions: 'OK', people: `0 ${tr('w sieci', 'online')}` };
        if (!ready) for (const g of goals) g.badge = ALWAYS_BADGED[g.id] ? { text: ALWAYS_BADGED[g.id], tone: 'neutral', standIn: true } : null;

        const selectGoal = id => {
            state.homeGoal = state.homeGoal === id ? null : id;
            state.diagnoseMode = null;
            if (state.hintsReady) clearPendingHint();
            syncUrl(true);
            renderHomeGuidedView();
            if (window.innerWidth <= 880 && state.homeGoal) {
                stageHost.scrollIntoView({ behavior: 'smooth', block: 'start' });
            }
        };

        goalsHost.replaceChildren(...goals.map((g, gIdx) => {
            const tile = document.createElement('button');
            tile.type = 'button';
            tile.className = 'hub-guided-tile' + (state.homeGoal === g.id ? ' is-active' : '');
            tile.setAttribute('role', 'tab');
            tile.setAttribute('aria-selected', String(state.homeGoal === g.id));
            tile.setAttribute('aria-controls', 'hub-home-stage');
            tile.dataset.hubHint = `goal:${g.id}`;

            const iconBox = el('span', 'hub-hud-icon', svgIcon(g.icon));
            iconBox.dataset.tone = g.tone;

            const body = el('span', 'hub-guided-tile-body',
                el('strong', '', g.title),
                el('small', '', g.desc)
            );
            const end = el('span', 'hub-guided-tile-end');
            if (g.badge) {
                const badge = pill(g.badge.text, g.badge.tone);
                if (g.badge.standIn) {
                    badge.style.visibility = 'hidden';
                    badge.setAttribute('aria-hidden', 'true');
                }
                end.append(badge);
            }
            end.append(svgIcon('chevron'));

            tile.append(iconBox, body, end);
            tile.addEventListener('click', () => selectGoal(g.id));
            tile.addEventListener('keydown', e => {
                let nextIdx = null;
                if (e.key === 'ArrowDown') nextIdx = (gIdx + 1) % goals.length;
                else if (e.key === 'ArrowUp') nextIdx = (gIdx - 1 + goals.length) % goals.length;
                else if (e.key === 'Home') nextIdx = 0;
                else if (e.key === 'End') nextIdx = goals.length - 1;
                if (nextIdx === null) return;
                e.preventDefault();
                goalsHost.querySelectorAll('[role="tab"]')[nextIdx]?.focus();
            });
            return tile;
        }));

        const goalId = state.homeGoal;
        const headCard = document.querySelector('.hub-guided-head');
        if (headCard) {
            headCard.classList.toggle('has-perch', Boolean(goalId));
            let perched = headCard.querySelector('.hub-mascot-btn--perch');
            if (goalId && !perched) {
                perched = mascotButton('perch', tickled => {
                    if (!tickled && perchChat.panel) {
                        closePerchChat();
                        return;
                    }
                    if (!tickled) {
                        mascotApi.react('tail');
                        wakeMascot();
                    }
                    openPerchChat(headCard, tickled);
                });
                perched.setAttribute('aria-expanded', 'false');
                headCard.prepend(perched);
            }
            if (perched) perched.hidden = !goalId;
            if (perchChat.panel && perchChat.goal !== goalId) closePerchChat();
            if (goalId) ensureMascotGaze();
        }
        const stageKicker = byId('hub-home-stage-kicker');
        const setStageKicker = text => {
            if (!stageKicker) return;
            stageKicker.textContent = text || '\u00a0';
            stageKicker.classList.toggle('is-empty', !text);
        };
        setStageKicker('');
        if (stageHost.dataset.goal !== String(goalId || '')) {
            stageHost.dataset.goal = String(goalId || '');
            stageHost.scrollTop = 0;
        }
        const makeStageHead = (kickerTxt, titleTxt, subTxt) => {
            setStageKicker(kickerTxt);
            const headRow = el('div', 'hub-map-head');
            const left = el('div', '',
                el('h2', '', titleTxt)
            );
            const backBtn = hinted(btn(tr('Wróć', 'Back'), 'hub-btn hub-btn-xs hub-btn-ghost', () => {
                state.homeGoal = null;
                syncUrl(true);
                renderHomeGuidedView();
            }), 'stage:back');
            headRow.append(left, backBtn);
            const h = el('div', '', headRow, subTxt ? el('p', 'hub-muted', subTxt) : null);
            return h;
        };

        if (mascotApi.state().mood !== 'thinking') setMascotMood(restingMood());

        if (!goalId) {
            if (welcomeStage?.wrap.parentNode === stageHost) welcomeStage.update({ urgent, onSelect: selectGoal });
            else stageHost.replaceChildren(buildWelcomeStage({ urgent, onSelect: selectGoal }));
            syncGuideDock();
            return;
        }

        if (goalId === 'router') {
            stageHost.replaceChildren(
                makeStageHead(tr('KROK 2 · ROUTER I USTAWIENIA', 'STEP 2 · ROUTER AND SETTINGS'), tr('Router i ustawienia', 'Router and settings')),
                buildRouterSettings()
            );
            syncGuideDock();
            return;
        }

        if (goalId === 'map') {
            setStageKicker(tr('KROK 2 · MAPA SIECI', 'STEP 2 · NETWORK MAP'));
            const onlineDevs = state.devices.filter(d => d.online && !d.blocked);
            const displayed = (state.homeMapOnlineOnly ? onlineDevs : state.devices).slice();

            const onlineBtn = hinted(btn(`${tr('W sieci', 'Online')} (${onlineDevs.length})`, 'hub-chip' + (state.homeMapOnlineOnly ? ' is-active' : ''), () => {
                state.homeMapOnlineOnly = true;
                renderHomeGuidedView();
            }), 'map:filter-online');
            const allBtn = hinted(btn(`${tr('Wszystkie', 'All')} (${state.devices.length})`, 'hub-chip' + (!state.homeMapOnlineOnly ? ' is-active' : ''), () => {
                state.homeMapOnlineOnly = false;
                renderHomeGuidedView();
            }), 'map:filter-all');

            const legend = hinted(el('div', 'hub-topo-legend'), 'map:legend');
            for (const [st, lblPl, lblEn] of [
                ['ok', 'Włączony', 'Online'],
                ['off', 'Wyłączony', 'Offline'],
                ['attention', 'Wymaga uwagi', 'Needs attention'],
                ['problem', 'Zablokowany / kwarantanna', 'Blocked / quarantine'],
            ]) {
                const dot = el('span', 'hub-topo-dot');
                dot.dataset.state = st;
                legend.append(el('span', 'hub-topo-legend-item', dot, el('span', '', tr(lblPl, lblEn))));
            }

            const mapBack = hinted(btn(tr('Wróć', 'Back'), 'hub-btn hub-btn-xs hub-btn-ghost', () => {
                state.homeGoal = null;
                syncUrl(true);
                renderHomeGuidedView();
            }), 'stage:back');
            const mapHead = el('div', 'hub-map-head',
                el('div', '', el('h2', '', tr('Mapa sieci domowej', 'Home network map')), legend),
                el('div', 'hub-chip-group', onlineBtn, allBtn, mapBack)
            );

            const topo = el('div', 'hub-topo-map');
            const routerDot = el('span', 'hub-topo-dot');
            const routerIssue = degradedChecks.length > 0 || anomalies > 0;
            routerDot.dataset.state = wanOffline ? 'problem' : routerIssue ? 'attention' : 'ok';
            const routerBtn = el('button', 'hub-topo-router',
                svgIcon('router'),
                el('span', '', 'GADNET Router'),
                routerDot,
                wanOffline || routerIssue
                    ? el('small', 'hub-topo-router-note', wanOffline ? tr('brak internetu', 'internet offline') : tr('sprawdź usługę', 'check a service'))
                    : null
            );
            routerBtn.type = 'button';
            routerBtn.dataset.hubHint = 'map:router';
            routerBtn.addEventListener('click', () => switchView('stats'));
            topo.append(el('div', 'hub-topo-hub-row', routerBtn), el('div', 'hub-topo-trunk'));

            const zonesGrid = el('div', 'hub-topo-zones');
            if (!displayed.length) {
                zonesGrid.append(el('p', 'hub-muted', tr('Brak aktywnych urządzeń w sieci.', 'No active devices online.')));
            } else {
                const byZone = new Map();
                for (const dev of displayed) {
                    const zid = normalizeZoneId(dev.zone || 'trusted');
                    if (!byZone.has(zid)) byZone.set(zid, []);
                    byZone.get(zid).push(dev);
                }
                const zoneOrder = ['quarantine', 'trusted', 'iot', 'guest', 'dmz', 'admin', 'infrastructure', 'isolation'];
                const presentZones = [...byZone.keys()].sort((a, b) => {
                    const ia = zoneOrder.indexOf(a);
                    const ib = zoneOrder.indexOf(b);
                    return (ia === -1 ? 99 : ia) - (ib === -1 ? 99 : ib);
                });

                for (const zid of presentZones) {
                    const zDevs = byZone.get(zid).slice().sort((a, b) =>
                        String(a.name || a.mac_address).localeCompare(String(b.name || b.mac_address), lang)
                    );
                    const zSec = el('section', 'hub-topo-zone');
                    zSec.dataset.zone = zid;

                    const zBtn = hinted(btn(zoneLabel(zid), 'hub-topo-zone-title', () => openSheet({ type: 'zone', id: zid })), ['trusted', 'iot', 'guest', 'quarantine'].includes(zid) ? `zone:${zid}` : 'zone:system');
                    const zCount = pill(String(zDevs.length), zid === 'quarantine' ? 'danger' : 'neutral');
                    zSec.append(el('div', 'hub-topo-zone-head', zBtn, zCount));

                    const nodesWrap = el('div', 'hub-topo-nodes');
                    for (const dev of zDevs) {
                        const ownerUser = dev.owner ? state.users.find(u => u.username === dev.owner) : null;
                        const isPaused = Boolean(ownerUser?.internet_paused);
                        const hasProblem = Boolean(dev.blocked || dev.awaiting || isPaused);
                        const devState = hasProblem ? 'problem' : (dev.online ? 'ok' : 'off');

                        const node = el('div', 'hub-topo-node');
                        const devBtn = document.createElement('button');
                        devBtn.type = 'button';
                        devBtn.className = 'hub-topo-dev';
                        devBtn.dataset.hubHint = 'map:device';
                        devBtn.dataset.mac = dev.mac_address;
                        devBtn.addEventListener('click', () => openSheet({ type: 'device', id: dev.mac_address }));

                        const dot = el('span', 'hub-topo-dot');
                        dot.dataset.state = devState;
                        const ico = el('span', 'hub-topo-dev-ico', buildDeviceTypeSvg(dev, 24), dot);
                        devBtn.append(ico, el('span', 'hub-topo-dev-name', dev.name || dev.mac_address));
                        node.append(devBtn);

                        if (dev.owner) {
                            const userBtn = document.createElement('button');
                            userBtn.type = 'button';
                            userBtn.className = 'hub-topo-user' + (isPaused ? ' is-paused' : '');
                            userBtn.dataset.hubHint = 'map:owner';
                            userBtn.dataset.username = dev.owner;
                            userBtn.addEventListener('click', () => openSheet({ type: 'user', id: dev.owner }));
                            const ownerShown = isExpertMode()
                                ? dev.owner
                                : String(ownerUser?.display_name || dev.owner).split(' ')[0];
                            userBtn.append(svgIcon('user'), el('span', 'hub-topo-username', ownerShown));
                            node.append(userBtn);
                        }
                        nodesWrap.append(node);
                    }
                    zSec.append(nodesWrap);
                    zonesGrid.append(zSec);
                }
            }

            topo.append(zonesGrid);
            stageHost.replaceChildren(mapHead, topo);
            syncGuideDock();
            return;
        }

        if (goalId === 'decisions') {
            const nodes = [
                makeStageHead(
                    tr('KROK 2 · SPRAWY DO DECYZJI', 'STEP 2 · ITEMS TO REVIEW'),
                    tr('Prośby i nowe urządzenia', 'Requests & new devices'),
                    tr('Zatwierdź lub odrzuć jednym kliknięciem.', 'Approve or decline in one click.')
                ),
            ];
            if (!triageItems.length) {
                const okBox = el('div', 'hub-trust-summary');
                okBox.append(
                    el('strong', '', tr('Wszystko załatwione · Brak spraw czekających na decyzję', 'All caught up · No pending decisions')),
                    el('small', 'hub-muted', tr('Nowe prośby domowników lub nieznane urządzenia pojawią się tutaj automatycznie.', 'New household requests or unknown devices will appear here automatically.'))
                );
                nodes.push(okBox);
            } else {
                nodes.push(...triageItems.slice(0, 3).map(buildDecisionCard));
                if (triageItems.length > 3) {
                    nodes.push(
                        btn(tr(`Wszystkie powiadomienia (${triageItems.length}) →`, `All notifications (${triageItems.length}) →`), 'hub-btn hub-btn-sm hub-btn-ghost', () => openSheet({ type: 'notifications' }))
                    );
                }
            }
            stageHost.replaceChildren(...nodes);
            syncGuideDock();
            return;
        }

        if (goalId === 'control') {
            const kids = state.users.filter(u => resolveUserPreset(u) === 'child');
            const kidNames = kids.map(k => (k.display_name || k.username).split(' ')[0]).join(', ');
            const familyPaused = kids.length > 0 && kids.every(u => u.internet_paused);
            const studyActive = (state.access?.rules || []).some(r => r.enabled && r.mode === 'allowlist' && (r.profiles || []).some(isStudyProfile));

            const familyBtn = btn('', 'hub-guided-choice-card' + (familyPaused ? ' is-active' : ''), e => runAction(e.currentTarget, async () => {
                if (!kids.length) {
                    openSheet({ type: 'wizard', id: 'quick-pause' });
                    return;
                }
                for (const kid of kids) await toggleUserInternet(kid, !familyPaused, familyPaused ? null : 45);
            }));
            familyBtn.dataset.hubHint = 'control:family-break';
            familyBtn.append(
                el('strong', '', familyPaused ? tr('Wznów po przerwie rodzinnej', 'Resume after family break') : tr('Przerwa rodzinna (45 min)', 'Family break (45 mins)')),
                el('small', '', kids.length
                    ? tr(`Wstrzyma internet: ${kidNames}`, `Pauses internet for: ${kidNames}`)
                    : tr('Wybierz, komu wstrzymać internet', 'Choose who to pause'))
            );

            const studyBtn = btn('', 'hub-guided-choice-card' + (studyActive ? ' is-active' : ''), () => openSheet({ type: 'wizard', id: 'policy-recipe', recipeId: 'study_mode' }));
            studyBtn.dataset.hubHint = 'control:study';
            studyBtn.append(
                el('strong', '', studyActive ? tr('Tryb nauki · włączony teraz', 'Study mode · on now') : tr('Tryb nauki', 'Study mode')),
                el('small', '', tr('Dopuść tylko serwisy szkolne i edukacyjne', 'Allow learning websites only'))
            );

            const schedBtn = btn('', 'hub-guided-choice-card', () => switchView('rules'));
            schedBtn.dataset.hubHint = 'control:schedules';
            schedBtn.append(
                el('strong', '', tr('Harmonogramy godzinowe', 'Hourly schedules')),
                el('small', '', tr('Ustaw suwakiem godziny snu lub nauki', 'Adjust curfew or study hours'))
            );

            const choices = el('div', 'hub-guided-choices', familyBtn, studyBtn, schedBtn);

            const blockSec = el('div', 'hub-guided-section');
            blockSec.append(el('strong', '', tr('Szybka blokada strony internetowej', 'Quick website block')));
            const siteForm = el('form', 'hub-inline-form');
            siteForm.style.margin = '0';
            const siteInput = el('input');
            siteInput.type = 'text';
            siteInput.required = true;
            siteInput.placeholder = tr('np. tiktok.com', 'e.g. tiktok.com');
            siteInput.setAttribute('aria-label', tr('Adres strony', 'Website address'));
            siteInput.dataset.hubHint = 'control:site-input';
            const scopeSel = hinted(el('select'), 'control:scope');
            scopeSel.setAttribute('aria-label', tr('Dla kogo', 'Who it applies to'));
            populateScopeSelect(scopeSel);
            const blockSubmit = el('button', 'hub-btn hub-btn-sm hub-btn-danger', tr('Zablokuj', 'Block'));
            blockSubmit.type = 'submit';
            blockSubmit.dataset.hubHint = 'control:block-site';
            siteForm.append(el('div', 'hub-field-grow', siteInput), scopeSel, blockSubmit);
            siteForm.addEventListener('submit', e => {
                e.preventDefault();
                runAction(blockSubmit, async () => {
                    const res = await hubApi.addSiteRule(siteInput.value, 'blacklist', scopeSel.value);
                    siteInput.value = '';
                    await refreshAll();
                    siteRuleToast(res);
                }, tr('Wpisz poprawną domenę.', 'Enter a valid domain.'));
            });
            blockSec.append(siteForm);

            const peopleSec = el('div', 'hub-guided-section');
            peopleSec.append(
                el('strong', '', tr('Wstrzymaj internet jednej osobie na 30 minut', 'Pause internet for one person for 30 minutes')),
                el('small', 'hub-muted', tr('Kliknij imię. Kliknij jeszcze raz, aby wznowić.', 'Tap a name. Tap again to resume.'))
            );
            const strip = el('div', 'hub-avatar-strip');
            const pausable = isExpertMode()
                ? activePeople
                : activePeople.filter(u => !['admin', 'guest', 'contractor'].includes(resolveUserPreset(u)));
            for (const u of pausable.slice(0, 12)) {
                const firstName = (u.display_name || u.username).split(' ')[0];
                const isPaused = Boolean(u.internet_paused);
                const chip = btn('', 'hub-avatar-chip', e => runAction(e.currentTarget, () => toggleUserInternet(u, !isPaused, isPaused ? null : 30)));
                chip.dataset.hubHint = 'control:pause-person';
                if (isPaused) chip.dataset.paused = 'true';
                chip.title = isPaused ? tr(`Wznów internet: ${u.display_name || u.username}`, `Resume: ${u.display_name || u.username}`) : tr(`Wstrzymaj na 30 min: ${u.display_name || u.username}`, `Pause 30 min: ${u.display_name || u.username}`);
                chip.append(
                    el('span', 'hub-avatar-circle', isPaused ? '||' : firstName.charAt(0).toUpperCase()),
                    el('span', '', isPaused ? `${firstName} (${tr('wznów', 'resume')})` : firstName)
                );
                strip.append(chip);
            }
            peopleSec.append(strip);

            stageHost.replaceChildren(
                makeStageHead(
                    tr('KROK 2 · ZATRZYMAJ LUB OGRANICZ', 'STEP 2 · PAUSE OR LIMIT'),
                    tr('Wybierz rodzaj ograniczenia', 'Choose what to pause or block')
                ),
                choices,
                peopleSec,
                blockSec
            );
            syncGuideDock();
            return;
        }

        if (goalId === 'wifi' && setupWifi) {
            stageHost.replaceChildren(
                makeStageHead(tr('KROK 2 · DOMOWE WI-FI', 'STEP 2 · HOME WI-FI'), setupWifi.short, setupWifi.full),
                el('p', 'hub-muted', setupWifi.after),
                el('div', 'hub-list-row-actions', hinted(btn(tr('Skonfiguruj Wi-Fi', 'Set up Wi-Fi'), 'hub-btn hub-btn-primary', openWifiSettings), 'wifi:setup'))
            );
            syncGuideDock();
            return;
        }

        if (goalId === 'wifi') {
            const mainNet = nets[0];
            const shareCard = btn('', 'hub-guided-choice-card', () => openSheet({ type: 'wifi', id: mainNet?.id || 'wifi-main' }));
            shareCard.dataset.hubHint = 'wifi:qr';
            shareCard.append(
                el('strong', '', tr('Pokaż kod QR i hasło', 'Show the QR code & password')),
                el('small', '', tr('Zeskanuj kod telefonem, żeby połączyć się bez wpisywania hasła', 'Scan the code with a phone to join without typing the password'))
            );

            const netList = el('div', 'hub-clean-list');
            for (const net of nets.slice(0, 4)) {
                const netId = net.id || net.ssid;
                const row = el('div', 'hub-list-row');
                const main = hinted(el('div', 'hub-list-row-main',
                    el('strong', '', wifi.rowName(net) || netId),
                    el('small', '', `${net.status?.active ? tr('Działa', 'On') : tr('Nieskonfigurowana', 'Not configured')} · ${net.status?.connected_clients ?? 0} ${tr('urządzeń', 'devices')}`)
                ), 'wifi:network');
                const qrBtn = btn(tr('Pokaż kod QR i hasło', 'Show QR & password'), 'hub-btn hub-btn-xs hub-btn-primary', () => openSheet({ type: 'wifi', id: netId }));
                qrBtn.dataset.hubHint = 'wifi:qr';
                const cfgBtn = btn(tr('Ustawienia Wi-Fi', 'Wi-Fi settings'), 'hub-btn hub-btn-xs hub-btn-ghost', openWifiSettings);
                cfgBtn.dataset.hubHint = 'wifi:settings';
                const acts = el('div', 'hub-list-row-actions', qrBtn, cfgBtn);
                row.append(main, acts);
                netList.append(row);
            }
            if (!nets.length) {
                netList.append(el('p', 'hub-muted', tr('Wi-Fi nie jest jeszcze skonfigurowane.', 'Wi-Fi is not configured yet.')),
                    hinted(btn(tr('Skonfiguruj Wi-Fi', 'Set up Wi-Fi'), 'hub-btn hub-btn-sm hub-btn-primary', openWifiSettings), 'wifi:setup'));
            }

            stageHost.replaceChildren(
                makeStageHead(
                    tr('KROK 2 · WI-FI', 'STEP 2 · WI-FI'),
                    wifi.title
                ),
                ...(nets.length === 1 ? [shareCard] : []),
                netList
            );
            syncGuideDock();
            return;
        }

        if (goalId === 'diagnose') {
            const mode = state.diagnoseMode;
            const head = makeStageHead(
                tr('KROK 2 · CO NIE DZIAŁA?', 'STEP 2 · WHAT IS NOT WORKING?'),
                mode === 'internet' ? tr('Sprawdzam internet', 'Checking the internet')
                    : mode === 'site' ? tr('Nie działa jedna strona', 'One website does not work')
                    : mode === 'device' ? tr('Nie działa jedno urządzenie', 'One device does not work')
                    : tr('Co nie działa?', 'What is not working?')
            );
            if (mode && stageHost.dataset.diagnose === mode && stageHost.querySelector('.hub-verdict-steps')) {
                setStageKicker(tr('KROK 2 · CO NIE DZIAŁA?', 'STEP 2 · WHAT IS NOT WORKING?'));
                syncGuideDock();
                return;
            }
            stageHost.dataset.diagnose = mode || '';
            if (!mode) {
                const choice = (next, title, desc) => {
                    const card = btn('', 'hub-guided-choice-card', () => openDiagnose(next));
                    card.dataset.hubHint = `diagnose:${next}`;
                    card.append(el('strong', '', title), el('small', '', desc));
                    return card;
                };
                stageHost.replaceChildren(head, el('div', 'hub-guided-choices',
                    choice('internet', tr('Nie działa internet', 'The internet is not working'), tr('Sprawdzę kabel, dostawcę i połączenie', 'I check the cable, the provider and the connection')),
                    choice('site', tr('Nie działa jedna strona', 'One website does not work'), tr('Sprawdzę, czy coś ją blokuje i komu', 'I check whether something blocks it, and for whom')),
                    choice('device', tr('Nie działa jedno urządzenie', 'One device does not work'), tr('Sprawdzę, czy jest w sieci i czy ma internet', 'I check whether it is online and has internet'))
                ));
                syncGuideDock();
                return;
            }
            if (mode === 'internet') {
                stageHost.replaceChildren(head, ...buildInternetCheck());
                return;
            }
            if (mode === 'device') {
                stageHost.replaceChildren(head, ...buildDeviceCheck());
                return;
            }
            const extraHost = el('div');

            const helperRow = el('div', 'hub-guided-section');
            const helperBtns = el('div', 'hub-list-row-actions',
                hinted(btn(tr('Co dziś zablokował router?', 'What did the router block?'), 'hub-btn hub-btn-xs hub-btn-ghost', () => {
                    const top = (dns.top_blocked || state.dnsStats?.top_blocked || []).slice(0, 4);
                    extraHost.replaceChildren(el('div', 'hub-verdict-steps', ...top.map(item =>
                        el('div', 'hub-verdict-step',
                            el('span', '', el('strong', '', item.domain), ` · ${item.count}×`),
                            hinted(btn(tr('Odblokuj', 'Allow'), 'hub-btn hub-btn-xs hub-btn-ghost', e => runAction(e.currentTarget, async () => {
                                await hubApi.addSiteRule(item.domain, 'whitelist', 'global:', tr('Wyjątek z diagnostyki', 'Allowed from diagnostics'));
                                await refreshAll();
                            })), 'diagnose:allow-domain')
                        )
                    )));
                }), 'diagnose:blocked-today'),
                hinted(btn(tr('Kto używa najwięcej internetu?', 'Who uses the internet most?'), 'hub-btn hub-btn-xs hub-btn-ghost', () => {
                    extraHost.replaceChildren(internetUsersSteps());
                }), 'diagnose:top-traffic')
            );
            helperRow.append(helperBtns, extraHost);

            const { domain = '', target = '' } = state.diagnosePrefill || {};
            stageHost.replaceChildren(head, ...buildSiteCheck(domain, target), helperRow);
            return;
        }

        if (goalId === 'people') {
            const summaryRow = hinted(el('div', 'hub-trust-metrics',
                pill(`${activePeople.length} ${tr(plForm(activePeople.length, 'osoba', 'osoby', 'osób'), activePeople.length === 1 ? 'person' : 'people')}`, 'info'),
                pill(`${onlineCount} / ${state.devices.length} ${tr('urządzeń w sieci', 'devices online')}`, 'ok')
            ), 'people:counters');

            const strip = el('div', 'hub-avatar-strip');
            for (const u of activePeople.slice(0, 24)) {
                const name = u.display_name || u.username;
                const initials = name.split(/\s+/).slice(0, 2).map(w => w[0]).join('').toUpperCase();
                const chip = hinted(btn('', 'hub-avatar-chip', () => openSheet({ type: 'user', id: u.username })), 'people:person');
                chip.dataset.username = u.username;
                if (u.internet_paused) chip.dataset.paused = 'true';
                chip.append(el('span', 'hub-avatar-circle', initials), el('span', '', name.split(' ')[0]));
                strip.append(chip);
            }

            const DEVICES_SHOWN = 6;
            const ordered = [...state.devices].sort((a, b) => Number(b.awaiting) - Number(a.awaiting) || Number(b.online) - Number(a.online));
            const deviceList = el('div', 'hub-clean-list', ...ordered.slice(0, DEVICES_SHOWN).map(d => el('div', 'hub-list-row',
                el('div', 'hub-list-row-main',
                    el('strong', '', d.name),
                    el('small', '', [d.switch ? switchText(d.switch).vlan : d.owner ? ownerLabel(d.owner) : tr('Bez właściciela', 'No owner'), zoneLabel(d.zone), d.ip_address].filter(Boolean).join(' · '))
                ),
                el('div', 'hub-list-row-actions',
                    d.awaiting ? pill(tr('Czeka na zgodę', 'Awaiting approval'), 'warn')
                        : d.blocked ? pill(tr('Zablokowane', 'Blocked'), 'danger')
                        : d.online ? pill(tr('W sieci', 'Online'), 'ok') : pill(tr('Poza siecią', 'Offline'), 'neutral'),
                    hinted(btn(tr('Szczegóły', 'Details'), 'hub-btn hub-btn-xs hub-btn-ghost', () => openSheet({ type: 'device', id: d.mac_address })), 'people:device-details')
                )
            )));
            if (!ordered.length) deviceList.append(el('p', 'hub-muted', tr('Router nie widzi jeszcze żadnego urządzenia.', 'The router has not seen any device yet.')));
            if (ordered.length > DEVICES_SHOWN) {
                deviceList.append(hinted(btn(tr(`Wszystkie urządzenia (${ordered.length}) →`, `All devices (${ordered.length}) →`), 'hub-link-btn', () => {
                    setHomeMode('devices');
                    switchView('home');
                }), 'people:all-devices'));
            }

            const addDevBtn = btn('', 'hub-guided-choice-card', () => openSheet({ type: 'wizard', id: 'add-device' }));
            addDevBtn.dataset.hubHint = 'people:add-device';
            addDevBtn.append(el('strong', '', tr('+ Dodaj urządzenie', '+ Add device')), el('small', '', tr('Nowy telefon, laptop lub sprzęt Smart Home', 'New phone, laptop or Smart Home device')));

            const addPersonBtn = btn('', 'hub-guided-choice-card', () => openSheet({ type: 'wizard', id: 'add-person' }));
            addPersonBtn.dataset.hubHint = 'people:add-person';
            addPersonBtn.append(el('strong', '', tr('+ Dodaj osobę', '+ Add person')), el('small', '', tr('Utwórz profil domownika lub gościa', 'Create a household or guest profile')));

            const moveZoneBtn = btn('', 'hub-guided-choice-card', () => openSheet({ type: 'wizard', id: 'move-zone' }));
            moveZoneBtn.dataset.hubHint = 'people:move-zone';
            moveZoneBtn.append(el('strong', '', tr('Przenieś do strefy', 'Move to zone')), el('small', '', tr('Odizoluj sprzęt w strefie Goście lub IoT', 'Isolate hardware in Guest or IoT zone')));

            const boardLink = btn(tr('Otwórz pełną tablicę stref →', 'Open full Zone Board →'), 'hub-btn hub-btn-sm hub-btn-ghost', () => {
                setHomeMode('board');
                switchView('home');
            });
            boardLink.dataset.hubHint = 'people:board';

            stageHost.replaceChildren(
                makeStageHead(
                    tr('KROK 2 · DOMOWNICY I URZĄDZENIA', 'STEP 2 · PEOPLE & DEVICES'),
                    tr('Osoby i urządzenia w domu', 'People and devices at home')
                ),
                summaryRow,
                strip,
                deviceList,
                el('div', 'hub-guided-choices', addDevBtn, addPersonBtn, moveZoneBtn),
                boardLink
            );
            syncGuideDock();
            return;
        }

        const queries24h = Number(dns.queries_24h ?? state.dnsStats?.queries_24h ?? 0);
        const blocked24h = Number(dns.blocked_24h ?? state.dnsStats?.blocked_24h ?? 0);
        const baseline = computeShieldBaseline();
        const kpiVal = el('div', 'hub-guided-title-row',
            hinted(el('strong', 'hub-kpi-value', `${blocked24h} ${tr('zatrzymanych prób', 'blocked attempts')}`), 'safety:blocked-count'),
            baseline ? hinted(pill(baseline.text, baseline.tone), 'safety:baseline') : null
        );
        const kpiSub = el('p', 'hub-muted', isExpertMode()
            ? tr(`Z ${queries24h} zapytań DNS w ciągu ostatnich 24 godzin.`, `Out of ${queries24h} DNS lookups in the last 24h.`)
            : tr(`Z ${queries24h} prób połączeń w ciągu ostatnich 24 godzin.`, `Out of ${queries24h} connection attempts in the last 24h.`));
        const sparkHost = hinted(el('div', 'hub-kpi-chart'), 'safety:sparkline');
        renderBlockedSparkline(sparkHost);

        const nodes = [
            makeStageHead(
                tr('KROK 2 · STAN OCHRONY', 'STEP 2 · PROTECTION STATUS'),
                tr('Co zatrzymuje router w tle', 'What the router blocks in the background')
            ),
            kpiVal,
            kpiSub,
            sparkHost,
        ];

        if (state.dns) {
            const meta = formatConditionalRuleMeta(bankingRule || { name: 'Banking Protection' });
            const enabled = Boolean(bankingRule?.enabled);
            const bCard = el('div', 'hub-cat-card' + (enabled ? ' is-on' : ''));
            bCard.dataset.hubHint = 'safety:banking';
            bCard.append(
                el('div', 'hub-cat-card-head',
                    el('div', '', el('strong', '', meta.title), el('small', '', meta.desc)),
                    hinted(btn(tr('Wybierz osoby', 'Choose people'), 'hub-btn hub-btn-sm hub-btn-ghost', openShields), 'safety:choose-people')),
                el('div', 'hub-cat-impact', pill(shieldSummary(bankingRule), enabled ? 'ok' : 'neutral')));
            nodes.push(bCard);
        }

        const healthLine = hinted(el('p', 'hub-muted',
            wanOffline ? (isExpertMode() ? tr('Brak połączenia WAN — sprawdź kabel dostawcy.', 'WAN offline — check uplink cable.') : tr('Brak połączenia z internetem — sprawdź kabel od modemu dostawcy.', 'No internet connection — check the cable from your provider’s modem.'))
                : wanChecking ? tr('Sprawdzam połączenie z internetem…', 'Checking the internet connection…')
                : degradedChecks.length ? tr(`Uwaga: ${degradedChecks.length} ${plForm(degradedChecks.length, 'usługa wymaga', 'usługi wymagają', 'usług wymaga')} sprawdzenia.`, `${degradedChecks.length} ${degradedChecks.length === 1 ? 'service needs' : 'services need'} attention.`)
                : isExpertMode() ? tr('Router i filtry DNS działają stabilnie.', 'Router and DNS filters are operating normally.')
                : tr('Router i ochrona przed niechcianymi stronami działają prawidłowo.', 'Router and unwanted-site protection are working normally.')
        ), 'safety:router-health');
        const statsJump = btn(tr('Pełne statystyki →', 'Full statistics →'), 'hub-btn hub-btn-sm hub-btn-ghost', () => switchView('stats'));
        statsJump.dataset.hubHint = 'safety:stats';
        const footerBtns = el('div', 'hub-list-row-actions', statsJump);
        nodes.push(healthLine, footerBtns);
        stageHost.replaceChildren(...nodes);
        syncGuideDock();
    }

    function renderStartView() {
        renderHomeGuidedView();
        const wifiScene = document.querySelector('[data-hub-scene="guests"] .hub-scene-text');
        if (wifiScene) {
            const guest = wifiWording(state.wifi?.networks || []).guest;
            wifiScene.querySelector('strong').textContent = guest ? tr('Mam gości', 'Guests over') : 'Wi-Fi';
            wifiScene.querySelector('small').textContent = guest ? guest.ssid : tr('Pokaż kod QR', 'Show the QR code');
        }
        const wifiChip = document.querySelector('[data-intent-chip="guest-qr"]');
        if (wifiChip) wifiChip.textContent = tr('Pokaż kod QR do Wi-Fi', 'Show Wi-Fi QR code');
        const dns = state.dashboard?.dns_summary || {};
        const { degradedChecks, wanOffline, wanChecking, anomalies, urgent } = getHealthSummary();
        const onlineCount = state.devices.filter(d => d.online && !d.blocked).length;

        const heroCard = document.querySelector('.hub-hero-card');
        const triageCard = byId('hub-triage-panel');
        const hasAttention = wanOffline || urgent > 0 || degradedChecks.length > 0 || anomalies > 0;
        heroCard?.classList.toggle('is-live-alert', wanOffline || anomalies > 0);
        triageCard?.classList.toggle('is-live-alert', urgent > 0);

        if (wanOffline) {
            byId('hub-hero-headline').textContent = tr(
                'Brak połączenia z internetem (WAN) — sprawdź łącze i porty routera.',
                'Internet connection (WAN) is offline — check the uplink and router ports.'
            );
        } else if (wanChecking) {
            byId('hub-hero-headline').textContent = tr('Sprawdzam połączenie z internetem…', 'Checking the internet connection…');
        } else if (urgent > 0) {
            byId('hub-hero-headline').textContent = tr(
                `Sieć działa, ale ${urgent} ${plForm(urgent, 'sprawa czeka', 'sprawy czekają', 'spraw czeka')} na Twoją decyzję.`,
                `Network is online, with ${urgent} ${urgent === 1 ? 'item' : 'items'} awaiting your decision.`
            );
        } else if (degradedChecks.length > 0 || anomalies > 0) {
            byId('hub-hero-headline').textContent = tr(
                `Sieć działa, ale ${degradedChecks.length} ${plForm(degradedChecks.length, 'usługa wymaga', 'usługi wymagają', 'usług wymaga')} sprawdzenia${anomalies ? ' · wykryto anomalię' : ''}.`,
                `Network is online, with ${degradedChecks.length} service ${degradedChecks.length === 1 ? 'alert' : 'alerts'}${anomalies ? ' and an active anomaly' : ''}.`
            );
        } else {
            byId('hub-hero-headline').textContent = tr(
                `Twój dom jest chroniony · dziś zatrzymano ${dns.blocked_24h ?? 0} niechcianych prób.`,
                `Your home is protected · ${dns.blocked_24h ?? 0} unwanted requests blocked today.`
            );
        }

        const guestNet = wifiWording(state.wifi?.networks || []).guest;
        const bankingRule = bankingShield();
        const childUsers = state.users.filter(u => resolveUserPreset(u) === 'child');
        const familyBreakActive = childUsers.length > 0 && childUsers.every(u => u.internet_paused);
        const studyRuleActive = (state.access?.rules || []).some(r => r.enabled && r.mode === 'allowlist' && (r.profiles || []).some(isStudyProfile));
        all('.hub-scene-btn').forEach(btnEl => {
            const sc = btnEl.dataset.hubScene;
            const active = (sc === 'family-break' && familyBreakActive)
                || (sc === 'guests' && Boolean(guestNet?.status?.active))
                || (sc === 'study' && studyRuleActive)
                || (sc === 'banking' && Boolean(bankingRule?.enabled));
            btnEl.classList.toggle('is-active', active);
        });

        const triageItems = (state.notifications?.items || []).filter(i => i.category === 'decision');
        const triageHost = byId('hub-triage-list');
        if (!triageItems.length) {
            const enabledLists = (state.dns?.list_assignments || []).filter(a => a.enabled !== false).length;
            const enabledShields = (state.dns?.conditional_rules || []).filter(r => r.enabled && isShield(r)).length;
            const pqc = state.dashboard?.crypto_summary?.pqc_verdict || '—';
            const pqcPill = pill(`PQC: ${pqc}`, 'neutral');
            pqcPill.classList.add('hub-expert-only');
            const trustBox = el('div', 'hub-trust-summary');
            trustBox.append(
                el('strong', '', hasAttention
                    ? tr('Brak spraw osobowych — sprawdź ostrzeżenie usług', 'No pending approvals — review service alert')
                    : tr('Wszystkie decyzje załatwione · Tarcza działa w tle', 'All caught up · Protection active')),
                el('div', 'hub-trust-metrics',
                    pill(`${tr('Listy DNS', 'DNS lists')}: ${enabledLists}`, 'ok'),
                    pill(`${tr('Tarcze anty-scam', 'Anti-scam shields')}: ${enabledShields}`, 'info'),
                    pqcPill,
                    degradedChecks.length ? pill(`${tr('Uwaga usługi', 'Service alert')}: ${degradedChecks.length}`, 'warn') : null
                )
            );
            triageHost.replaceChildren(trustBox);
        } else {
            const visibleTriage = triageItems.slice(0, 2).map(buildDecisionCard);
            if (triageItems.length > 2) {
                visibleTriage.push(
                    btn(
                        tr(`Pokaż pozostałe sprawy (+${triageItems.length - 2})`, `Show remaining items (+${triageItems.length - 2})`),
                        'hub-btn hub-btn-sm hub-btn-ghost',
                        () => openSheet({ type: 'notifications' })
                    )
                );
            }
            triageHost.replaceChildren(...visibleTriage);
        }

        renderStartHudTimeline();

        const netStats = state.dashboard?.network_stats || {};
        const sec = state.dashboard?.security_summary || {};
        const tempRaw = state.dashboard?.environment?.cpu_temp_c ?? state.dashboard?.system_info?.cpu_temperature?.celsius;
        const tempText = Number.isFinite(Number(tempRaw)) && tempRaw !== null ? `${Math.round(Number(tempRaw))}°C` : '—';
        const queries24h = Number(dns.queries_24h ?? state.dnsStats?.queries_24h ?? 0);
        const blocked24h = Number(dns.blocked_24h ?? state.dnsStats?.blocked_24h ?? 0);
        const blockPct = queries24h > 0 ? ((blocked24h / queries24h) * 100).toFixed(1) : '0.0';
        const pqcVerdict = state.dashboard?.crypto_summary?.pqc_verdict || '—';
        const uptimeStr = humanizeUptime(state.dashboard?.system_info?.uptime?.uptime_formatted);

        const telemetryHost = byId('hub-expert-telemetry-bar');
        if (telemetryHost) {
            const items = [
                ['WAN', wanOffline ? 'OFFLINE' : wanChecking ? tr('SPRAWDZAM', 'CHECKING') : 'ONLINE'],
                ['DNS', `${dns.qps ?? 0} zap./s · ${blockPct}% ${tr('blokad', 'blocked')}`],
                ['PQC', String(pqcVerdict)],
                ['ML', `PSI ${sec.ml_drift_psi ?? '—'} · ${sec.ml_model_age_hours ?? '—'}h`],
                [tr('Sprzęt', 'Hardware'), `${tempText} · ${uptimeStr}`],
            ];
            const grid = el('div', 'hub-expert-telemetry-grid',
                ...items.map(([lbl, val]) => el('span', 'hub-telemetry-item', el('small', '', lbl), el('code', '', val))),
                btn(tr('Narzędzia zaawansowane →', 'Advanced tools →'), 'hub-btn hub-btn-xs hub-btn-ghost', () => openSheet({ type: 'advanced' }))
            );
            telemetryHost.replaceChildren(grid);
        }

        const activePeople = state.users.filter(u => u.status === 'active');
        const pausedPeople = state.users.filter(u => u.internet_paused);
        byId('hub-kpi-people-val').textContent = `${activePeople.length} ${tr(plForm(activePeople.length, 'osoba', 'osoby', 'osób'), activePeople.length === 1 ? 'person' : 'people')}`;
        byId('hub-kpi-people-note').textContent = pausedPeople.length
            ? tr(`Wstrzymany internet: ${pausedPeople.map(p => p.display_name).join(', ')}`, `Paused: ${pausedPeople.map(p => p.display_name).join(', ')}`)
            : tr('Wszyscy aktywni domownicy mają dostęp do sieci.', 'All active household members have internet access.');
        const avatarHost = byId('hub-kpi-people-avatars');
        const avatarChips = activePeople.slice(0, 24).map(u => {
            const name = u.display_name || u.username;
            const initials = name.split(/\s+/).slice(0, 2).map(w => w[0]).join('').toUpperCase();
            const chip = btn('', 'hub-avatar-chip', () => openSheet({ type: 'user', id: u.username }));
            if (u.internet_paused) chip.dataset.paused = 'true';
            chip.title = u.internet_paused
                ? `${name} — ${tr('internet wstrzymany', 'internet paused')}`
                : `${name} (${u.devices_count ?? 0} ${tr('urz.', 'dev.')})`;
            chip.append(el('span', 'hub-avatar-circle', initials), el('span', '', name.split(' ')[0]));
            return chip;
        });
        if (activePeople.length > 24) {
            const moreChip = btn(`+${activePeople.length - 24}`, 'hub-avatar-chip hub-avatar-more', () => {
                setHomeMode('people');
                switchView('home');
            });
            moreChip.title = tr('Pokaż wszystkich domowników', 'Show all household members');
            avatarChips.push(moreChip);
        }
        avatarHost.replaceChildren(...avatarChips);

        const activeZones = state.zones.filter(z => (z.device_count || 0) > 0);
        const quarCount = state.devices.filter(d => d.awaiting).length;
        byId('hub-kpi-zones-val').textContent = `${onlineCount} / ${state.devices.length} ${tr('w sieci', 'online')}`;
        const zonesNote = byId('hub-kpi-zones-note');
        zonesNote.textContent = tr(
            `Rozdzielone na ${activeZones.length} ${plForm(activeZones.length, 'aktywną strefę', 'aktywne strefy', 'aktywnych stref')}`,
            `Segmented across ${activeZones.length} active ${activeZones.length === 1 ? 'zone' : 'zones'}`
        );
        zonesNote.append(
            el('span', 'hub-expert-only', ` · ${state.zones.length} VLAN/zones · ${tr('kwarantanna', 'quarantine')}: ${quarCount}`)
        );
        const zoneSegments = activeZones.map(z => {
            const zid = z.zone_id || z.id;
            return { id: zid, label: zoneLabel(zid), value: z.device_count, color: zoneColor(zid) };
        });
        window.GadnetHubCharts.renderBarBreakdown(byId('hub-kpi-zones-bar'), zoneSegments, {
            maxItems: 4,
            priorityIds: ['quarantine'],
            showPercent: false,
            otherLabel: count => tr(`Pozostałe (${count} ${plForm(count, 'strefa', 'strefy', 'stref')})`, `Other (${count} ${count === 1 ? 'zone' : 'zones'})`),
            onSelect: seg => {
                if (seg.id === '__other__') {
                    setHomeMode('board');
                    switchView('home');
                } else {
                    openSheet({ type: 'zone', id: seg.id });
                }
            },
        });

        byId('hub-kpi-shield-val').textContent = `${blocked24h} ${tr('blokad', 'blocks')}`;
        const shieldNote = byId('hub-kpi-shield-note');
        shieldNote.textContent = tr(`Z ${queries24h} zapytań w ciągu ostatnich 24h`, `Out of ${queries24h} lookups in the last 24h`);
        const baseline = computeShieldBaseline();
        if (baseline) {
            const bBadge = el('span', 'hub-baseline-badge', baseline.text);
            bBadge.dataset.tone = baseline.tone;
            shieldNote.append(bBadge);
        }

        renderBlockedSparkline(byId('hub-kpi-shield-spark'));

        const shieldDetails = byId('hub-kpi-shield-details');
        if (shieldDetails) {
            const expertWrap = el('div', 'hub-expert-block');
            const metrics = el('div', 'hub-shield-metrics');
            const filteredBox = el('div', 'hub-shield-metric', el('small', '', tr('Odfiltrowano', 'Filtered')), el('strong', '', `${blockPct}%`));
            const qpsBox = el('div', 'hub-shield-metric', el('small', '', tr('Tempo DNS', 'DNS rate')), el('strong', '', `${dns.qps ?? 0} /s`));
            metrics.append(filteredBox, qpsBox);
            const topBlocked = (dns.top_blocked || state.dnsStats?.top_blocked || []).slice(0, 3);
            const topList = el('div', 'hub-shield-top-list');
            for (const item of topBlocked) {
                const rowBtn = el('button', 'hub-shield-top-row');
                rowBtn.type = 'button';
                rowBtn.title = tr('Zobacz wszystkie zablokowane domeny w statystykach', 'View all blocked domains in statistics');
                rowBtn.append(
                    el('span', 'hub-shield-top-domain', item.domain),
                    el('span', 'hub-shield-top-count', `${item.count}×`)
                );
                rowBtn.addEventListener('click', () => {
                    switchView('stats');
                    requestAnimationFrame(() => byId('hub-stats-top-domains')?.scrollIntoView({ behavior: 'smooth', block: 'start' }));
                });
                topList.append(rowBtn);
            }
            if (netStats?.current_usage_in) {
                const throughputNote = el('p', 'hub-muted', `${tr('Ruch łącza', 'WAN rate')}: ↓ ${netStats.current_usage_in} · ↑ ${netStats.current_usage_out || '—'}`);
                expertWrap.append(metrics, throughputNote, topList);
            } else {
                expertWrap.append(metrics, topList);
            }
            shieldDetails.replaceChildren(expertWrap);
        }

        const nets = state.wifi?.networks || [];
        const activeNets = nets.filter(n => n.status?.active).length;
        const totalClients = nets.reduce((sum, n) => sum + (n.status?.active ? Number(n.status?.connected_clients ?? 0) : 0), 0);
        const cpuTempRaw = state.dashboard?.environment?.cpu_temp_c ?? state.dashboard?.system_info?.cpu_temperature?.celsius;
        const cpuTemp = cpuTempRaw !== null && cpuTempRaw !== undefined && Number.isFinite(Number(cpuTempRaw))
            ? `${Math.round(Number(cpuTempRaw))}°C`
            : '—';
        byId('hub-kpi-router-val').textContent = isExpertMode()
            ? `${activeNets}/${nets.length} Wi-Fi · ${cpuTemp}`
            : `${activeNets}/${nets.length} Wi-Fi · ${wanOffline ? tr('Brak WAN', 'WAN offline') : wanChecking ? tr('Sprawdzam WAN', 'Checking WAN') : tr('Router OK', 'Router OK')}`;
        const setupWifi = setupWifiText();
        byId('hub-kpi-router-note').textContent = setupWifi
            ? tr(`Sieć instalacyjna: ${state.wifi.setup_ap.ssid}`, `Setup network: ${state.wifi.setup_ap.ssid}`)
            : nets.length
            ? tr(`Wykryto sieci: ${nets.length} · ${totalClients} połączonych klientów`, `Detected Wi-Fi networks: ${nets.length} · ${totalClients} connected`)
            : tr('Brak wykrytych interfejsów Wi-Fi', 'No Wi-Fi networks detected');

        const wifiHost = byId('hub-kpi-guest-wifi');
        if (setupWifi) {
            wifiHost.replaceChildren(
                el('p', 'hub-muted', setupWifi.full),
                btn(tr('Skonfiguruj Wi-Fi', 'Set up Wi-Fi'), 'hub-btn hub-btn-xs hub-btn-primary', openWifiSettings)
            );
        } else if (!nets.length) {
            wifiHost.replaceChildren(el('p', 'hub-muted', tr('Skonfiguruj sieć bezprzewodową w ustawieniach.', 'Configure wireless settings to see networks here.')));
        } else {
            const orderedNets = isExpertMode()
                ? nets
                : [...nets].sort((a, b) => {
                    const rank = n => (n.zone === 'trusted' ? 0 : n.zone === 'guest' ? 1 : 2);
                    return rank(a) - rank(b);
                });
            const visibleNets = isExpertMode() ? orderedNets : orderedNets.slice(0, 2);
            const wifiRows = visibleNets.map(net => {
                const isOn = Boolean(net.status?.active);
                const netId = net.id || net.ssid;
                const row = el('div', 'hub-wifi-mini-row');

                const mainBtn = el('button', 'hub-wifi-mini-main');
                mainBtn.type = 'button';
                mainBtn.title = tr(`Otwórz kod QR i hasło dla ${net.ssid}`, `Open QR code & password for ${net.ssid}`);
                const dot = el('span', 'hub-wifi-dot' + (isOn ? ' is-on' : ''));
                const textWrap = el('span', 'hub-wifi-mini-text');
                const bandTxt = net.band === 'dual' ? 'Dual' : (net.band || 'Wi-Fi');
                const clientsCount = net.status?.connected_clients ?? 0;
                const subMeta = el('small', '',
                    `${zoneLabel(net.zone || 'trusted')} · ${clientsCount} ${tr('urz.', 'dev.')}`,
                    el('span', 'hub-expert-only', ` · ${bandTxt}${net.interface ? ' · ' + net.interface : ''}`)
                );
                textWrap.append(
                    el('strong', '', net.ssid || netId),
                    subMeta
                );
                mainBtn.append(dot, textWrap);
                mainBtn.addEventListener('click', () => openSheet({ type: 'wifi', id: netId }));

                const acts = el('div', 'hub-wifi-mini-actions');
                const qrBtn = btn('QR', 'hub-btn hub-btn-xs hub-btn-ghost', () => openSheet({ type: 'wifi', id: netId }));
                qrBtn.title = tr(`Pokaż kod QR i hasło: ${net.ssid}`, `Show QR code & password: ${net.ssid}`);
                qrBtn.setAttribute('aria-label', qrBtn.title);

                const settingsBtn = btn(tr('Ustawienia', 'Settings'), 'hub-btn hub-btn-xs hub-btn-ghost', openWifiSettings);
                acts.append(qrBtn, settingsBtn);
                row.append(mainBtn, acts);
                return row;
            });
            if (!isExpertMode() && orderedNets.length > 2) {
                wifiRows.push(
                    btn(
                        tr(`+${orderedNets.length - 2} więcej sieci`, `+${orderedNets.length - 2} more networks`),
                        'hub-btn hub-btn-xs hub-btn-ghost',
                        () => openSheet({ type: 'advanced' })
                    )
                );
            }
            wifiHost.replaceChildren(...wifiRows);
        }
    }

    function setHomeMode(mode, updateUrl = true) {
        const validMode = HOME_MODES.includes(mode) ? mode : 'board';
        state.homeMode = validMode;
        all('.hub-segmented [data-home-mode]').forEach(b => b.classList.toggle('is-active', b.dataset.homeMode === validMode));
        const filterGroup = document.querySelector('#hub-view-home .hub-chip-group');
        if (filterGroup) filterGroup.hidden = validMode === 'people';
        byId('hub-zone-board').hidden = validMode !== 'board';
        byId('hub-people-grid').hidden = validMode !== 'people';
        byId('hub-all-devices-grid').hidden = validMode !== 'devices';
        if (updateUrl && state.activeView === 'home') syncUrl(true);
        if (state.hintsReady && state.activeView === 'home') syncGuideDock(true);
    }

    function filteredDevices() {
        const needle = state.homeSearch.trim().toLocaleLowerCase(lang);
        return state.devices.filter(d => {
            if (state.homeFilter === 'online' && (!d.online || d.blocked)) return false;
            if (state.homeFilter === 'blocked' && !d.blocked) return false;
            if (state.homeFilter === 'quarantine' && !d.awaiting) return false;
            if (state.homeFilter === 'unassigned' && (d.owner || d.switch_only)) return false;
            if (!needle) return true;
            return [d.name, d.ip_address, d.mac_address, ownerLabel(d.owner), zoneLabel(d.zone), d.manufacturer]
                .some(v => String(v || '').toLocaleLowerCase(lang).includes(needle));
        });
    }

    async function moveDeviceWithUndo(mac, targetZone) {
        const dev = deviceByMac(mac);
        const previousZone = dev?.zone;
        const name = dev?.name || mac;
        await hubApi.assignZone(mac, targetZone);
        await refreshAll();
        toast(
            tr(`Przeniesiono ${name} do: ${zoneLabel(targetZone)}`, `Moved ${name} to: ${zoneLabel(targetZone)}`),
            previousZone && async function undoMove() {
                await hubApi.assignZone(mac, previousZone);
                await refreshAll();
            }
        );
    }

    function closeAllContextMenus(except = null) {
        all('.hub-context-menu:not([hidden])').forEach(menu => {
            if (menu === except) return;
            menu.hidden = true;
            const trigger = menu.previousElementSibling;
            if (trigger) trigger.setAttribute('aria-expanded', 'false');
        });
    }

    function buildDeviceCard(dev, { compact = false } = {}) {
        const card = el('article', 'hub-dev-item' + (dev.blocked ? ' is-blocked' : ''));
        card.draggable = !dev.switch_only;
        card.dataset.mac = dev.mac_address;
        card.dataset.zone = dev.zone || '';
        card.addEventListener('dragstart', e => {
            closeAllContextMenus();
            activeDrag = { mac: dev.mac_address, fromZone: dev.zone };
            card.classList.add('is-dragging');
            byId('hub-zone-board')?.classList.add('is-board-dragging');
            const sysDock = byId('hub-system-zones-dock');
            if (sysDock) sysDock.open = true;
            if (e.dataTransfer) {
                e.dataTransfer.setData('application/x-gadnet-mac', dev.mac_address);
                e.dataTransfer.setData('text/plain', dev.mac_address);
                e.dataTransfer.effectAllowed = 'move';
            }
        });
        card.addEventListener('dragend', () => {
            activeDrag = null;
            card.classList.remove('is-dragging');
            byId('hub-zone-board')?.classList.remove('is-board-dragging');
            all('.hub-zone-col.is-drop-target').forEach(c => c.classList.remove('is-drop-target'));
        });

        const top = el('div', 'hub-dev-top');
        const titleBtn = btn(dev.name || dev.mac_address, 'hub-dev-name', () => openSheet({ type: 'device', id: dev.mac_address }));
        titleBtn.dataset.hubHint = 'device:card';
        const titleWrap = el('div', 'hub-dev-title-wrap');
        if (compact && !dev.switch_only) {
            const grip = el('span', 'hub-drag-grip', '⋮⋮');
            grip.setAttribute('aria-hidden', 'true');
            grip.title = tr('Przeciągnij do innej strefy', 'Drag to another zone');
            titleWrap.append(grip, titleBtn);
        } else {
            titleWrap.append(titleBtn);
        }
        const statusBadge = dev.blocked
            ? pill(tr('Zablokowane', 'Blocked'), 'danger')
            : dev.online ? pill(tr('W sieci', 'Online'), 'ok')
            : pill(tr('Poza siecią', 'Offline'));
        top.append(titleWrap, statusBadge);

        const expertCard = isExpertMode();
        const subText = !expertCard && !dev.owner
            ? (compact ? '' : zoneLabel(dev.zone))
            : `${ownerLabel(dev.owner)}${compact ? '' : ' · ' + zoneLabel(dev.zone)}`;
        const sub = subText ? el('div', 'hub-dev-sub', subText) : null;
        const techSub = el('div', 'hub-expert-block hub-dev-tech',
            dev.hostname ? el('span', 'hub-dev-host', dev.hostname) : null,
            dev.hostname ? ' · ' : '',
            `${dev.ip_address || '—'} · ${dev.mac_address}`
        );

        if (dev.switch_only) {
            card.append(top, el('div', 'hub-dev-sub', switchText(dev.switch).vlan), techSub);
            return card;
        }

        const menuWrap = el('div', 'hub-menu-wrap');
        const contextMenu = el('div', 'hub-context-menu');
        contextMenu.setAttribute('role', 'menu');
        contextMenu.hidden = true;

        const moveBtn = btn(expertCard ? tr('Przenieś ▾', 'Move ▾') : tr('Zmień ▾', 'Change ▾'), 'hub-btn hub-btn-xs hub-btn-ghost', e => {
            e.stopPropagation();
            const opening = contextMenu.hidden;
            closeAllContextMenus(contextMenu);
            if (opening) {
                const items = [
                    el('div', 'hub-context-menu-head', tr('Wybierz nową strefę', 'Move to zone')),
                    ...state.zones
                        .filter(z => (z.zone_id || z.id) !== dev.zone)
                        .filter(z => expertCard || !TECH_ZONE_IDS.has(normalizeZoneId(z.zone_id || z.id)))
                        .map(z => {
                            const zid = z.zone_id || z.id;
                            const dot = el('span', 'hub-zone-dot');
                            dot.style.background = zoneColor(zid);
                            const itemBtn = el('button', 'hub-context-menu-item', dot, el('span', '', zoneLabel(zid)));
                            itemBtn.type = 'button';
                            itemBtn.setAttribute('role', 'menuitem');
                            itemBtn.addEventListener('click', () => {
                                closeAllContextMenus();
                                moveDeviceWithUndo(dev.mac_address, zid);
                            });
                            return itemBtn;
                        }),
                ];
                if (!expertCard && !dev.blocked) {
                    const blockItem = el('button', 'hub-context-menu-item hub-context-menu-danger',
                        el('span', '', tr('Zablokuj to urządzenie', 'Block this device')));
                    blockItem.type = 'button';
                    blockItem.setAttribute('role', 'menuitem');
                    blockItem.addEventListener('click', () => {
                        closeAllContextMenus();
                        toggleDeviceBlock();
                    });
                    items.push(el('div', 'hub-context-menu-sep'), blockItem);
                }
                contextMenu.replaceChildren(...items);
            }
            contextMenu.hidden = !opening;
            moveBtn.setAttribute('aria-expanded', String(opening));
        });
        moveBtn.setAttribute('aria-haspopup', 'menu');
        moveBtn.setAttribute('aria-expanded', 'false');
        moveBtn.dataset.hubHint = 'device:move';
        menuWrap.append(moveBtn, contextMenu);

        async function toggleDeviceBlock() {
            await (dev.blocked ? hubApi.unblockDevice(dev.mac_address) : hubApi.blockDevice(dev.mac_address));
            await refreshAll();
            toast(dev.blocked ? tr(`Odblokowano: ${dev.name}`, `Unblocked: ${dev.name}`) : tr(`Zablokowano: ${dev.name}`, `Blocked: ${dev.name}`));
        }
        const blockBtn = expertCard || dev.blocked
            ? btn(
                dev.blocked ? tr('Odblokuj', 'Unblock') : tr('Zablokuj', 'Block'),
                'hub-btn hub-btn-xs ' + (dev.blocked ? 'hub-btn-ok' : 'hub-btn-danger-soft'),
                toggleDeviceBlock
            )
            : null;
        if (blockBtn) blockBtn.dataset.hubHint = dev.blocked ? 'device:unblock' : 'device:block';

        const actions = el('div', 'hub-dev-actions', menuWrap, blockBtn);
        card.append(...[top, sub, techSub, actions].filter(Boolean));
        return card;
    }

    const DEVICE_TYPE_GROUPS = [
        { key: 'computers', pl: 'Komputery i laptopy', en: 'Computers & laptops', types: ['desktop', 'laptop', 'computer', 'workstation'], icon: [['rect', { x: 3, y: 4, width: 18, height: 12, rx: 2 }], ['path', { d: 'M2 20h20M9 16v4M15 16v4' }]] },
        { key: 'mobile', pl: 'Telefony i tablety', en: 'Phones & tablets', types: ['mobile', 'phone', 'smartphone', 'tablet'], icon: [['rect', { x: 6, y: 2, width: 12, height: 20, rx: 2 }], ['path', { d: 'M10 18h4' }]] },
        { key: 'cameras', pl: 'Kamery i monitoring', en: 'Cameras & monitoring', types: ['camera'], icon: [['rect', { x: 3, y: 7, width: 13, height: 10, rx: 2 }], ['path', { d: 'm16 10 5-3v10l-5-3Z' }], ['circle', { cx: 9.5, cy: 12, r: 2 }]] },
        { key: 'media', pl: 'Telewizory i multimedia', en: 'TVs & media', types: ['tv', 'media', 'console'], icon: [['rect', { x: 2, y: 5, width: 20, height: 13, rx: 2 }], ['path', { d: 'M8 21h8M12 18v3' }]] },
        { key: 'smarthome', pl: 'Smart Home i czujniki', en: 'Smart Home & sensors', types: ['iot', 'sensor', 'lock', 'thermostat'], icon: [['path', { d: 'M4 11 12 4l8 7v9H4Z' }], ['circle', { cx: 12, cy: 13, r: 2.5 }]] },
        { key: 'printers', pl: 'Drukarki', en: 'Printers', types: ['printer'], icon: [['path', { d: 'M6 9V3h12v6M6 18H4a2 2 0 0 1-2-2v-5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2h-2' }], ['rect', { x: 6, y: 14, width: 12, height: 7 }]] },
        { key: 'servers', pl: 'Serwery i dyski NAS', en: 'Servers & NAS', types: ['server', 'nas'], icon: [['rect', { x: 3, y: 3, width: 18, height: 7, rx: 1.5 }], ['rect', { x: 3, y: 14, width: 18, height: 7, rx: 1.5 }], ['path', { d: 'M7 6.5h.01M7 17.5h.01M11 6.5h6M11 17.5h6' }]] },
        { key: 'network', pl: 'Sprzęt sieciowy', en: 'Network equipment', types: ['network', 'switch', 'router', 'ap'], icon: [['rect', { x: 3, y: 14, width: 18, height: 6, rx: 1.5 }], ['path', { d: 'M7 14V9M12 14V6M17 14V9' }], ['circle', { cx: 12, cy: 5, r: 1 }]] },
        { key: 'other', pl: 'Nierozpoznane i inne', en: 'Unknown & other', types: ['unknown'], icon: [['circle', { cx: 12, cy: 12, r: 9 }], ['path', { d: 'M9.5 9a2.5 2.5 0 0 1 5 0c0 1.5-2.5 2-2.5 4M12 17h.01' }]] },
    ];

    function deviceTypeGroup(dev) {
        const raw = String(dev?.device_type || dev?.type || 'unknown').toLowerCase();
        return DEVICE_TYPE_GROUPS.find(g => g.types.includes(raw)) || DEVICE_TYPE_GROUPS.at(-1);
    }

    function makeHudIcon(shapes) {
        const ns = 'http://www.w3.org/2000/svg';
        const svg = document.createElementNS(ns, 'svg');
        svg.setAttribute('class', 'hub-hud-icon');
        svg.setAttribute('width', '26');
        svg.setAttribute('height', '26');
        svg.setAttribute('viewBox', '0 0 24 24');
        svg.setAttribute('fill', 'none');
        svg.setAttribute('stroke', 'currentColor');
        svg.setAttribute('stroke-width', '1.6');
        svg.setAttribute('stroke-linecap', 'round');
        svg.setAttribute('stroke-linejoin', 'round');
        svg.setAttribute('aria-hidden', 'true');
        for (const [tag, attrs] of shapes) {
            const node = document.createElementNS(ns, tag);
            for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, String(v));
            svg.append(node);
        }
        return svg;
    }

    function renderAllDevicesGrouped(devices) {
        const devHost = byId('hub-all-devices-grid');
        if (!devices.length) {
            devHost.replaceChildren(el('p', 'hub-muted', tr('Brak urządzeń pasujących do filtrów.', 'No devices match these filters.')));
            return;
        }

        const buckets = new Map();
        for (const g of DEVICE_TYPE_GROUPS) buckets.set(g.key, []);
        for (const d of devices) {
            const g = deviceTypeGroup(d);
            buckets.get(g.key).push(d);
        }

        const nonEmpty = DEVICE_TYPE_GROUPS.filter(g => (buckets.get(g.key) || []).length > 0);
        if (state.homeDeviceType !== 'all' && !nonEmpty.some(g => g.key === state.homeDeviceType)) {
            state.homeDeviceType = 'all';
        }

        const typeBar = el('div', 'hub-device-type-bar');
        const makeTypeChip = (key, label, count) => {
            const c = btn(`${label} (${count})`, 'hub-chip' + (state.homeDeviceType === key ? ' is-active' : ''), () => {
                state.homeDeviceType = key;
                renderAllDevicesGrouped(filteredDevices());
            });
            return c;
        };
        typeBar.append(makeTypeChip('all', tr('Wszystkie rodzaje', 'All types'), devices.length));
        for (const g of nonEmpty) {
            typeBar.append(makeTypeChip(g.key, tr(g.pl, g.en), buckets.get(g.key).length));
        }

        const visibleGroups = state.homeDeviceType === 'all'
            ? nonEmpty
            : nonEmpty.filter(g => g.key === state.homeDeviceType);

        const sections = visibleGroups.map(g => {
            const groupDevs = buckets.get(g.key);
            const onlineCount = groupDevs.filter(d => d.online && !d.blocked).length;
            const sec = el('section', 'hub-device-group');
            const head = el('div', 'hub-device-group-head');
            const titleWrap = el('div', 'hub-device-group-title');
            titleWrap.append(makeHudIcon(g.icon), el('h3', '', tr(g.pl, g.en)));
            const meta = el('div', 'hub-device-group-meta');
            meta.append(
                el('span', '', `${onlineCount} / ${groupDevs.length} ${tr('w sieci', 'online')}`),
                pill(String(groupDevs.length), 'neutral')
            );
            head.append(titleWrap, meta);

            const cardsGrid = el('div', 'hub-devices-grid');
            cardsGrid.append(...groupDevs.map(d => buildDeviceCard(d, { compact: false })));
            sec.append(head, cardsGrid);
            return sec;
        });

        devHost.replaceChildren(typeBar, ...sections);
    }

    function buildZoneColumn(z, devices, board) {
        const zid = normalizeZoneId(z.zone_id || z.id);
        const col = el('section', 'hub-zone-col');
        col.dataset.zoneId = zid;
        const onDragHover = e => {
            e.preventDefault();
            if (activeDrag && normalizeZoneId(activeDrag.fromZone) === zid) {
                if (e.dataTransfer) e.dataTransfer.dropEffect = 'none';
                col.classList.remove('is-drop-target');
                return;
            }
            if (e.dataTransfer) e.dataTransfer.dropEffect = 'move';
            col.classList.add('is-drop-target');
        };
        col.addEventListener('dragenter', onDragHover);
        col.addEventListener('dragover', onDragHover);
        col.addEventListener('dragleave', e => {
            if (!col.contains(e.relatedTarget)) {
                col.classList.remove('is-drop-target');
            }
        });
        col.addEventListener('drop', async e => {
            e.preventDefault();
            col.classList.remove('is-drop-target');
            board.classList.remove('is-board-dragging');
            all('.hub-zone-col.is-drop-target').forEach(c => c.classList.remove('is-drop-target'));
            const mac = e.dataTransfer?.getData('application/x-gadnet-mac')
                || e.dataTransfer?.getData('text/plain')
                || activeDrag?.mac;
            activeDrag = null;
            if (!mac) return;
            const draggedDev = state.devices.find(d => d.mac_address === mac);
            if (draggedDev && normalizeZoneId(draggedDev.zone) === zid) return;
            await moveDeviceWithUndo(mac, zid);
        });

        const head = el('div', 'hub-zone-col-head');
        const titleWrap = el('div');
        const titleBtn = btn('', 'hub-zone-col-title', () => openSheet({ type: 'zone', id: zid }));
        titleBtn.dataset.hubHint = ['trusted', 'iot', 'guest', 'quarantine'].includes(zid) ? `zone:${zid}` : 'zone:system';
        const dot = el('span', 'hub-zone-dot');
        dot.style.background = zoneColor(zid);
        titleBtn.append(
            dot,
            el('span', '', zoneLabel(zid)),
            el('span', 'hub-expert-only hub-tech-meta', z.subnet ? `${zid} · ${z.subnet}` : zid)
        );
        titleWrap.append(titleBtn, el('p', 'hub-zone-desc', zoneHint(zid)));

        const zDevs = devices.filter(d => normalizeZoneId(d.zone) === zid);
        const editBtn = btn(tr('Edytuj', 'Edit'), 'hub-btn hub-btn-xs hub-btn-ghost', () => openSheet({ type: 'zone', id: zid, edit: true }));
        editBtn.setAttribute('aria-label', tr(`Edytuj strefę ${zoneLabel(zid)}`, `Edit zone ${zoneLabel(zid)}`));
        head.append(titleWrap, el('div', 'hub-zone-col-tools', pill(String(zDevs.length), zid === 'quarantine' && zDevs.length ? 'warn' : 'neutral'), editBtn));

        const dropHint = el('div', 'hub-zone-drop-hint', tr(`Upuść tutaj → ${zoneLabel(zid)}`, `Drop here → ${zoneLabel(zid)}`));

        const itemsBox = el('div', 'hub-zone-items');
        if (!zDevs.length) {
            itemsBox.append(el('p', 'hub-muted', isExpertMode()
                ? tr('Przeciągnij tu urządzenie, aby je przenieść.', 'Drop a device here to move it.')
                : tr('Brak urządzeń w tej strefie. Aby przenieść tu sprzęt, użyj przycisku „Zmień” przy urządzeniu.', 'No devices in this zone. Use Change on any device to move it here.')));
        } else {
            itemsBox.append(...zDevs.map(d => buildDeviceCard(d, { compact: true })));
        }
        col.append(head, dropHint, itemsBox);
        return col;
    }

    function devicesWithoutColumn(devices, zones) {
        const shown = new Set(zones.map(z => normalizeZoneId(z.zone_id || z.id)));
        return devices.filter(d => !shown.has(normalizeZoneId(d.zone)));
    }

    function buildStrayColumn(devices) {
        const onlyNetwork = devices.every(d => d.switch_only);
        const title = onlyNetwork ? tr('Sprzęt sieciowy', 'Network equipment') : tr('Poza strefami', 'Outside the zones');
        const hint = onlyNetwork
            ? tr('Switche rozpoznane przez router', 'Switches the router recognised')
            : tr('Urządzenia bez strefy na tej tablicy', 'Devices without a zone on this board');
        return el('section', 'hub-zone-col',
            el('div', 'hub-zone-col-head',
                el('div', '', el('strong', 'hub-zone-col-title', title), el('p', 'hub-zone-desc', hint)),
                el('div', 'hub-zone-col-tools', pill(String(devices.length), 'neutral'))),
            el('div', 'hub-zone-items', ...devices.map(d => buildDeviceCard(d, { compact: true }))));
    }

    function renderHomeZonesView() {
        const devices = filteredDevices();

        const orderedZoneIds = ['quarantine', 'trusted', 'iot', 'guest', 'dmz', 'admin', 'infrastructure', 'isolation'];
        const zonesSorted = [...state.zones].sort((a, b) => {
            const ia = orderedZoneIds.indexOf(normalizeZoneId(a.zone_id || a.id));
            const ib = orderedZoneIds.indexOf(normalizeZoneId(b.zone_id || b.id));
            return (ia === -1 ? 99 : ia) - (ib === -1 ? 99 : ib);
        });

        const primaryIds = new Set(['trusted', 'iot', 'guest']);
        const hasQuarantineDevs = devices.some(d => normalizeZoneId(d.zone) === 'quarantine');
        if (hasQuarantineDevs) primaryIds.add('quarantine');

        const primaryZones = zonesSorted.filter(z => primaryIds.has(normalizeZoneId(z.zone_id || z.id)));
        const systemZones = zonesSorted.filter(z => !primaryIds.has(normalizeZoneId(z.zone_id || z.id)));

        const board = byId('hub-zone-board');
        const nodes = primaryZones.map(z => buildZoneColumn(z, devices, board));
        const strays = state.zones.length ? devicesWithoutColumn(devices, state.zones) : [];
        if (strays.length) nodes.push(buildStrayColumn(strays));

        if (systemZones.length) {
            const sysDevCount = systemZones.reduce(
                (sum, z) => sum + devices.filter(d => normalizeZoneId(d.zone) === normalizeZoneId(z.zone_id || z.id)).length,
                0
            );
            const dock = document.createElement('details');
            dock.className = 'hub-system-zones-dock';
            dock.id = 'hub-system-zones-dock';
            const hasSearchOrFilter = Boolean(state.homeSearch.trim()) || state.homeFilter !== 'all';
            if (isExpertMode() || (hasSearchOrFilter && sysDevCount > 0) || activeDrag) {
                dock.open = true;
            }
            const summary = document.createElement('summary');
            summary.dataset.hubHint = 'zone:system';
            summary.append(
                el('span', '', `${tr('Strefy systemowe i izolacja', 'System & isolation zones')}: ${systemZones.map(z => zoneLabel(z.zone_id || z.id)).join(', ')}`),
                pill(`${sysDevCount} ${tr('urz.', 'dev.')}`, 'neutral')
            );
            const sysGrid = el('div', 'hub-system-zones-grid');
            sysGrid.append(...systemZones.map(z => buildZoneColumn(z, devices, board)));
            dock.append(summary, sysGrid);
            nodes.push(dock);
        }
        board.replaceChildren(...nodes);

        const needle = state.homeSearch.trim().toLocaleLowerCase(lang);
        const people = state.users.filter(u => !needle || [u.display_name, u.username, u.email].some(v => String(v || '').toLocaleLowerCase(lang).includes(needle)));
        byId('hub-people-grid').replaceChildren(...people.map(u => {
            const card = el('article', 'hub-person-card');
            const name = u.display_name || u.username;
            const initials = name.split(/\s+/).slice(0, 2).map(w => w[0]).join('').toUpperCase();
            const head = el('div', 'hub-person-head');
            const meta = el('div');
            meta.append(
                el('strong', '', name),
                el('div', 'hub-muted', `${tr('Urządzenia', 'Devices')}: ${u.devices_count ?? 0}${u.has_schedule ? ' · ' + tr('Harmonogram', 'Schedule') : ''}`)
            );
            head.append(el('span', 'hub-person-avatar', initials), meta);

            const statusRow = el('div', 'hub-dev-actions');
            statusRow.append(
                u.internet_paused ? pill(tr('Internet wstrzymany', 'Internet paused'), 'danger')
                    : u.status === 'disabled' ? pill(tr('Konto wyłączone', 'Disabled'), 'warn')
                    : u.status === 'inactive' ? pill(tr('Nieaktywne', 'Inactive'), 'neutral')
                    : pill(tr('Dostęp aktywny', 'Active'), 'ok')
            );

            const btns = el('div', 'hub-person-actions');
            const profBtn = btn(tr('Profil →', 'Profile →'), 'hub-btn hub-btn-xs hub-btn-ghost', () => openSheet({ type: 'user', id: u.username }));
            profBtn.dataset.hubHint = 'person:profile';
            btns.append(profBtn);

            if (u.internet_paused) {
                const resumeBtn = btn(
                    tr('Wznów', 'Resume'),
                    'hub-btn hub-btn-xs hub-btn-ok-soft',
                    e => runAction(e.currentTarget, () => toggleUserInternet(u, false, null))
                );
                resumeBtn.setAttribute('aria-label', tr(`Wznów internet dla: ${name}`, `Resume internet for: ${name}`));
                resumeBtn.dataset.hubHint = 'person:resume';
                btns.append(resumeBtn);
            } else {
                const pWrap = el('div', 'hub-menu-wrap');
                const pMenu = el('div', 'hub-context-menu');
                pMenu.setAttribute('role', 'menu');
                pMenu.hidden = true;
                const pBtn = btn(tr('Wstrzymaj ▾', 'Pause ▾'), 'hub-btn hub-btn-xs hub-btn-danger-quiet', e => {
                    e.stopPropagation();
                    const opening = pMenu.hidden;
                    closeAllContextMenus(pMenu);
                    if (opening) {
                        const opts = [
                            [30, tr('30 minut', '30 minutes')],
                            [60, tr('1 godzina', '1 hour')],
                            [480, tr('Do jutra (8h)', 'Until tomorrow')],
                            [null, tr('Do odwołania', 'Until resumed')],
                        ];
                        pMenu.replaceChildren(
                            el('div', 'hub-context-menu-head', tr('Czas wstrzymania', 'Pause duration')),
                            ...opts.map(([mins, lbl]) => {
                                const mi = btn(lbl, 'hub-context-menu-item', () => {
                                    closeAllContextMenus();
                                    runAction(pBtn, () => toggleUserInternet(u, true, mins));
                                });
                                mi.setAttribute('role', 'menuitem');
                                return mi;
                            })
                        );
                    }
                    pMenu.hidden = !opening;
                    pBtn.setAttribute('aria-expanded', String(opening));
                });
                pBtn.setAttribute('aria-haspopup', 'menu');
                pBtn.setAttribute('aria-expanded', 'false');
                pBtn.setAttribute('aria-label', tr(`Wstrzymaj internet dla: ${name}`, `Pause internet for: ${name}`));
                pBtn.dataset.hubHint = 'person:pause';
                pWrap.append(pBtn, pMenu);
                btns.append(pWrap);
            }

            card.append(head, statusRow, btns);
            return card;
        }));

        renderAllDevicesGrouped(devices);
    }

    function parseScopeKey(key) {
        const [scope, ...rest] = String(key || 'global:').split(':');
        const target = rest.join(':') || null;
        if (scope === 'zone' && target) {
            const count = state.devices.filter(d => d.zone === target).length;
            return { scope: 'zone', target, label: `${tr('Strefa', 'Zone')}: ${zoneLabel(target)}`, deviceCount: count };
        }
        if (scope === 'user' && target) {
            const count = state.devices.filter(d => d.owner === target).length;
            return { scope: 'user', target, label: `${tr('Domownik', 'Person')}: ${ownerLabel(target)}`, deviceCount: count };
        }
        if (scope === 'device' && target) {
            return { scope: 'device', target: macKey(target), label: `${tr('Urządzenie', 'Device')}: ${deviceLabelByMac(target)}`, deviceCount: 1 };
        }
        return { scope: 'global', target: null, label: tr('Cały dom', 'Whole home'), deviceCount: state.devices.length };
    }

    function populateScopeSelect(sel, { includeGlobalCount = false } = {}) {
        const prev = sel.value;
        sel.replaceChildren(
            new Option(
                includeGlobalCount
                    ? `${tr('Cały dom', 'Whole home')} (${state.devices.length} ${tr('urz.', 'dev.')})`
                    : tr('Cały dom', 'Whole home'),
                'global:'
            )
        );
        const count = n => (includeGlobalCount ? ` (${n})` : '');
        const group = (label, options) => {
            if (!options.length) return;
            const node = el('optgroup', '', ...options);
            node.label = label;
            sel.append(node);
        };
        group(tr('Osoby', 'People'), state.users.map(u =>
            new Option(`${u.display_name || u.username}${count(state.devices.filter(d => d.owner === u.username).length)}`, `user:${u.username}`)));
        group(tr('Urządzenia', 'Devices'), householdDevices().map(d =>
            new Option(`${d.name || d.mac_address}${d.owner ? ` (${ownerLabel(d.owner)})` : ''}`, `device:${macKey(d.mac_address)}`)));
        group(tr('Strefy', 'Zones'), state.zones.map(z => {
            const zid = z.zone_id || z.id;
            return new Option(`${zoneLabel(zid)}${count(state.devices.filter(d => d.zone === zid).length)}`, `zone:${zid}`);
        }));
        return [...sel.options].some(o => o.value === prev) ? prev : 'global:';
    }

    const QUICK_CATEGORIES = [
        { id: 'social', pl: 'Media społecznościowe', en: 'Social media', descPl: 'TikTok, Instagram, Facebook, Snapchat, X, Reddit', descEn: 'TikTok, Instagram, Facebook, Snapchat, X, Reddit',
            list: {
                name: 'Home Hub: social media',
                domains: ['tiktok.com', 'tiktokv.com', 'tiktokcdn.com', 'tiktokcdn-us.com', 'byteoversea.com', 'musical.ly', 'instagram.com', 'cdninstagram.com',
                    'facebook.com', 'fbcdn.net', 'fb.com', 'threads.net', 'threads.com', 'snapchat.com', 'sc-cdn.net', 'x.com', 'twitter.com', 'twimg.com',
                    'pinterest.com', 'pinimg.com', 'reddit.com', 'redd.it', 'redditmedia.com', 'redditstatic.com', 'tumblr.com', 'vk.com', 'bereal.com'],
            } },
        { id: 'ads', pl: 'Reklamy i śledzenie', en: 'Ads & trackers', descPl: 'Reklamy na stronach (nie usuwa reklam w filmach na YouTube)', descEn: 'Website ads & trackers (not inside YouTube videos)',
            sources: [
                { catalogId: 'adguard-dns-filter', name: 'AdGuard DNS filter', url: 'https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt', format: 'adblock', category: 'advertising' },
            ] },
        { id: 'adult', pl: 'Treści dla dorosłych (18+)', en: 'Adult content (18+)', descPl: 'Blokuje znane strony dla dorosłych', descEn: 'Blocks known adult websites',
            sources: [
                { name: 'HaGeZi NSFW', url: 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/nsfw-onlydomains.txt', format: 'txt', category: 'adult' },
            ] },
        { id: 'gambling', pl: 'Hazard i zakłady', en: 'Gambling & betting', descPl: 'Blokuje kasyna online i bukmacherów', descEn: 'Blocks online casinos and betting sites',
            sources: [
                { name: 'HaGeZi Gambling mini', url: 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/gambling.mini-onlydomains.txt', format: 'txt', category: 'other' },
            ] },
        { id: 'malware', pl: 'Wirusy i phishing', en: 'Malware & phishing', descPl: 'Blokuje fałszywe banki i podejrzane linki (CERT.pl, KADhosts)', descEn: 'Blocks fake banks and scam links (CERT.pl, KADhosts)',
            sources: [
                { catalogId: 'cert-pl-warnings', name: 'CERT Polska warning list', url: 'https://hole.cert.pl/domains/v2/domains.txt', format: 'txt', category: 'security' },
                { catalogId: 'kadhosts', name: 'KADhosts - Polish scams', url: 'https://raw.githubusercontent.com/FiltersHeroes/KADhosts/master/KADhosts.txt', format: 'hosts', category: 'security' },
            ] },
    ];

    const matchesSourceDef = (src, def) => Boolean(def.catalogId && src.catalog_id === def.catalogId) || src.url === def.url;

    function isCategorySource(src) {
        return QUICK_CATEGORIES.some(cat => (cat.sources || []).some(def => matchesSourceDef(src, def)));
    }

    const BLOCK_REASONS = {
        ads: ['Reklamy i śledzenie', 'Ads & trackers', 'Reklamy na stronach i ukryte zbieranie danych', 'Website ads and hidden data collection'],
        security: ['Oszustwa i wirusy', 'Scams & malware', 'Fałszywe banki, wyłudzenia i zainfekowane strony', 'Fake banks, fraud and infected websites'],
        adult: ['Treści dla dorosłych (18+)', 'Adult content (18+)', '', ''],
        gambling: ['Hazard i zakłady', 'Gambling & betting', '', ''],
        productivity: ['Rozrywka i media społecznościowe', 'Entertainment & social media', '', ''],
        own: ['Strony zablokowane przez Ciebie', 'Websites you blocked', '', ''],
        conditional: ['Zasady czasowe i warunkowe', 'Timed and conditional rules', '', ''],
        safesearch: ['Bezpieczne wyszukiwanie', 'Safe search', 'Wyszukiwarki pokazują wyniki bez treści dla dorosłych', 'Search engines hide adult results'],
        other: ['Inne listy blokad', 'Other blocking lists', '', ''],
    };
    const BLOCK_CATEGORY_REASON = {
        advertising: 'ads', ads: 'ads', tracker: 'ads', tracking: 'ads',
        security: 'security', malware: 'security', phishing: 'security', ransomware: 'security', cryptojacking: 'security',
        adult: 'adult', mixed_adult: 'adult', gambling: 'gambling',
        productivity: 'productivity', social_networks: 'productivity', streaming: 'productivity', games: 'productivity',
        custom: 'own', everyone: 'own', safesearch: 'safesearch',
    };

    function blockListInfo(tag) {
        const reason = (key, note = '') => {
            const [pl, en, notePl, noteEn] = BLOCK_REASONS[key];
            return { label: tr(pl, en), note: note || tr(notePl, noteEn) };
        };
        const name = String(tag || '').replace(/^gadnet-/, '');
        const known = BLOCK_CATEGORY_REASON[name];
        if (known) return reason(known);
        if (name.startsWith('src-')) {
            const id = name.slice(4).replace(/(-as)?-(allow|block)$/, '');
            const src = (state.dns?.sources || []).find(item => [id, name.slice(4)].includes(String(item.source_id)));
            if (!src) return reason('other', tr('Lista, której nie ma już w ustawieniach', 'A list no longer in the settings'));
            const quick = QUICK_CATEGORIES.find(cat => (cat.sources || []).some(def => matchesSourceDef(src, def)));
            const key = { ads: 'ads', adult: 'adult', gambling: 'gambling', malware: 'security' }[quick?.id]
                || (src.category === 'custom' ? 'other' : BLOCK_CATEGORY_REASON[src.category]) || 'other';
            return reason(key, tr(`Lista: ${src.name}`, `List: ${src.name}`));
        }
        const scoped = /^(rpz|zone|user|device|role|policy)-(.+)$/.exec(name);
        if (scoped) {
            const [, scope, target] = scoped;
            if (scope === 'zone' || scope === 'rpz') return reason('own', target.startsWith('-') ? '' : tr(`Strefa: ${zoneLabel(target)}`, `Zone: ${zoneLabel(target)}`));
            if (scope === 'user' && state.users.some(u => u.username === target)) return reason('own', tr(`Osoba: ${ownerLabel(target)}`, `Person: ${ownerLabel(target)}`));
            const device = scope === 'device' && state.devices.find(d => macKey(d.mac_address).replace(/:/g, '') === target);
            return reason('own', device ? tr(`Urządzenie: ${device.name}`, `Device: ${device.name}`) : '');
        }
        if (name.startsWith('conditional')) return reason('conditional');
        return reason('other');
    }

    async function loadZoneDnsConfigs() {
        const rows = await Promise.all(state.zones.map(z => api.get(`/dns-filter/zones/${encodeURIComponent(z.zone_id || z.id)}`)));
        return rows.map(row => row.config);
    }

    const categorySources = cat => (state.dns?.sources || []).filter(src => (cat.sources || []).some(def => matchesSourceDef(src, def)));
    const categoryList = cat => (cat.list ? (state.dns?.named_lists || []).find(l => l.name === cat.list.name) : null) || null;

    function categoryCoverage(cat) {
        const cover = { home: false, zones: new Set(), users: new Set(), devices: new Set(), assignments: [] };
        const zoneIds = state.zones.map(z => normalizeZoneId(z.zone_id || z.id));
        const sources = categorySources(cat).filter(src => src.enabled !== false);
        const listId = categoryList(cat)?.list_id;
        for (const a of state.dns?.list_assignments || []) {
            if (a.enabled === false || a.action === 'allow') continue;
            if (!(listId && a.list_id === listId) && !sources.some(src => src.source_id === a.source_id)) continue;
            cover.assignments.push(a);
            if (a.scope === 'global') cover.home = true;
            else if (a.scope === 'zone') cover.zones.add(normalizeZoneId(a.target));
            else if (a.scope === 'user') cover.users.add(a.target);
            else if (a.scope === 'device') cover.devices.add(macKey(a.target));
        }
        for (const src of sources) {
            const using = (state.dns?.zone_configs || [])
                .filter(c => c.blacklist_enabled !== false && (c.enabled_sources || []).includes(src.source_id))
                .map(c => normalizeZoneId(c.zone_id));
            if (zoneIds.length && zoneIds.every(z => using.includes(z))) cover.home = true;
            using.forEach(z => cover.zones.add(z));
        }
        return cover;
    }

    function categoryActiveFor(cat, scopeInfo) {
        const cover = categoryCoverage(cat);
        if (scopeInfo.scope === 'zone') return cover.zones.has(normalizeZoneId(scopeInfo.target));
        if (scopeInfo.scope === 'user') return cover.users.has(scopeInfo.target);
        if (scopeInfo.scope === 'device') return cover.devices.has(scopeInfo.target);
        return cover.home;
    }

    function categoryCoveredBy(cover, scopeInfo) {
        if (!['user', 'device'].includes(scopeInfo.scope)) return null;
        if (cover.home) return 'global:';
        if (scopeInfo.scope !== 'device') return null;
        const device = deviceByMac(scopeInfo.target);
        if (device?.owner && cover.users.has(device.owner)) return `user:${device.owner}`;
        const zone = device?.zone ? normalizeZoneId(device.zone) : null;
        return zone && cover.zones.has(zone) ? `zone:${device.zone}` : null;
    }

    const assignmentBody = scopeInfo => ({
        scope: scopeInfo.scope === 'global' ? 'all' : scopeInfo.scope,
        action: 'block',
        zone_id: scopeInfo.scope === 'zone' ? scopeInfo.target : null,
        username: scopeInfo.scope === 'user' ? scopeInfo.target : null,
        device_uuid: scopeInfo.scope === 'device' ? scopeInfo.target : null,
        enabled: true,
    });

    async function ensureCategorySource(def) {
        const known = (state.dns?.sources || []).find(src => matchesSourceDef(src, def));
        if (known) return { id: known.source_id, fresh: known.enabled === false };
        if (def.catalogId) {
            const offered = view => (view?.sources || []).some(e => e.id === def.catalogId);
            let view = await api.get('/dns-filter/catalog').catch(() => null);
            if (!offered(view)) view = await api.post('/dns-filter/catalog/refresh').catch(() => null);
            if (offered(view)) {
                const res = await api.post(`/dns-filter/catalog/sources/${encodeURIComponent(def.catalogId)}/install`);
                return { id: res.source_id, fresh: true, created: true };
            }
        }
        const res = await api.post('/dns-filter/sources', {
            name: def.name, url: def.url, format: def.format, category: def.category, list_type: 'blacklist', refresh_interval_minutes: 1440,
        });
        return { id: res.source.source_id, fresh: true, created: true };
    }

    async function setSourceZones(sourceId, wants) {
        for (const cfg of await loadZoneDnsConfigs()) {
            const current = cfg.enabled_sources || [];
            const has = current.includes(sourceId);
            const want = Boolean(wants(normalizeZoneId(cfg.zone_id), has));
            if (has === want) continue;
            await api.put(`/dns-filter/zones/${encodeURIComponent(cfg.zone_id)}`, {
                enabled_sources: want ? [...current, sourceId] : current.filter(id => id !== sourceId),
            });
        }
    }

    const applySource = sourceId => api.put(`/dns-filter/sources/${encodeURIComponent(sourceId)}`, { enabled: true });

    async function enableCategory(cat, scopeInfo) {
        if (cat.list) {
            const list = categoryList(cat) || (await api.post('/dns-filter/lists', {
                name: cat.list.name, description: cat.en, list_type: 'blacklist', domains: cat.list.domains,
            })).list;
            await api.post('/dns-filter/list-assignments', { list_id: list.list_id, ...assignmentBody(scopeInfo) });
            return;
        }
        const zone = scopeInfo.scope === 'zone' ? normalizeZoneId(scopeInfo.target) : null;
        const errors = [];
        for (const def of cat.sources) {
            try {
                const { id, fresh, created } = await ensureCategorySource(def);
                await setSourceZones(id, (zoneId, has) => scopeInfo.scope === 'global' || zoneId === zone || (has && !fresh));
                if (['user', 'device'].includes(scopeInfo.scope)) await api.post('/dns-filter/list-assignments', { source_id: id, ...assignmentBody(scopeInfo) });
                if (!created || scopeInfo.scope !== 'global') await applySource(id);
            } catch (err) {
                errors.push(err);
            }
        }
        if (errors.length === cat.sources.length) throw errors[0];
    }

    async function disableCategory(cat, scopeInfo) {
        const zone = scopeInfo.scope === 'zone' ? normalizeZoneId(scopeInfo.target) : null;
        const own = a => a.scope === scopeInfo.scope && (scopeInfo.scope === 'global'
            || (scopeInfo.scope === 'zone' ? normalizeZoneId(a.target) === zone
                : scopeInfo.scope === 'device' ? macKey(a.target) === scopeInfo.target : a.target === scopeInfo.target));
        const { assignments } = categoryCoverage(cat);
        const gone = assignments.filter(own);
        for (const a of gone) await api.del(`/dns-filter/list-assignments/${encodeURIComponent(a.assignment_id)}`);
        if (['user', 'device'].includes(scopeInfo.scope)) return;
        for (const src of categorySources(cat).filter(item => item.enabled !== false)) {
            const stillAssigned = assignments.some(a => a.source_id === src.source_id && !gone.includes(a));
            if (scopeInfo.scope === 'global' && !stillAssigned) {
                await api.put(`/dns-filter/sources/${encodeURIComponent(src.source_id)}`, { enabled: false });
                continue;
            }
            await setSourceZones(src.source_id, (zoneId, has) => has && scopeInfo.scope === 'zone' && zoneId !== zone);
            await applySource(src.source_id);
        }
    }

    let categoryPollTimer = 0;
    function followCategoryDownloads(triesLeft = 10) {
        clearTimeout(categoryPollTimer);
        const pending = (state.dns?.sources || []).some(src => isCategorySource(src) && src.enabled !== false && !src.domain_count && !src.last_error);
        if (!pending || triesLeft <= 0) return;
        categoryPollTimer = setTimeout(async () => {
            try {
                applyResults({ dns: await loadDnsState() });
                if (state.activeView === 'rules') renderRulesView();
            } catch (_) { }
            followCategoryDownloads(triesLeft - 1);
        }, 6000);
    }

    function renderRulesView() {
        const siteScopeSel = byId('hub-quick-site-scope');
        const prevSiteScope = populateScopeSelect(siteScopeSel);
        siteScopeSel.value = prevSiteScope;

        const catScopeSel = byId('hub-cat-scope');
        populateScopeSelect(catScopeSel, { includeGlobalCount: true });
        if (![...catScopeSel.options].some(o => o.value === state.rulesCatScope)) {
            state.rulesCatScope = 'global:';
        }
        catScopeSel.value = state.rulesCatScope;
        const scopeInfo = parseScopeKey(state.rulesCatScope);
        byId('hub-cat-scope-summary').textContent = `${tr('Dotyczy', 'Applies to')}: ${scopeInfo.label} · ${scopeInfo.deviceCount} ${tr('urz.', 'dev.')}`;

        const condRules = state.dns?.conditional_rules || [];
        const catHost = byId('hub-category-toggles');
        catHost.replaceChildren(...QUICK_CATEGORIES.map(cat => {
            const cover = categoryCoverage(cat);
            const activeForScope = categoryActiveFor(cat, scopeInfo);
            const otherActiveLabels = (cover.home
                ? (scopeInfo.scope === 'global' ? [] : ['global:'])
                : [...cover.zones].map(z => `zone:${z}`)
            ).concat([...cover.users].map(u => `user:${u}`), [...cover.devices].map(m => `device:${m}`))
                .filter(key => key !== `${scopeInfo.scope}:${scopeInfo.scope === 'zone' ? normalizeZoneId(scopeInfo.target) : scopeInfo.target || ''}`)
                .map(key => parseScopeKey(key).label);
            const coveredBy = activeForScope ? null : categoryCoveredBy(cover, scopeInfo);
            const liveSources = categorySources(cat).filter(src => src.enabled !== false);

            const card = el('div', 'hub-cat-card' + (activeForScope || coveredBy ? ' is-on' : ''));
            card.dataset.hubHint = `cat:${cat.id}`;
            const head = el('div', 'hub-cat-card-head');
            const text = el('div');
            text.append(el('strong', '', tr(cat.pl, cat.en)), el('small', '', tr(cat.descPl, cat.descEn)));

            const sw = el('button', 'hub-switch');
            sw.type = 'button';
            sw.setAttribute('role', 'switch');
            sw.setAttribute('aria-checked', String(activeForScope || Boolean(coveredBy)));
            sw.disabled = Boolean(coveredBy);
            sw.setAttribute('aria-label', `${tr(cat.pl, cat.en)} — ${scopeInfo.label}`);
            const track = el('span', 'hub-switch-track');
            track.append(el('span', 'hub-switch-thumb'));
            sw.append(track);
            sw.addEventListener('click', () => runAction(sw, async () => {
                if (activeForScope) await disableCategory(cat, scopeInfo);
                else await enableCategory(cat, scopeInfo);
                await refreshAll();
                toast(
                    !activeForScope
                        ? tr(`Włączono „${cat.pl}” dla: ${scopeInfo.label}`, `Enabled "${cat.en}" for: ${scopeInfo.label}`)
                        : tr(`Wyłączono „${cat.pl}” dla: ${scopeInfo.label}`, `Disabled "${cat.en}" for: ${scopeInfo.label}`)
                );
                followCategoryDownloads();
            }));
            head.append(text, sw);

            const impact = el('div', 'hub-cat-impact');
            if (activeForScope) {
                impact.append(
                    pill(`${tr('Aktywne', 'Active')}: ${scopeInfo.label}`, 'ok'),
                    el('span', '', tr(`Chroni ${scopeInfo.deviceCount} urz.`, `Covers ${scopeInfo.deviceCount} dev.`))
                );
                if (liveSources.length && !liveSources.some(src => src.domain_count)) {
                    impact.append(liveSources.every(src => src.last_error)
                        ? pill(tr('Nie udało się pobrać listy', 'List download failed'), 'warn')
                        : pill(tr('Pobieram listę…', 'Downloading the list…'), 'info'));
                }
            } else if (coveredBy) {
                impact.append(
                    pill(`${tr('Działa przez', 'Covered by')}: ${parseScopeKey(coveredBy).label}`, 'ok'),
                    btn(tr('Pokaż to ustawienie', 'Show that setting'), 'hub-btn hub-btn-xs hub-btn-ghost', () => {
                        state.rulesCatScope = coveredBy;
                        renderRulesView();
                    })
                );
            } else {
                impact.append(pill(`${tr('Wyłączone dla', 'Off for')}: ${scopeInfo.label}`, 'neutral'));
            }
            if (otherActiveLabels.length && !coveredBy) {
                impact.append(pill(`${tr('Włączone też w', 'Also active in')}: ${otherActiveLabels.join(', ')}`, 'info'));
            }

            card.append(head, impact);
            return card;
        }));

        const condHost = byId('hub-cond-toggles');
        const activeConds = (state.dns?.conditional_activations || []).filter(a => a.status === 'active');
        const condNodes = [];
        if (activeConds.length) {
            const summary = activeConds.slice(0, 2).map(a => {
                const who = a.username ? ownerLabel(a.username) : a.device_mac ? deviceLabelByMac(a.device_mac)
                    : state.devices.find(d => d.ip_address === a.source_ip)?.name;
                return `${who ? `${who}: ` : ''}${formatConditionalRuleMeta(a).activeText(a.trigger_domain)}`;
            }).join(' · ');
            condNodes.push(el('div', 'hub-live-shield-banner', pill(tr('Aktywna tarcza teraz', 'Live shield active'), 'warn'), el('span', '', summary)));
        }
        condNodes.push(el('div', 'hub-shield-grid',
            ...[...(bankingShield() ? [] : [{ name: 'Banking Protection', enabled: false }]), ...condRules.filter(isShield)].map(buildShieldCard)));
        condHost.replaceChildren(...condNodes);

        const safeRow = panelRow(tr('Bezpieczne wyszukiwanie i YouTube', 'Safe search and YouTube'), { text: tr('Ukrywa treści dla dorosłych w wynikach wyszukiwania.', 'Hides adult content in search results.') }, tr('Ustaw', 'Set up'), () => openSheet({ type: 'wizard', id: 'safe-search' }));
        safeRow.dataset.hubHint = 'rules:safe-search';
        const aiRow = panelRow(tr('ChatGPT i inne usługi AI', 'ChatGPT and other AI services'), { text: tr('Zdecyduj, kto może z nich korzystać.', 'Decide who may use them.') }, tr('Ustaw', 'Set up'), () => openSheet({ type: 'wizard', id: 'ai-access' }));
        aiRow.dataset.hubHint = 'rules:ai-access';
        byId('hub-more-protection').replaceChildren(safeRow, aiRow);

        const recipesHost = byId('hub-recipes-grid');
        recipesHost.replaceChildren(...window.GadnetHubWizards.POLICY_RECIPES.map(rec => {
            const card = btn('', 'hub-recipe-card', () => openSheet({ type: 'wizard', id: 'policy-recipe', recipeId: rec.id }));
            card.dataset.hubHint = `recipe:${rec.id}`;
            card.append(el('strong', '', tr(rec.titlePl, rec.titleEn)), el('small', '', tr(rec.descPl, rec.descEn)));
            return card;
        }));

        const rules = state.access?.rules || [];
        const rulesHost = byId('hub-active-rules-list');
        if (!rules.length) {
            rulesHost.replaceChildren(el('p', 'hub-muted', tr('Brak aktywnych polityk dostępu.', 'No active access policies.')));
        } else {
            const roleLabels = { child: tr('Dzieci', 'Children'), guest: tr('Goście', 'Guests'), user: tr('Domownicy', 'Members'), admin: tr('Administratorzy', 'Admins') };
            rulesHost.replaceChildren(...rules.map(rule => {
                const row = el('div', 'hub-list-row' + (rule.enabled === false ? ' hub-rule-disabled' : ''));
                const main = el('div', 'hub-list-row-main');
                const targetText = rule.scope === 'zone' ? zoneLabel(rule.target)
                    : rule.scope === 'user' ? ownerLabel(rule.target)
                    : rule.scope === 'device' ? deviceLabelByMac(rule.target)
                    : rule.scope === 'role' ? `${tr('Rola', 'Role')}: ${roleLabels[rule.target] || rule.target}`
                    : rule.target;
                const modeLabel = rule.mode === 'block_all' ? tr('Blokada internetu', 'Internet blocked')
                    : rule.mode === 'allowlist' ? tr('Tylko wybrane strony', 'Approved services only')
                    : tr('Pełny dostęp', 'Full access');
                const schedTxt = window.GadnetHubWizards.formatScheduleSummary(rule.schedule, tr);
                const expertRules = isExpertMode();
                const ruleTitle = expertRules ? (rule.note || `${modeLabel} — ${targetText}`) : `${modeLabel} — ${targetText}`;
                const ruleSub = expertRules
                    ? `${targetText} · ${rule.schedule ? schedTxt : modeLabel}`
                    : `${rule.schedule ? schedTxt : tr('Przez cały czas', 'All the time')}${rule.note ? ` · „${rule.note}”` : ''}`;
                main.append(
                    el('strong', '', ruleTitle),
                    el('small', '', ruleSub),
                    el('span', 'hub-expert-block hub-tech-meta', `${rule.scope}:${rule.target} · ${rule.mode} · ID ${rule.rule_id}`)
                );
                if (rule.mode === 'allowlist') {
                    const allowed = (state.access?.profiles || []).filter(p => (rule.profiles || []).includes(p.profile_id));
                    main.append(...allowed.map(p => window.GadnetHubWizards.profileSummary(state.access, p, tr)));
                    if (allowed.length) main.append(window.GadnetHubWizards.profilesLink(tr));
                }
                if (rule.schedule && window.GadnetHubCharts?.renderDayTimeline24h) {
                    const tlBox = el('div');
                    window.GadnetHubCharts.renderDayTimeline24h(tlBox, [rule], {
                        tr,
                        editable: expertRules,
                        onSaveRange: (startHHMM, endHHMM, btnEl) => runAction(btnEl, () => saveRuleScheduleHours(rule, startHHMM, endHHMM)),
                    });
                    main.append(tlBox);
                }
                const actions = el('div', 'hub-list-row-actions');
                if (rule.enabled === false) actions.append(pill(tr('Wyłączona', 'Paused'), 'neutral'));
                if (rule.learn) actions.append(pill(tr('Tylko podgląd', 'Preview only'), 'info'));
                if (findEveningBlockRule([rule])) {
                    actions.append(btn(tr('+30 min dziś', '+30m today'), 'hub-btn hub-btn-xs hub-btn-ghost', e => runAction(e.currentTarget, () => bonus30MinutesToday(rule))));
                }
                const sw = el('button', 'hub-switch');
                sw.type = 'button';
                sw.setAttribute('role', 'switch');
                sw.setAttribute('aria-checked', String(Boolean(rule.enabled)));
                sw.setAttribute('aria-label', rule.note || targetText);
                const track = el('span', 'hub-switch-track');
                track.append(el('span', 'hub-switch-thumb'));
                sw.append(track);
                sw.addEventListener('click', () => runAction(sw, async () => {
                    await api.put('/internet-access/rules', internetRulePayload(rule, { enabled: !rule.enabled }));
                    await refreshAll();
                }));
                const editBtn = btn(tr('Edytuj', 'Edit'), 'hub-btn hub-btn-sm hub-btn-ghost', () => {
                    openSheet({ type: 'edit-rule', id: rule.rule_id });
                });
                const delBtn = btn(tr('Usuń', 'Delete'), 'hub-btn hub-btn-sm hub-btn-ghost', e => runAction(e.currentTarget, async () => {
                    await api.del(`/internet-access/rules/${encodeURIComponent(rule.rule_id)}`);
                    await refreshAll();
                    toast(tr('Usunięto politykę', 'Policy removed'));
                }));
                actions.append(sw, editBtn, delBtn);
                row.append(main, actions);
                return row;
            }));
        }

        const domains = state.dns?.domains || [];
        const domHost = byId('hub-blocked-domains-list');
        if (!domains.length) {
            domHost.replaceChildren(el('p', 'hub-muted', tr('Brak ręcznie dodanych stron.', 'No custom website rules yet.')));
        } else {
            domHost.replaceChildren(...domains.map(dom => {
                const row = el('div', 'hub-list-row');
                const main = el('div', 'hub-list-row-main');
                const isAllow = dom.list_type === 'whitelist';
                const scopeLabel = dom.scope === 'zone' || (dom.zone_id && dom.scope !== 'user')
                    ? `${tr('Strefa', 'Zone')}: ${zoneLabel(dom.zone_id || dom.target)}`
                    : dom.scope === 'user' || dom.username
                    ? `${tr('Osoba', 'Person')}: ${ownerLabel(dom.username || dom.target)}`
                    : dom.scope === 'device'
                    ? `${tr('Urządzenie', 'Device')}: ${deviceLabelByMac(dom.target)}`
                    : tr('Cały dom', 'Whole home');
                main.append(
                    el('strong', '', dom.domain),
                    el('small', '', `${isAllow ? tr('Dozwolona', 'Allowed') : tr('Zablokowana', 'Blocked')} · ${scopeLabel}${dom.comment ? ' · ' + dom.comment : ''}`)
                );
                const actions = el('div', 'hub-list-row-actions');
                actions.append(
                    pill(isAllow ? tr('Wyjątek', 'Allowed') : tr('Blokada', 'Blocked'), isAllow ? 'ok' : 'danger'),
                    btn(tr('Usuń', 'Remove'), 'hub-btn hub-btn-sm hub-btn-ghost', e => runAction(e.currentTarget, async () => {
                        await hubApi.removeSiteRule(dom);
                        await refreshAll();
                        toast(tr(`Usunięto regułę dla ${dom.domain}`, `Removed rule for ${dom.domain}`));
                    }))
                );
                row.append(main, actions);
                return row;
            }));
        }
    }

    function formatBytesShort(bytes) {
        const b = Number(bytes || 0);
        if (b >= 1024 * 1024 * 1024) return `${(b / (1024 * 1024 * 1024)).toFixed(2)} GB`;
        if (b >= 1024 * 1024) return `${Math.round(b / (1024 * 1024))} MB`;
        if (b >= 1024) return `${Math.round(b / 1024)} KB`;
        return `${b} B`;
    }

    // Several names of one service, as people call it.
    const SERVICE_NAMES = [
        [/(^|\.)(youtube\.com|googlevideo\.com|ytimg\.com|youtu\.be)$/, 'YouTube'],
        [/(^|\.)(netflix\.com|nflxvideo\.net|nflximg\.net)$/, 'Netflix'],
        [/(^|\.)(facebook\.com|fbcdn\.net|facebook\.net)$/, 'Facebook'],
        [/(^|\.)(instagram\.com|cdninstagram\.com)$/, 'Instagram'],
        [/(^|\.)(whatsapp\.net|whatsapp\.com)$/, 'WhatsApp'],
        [/(^|\.)(tiktok\.com|tiktokcdn\.com|tiktokv\.com)$/, 'TikTok'],
        [/(^|\.)(spotify\.com|scdn\.co|spotifycdn\.com)$/, 'Spotify'],
        [/(^|\.)(icloud\.com|icloud-content\.com|apple\.com|aaplimg\.com|mzstatic\.com)$/, 'Apple'],
        [/(^|\.)(google\.com|googleapis\.com|gstatic\.com|googleusercontent\.com|1e100\.net|dns\.google)$/, 'Google'],
        [/(^|\.)(microsoft\.com|windowsupdate\.com|office\.com|live\.com|msedge\.net|azure\.com|windows\.net)$/, 'Microsoft'],
        [/(^|\.)(steamcontent\.com|steampowered\.com|steamserver\.net|steamstatic\.com)$/, 'Steam'],
        [/(^|\.)(amazonaws\.com|cloudfront\.net|amazon\.com)$/, 'Amazon'],
        [/(^|\.)(akamaitechnologies\.com|akamaiedge\.net|akamaized\.net|cloudflare\.com|fastly\.net|fastlylb\.net)$/, ''],
    ];

    function destinationServiceName(item) {
        const domain = String(item.domain || '').toLowerCase().replace(/\.$/, '');
        if (!domain || domain === item.ip) return '';
        const known = SERVICE_NAMES.find(([re]) => re.test(domain));
        if (known) return known[1];
        const digits = String(item.ip || '').split(/[.:]/).filter(Boolean);
        if (digits.length === 4 && digits.filter(part => domain.split(/[^0-9]+/).includes(part)).length >= 3) return '';
        return domain.replace(/^www\./, '');
    }

    function topServices(limit = 5) {
        const names = new Set();
        let unnamed = 0;
        for (const item of state.trafficDestinations?.items || []) {
            if (item.class && item.class !== 'internet') continue;
            const name = destinationServiceName(item);
            if (name) names.add(name);
            else unnamed += 1;
        }
        return { names: [...names].slice(0, limit), unnamed };
    }

    function internetUsers(limit = 5) {
        return (state.trafficDestinations?.top_talkers || []).filter(t => t.total_bytes > 0).slice(0, limit).map(t => {
            const device = state.devices.find(d => macKey(d.mac_address) === macKey(t.device_id));
            return { device, name: device?.name || t.identity?.name || tr('Nieznane urządzenie', 'Unknown device'), bytes: t.total_bytes };
        });
    }

    function internetUsersSteps() {
        const users = internetUsers(4);
        if (!users.length) return el('p', 'hub-muted', tr('Router nie policzył jeszcze ruchu z ostatniej doby.', 'The router has not counted any traffic for the last day yet.'));
        return el('div', 'hub-verdict-steps', ...users.map(u =>
            el('div', 'hub-verdict-step', el('strong', '', u.name), el('span', 'hub-muted', formatBytesShort(u.bytes)))));
    }

    const USE_COLORS = ['#4470d6', '#2a8a8a', '#c07a10', '#9566c7', '#7c879b'];

    function servicesLine() {
        const { names, unnamed } = topServices();
        if (!names.length && !unnamed) return null;
        return el('div', 'hub-traffic-row',
            el('strong', '', tr('Z czym łączono się najwięcej', 'Most used websites and services')),
            names.length
                ? el('div', 'hub-tag-list', ...names.map(name => el('span', 'hub-pill-tag', name)))
                : el('small', 'hub-muted', tr('Router widzi tylko adresy serwerów, bez nazw stron. Znajdziesz je w szczegółach.', 'The router sees server addresses only, not website names. You will find them in the details.'))
        );
    }

    function renderInternetUse() {
        const box = byId('hub-stats-internet-use');
        const traffic = state.trafficDestinations;
        const users = internetUsers();
        if (!users.length) {
            box.replaceChildren(el('p', 'hub-muted', !traffic
                ? tr('Wczytuję dane…', 'Loading…')
                : traffic.enabled === false
                    ? tr('Liczenie ruchu urządzeń jest wyłączone.', 'Counting device traffic is turned off.')
                    : tr('Router nie policzył jeszcze ruchu z ostatniej doby.', 'The router has not counted any traffic for the last day yet.')));
            return;
        }
        const chart = el('div');
        const total = (traffic.summary?.total_bytes_in || 0) + (traffic.summary?.total_bytes_out || 0);
        const rest = total - users.reduce((sum, u) => sum + u.bytes, 0);
        const segments = users.map((u, idx) => ({ id: u.device?.mac_address || u.name, label: u.name, value: u.bytes, color: USE_COLORS[idx], device: u.device }));
        if (rest > total * 0.01) segments.push({ id: 'rest', label: tr('Pozostałe urządzenia', 'Other devices'), value: rest, color: '#7c879b' });
        window.GadnetHubCharts.renderBarBreakdown(chart, segments, {
            formatValue: (value, pct) => `${formatBytesShort(value)} · ${Math.round(pct)}%`,
            onSelect: seg => seg.device && openSheet({ type: 'device', id: seg.device.mac_address }),
            selectable: seg => Boolean(seg.device),
        });
        box.replaceChildren(chart, ...[servicesLine()].filter(Boolean));
    }

    function renderAiUse(ai) {
        const box = byId('hub-stats-ai-use');
        const total = Number(ai.queries_today) || 0;
        if (!total) {
            box.replaceChildren(el('p', 'hub-muted', ai.unavailable
                ? tr('Nie udało się odczytać użycia AI.', 'AI use could not be read.')
                : ai.enabled === false
                    ? tr('Liczenie użycia AI jest wyłączone.', 'Counting AI use is turned off.')
                    : tr('Dziś nikt w domu nie korzystał z usług AI.', 'Nobody at home has used AI services today.')));
            return;
        }
        const API_OF = { 'OpenAI API': 'ChatGPT', 'Anthropic API': 'Claude', 'Gemini API': 'Gemini' };
        const segments = (ai.top_services || []).map((s, idx) => ({
            id: s.id || s.name,
            label: API_OF[s.name] ? tr(`${API_OF[s.name]} w innych programach`, `${API_OF[s.name]} inside other apps`) : s.name,
            value: Number(s.queries) || 0,
            note: s.blocked ? tr('Część połączeń zablokowana', 'Some connections were blocked') : '',
            color: USE_COLORS[idx % USE_COLORS.length],
        }));
        const rest = total - segments.reduce((sum, s) => sum + s.value, 0);
        if (rest > 0) segments.push({ id: 'rest', label: tr('Inne usługi AI', 'Other AI services'), value: rest, color: '#7c879b' });
        const chart = el('div');
        window.GadnetHubCharts.renderBarBreakdown(chart, segments, {
            formatValue: (value, pct) => {
                const share = pct < 1 ? '<1%' : `${Math.round(pct)}%`;
                return isExpertMode() ? `${value} · ${share}` : share;
            },
        });
        const blocked = Number(ai.blocked_today) || 0;
        const facts = [
            ai.devices ? `${tr('Urządzenia korzystające z AI', 'Devices using AI')}: ${ai.devices}` : '',
            blocked ? `${tr('Zablokowane połączenia', 'Blocked connections')}: ${blocked}` : tr('Nic nie zablokowano', 'Nothing was blocked'),
        ].filter(Boolean);
        box.replaceChildren(chart, el('p', 'hub-muted hub-use-facts', facts.join(' · ')));
    }

    function resolveEventDeviceMac(ev) {
        if (ev.mac) return ev.mac;
        const devName = String(ev.device || '').trim().toLowerCase();
        const sourceIp = String(ev.source || ev.ip_address || '').trim();
        for (const d of state.devices) {
            if (sourceIp && d.ip_address === sourceIp) return d.mac_address;
            if (devName && String(d.name || '').toLowerCase() === devName) return d.mac_address;
        }
        return null;
    }

    function renderStatsView() {
        const dns = state.dashboard?.dns_summary || {};
        const ai = state.dashboard?.ai_summary || {};
        const totalBlocked = dns.blocked_24h ?? state.dnsStats?.blocked_24h ?? 0;
        const totalQueries = dns.queries_24h ?? state.dnsStats?.queries_24h ?? 0;
        const expertStats = isExpertMode();
        byId('hub-stats-blocked-total').textContent = expertStats ? `${totalBlocked} / ${totalQueries}` : String(totalBlocked);
        byId('hub-stats-blocked-caption').textContent = expertStats
            ? tr('zablokowane / wszystkie zapytania', 'blocked / all queries')
            : tr(`zablokowanych z ${totalQueries} połączeń`, `blocked of ${totalQueries} lookups`);
        const statsChecks = state.dashboard?.health_checks?.checks || {};
        const sickCount = Object.values(statsChecks).filter(v => v && v.status !== 'healthy').length;
        byId('hub-stats-summary').replaceChildren(
            el('strong', '', sickCount
                ? tr(`Przez ostatnią dobę router zatrzymał ${totalBlocked} niechcianych połączeń. ${sickCount} ${plForm(sickCount, 'usługa wymaga', 'usługi wymagają', 'usług wymaga')} sprawdzenia — szczegóły w „Kondycji routera”.`,
                    `In the last 24 hours the router stopped ${totalBlocked} unwanted connections. ${sickCount} service(s) need a look — see Router health.`)
                : tr(`Przez ostatnią dobę router zatrzymał ${totalBlocked} niechcianych połączeń. Wszystko działa.`,
                    `In the last 24 hours the router stopped ${totalBlocked} unwanted connections. Everything works.`)),
            el('small', 'hub-muted', tr('Większość to reklamy i śledzenie — nie musisz nic robić.', 'Most of them are ads and trackers — nothing to do.'))
        );

        const dnsTimeline = Array.isArray(state.dnsStats?.timeline) ? state.dnsStats.timeline : [];
        let trendBlocked = [];
        let trendTraffic = [];
        if (dnsTimeline.length >= 2) {
            const step = Math.max(1, Math.floor(dnsTimeline.length / 12));
            const sampled = dnsTimeline.filter((_, idx) => idx % step === 0 || idx === dnsTimeline.length - 1);
            trendBlocked = sampled.map(pt => ({
                label: pt.t ? formatTimeShort(new Date(pt.t * 1000).toISOString()) : '',
                v: Number(pt.blocked ?? 0),
            }));
            trendTraffic = sampled.map(pt => ({
                label: pt.t ? formatTimeShort(new Date(pt.t * 1000).toISOString()) : '',
                v: Math.round((Number(pt.queries ?? 0) / 10) * 10) / 10,
            }));
        } else {
            const mBlocked = state.metrics?.series?.threats_blocked || [];
            const mQps = state.metrics?.series?.dns_qps || [];
            trendBlocked = mBlocked.slice(-16).map(pt => ({
                label: pt.t ? formatTimeShort(new Date(pt.t * 1000).toISOString()) : '',
                v: Number(pt.v ?? 0),
            }));
            if (mQps.length === mBlocked.length && mQps.length >= 2) {
                trendTraffic = mQps.slice(-16).map(pt => ({
                    label: pt.t ? formatTimeShort(new Date(pt.t * 1000).toISOString()) : '',
                    v: Math.round(Number(pt.v ?? 0) * 10) / 10,
                }));
            }
        }
        window.GadnetHubCharts.renderTrendChart(byId('hub-chart-traffic'), trendBlocked, {
            color: '#d2473a',
            secondaryPoints: trendTraffic,
            secondaryColor: '#4470d6',
            primaryLabel: tr('Zablokowane', 'Blocked'),
            secondaryLabel: dnsTimeline.length >= 2
                ? (expertStats ? tr('Zapytania (×10)', 'Queries (×10)') : tr('Wszystkie połączenia (×10)', 'All lookups (×10)'))
                : (expertStats ? tr('Tempo DNS (zap./s)', 'DNS QPS') : tr('Tempo ruchu', 'Traffic rate')),
            showHud: true,
            peakLabel: tr('Szczyt blokad', 'Peak blocks'),
            avgLabel: tr('Średnia', 'Avg'),
            nowLabel: tr('Ostatni', 'Latest'),
            emptyText: tr('Brak wystarczającej historii ruchu do narysowania wykresu.', 'Not enough traffic history yet.'),
            ariaLabel: tr('Aktywność sieci i zablokowane zagrożenia w ciągu 24 godzin', 'Network activity and blocked threats over 24 hours'),
        });

        const listColors = ['#4470d6', '#2a8a8a', '#d2473a', '#c07a10', '#9566c7'];
        const byReason = new Map();
        for (const entry of state.dnsStats?.blocked_by_list || []) {
            const info = blockListInfo(entry.list);
            const seg = byReason.get(info.label) || { id: info.label, label: info.label, value: 0, notes: new Set() };
            seg.value += Number(entry.count ?? 0);
            if (info.note) seg.notes.add(info.note);
            if (expertStats) seg.notes.add(entry.list);
            byReason.set(info.label, seg);
        }
        const catSegments = [...byReason.values()].map((seg, idx) => ({
            ...seg,
            note: [...seg.notes].join(' · '),
            color: listColors[idx % listColors.length],
        }));
        window.GadnetHubCharts.renderBarBreakdown(byId('hub-chart-categories'), catSegments, {
            otherLabel: count => tr(`Pozostałe (${count})`, `Other (${count})`),
            maxItems: 5,
            showPercent: true,
        });

        renderInternetUse();
        renderAiUse(ai);

        const topHost = byId('hub-stats-top-domains');
        const topList = dns.top_blocked || state.dnsStats?.top_blocked || [];
        if (!topList.length) {
            topHost.replaceChildren(el('p', 'hub-muted', tr('Brak zablokowanych domen w ostatnich 24h.', 'No blocked domains in the last 24h.')));
        } else {
            topHost.replaceChildren(...topList.map(item => {
                const row = el('div', 'hub-list-row');
                const main = el('div', 'hub-list-row-main');
                main.append(el('strong', '', item.domain), el('small', '', `${tr('Zatrzymano prób', 'Blocked attempts')}: ${item.count}`));
                const allowBtn = btn(tr('Odblokuj (wyjątek)', 'Allow domain'), 'hub-btn hub-btn-sm hub-btn-ghost', e => runAction(e.currentTarget, async () => {
                    const added = await hubApi.addSiteRule(item.domain, 'whitelist', 'global:', tr('Dodano ze statystyk', 'Allowed from stats'));
                    await refreshAll();
                    const created = added?.domain || (state.dns?.domains || []).find(d => d.domain === item.domain && d.list_type === 'whitelist');
                    toast(
                        tr(`Dodano ${item.domain} do wyjątków dla całego domu`, `Allowed ${item.domain} for the whole home`),
                        created ? async () => {
                            await hubApi.removeSiteRule(created);
                            await refreshAll();
                        } : null
                    );
                }));
                allowBtn.dataset.hubHint = 'stats:unblock-domain';
                row.append(main, allowBtn);
                return row;
            }));
        }

        const env = state.dashboard?.environment || {};
        const sys = state.dashboard?.system_info || {};
        const crypto = state.dashboard?.crypto_summary || {};
        const sec = state.dashboard?.security_summary || {};
        const tempRaw = env.cpu_temp_c ?? sys.cpu_temperature?.celsius;
        const hasTemp = tempRaw !== null && tempRaw !== undefined && Number.isFinite(Number(tempRaw));
        const temp = hasTemp ? Number(tempRaw) : null;
        byId('hub-stats-hw-title').textContent = isExpertMode() && env.model ? env.model : tr('Router GADNET', 'GADNET Router');
        byId('hub-stats-uptime').textContent = humanizeUptime(env.uptime_formatted || sys.uptime?.uptime_formatted);
        window.GadnetHubCharts.renderGaugeRing(
            byId('hub-stats-temp-ring'),
            hasTemp ? `${Math.round(temp)}°C` : '—',
            100,
            !hasTemp ? tr('Brak odczytu', 'No reading') : temp < 65 ? tr('Optymalna', 'Normal') : tr('Wysoka', 'Warm'),
            !hasTemp ? 'neutral' : temp < 65 ? 'ok' : 'warn'
        );

        const tempSeries = (state.metrics?.series?.cpu_temp || []).slice(-18).map((pt, idx) => ({
            label: idx === 0 ? '-15m' : idx === 17 ? tr('Teraz', 'Now') : '',
            v: pt.v,
        }));
        window.GadnetHubCharts.renderTrendChart(byId('hub-stats-temp-trend'), tempSeries, {
            height: 115,
            min: 30,
            max: 75,
            unit: '°C',
            color: '#c07a10',
        });

        const servicesHost = byId('hub-stats-services');
        let hwBars = byId('hub-stats-hw-bars');
        if (!hwBars) {
            hwBars = el('div', 'hub-hw-bars');
            hwBars.id = 'hub-stats-hw-bars';
            servicesHost.parentElement.insertBefore(hwBars, servicesHost);
        }
        const hwMeters = [
            [tr('Procesor', 'CPU'), sys?.cpu?.usage_percent],
            [tr('Pamięć RAM', 'RAM'), sys?.memory?.usage_percent],
            [tr('Dysk', 'Disk'), sys?.disk?.usage_percent],
        ];
        hwBars.replaceChildren(...hwMeters.map(([label, pct]) => {
            const known = pct !== null && pct !== undefined && Number.isFinite(Number(pct));
            const val = known ? Math.max(0, Math.min(100, Math.round(Number(pct)))) : 0;
            const fill = el('div', 'hub-hw-meter-fill');
            fill.style.width = `${val}%`;
            return el('div', 'hub-hw-meter',
                el('div', 'hub-hw-meter-top', el('span', '', label), el('strong', '', known ? `${val}%` : '—')),
                el('div', 'hub-hw-meter-track', fill)
            );
        }));

        const checks = state.dashboard?.health_checks?.checks || {};
        const svcLabels = {
            firewall: tr('Zapora sieciowa', 'Firewall'),
            bridges: tr('Strefy sieci', 'Network bridges'),
            redis: tr('Pamięć stanu', 'State store'),
            wifi: 'Wi-Fi',
            dnsmasq: tr('Przydzielanie adresów (DHCP)', 'DHCP leases'),
            unbound: tr('Filtr stron DNS', 'DNS filter'),
            unbound_resolver: serviceName('unbound_resolver'),
            security_monitor: tr('Monitor zagrożeń', 'Threat monitor'),
        };
        const degradedKeys = Object.entries(checks).filter(([, v]) => v && v.status !== 'healthy').map(([k]) => k);
        if (state.expandedHealthService === null && degradedKeys.length) {
            state.expandedHealthService = degradedKeys[0];
        }
        const expertHealth = isExpertMode();
        const shownChecks = Object.entries(checks).filter(([, v]) => expertHealth || v?.status !== 'healthy');
        const hiddenHealthy = Object.keys(checks).length - shownChecks.length;
        servicesHost.replaceChildren(...[...shownChecks.map(([k, v]) => {
            const ok = v?.status === 'healthy';
            const active = state.expandedHealthService === k;
            const b = btn(`${svcLabels[k] || k}: ${ok ? tr('Sprawna', 'OK') : tr('Uwaga', 'Attention')}`, 'hub-pill-tag hub-service-pill' + (active ? ' is-selected' : ''), () => {
                state.expandedHealthService = state.expandedHealthService === k ? '' : k;
                renderStatsView();
            });
            b.dataset.tone = ok ? 'ok' : 'warn';
            return b;
        }), hiddenHealthy > 0 ? pill(tr(`${shownChecks.length ? 'Pozostałe usługi' : 'Wszystkie usługi'} działają (${hiddenHealthy})`, `${shownChecks.length ? 'Other services' : 'All services'} working (${hiddenHealthy})`), 'ok') : null].filter(Boolean));

        let svcDetail = byId('hub-stats-service-detail');
        if (!svcDetail) {
            svcDetail = el('div', 'hub-service-detail');
            svcDetail.id = 'hub-stats-service-detail';
            servicesHost.after(svcDetail);
        }
        const inspected = state.expandedHealthService ? checks[state.expandedHealthService] : null;
        if (inspected) {
            svcDetail.hidden = false;
            const svcKey = state.expandedHealthService;
            const svcLabel = svcLabels[svcKey] || svcKey;
            const healthy = inspected.status === 'healthy';
            svcDetail.replaceChildren(
                el('strong', '', `${svcLabel} · ${healthy ? tr('działa', 'working') : tr('wymaga uwagi', 'needs attention')}`),
                el('small', 'hub-muted', healthy
                    ? tr('Usługa działa prawidłowo.', 'Service is operating normally.')
                    : friendlyHealthMessage(svcKey, svcLabel)),
                el('div', 'hub-expert-block hub-tech-meta',
                    `${svcKey} · ${inspected.status}${inspected.message || inspected.reason ? ' · ' + (inspected.message || inspected.reason) : ''}`,
                    inspected.remediation ? el('div', '', `${tr('Zalecenie', 'Remediation')}: ${inspected.remediation}`) : null
                )
            );
        } else if (isExpertMode() && (crypto.pqc_verdict || sec.failed_auth_24h !== undefined)) {
            svcDetail.hidden = false;
            svcDetail.replaceChildren(
                el('strong', '', `${tr('Kryptografia PQC', 'PQC TLS')}: ${crypto.pqc_verdict || '—'} · ${tr('Anomalie', 'Anomalies')}: ${sec.anomaly_active ?? 0}`),
                el('small', 'hub-muted', `${tr('Nieudane logowania (24h)', 'Failed logins (24h)')}: ${sec.failed_auth_24h ?? 0} · ${tr('Wygasające certyfikaty', 'Expiring certs')}: ${(crypto.cert_expiry_soon || []).length}`)
            );
        } else {
            svcDetail.hidden = true;
        }

        renderActivityLog();
    }

    const LOG_PAGE = 8;
    const SYSTEM_ACTORS = /^(system|router|gadnet|ips_enforcer|scheduler|worker|anonymous|unknown|none)$/i;

    function activityEvents() {
        const fromAudit = (state.audit || []).map(l => {
            const d = l.details && typeof l.details === 'object' ? l.details : {};
            const zone = d.to_zone || d.target_zone || d.zone_id || d.zone;
            return {
                id: l.event_id || l.attempt_id || '',
                code: String(l.event_type || ''),
                text: l.description || d.summary || '',
                timestamp: l.timestamp || '',
                severity: String(l.severity || '').toLowerCase(),
                user: l.username || '',
                ip: l.ip_address || '',
                mac: d.mac || d.mac_address || d.device_mac || d.target_mac || '',
                about: d.device_name || d.device || d.domain || d.trigger_domain || d.hostname || (zone ? zoneLabel(zone) : ''),
                kind: l.record_kind,
                details: d,
                count: 1,
            };
        });
        const fromDashboard = (state.dashboard?.recent_activity || []).map(ev => ({
            id: ev.event_id || '',
            code: hubEvents.describe(ev.event_type) ? ev.event_type : '',
            text: ev.event || ev.message || (hubEvents.describe(ev.event_type) ? '' : ev.event_type) || '',
            note: ev.details || '',
            timestamp: ev.timestamp || ev.time || '',
            severity: String(ev.severity || '').toLowerCase(),
            user: ev.user || ev.username || '',
            ip: ev.source || '',
            mac: ev.device ? resolveEventDeviceMac({ device: ev.device }) || '' : '',
            about: ev.device || '',
            kind: ev.kind,
            count: Number(ev.count) || 1,
            firstTimestamp: ev.first_timestamp || '',
        }));
        const seen = new Set();
        return [...fromAudit, ...fromDashboard].filter(ev => {
            const keys = [ev.id && `id:${ev.id}`, `${ev.timestamp}|${(ev.text || ev.code).trim().toLowerCase()}`].filter(Boolean);
            const repeated = keys.some(key => seen.has(key));
            keys.forEach(key => seen.add(key));
            return !repeated;
        }).map(ev => {
            const info = hubEvents.describe(ev.code, ev.details) || hubEvents.describe(ev.text);
            const grave = ['critical', 'high', 'danger'].includes(ev.severity);
            const raised = grave || ['warning', 'medium'].includes(ev.severity);
            return {
                ...ev,
                grave,
                sort: info?.kind || (raised ? 'W' : ev.kind === 'admin_action' ? 'C' : 'I'),
                title: info ? tr(info.title[0], info.title[1]) : humanEventTitle(ev.text),
                meaning: info ? tr(info.meaning[0], info.meaning[1]) : ev.note || '',
            };
        }).sort((a, b) => String(b.timestamp).localeCompare(String(a.timestamp)));
    }

    function mergeRepeats(events) {
        const out = [];
        for (const ev of events) {
            const last = out[out.length - 1];
            if (last && last.title === ev.title && last.user === ev.user && last.mac === ev.mac && last.about === ev.about) {
                last.count += ev.count;
                last.firstTimestamp = ev.firstTimestamp || ev.timestamp;
            } else {
                out.push({ ...ev, firstTimestamp: ev.firstTimestamp || ev.timestamp });
            }
        }
        return out;
    }

    function activityBadge(ev) {
        if (ev.sort === 'W') return ev.grave ? pill(tr('Pilne', 'Urgent'), 'danger') : pill(tr('Warto sprawdzić', 'Worth checking'), 'warn');
        if (ev.sort === 'F') return pill(tr('Nie udało się', 'Did not work'), 'warn');
        if (ev.sort === 'B') return pill(tr('Zatrzymane', 'Stopped'), 'ok');
        return ev.grave ? pill(tr('Ważne', 'Important'), 'warn') : null;
    }

    function activityRow(ev) {
        const device = ev.mac ? deviceByMac(ev.mac) : null;
        const person = state.users.find(u => u.username === ev.user);
        const about = device?.name || ev.about || (ev.mac && isExpertMode() ? ev.mac : '');
        const via = state.devices.find(d => ev.ip && d.ip_address === ev.ip);
        const who = SYSTEM_ACTORS.test(ev.user) ? '' : person ? ownerLabel(ev.user) : ev.user;
        const facts = [
            formatDateTimeShort(ev.timestamp),
            who && `${tr('Kto', 'Who')}: ${who}`,
            about && about !== who && `${tr('Dotyczy', 'About')}: ${about}`,
            via && via !== device && `${tr('Z urządzenia', 'From')}: ${via.name || ev.ip}`,
        ].filter(Boolean);
        const title = el('strong', '', ev.title);
        if (ev.count > 1) title.append(' ', el('span', 'hub-log-count', `× ${ev.count}`));
        const main = el('div', 'hub-list-row-main', title);
        if (ev.meaning) main.append(el('p', 'hub-log-meaning', ev.meaning));
        main.append(el('small', '', facts.join(' · ')));
        const tech = [ev.code, ev.ip].filter(Boolean).join(' · ');
        if (tech) main.append(el('span', 'hub-expert-block hub-tech-meta', tech));

        const actions = el('div', 'hub-list-row-actions');
        const badge = activityBadge(ev);
        if (badge) actions.append(badge);
        if (device) actions.append(btn(tr('Urządzenie', 'Device'), 'hub-chip', () => openSheet({ type: 'device', id: device.mac_address })));
        else if (person) actions.append(btn(tr('Profil', 'Profile'), 'hub-chip', () => openSheet({ type: 'user', id: ev.user })));
        const link = el('a', 'hub-link-btn', tr('Szczegóły →', 'Details →'));
        link.href = hubEvents.logUrl(ev.code, ev.firstTimestamp || ev.timestamp, ev.timestamp);
        link.setAttribute('aria-label', tr(`Szczegóły w dzienniku: ${ev.title}`, `Details in the log: ${ev.title}`));
        actions.append(link);
        return el('div', 'hub-list-row', main, actions);
    }

    function renderActivityLog() {
        const host = byId('hub-audit-list');
        const events = mergeRepeats(activityEvents().filter(ev => {
            if (!isExpertMode() && hubEvents.isRoutine(ev.code)) return false;
            if (state.logFilter === 'security') return ev.grave || 'SBW'.includes(ev.sort);
            if (state.logFilter === 'changes') return ev.sort === 'C';
            return true;
        }));
        if (!events.length) {
            host.replaceChildren(el('p', 'hub-muted', tr('Brak takich zdarzeń w ostatnich wpisach. Starsze znajdziesz w pełnym dzienniku.', 'No such events among the latest entries. Older ones are in the full log.')));
            return;
        }
        const shown = events.slice(0, state.logShown);
        host.replaceChildren(...shown.map(activityRow));
        if (events.length > shown.length) {
            host.append(btn(tr(`Pokaż starsze (${events.length - shown.length})`, `Show older (${events.length - shown.length})`), 'hub-btn hub-btn-ghost hub-log-more', () => {
                state.logShown += LOG_PAGE;
                renderActivityLog();
                host.children[shown.length]?.querySelector('a')?.focus({ preventScroll: true });
            }));
        }
    }

    function renderAmbientBar() {
        const bar = byId('hub-ambient-bar');
        if (!bar) return;
        const pills = [];
        const expert = isExpertMode();

        for (const u of state.users.filter(item => item.internet_paused)) {
            const p = el('div', 'hub-ambient-pill');
            p.dataset.tone = 'warn';
            p.append(
                el('span', 'hub-ambient-icon', svgIcon('pause')),
                el('span', '', `${tr('Wstrzymano internet', 'Internet paused')}: ${u.display_name || u.username}`),
                btn(tr('Wznów', 'Resume'), 'hub-btn hub-btn-xs hub-btn-ok-soft', e => runAction(e.currentTarget, () => toggleUserInternet(u, false, null)))
            );
            pills.push(p);
        }

        if (expert) {
            const activeConds = (state.dns?.conditional_activations || []).filter(a => a.status === 'active');
            for (const act of activeConds.slice(0, 2)) {
                const meta = formatConditionalRuleMeta(act);
                const p = el('div', 'hub-ambient-pill');
                p.dataset.tone = 'info';
                p.append(
                    el('span', 'hub-ambient-icon', svgIcon('shield')),
                    el('span', '', `${meta.title} · ${act.trigger_domain} · ${zoneLabel(act.zone_id)}${act.source_ip ? ' · ' + act.source_ip : ''}`),
                    btn(tr('Zasady', 'Rules'), 'hub-btn hub-btn-xs hub-btn-ghost', () => switchView('rules'))
                );
                pills.push(p);
            }

            const guestNet = wifiWording(state.wifi?.networks || []).guest;
            if (guestNet?.status?.active) {
                const p = el('div', 'hub-ambient-pill');
                p.dataset.tone = 'ok';
                p.append(
                    el('span', 'hub-ambient-icon', svgIcon('wifi')),
                    el('span', '', `${tr('Wi-Fi dla Gości włączone', 'Guest Wi-Fi on')} (${guestNet.ssid})`),
                    btn(tr('Pokaż QR', 'Show QR'), 'hub-btn hub-btn-xs hub-btn-ghost', () => openSheet({ type: 'wifi', id: guestNet.id || guestNet.ssid }))
                );
                pills.push(p);
            }
        }

        bar.hidden = pills.length === 0;
        if (pills.length) {
            bar.replaceChildren(el('span', 'hub-ambient-label', tr('Aktywne teraz', 'Active now')), ...pills);
        } else {
            bar.replaceChildren();
        }
    }

    function renderAll() {
        renderAmbientBar();
        renderTopbarAndBadges();
        renderStartView();
        renderHomeZonesView();
        renderRulesView();
        renderStatsView();
    }

    const cmdDialog = byId('hub-command-dialog');
    const cmdInput = byId('hub-cmd-input');
    const cmdResults = byId('hub-cmd-results');
    let cmdFocusIndex = 0;

    const folded = text => Guide.fold(text);
    const findUserInTokens = text => {
        const said = folded(text);
        if (!said) return undefined;
        const words = said.split(' ');
        return state.users.find(u => {
            const name = folded(u.display_name);
            const first = name.split(' ')[0];
            const stem = first.length >= 4 ? first.replace(/[aeiouy]$/, '') : first;
            return (name && said.includes(name)) || (stem.length >= 3 && words.some(w => w.startsWith(stem))) || words.includes(folded(u.username));
        });
    };
    const findZoneInTokens = text => {
        const said = folded(text);
        if (!said) return undefined;
        return state.zones.find(z => {
            const zid = normalizeZoneId(z.zone_id || z.id);
            const label = folded(zoneLabel(zid));
            return said.split(' ').includes(zid) || (label && said.includes(label)) || (zid === 'guest' && said.includes('gosc')) || (zid === 'trusted' && said.includes('domow'));
        });
    };

    function parseIntentCommands(rawQuery) {
        const q = rawQuery.trim();
        if (!q) return [];
        const lower = q.toLocaleLowerCase(lang);
        const cmds = [];

        const site = Guide.siteToBlock(q);
        if (site) {
            const { domain, rest } = site;
            const matchedUser = findUserInTokens(rest);
            const matchedZone = matchedUser ? null : findZoneInTokens(rest);
            const scope = matchedUser ? 'user' : matchedZone ? 'zone' : 'global';
            const target = matchedUser ? matchedUser.username : matchedZone ? normalizeZoneId(matchedZone.zone_id || matchedZone.id) : null;
            const targetLabel = matchedUser ? (matchedUser.display_name || matchedUser.username) : matchedZone ? zoneLabel(target) : tr('cały dom', 'whole home');
            const unknownTarget = Boolean(rest) && !matchedUser && !matchedZone;
            if (!unknownTarget && /^(?:zablokuj|blokuj|block)\s/.test(lower)) cmds.push({
                group: tr('Natychmiastowe wykonanie', 'Instant action'),
                title: tr(`Zablokuj ${domain} (${targetLabel})`, `Block ${domain} (${targetLabel})`),
                hint: tr('1-klik · DNS', '1-click · DNS'),
                action: true,
                run: async () => {
                    const res = await hubApi.addSiteRule(domain, 'blacklist', `${scope}:${target || ''}`, tr('Zablokowano z paska poleceń', 'Blocked via command bar'));
                    await refreshAll();
                    siteRuleToast(res);
                },
            });
            cmds.push({
                group: tr('Natychmiastowe wykonanie', 'Instant action'),
                title: tr(`Otwórz opcje blokady dla ${domain}…`, `Customize block for ${domain}…`),
                hint: 'wizard',
                run: () => openSheet({ type: 'wizard', id: 'block-site', scope: unknownTarget ? '?' : `${scope}:${target || ''}`, prefill: { domain } }),
            });
        }

        const moveMatch = lower.match(/^(?:przenieś|przenies|move)\s+(.+)$/);
        if (moveMatch) {
            const rest = moveMatch[1].trim();
            const matchedZone = findZoneInTokens(rest);
            const devNeedle = matchedZone
                ? rest.replace(zoneLabel(normalizeZoneId(matchedZone.zone_id || matchedZone.id)).toLocaleLowerCase(lang), '').replace(normalizeZoneId(matchedZone.zone_id || matchedZone.id), '').trim()
                : rest;
            const dev = state.devices.find(d => devNeedle && String(d.name || '').toLocaleLowerCase(lang).includes(devNeedle));
            if (dev && matchedZone) {
                const zid = normalizeZoneId(matchedZone.zone_id || matchedZone.id);
                cmds.push({
                    group: tr('Natychmiastowe wykonanie', 'Instant action'),
                    title: tr(`Przenieś ${dev.name} → ${zoneLabel(zid)}`, `Move ${dev.name} → ${zoneLabel(zid)}`),
                    hint: tr('1-klik · Strefa', '1-click · Zone'),
                    action: true,
                    run: () => moveDeviceWithUndo(dev.mac_address, zid),
                });
            } else if (dev) {
                cmds.push({
                    group: tr('Natychmiastowe wykonanie', 'Instant action'),
                    title: tr(`Przenieś ${dev.name} do innej strefy…`, `Move ${dev.name} to another zone…`),
                    hint: zoneLabel(dev.zone),
                    run: () => openSheet({ type: 'wizard', id: 'move-zone', mac: dev.mac_address }),
                });
            }
        }

        const pauseMatch = lower.match(/^(?:wstrzymaj|pauza|pause)\s+(.+)$/);
        if (pauseMatch) {
            const rest = pauseMatch[1].trim();
            const minsMatch = rest.match(/(\d+)\s*(?:m|min)/);
            const hrsMatch = rest.match(/(\d+)\s*(?:h|g|godz)/);
            const mins = minsMatch ? Number(minsMatch[1]) : (hrsMatch ? Number(hrsMatch[1]) * 60 : 60);
            const user = findUserInTokens(rest);
            if (user) {
                cmds.push({
                    group: tr('Natychmiastowe wykonanie', 'Instant action'),
                    title: tr(`Wstrzymaj internet: ${user.display_name || user.username} (${mins} min)`, `Pause internet: ${user.display_name || user.username} (${mins}m)`),
                    hint: tr('1-klik · Pauza', '1-click · Pause'),
                    action: true,
                    run: () => toggleUserInternet(user, true, mins),
                });
            }
        }

        return cmds;
    }

    function buildCommandItems(query) {
        const q = query.trim().toLocaleLowerCase(lang);
        const items = parseIntentCommands(query);

        const quickActions = [
            { group: tr('Szybkie działania', 'Quick actions'), title: tr('Dodaj nowe urządzenie', 'Add a new device'), hint: 'wizard', run: () => openSheet({ type: 'wizard', id: 'add-device' }) },
            { group: tr('Szybkie działania', 'Quick actions'), title: tr('Dodaj nowego domownika', 'Add a household member'), hint: 'wizard', run: () => openSheet({ type: 'wizard', id: 'add-person' }) },
            { group: tr('Szybkie działania', 'Quick actions'), title: tr('Przenieś urządzenie do strefy', 'Move device to zone'), hint: 'wizard', run: () => openSheet({ type: 'wizard', id: 'move-zone' }) },
            { group: tr('Szybkie działania', 'Quick actions'), title: tr('Zablokuj stronę lub domenę', 'Block a website or domain'), hint: 'DNS', run: () => openSheet({ type: 'wizard', id: 'block-site' }) },
            { group: tr('Szybkie działania', 'Quick actions'), title: tr('Utwórz politykę (Cisza nocna, Nauka)', 'Create policy (Bedtime, Study)'), hint: 'polityka', run: () => openSheet({ type: 'wizard', id: 'policy-recipe' }) },
            { group: tr('Szybkie działania', 'Quick actions'), title: tr('Wstrzymaj / wznów internet', 'Pause / resume internet'), hint: 'pauza', run: () => openSheet({ type: 'wizard', id: 'quick-pause' }) },
        ];
        for (const { topic, cover } of q ? Guide.matchTopics(query).slice(0, 4) : []) {
            if (cover < 0.5) continue;
            items.push({
                group: tr('Odpowiedzi', 'Answers'),
                title: tr(...topic.title),
                hint: topic.actions?.length ? tr(...topic.actions[0].label) : tr('Odpowiedź', 'Answer'),
                run: () => showTopic(topic),
            });
        }
        for (const a of quickActions) {
            if (!q || a.title.toLocaleLowerCase(lang).includes(q) || a.hint.includes(q)) items.push(a);
        }

        for (const u of state.users) {
            const name = u.display_name || u.username;
            if (!q || name.toLocaleLowerCase(lang).includes(q) || u.username.toLowerCase().includes(q)) {
                items.push({
                    group: tr('Domownicy', 'People'),
                    title: name,
                    hint: u.internet_paused ? tr('Wstrzymany', 'Paused') : tr('Aktywny', 'Active'),
                    run: () => openSheet({ type: 'user', id: u.username }),
                });
            }
        }

        for (const d of state.devices) {
            const name = d.name || d.mac_address;
            if (!q || [name, d.ip_address, d.mac_address, zoneLabel(d.zone)].some(v => String(v || '').toLocaleLowerCase(lang).includes(q))) {
                items.push({
                    group: tr('Urządzenia', 'Devices'),
                    title: name,
                    hint: `${zoneLabel(d.zone)} · ${d.ip_address || ''}`,
                    run: () => openSheet({ type: 'device', id: d.mac_address }),
                });
            }
        }

        for (const net of (state.wifi?.networks || [])) {
            const ssid = net.ssid || net.id;
            if (!q || [ssid, net.zone, 'wifi', 'qr', 'haslo', 'hasło', 'password'].some(v => String(v || '').toLocaleLowerCase(lang).includes(q))) {
                items.push({
                    group: tr('Sieci Wi-Fi (QR i hasło)', 'Wi-Fi Networks (QR & password)'),
                    title: ssid,
                    hint: `${net.status?.active ? tr('Aktywna', 'Active') : tr('Wyłączona', 'Off')} · ${zoneLabel(net.zone || 'trusted')}`,
                    run: () => openSheet({ type: 'wifi', id: net.id || ssid }),
                });
            }
        }

        for (const z of state.zones) {
            const zid = normalizeZoneId(z.zone_id || z.id);
            const label = zoneLabel(zid);
            if (!q || label.toLocaleLowerCase(lang).includes(q)) {
                items.push({
                    group: tr('Strefy', 'Zones'),
                    title: label,
                    hint: `${z.device_count ?? 0} ${tr('urządzeń', 'devices')}`,
                    run: () => openSheet({ type: 'zone', id: zid }),
                });
            }
        }

        if (q) {
            for (const dom of (state.dns?.domains || [])) {
                if (String(dom.domain || '').toLowerCase().includes(q)) {
                    items.push({
                        group: tr('Reguły stron', 'Website rules'),
                        title: dom.domain,
                        hint: dom.list_type === 'whitelist' ? tr('Wyjątek', 'Allowed') : tr('Zablokowana', 'Blocked'),
                        run: () => switchView('rules'),
                    });
                }
            }
            for (const tool of ADVANCED_TOOLS) {
                const title = tr(tool.titlePl, tool.titleEn);
                const desc = tr(tool.descPl, tool.descEn);
                if (title.toLocaleLowerCase(lang).includes(q) || desc.toLocaleLowerCase(lang).includes(q) || tool.href.includes(q)) {
                    items.push({
                        group: tr('Narzędzia zaawansowane', 'Advanced tools'),
                        title,
                        hint: tool.href,
                        run: () => {
                            if (isPreview) openSheet({ type: 'advanced', query: title });
                            else window.location.assign(tool.href);
                        },
                    });
                }
            }
        }

        return items.slice(0, 18);
    }

    function paintCommandPalette() {
        const items = buildCommandItems(cmdInput.value);
        cmdFocusIndex = Math.min(cmdFocusIndex, Math.max(0, items.length - 1));
        const nodes = [];
        let lastGroup = '';
        let flatIdx = 0;
        for (const item of items) {
            if (item.group !== lastGroup) {
                lastGroup = item.group;
                nodes.push(el('div', 'hub-cmd-group', lastGroup));
            }
            const idx = flatIdx++;
            const row = btn('', 'hub-cmd-item' + (idx === cmdFocusIndex ? ' is-focused' : '') + (item.action ? ' hub-cmd-item-action' : ''), () => {
                cmdDialog.close();
                Promise.resolve(item.run()).catch(err => toast(err?.message || tr('Nie udało się wykonać akcji.', 'Action failed.')));
            });
            row.setAttribute('role', 'option');
            row.append(el('span', '', item.title), el('small', '', item.hint));
            nodes.push(row);
        }
        if (!nodes.length) nodes.push(el('p', 'hub-muted', tr('Nic nie pasuje do wpisanej frazy.', 'No matching results.')));
        cmdResults.replaceChildren(...nodes);
    }

    function openCommandPalette(prefill = '') {
        cmdInput.value = prefill;
        cmdFocusIndex = 0;
        paintCommandPalette();
        cmdDialog.showModal();
        cmdInput.focus();
    }

    byId('hub-cmd-open').addEventListener('click', () => openCommandPalette(''));
    byId('hub-cmd-close').addEventListener('click', () => cmdDialog.close());
    cmdDialog.addEventListener('click', e => { if (e.target === cmdDialog) cmdDialog.close(); });
    cmdInput.addEventListener('input', () => { cmdFocusIndex = 0; paintCommandPalette(); });
    cmdInput.addEventListener('keydown', e => {
        const opts = [...cmdResults.querySelectorAll('.hub-cmd-item')];
        if (!opts.length) return;
        if (e.key === 'ArrowDown') {
            e.preventDefault();
            cmdFocusIndex = (cmdFocusIndex + 1) % opts.length;
            opts.forEach((o, i) => o.classList.toggle('is-focused', i === cmdFocusIndex));
        } else if (e.key === 'ArrowUp') {
            e.preventDefault();
            cmdFocusIndex = (cmdFocusIndex - 1 + opts.length) % opts.length;
            opts.forEach((o, i) => o.classList.toggle('is-focused', i === cmdFocusIndex));
        } else if (e.key === 'Enter') {
            e.preventDefault();
            opts[cmdFocusIndex]?.click();
        }
    });

    document.addEventListener('pointerdown', e => {
        if (!e.target.closest('.hub-menu-wrap')) closeAllContextMenus();
    });

    document.addEventListener('keydown', e => {
        if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
            e.preventDefault();
            openCommandPalette('');
        } else if (e.key === 'Escape') {
            closeAllContextMenus();
            if (sheetEl.classList.contains('is-open') && !cmdDialog.open) closeSheet();
        } else if (e.key === 'Tab' && sheetEl.classList.contains('is-open') && !cmdDialog.open) {
            const focusable = [...sheetEl.querySelectorAll('button:not([disabled]), a[href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), summary, [tabindex]:not([tabindex="-1"])')]
                .filter(node => node.offsetParent !== null);
            if (!focusable.length) return;
            const first = focusable[0];
            const last = focusable.at(-1);
            if (e.shiftKey && (document.activeElement === first || !sheetEl.contains(document.activeElement))) {
                e.preventDefault();
                last.focus();
            } else if (!e.shiftKey && document.activeElement === last) {
                e.preventDefault();
                first.focus();
            }
        } else if (e.key === '/' && !e.ctrlKey && !e.metaKey && !e.altKey) {
            const tag = (document.activeElement?.tagName || '').toLowerCase();
            if (!['input', 'textarea', 'select'].includes(tag) && !cmdDialog.open && !sheetEl.classList.contains('is-open')) {
                e.preventDefault();
                switchView('start');
                byId('hub-intent-input')?.focus();
            }
        } else if (['1', '2', '3', '4'].includes(e.key) && !e.ctrlKey && !e.metaKey && !e.altKey) {
            const tag = (document.activeElement?.tagName || '').toLowerCase();
            if (!['input', 'textarea', 'select'].includes(tag) && !cmdDialog.open && !sheetEl.classList.contains('is-open')) {
                switchView(VIEW_LIST[Number(e.key) - 1]);
            }
        }
    });

    function closeInlineAnswer() {
        const box = byId('hub-inline-answer');
        if (!box) return;
        box.hidden = true;
        box.replaceChildren();
    }

    function renderInlineAnswer(title, bodyNodes) {
        const box = byId('hub-inline-answer');
        if (!box) return;
        const head = el('div', 'hub-inline-answer-head',
            el('strong', '', title),
            btn(tr('Zamknij', 'Close'), 'hub-btn hub-btn-xs hub-btn-ghost', closeInlineAnswer)
        );
        box.replaceChildren(head, ...bodyNodes);
        box.hidden = false;
    }

    function internetRuleInForce(user, device, zoneId) {
        const live = (state.access?.rules || []).filter(r => r.enabled !== false && (!r.schedule || scheduleActiveNow(r.schedule)));
        const mac = String(device?.mac_address || '').toLowerCase();
        const roles = (user?.policy_roles || []).map(String);
        const strictness = ['block_all', 'allowlist', 'games_vod', 'allow_all'];
        return (mac && live.find(r => r.scope === 'device' && String(r.target || '').toLowerCase() === mac))
            || (user && live.find(r => r.scope === 'user' && r.target === user.username))
            || live.filter(r => r.scope === 'role' && roles.includes(r.target))
                .sort((a, b) => strictness.indexOf(a.mode) - strictness.indexOf(b.mode))[0]
            || live.find(r => r.scope === 'zone' && normalizeZoneId(r.target) === zoneId)
            || null;
    }

    function evaluateAccessDiagnostics(targetKey, rawDomain, lookup, recheck) {
        const domain = cleanDomain(rawDomain);
        const key = String(targetKey || '');
        const kind = key.slice(0, key.indexOf(':'));
        const id = key.slice(key.indexOf(':') + 1);
        let user = null;
        let device = null;
        if (kind === 'user') {
            user = state.users.find(u => u.username === id) || null;
            device = state.devices.find(d => d.owner === id) || null;
        } else if (kind === 'device') {
            device = state.devices.find(d => d.mac_address === id) || null;
            user = device?.owner ? (state.users.find(u => u.username === device.owner) || null) : null;
        }

        const steps = [];
        const fixes = [];
        const zoneId = normalizeZoneId(device?.zone || 'trusted');
        const zoneObj = state.zones.find(z => normalizeZoneId(z.zone_id || z.id) === zoneId);

        if (device?.blocked) {
            steps.push({ ok: false, text: tr(`Urządzenie ${device.name} jest zablokowane ręcznie.`, `Device ${device.name} is manually blocked.`) });
            fixes.push(btn(tr('Odblokuj urządzenie', 'Unblock device'), 'hub-btn hub-btn-xs hub-btn-ok', e => runAction(e.currentTarget, async () => {
                await hubApi.unblockDevice(device.mac_address);
                await refreshAll();
                await recheck();
            })));
        } else if (zoneId === 'quarantine' || zoneId === 'isolation' || zoneObj?.internet_access === false) {
            steps.push({ ok: false, text: tr(`Strefa „${zoneLabel(zoneId)}” nie ma dostępu do internetu.`, `Zone "${zoneLabel(zoneId)}" blocks internet access.`) });
            if (device) {
                fixes.push(btn(tr('Wpuść do strefy domowej', 'Move to home zone'), 'hub-btn hub-btn-xs hub-btn-primary', e => runAction(e.currentTarget, async () => {
                    await moveDeviceWithUndo(device.mac_address, 'trusted');
                    await recheck();
                })));
            }
        } else {
            steps.push({ ok: true, text: tr(`Strefa „${zoneLabel(zoneId)}” i urządzenie wpuszczają ruch.`, `Zone "${zoneLabel(zoneId)}" and device allow traffic.`) });
        }

        const rule = internetRuleInForce(user, device, zoneId);
        const openRule = rule && (() => (rule.scope === 'role' ? switchView('rules') : openSheet({ type: 'edit-rule', id: rule.rule_id })));
        if (rule?.scope === 'user' && rule.mode === 'block_all' && !rule.schedule) {
            steps.push({ ok: false, text: tr(`Internet dla ${user.display_name || user.username} jest teraz wstrzymany.`, `Internet is paused for ${user.display_name || user.username}.`) });
            fixes.push(btn(tr('Wznów internet', 'Resume internet'), 'hub-btn hub-btn-xs hub-btn-ok', e => runAction(e.currentTarget, async () => {
                await toggleUserInternet(user, false, null);
                await recheck();
            })));
        } else if (rule?.mode === 'block_all') {
            const whom = {
                user: tr(`osoby ${user ? user.display_name || user.username : ''}`, `${user ? user.display_name || user.username : ''}`),
                device: tr('tego urządzenia', 'this device'),
                role: tr('tej grupy domowników', 'this group of people'),
                zone: tr(`strefy „${zoneLabel(zoneId)}”`, `the zone "${zoneLabel(zoneId)}"`),
            }[rule.scope];
            steps.push({ ok: false, text: tr(`Zasada dla ${whom} wstrzymuje teraz internet${rule.note ? ` (${rule.note})` : ''}.`, `A rule for ${whom} holds back the internet now${rule.note ? ` (${rule.note})` : ''}.`) });
            fixes.push(btn(tr('Otwórz zasadę', 'Open the rule'), 'hub-btn hub-btn-xs hub-btn-primary', openRule));
        } else if (rule && rule.mode !== 'allow_all') {
            steps.push({ ok: false, text: tr(`Działa zasada „Tylko wybrane usługi”${rule.note ? ` (${rule.note})` : ''}. Może blokować pozostałe strony.`, `An “only chosen services” rule is active${rule.note ? ` (${rule.note})` : ''}. It may block other sites.`) });
            fixes.push(btn(tr('Otwórz zasadę', 'Open the rule'), 'hub-btn hub-btn-xs hub-btn-primary', openRule));
        } else {
            steps.push({ ok: true, text: tr('Brak aktywnej pauzy lub blokady czasowej.', 'No active pause or schedule restriction.') });
        }

        if (domain) {
            const customMatches = (state.dns?.domains || []).filter(d => {
                const dName = String(d.domain || '').toLowerCase();
                if (dName !== domain && !domain.endsWith('.' + dName)) return false;
                if (d.scope === 'global') return true;
                if (d.scope === 'zone') return normalizeZoneId(d.zone_id || d.target) === zoneId;
                if (d.scope === 'user') return user && (d.target === user.username || d.username === user.username);
                if (d.scope === 'device') return device && String(d.target).toLowerCase() === device.mac_address.toLowerCase();
                return false;
            });
            const wl = customMatches.find(d => d.list_type === 'whitelist');
            const bl = customMatches.find(d => d.list_type === 'blacklist');
            const verdict = lookup?.result || null;

            if (bl && !verdict?.whitelisted) {
                steps.push({ ok: false, text: tr(`Strona ${domain} jest na Twojej liście blokad (${siteRuleScopeText(bl)}).`, `${domain} is on your blocked list (${siteRuleScopeText(bl)}).`) });
                fixes.push(btn(tr('Usuń blokadę strony', 'Remove the block'), 'hub-btn hub-btn-xs hub-btn-primary', e => runAction(e.currentTarget, async () => {
                    await hubApi.removeSiteRule(bl);
                    await refreshAll();
                    await recheck();
                })));
            } else if (verdict?.blocked) {
                steps.push({ ok: false, text: tr(`Filtr stron blokuje ${domain}: ${lookupReason(verdict)}.`, `The website filter blocks ${domain}: ${lookupReason(verdict)}.`) });
                const scopeKey = kind === 'user' && user ? `user:${user.username}` : device ? `device:${device.mac_address}` : null;
                if (scopeKey) {
                    const who = kind === 'user' ? ownerLabel(user.username) : device.name;
                    fixes.push(btn(tr(`Zezwól na ${domain} (${who})`, `Allow ${domain} (${who})`), 'hub-btn hub-btn-xs hub-btn-primary', e => runAction(e.currentTarget, async () => {
                        siteRuleToast(await hubApi.addSiteRule(domain, 'whitelist', scopeKey), 'whitelist');
                        await refreshAll();
                        await recheck();
                    })));
                }
            } else if (wl || verdict?.whitelisted) {
                steps.push({ ok: true, text: tr(`Strona ${domain} jest na liście dozwolonych.`, `${domain} is on the allowed list.`) });
            } else if (verdict) {
                steps.push({ ok: true, text: tr(`Filtr stron nie blokuje ${domain}.`, `The website filter does not block ${domain}.`) });
            } else {
                steps.push({ ok: null, text: tr('Nie udało się sprawdzić filtra stron. Spróbuj ponownie za kilka sekund.', 'Could not check the website filter. Try again in a few seconds.') });
            }
        }

        return { steps, fixes };
    }

    function lookupReason(verdict) {
        const [scope, name] = String(verdict.source || '').split(/:(.*)/);
        const categories = {
            malware: tr('wirusy i oszustwa', 'malware and scams'), phishing: tr('wyłudzanie danych', 'phishing'),
            adult: tr('treści dla dorosłych', 'adult content'), gambling: tr('hazard', 'gambling'),
            social: tr('media społecznościowe', 'social media'), advertising: tr('reklamy', 'ads'), tracking: tr('śledzenie', 'tracking'),
        };
        if (scope === 'category') return tr(`kategoria „${categories[name] || name}”`, `category “${categories[name] || name}”`);
        if (scope === 'source') return tr('jest na pobranej liście blokad', 'it is on a downloaded blocklist');
        if (scope === 'policy' || scope === 'role') return tr('zasada domowników', 'a household policy');
        if (scope === 'zone') return tr('zasada całej strefy', 'a rule for the whole zone');
        return tr('zasada tej osoby lub urządzenia', 'a rule for this person or device');
    }

    const LOOKUP_GAP_MS = 6500;
    let lookupReadyAt = 0;
    async function lookupSite(domain, device) {
        const wait = lookupReadyAt - Date.now();
        lookupReadyAt = Math.max(Date.now(), lookupReadyAt) + LOOKUP_GAP_MS;
        if (wait > 0) await new Promise(resolve => setTimeout(resolve, wait));
        try {
            const res = await api.get(`/dns-filter/lookup?domain=${enc(domain)}&device_uuid=${enc(device.mac_address)}`);
            return res?.result ? { result: res.result } : { error: true };
        } catch (_) {
            return { error: true };
        }
    }

    function verdictStep(step) {
        const icon = el('span', 'hub-verdict-icon', step.tip ? svgIcon('chevron') : step.ok === null ? '?' : svgIcon(step.ok ? 'check' : 'x'));
        icon.dataset.ok = step.tip || step.ok === null ? 'unknown' : String(Boolean(step.ok));
        return el('div', 'hub-verdict-step', el('span', 'hub-verdict-text', icon, el('span', '', step.text)));
    }

    function buildSiteCheck(prefillDomain = '', prefillTarget = '') {
        const form = el('form', 'hub-inline-form');
        form.style.margin = '0';
        const targetSel = hinted(el('select'), 'diagnose:site-target');
        targetSel.setAttribute('aria-label', tr('Komu nie działa strona', 'Who the site does not work for'));
        for (const u of state.users) targetSel.append(new Option(`${tr('Osoba', 'Person')}: ${u.display_name || u.username}`, `user:${u.username}`));
        for (const d of state.devices) targetSel.append(new Option(`${tr('Urządzenie', 'Device')}: ${d.name || d.mac_address}`, `device:${d.mac_address}`));
        if ([...targetSel.options].some(o => o.value === prefillTarget)) targetSel.value = prefillTarget;
        const domInput = el('input');
        domInput.type = 'text';
        domInput.required = true;
        domInput.value = prefillDomain;
        domInput.placeholder = tr('Wpisz stronę, np. youtube.com', 'Enter a site, e.g. youtube.com');
        domInput.setAttribute('aria-label', tr('Adres strony', 'Website address'));
        domInput.dataset.hubHint = 'diagnose:site-input';
        const checkBtn = hinted(el('button', 'hub-btn hub-btn-sm hub-btn-primary', tr('Sprawdź', 'Check')), 'diagnose:check');
        checkBtn.type = 'submit';
        form.append(targetSel, el('div', 'hub-field-grow', domInput), checkBtn);

        const stepsHost = el('div', 'hub-verdict-steps');
        stepsHost.setAttribute('aria-live', 'polite');
        const fixHost = el('div', 'hub-list-row-actions');
        let round = 0;
        const check = async () => {
            const mine = ++round;
            const domain = cleanDomain(domInput.value);
            fixHost.replaceChildren();
            if (!domain) return;
            const person = targetSel.value.startsWith('user:') ? targetSel.value.slice(5) : null;
            const owned = person ? state.devices.filter(d => d.owner === person) : [];
            if (person && owned.length !== 1) {
                stepsHost.replaceChildren(el('p', 'hub-muted', owned.length
                    ? tr('Na którym urządzeniu nie działa strona?', 'Which device does the site fail on?')
                    : tr('Ta osoba nie ma przypisanego urządzenia. Wybierz urządzenie z listy.', 'This person has no device. Choose a device from the list.')));
                fixHost.replaceChildren(...owned.map(d => btn(d.name || d.mac_address, 'hub-chip', () => {
                    targetSel.value = `device:${d.mac_address}`;
                    check();
                })));
                return;
            }
            const device = owned[0] || deviceByMac(targetSel.value.slice('device:'.length));
            stepsHost.replaceChildren(el('p', 'hub-muted', tr('Sprawdzam…', 'Checking…')));
            const lookup = device ? await lookupSite(domain, device) : { error: true };
            if (mine !== round) return;
            const { steps, fixes } = evaluateAccessDiagnostics(targetSel.value, domain, lookup, check);
            if (steps.every(step => step.ok)) {
                steps.push({ ok: true, text: tr('Router niczego tu nie zatrzymuje. Odśwież stronę albo sprawdź, czy działa na innym urządzeniu.', 'The router stops nothing here. Reload the page or try it on another device.') });
            }
            stepsHost.replaceChildren(...steps.map(verdictStep));
            fixHost.replaceChildren(...fixes.map(fix => fix.dataset?.hubHint ? fix : hinted(fix, 'diagnose:fix')));
        };
        form.addEventListener('submit', e => { e.preventDefault(); check(); });
        targetSel.addEventListener('change', () => { if (stepsHost.childElementCount) check(); });
        if (prefillDomain) check();
        return [form, stepsHost, fixHost];
    }

    function deviceVerdict(device, recheck) {
        const { steps, fixes } = evaluateAccessDiagnostics(`device:${device.mac_address}`, '', null, recheck);
        if (device.awaiting) {
            steps[0] = { ok: false, text: tr(`${device.name} czeka na Twoją zgodę.`, `${device.name} is waiting for your approval.`) };
            fixes.splice(0, fixes.length, btn(tr('Sprawy do decyzji', 'Items to review'), 'hub-btn hub-btn-xs hub-btn-primary', () => openGoal('decisions')));
        }
        if (device.online) steps.unshift({ ok: true, text: tr(`${device.name} jest w sieci.`, `${device.name} is online.`) });
        else {
            steps.unshift({ ok: false, text: tr(`Router nie widzi teraz urządzenia ${device.name}.`, `The router does not see ${device.name} now.`) });
            steps.push({ tip: true, text: tr('Sprawdź, czy jest włączone. Wyłącz na nim Wi-Fi i włącz ponownie albo sprawdź kabel.', 'Check that it is on. Turn its Wi-Fi off and on again, or check the cable.') });
        }
        const client = (state.wifi?.connected_clients || []).find(c => String(c.mac || '').toLowerCase() === device.mac_address.toLowerCase());
        if (device.online && Number(client?.signal_dbm) < -75) {
            steps.push({ ok: false, text: tr('Ma słaby zasięg Wi-Fi.', 'Its Wi-Fi signal is weak.') });
            steps.push({ tip: true, text: tr('Przenieś je bliżej routera albo podłącz kablem.', 'Move it closer to the router or use a cable.') });
        }
        if (steps.every(step => step.ok)) {
            steps.push({ tip: true, text: tr('Router niczego mu nie blokuje. Uruchom urządzenie ponownie. Jeśli nie działa jedna strona, sprawdź ją.', 'The router blocks nothing for it. Restart the device. If one website fails, check that website.') });
            fixes.push(btn(tr('Nie działa jedna strona →', 'One website does not work →'), 'hub-btn hub-btn-xs hub-btn-ghost', () => openDiagnose('site', { target: `device:${device.mac_address}` })));
        }
        return { steps, fixes };
    }

    function buildDeviceCheck() {
        const select = hinted(el('select'), 'diagnose:device-pick');
        select.setAttribute('aria-label', tr('Które urządzenie nie działa', 'Which device does not work'));
        select.append(new Option(tr('Wybierz urządzenie…', 'Choose a device…'), ''));
        for (const d of state.devices.filter(d => !d.switch_only)) {
            select.append(new Option(`${d.name || d.mac_address}${d.owner ? ` (${ownerLabel(d.owner)})` : ''}`, d.mac_address));
        }
        const stepsHost = el('div', 'hub-verdict-steps');
        stepsHost.setAttribute('aria-live', 'polite');
        const fixHost = el('div', 'hub-list-row-actions');
        const check = () => {
            const device = deviceByMac(select.value);
            const { steps, fixes } = device ? deviceVerdict(device, check) : { steps: [], fixes: [] };
            stepsHost.replaceChildren(...steps.map(verdictStep));
            fixHost.replaceChildren(...fixes.map(fix => fix.dataset?.hubHint ? fix : hinted(fix, 'diagnose:fix')));
        };
        select.addEventListener('change', check);
        return [el('div', 'hub-field', select), stepsHost, fixHost];
    }

    function renderInlineAccessDebugger(prefillDomain = '', prefillTarget = '') {
        renderInlineAnswer(tr('Dlaczego nie działa strona?', 'Why is a site not working?'), buildSiteCheck(prefillDomain, prefillTarget));
    }

    function internetVerdict(data) {
        const net = data?.internet || {};
        const wan = (data?.interfaces || []).find(i => i.wan);
        const paused = state.users.filter(u => u.internet_paused).map(u => u.display_name || u.username);
        if (net.status === 'online') {
            const steps = [{ ok: true, text: tr('Router ma połączenie z internetem.', 'The router is connected to the internet.') }];
            if (paused.length) steps.push({ ok: false, text: tr(`Wstrzymany internet: ${paused.join(', ')}.`, `Internet is paused for: ${paused.join(', ')}.`) });
            steps.push({ tip: true, text: tr('Nie działa tylko na jednym urządzeniu? Wyłącz na nim Wi-Fi i włącz ponownie.', 'Only one device has trouble? Turn its Wi-Fi off and on again.') });
            return { status: 'online', steps };
        }
        if (!['offline', 'degraded'].includes(net.status)) {
            return { status: 'unknown', steps: [{ ok: null, text: tr('Nie udało się sprawdzić połączenia. Spróbuj ponownie za chwilę.', 'Could not test the connection. Try again in a moment.') }] };
        }
        if (wan && wan.is_up === false) {
            return { status: 'cable', steps: [
                { ok: false, text: tr('Router nie widzi kabla od internetu.', 'The router sees no internet cable.') },
                { tip: true, text: tr('Sprawdź kabel między routerem a modemem dostawcy i czy modem jest włączony.', 'Check the cable between the router and the provider’s modem, and that the modem is on.') },
            ] };
        }
        if (Array.isArray(data.gateways) && !data.gateways.length) {
            return { status: 'address', steps: [
                { ok: true, text: tr('Kabel od internetu jest podłączony.', 'The internet cable is connected.') },
                { ok: false, text: tr('Dostawca nie przydzielił routerowi połączenia.', 'The provider has not given the router a connection.') },
                { tip: true, text: tr('Wyłącz modem dostawcy na 30 sekund, włącz go i sprawdź ponownie za 2 minuty.', 'Turn the provider’s modem off for 30 seconds, turn it on and check again in 2 minutes.') },
            ] };
        }
        if (net.status === 'degraded') {
            return { status: 'degraded', steps: [
                { ok: false, text: tr('Internet działa tylko częściowo, więc część stron może się nie otwierać.', 'The internet works only partly, so some sites may not open.') },
                { tip: true, text: tr('Sprawdź ponownie za kilka minut. Jeśli to nie minie, zadzwoń do dostawcy.', 'Check again in a few minutes. If it lasts, call your provider.') },
            ] };
        }
        return { status: 'provider', steps: [
            { ok: false, text: tr('Router jest podłączony, ale internet nie odpowiada. To najczęściej awaria u dostawcy.', 'The router is connected, but the internet does not respond. This is usually a provider outage.') },
            { tip: true, text: tr('Wyłącz modem dostawcy na 30 sekund i włącz go. Jeśli nie pomoże, zadzwoń do dostawcy.', 'Turn the provider’s modem off for 30 seconds and on again. If that does not help, call your provider.') },
        ] };
    }

    function updateSummary() {
        const status = state.updates;
        const server = updateServerText();
        if (server) return { text: server.full, tone: 'warn' };
        if (!status) return { text: tr('Nie wczytano jeszcze stanu aktualizacji.', 'The update status is not loaded yet.') };
        if (status.enabled === false) return { text: tr('Aktualizacje są wyłączone.', 'Updates are turned off.'), tone: 'warn' };
        if (status.in_flight) return { text: tr('Trwa instalacja aktualizacji.', 'An update is being installed.'), tone: 'info' };
        if (status.pending?.version) return { text: tr(`Czeka nowa wersja ${status.pending.version}.`, `Version ${status.pending.version} is available.`), tone: 'warn' };
        if (status.last_check_error) return { text: tr('Ostatnie sprawdzenie aktualizacji się nie udało.', 'The last update check failed.'), tone: 'warn' };
        if (!status.last_success_at) return { text: tr('Aktualizacje nie były jeszcze sprawdzane.', 'Updates have not been checked yet.') };
        const installed = status.versions?.backend;
        return { text: installed ? tr(`Masz najnowszą znaną wersję (${installed}).`, `You have the latest known version (${installed}).`) : tr('Masz najnowszą znaną wersję.', 'You have the latest known version.'), tone: 'ok' };
    }

    function backupSummary(backup) {
        if (backup === null) return { text: tr('Sprawdzam…', 'Checking…') };
        if (!backup) return { text: tr('Nie udało się odczytać stanu kopii.', 'Could not read the backup status.'), tone: 'warn' };
        if (backup.running) return { text: tr('Kopia właśnie się tworzy.', 'A backup is running now.'), tone: 'info' };
        const last = backup.nightly;
        const when = Number(last?.at) > 0 ? formatDateTimeShort(new Date(Number(last.at) * 1000).toISOString()) : '';
        if (backup.run_error || last?.ok === false) return { text: tr('Ostatnia kopia się nie udała.', 'The last backup failed.'), tone: 'danger' };
        if (last?.ok === true) return { text: when ? tr(`Ostatnia kopia: ${when}.`, `Last backup: ${when}.`) : tr('Ostatnia kopia się udała.', 'The last backup succeeded.'), tone: 'ok' };
        return { text: tr('Nie ma jeszcze kopii zapasowej.', 'There is no backup yet.'), tone: 'warn' };
    }

    // One sentence and one button that opens `go`: a sheet of dashboard-hub-settings.js,
    function panelRow(title, summary, label, go) {
        const text = el('small', '', summary.text);
        if (summary.tone) text.dataset.tone = summary.tone;
        const open = btn(label, 'hub-btn hub-btn-sm hub-btn-ghost', () => {
            if (typeof go === 'function') go();
            else if (go.startsWith('/')) openPanelPage(go);
            else openSetting(go);
        });
        open.setAttribute('aria-label', `${title}: ${label}`);
        const row = el('div', 'hub-list-row', el('div', 'hub-list-row-main', el('strong', '', title), text), el('div', 'hub-list-row-actions', open));
        if (typeof go === 'string' && !go.startsWith('/')) row.dataset.hubHint = `router:${go}`;
        return row;
    }

    function buildRouterSettings() {
        const row = panelRow;
        const group = (title, ...rows) => el('section', 'hub-clean-list', el('h3', '', title), ...rows);
        const backupRow = () => row(tr('Kopia zapasowa', 'Backup'), backupSummary(state.backup), tr('Otwórz kopie', 'Open backups'), 'backup');
        const backupHost = el('div', '', backupRow());
        if (!state.backup || Date.now() - state.backupAt > 60000) {
            state.backupAt = Date.now();
            api.get('/maintenance/backup/status').then(status => { state.backup = status || false; }, () => { state.backup = false; })
                .finally(() => backupHost.replaceChildren(backupRow()));
        }
        const ssid = (state.wifi?.networks || [])[0]?.ssid;
        return el('div', 'hub-clean-list',
            group(tr('Na co dzień', 'Everyday'),
                row(tr('Aktualizacje', 'Updates'), updateSummary(), state.updates?.in_flight ? tr('Pokaż postęp', 'Show progress') : tr('Sprawdź', 'Check'), 'updates'),
                backupHost,
                row(tr('Nazwa i hasło Wi-Fi', 'Wi-Fi name and password'),
                    setupWifiText() ? { text: setupWifiText().full, tone: 'warn' } : { text: ssid ? tr(`Twoja sieć: ${ssid}. Po zmianie połącz urządzenia ponownie.`, `Your network: ${ssid}. Reconnect your devices after a change.`) : tr('Po zmianie połącz urządzenia ponownie.', 'Reconnect your devices after a change.') },
                    tr('Zmień', 'Change'), 'wifi-settings'),
                row(tr('Uruchom router ponownie', 'Restart the router'), { text: tr('Internet zniknie na kilka minut.', 'The internet stops for a few minutes.') }, tr('Uruchom ponownie', 'Restart'), 'power'),
                row(tr('Powiadomienia na telefonie', 'Notifications on the phone'), { text: tr('Włącz je na telefonie, który ma je dostawać.', 'Turn them on from the phone that should receive them.') }, tr('Ustaw', 'Set up'), 'phone-notifications'),
                row(tr('Język', 'Language'), { text: tr('Język panelu: polski.', 'Panel language: English.') }, tr('Zmień', 'Change'), 'language'),
                row(tr('Asystent AI', 'AI assistant'), {
                    text: assistant.available === true ? tr('Włączony. Pytaj kameleona o wszystko.', 'On. Ask the chameleon anything.')
                        : assistant.available === false ? tr('Wyłączony. Kameleon odpowiada na najczęstsze pytania.', 'Off. The chameleon answers the most common questions.')
                            : tr('Rozbudowane odpowiedzi kameleona.', 'Fuller answers from the chameleon.'),
                }, tr('Ustaw', 'Set up'), 'assistant')),
            group(tr('Urządzenia w domu', 'Devices at home'),
                row(tr('Drukarka', 'Printer'), { text: tr('Udostępnij drukarkę domownikom.', 'Share a printer with the household.') }, tr('Ustaw', 'Set up'), 'printer'),
                row(tr('Telewizor, głośnik i Chromecast', 'TV, speaker and Chromecast'), { text: tr('Pozwól telefonom je znaleźć i przesyłać na nie obraz.', 'Let phones find them and cast to them.') }, tr('Ustaw', 'Set up'), 'casting'),
                row(tr('Kamery', 'Cameras'), { text: tr('Wskaż kamery i rejestrator, który je nagrywa.', 'Choose the cameras and the recorder that records them.') }, tr('Ustaw', 'Set up'), 'cameras'),
                row(tr('Dostawca internetu', 'Internet provider'), { text: tr('Dane od operatora (jeśli wymaga loginu) lub zapasowy internet.', 'Provider login details (if required) or a backup connection.') }, tr('Ustaw', 'Set up'), 'provider')),
            group(tr('Dostęp i bezpieczeństwo', 'Access and security'),
                row(tr('Dostęp spoza domu', 'Access from outside the home'), { text: tr('Bezpieczny dostęp do domu z telefonu w podróży (VPN).', 'Secure access to home from your phone while away (VPN).') }, tr('Ustaw', 'Set up'), 'remote-access'),
                row(tr('Klucze administratora', 'Administrator keys'), { text: tr('Dodaj klucz na drugim urządzeniu, zanim zgubisz pierwsze.', 'Add a key on a second device before you lose the first.') }, tr('Otwórz klucze', 'Open keys'), 'admin-keys'),
                row(tr('Odzyskiwanie dostępu', 'Recovering access'), { text: tr('Utwórz frazę odzyskiwania i schowaj ją poza domową siecią.', 'Create a recovery phrase and keep it offline.') }, tr('Otwórz', 'Open'), 'recovery'),
                row(tr('Przeglądarka GADNET', 'GADNET Browser'), { text: tr('Stosuje zasady domu na komputerze lub telefonie domownika.', 'Applies the home’s rules on a member’s computer or phone.') }, tr('Zainstaluj', 'Install'), 'browser-install'))
        );
    }

    function buildInternetCheck() {
        const stepsHost = el('div', 'hub-verdict-steps');
        stepsHost.setAttribute('aria-live', 'polite');
        const actions = el('div', 'hub-list-row-actions');
        const run = async () => {
            stepsHost.replaceChildren(el('p', 'hub-muted', tr('Sprawdzam połączenie, to potrwa kilka sekund…', 'Testing the connection, this takes a few seconds…')));
            actions.replaceChildren();
            const data = await api.get('/settings/network-diagnostics').catch(() => null);
            if (data?.internet?.status) state.wanProbe = { ...data.internet, at: Date.now() };
            const { status, steps } = internetVerdict(data);
            stepsHost.replaceChildren(...steps.map(verdictStep));
            actions.replaceChildren(
                hinted(btn(tr('Sprawdź ponownie', 'Check again'), 'hub-btn hub-btn-sm hub-btn-primary', run), 'diagnose:recheck'),
                status === 'online' ? hinted(btn(tr('Nie działa jedno urządzenie →', 'One device does not work →'), 'hub-btn hub-btn-sm hub-btn-ghost', () => openDiagnose('device')), 'diagnose:device') : '',
                status === 'online'
                    ? hinted(btn(tr('Nie działa jedna strona →', 'One website does not work →'), 'hub-btn hub-btn-sm hub-btn-ghost', () => openDiagnose('site')), 'diagnose:site')
                    : hinted(btn(tr('Ustawienia łącza →', 'Connection settings →'), 'hub-btn hub-btn-sm hub-btn-ghost', () => openSetting('provider')), 'router:provider')
            );
        };
        run();
        return [stepsHost, actions];
    }

    function renderInlineTrafficAnswer() {
        const net = state.dashboard?.network_stats;
        const rows = [];
        if (net?.current_usage_in) {
            rows.push(el('p', 'hub-muted', `${tr('Aktualne obciążenie łącza', 'Live WAN throughput')}: ↓ ${net.current_usage_in} · ↑ ${net.current_usage_out || '—'}`));
        }
        rows.push(internetUsersSteps(), ...[servicesLine()].filter(Boolean));
        rows.push(el('div', 'hub-list-row-actions',
            btn(tr('Pełne statystyki →', 'Open Statistics →'), 'hub-btn hub-btn-xs hub-btn-ghost', () => {
                closeInlineAnswer();
                switchView('stats');
            })
        ));
        renderInlineAnswer(tr('Kto używa najwięcej internetu (24 godziny)', 'Who uses the internet most (24 hours)'), rows);
    }

    function renderInlineBlockedAnswer() {
        const top = (state.dashboard?.dns_summary?.top_blocked || state.dnsStats?.top_blocked || []).slice(0, 4);
        const list = el('div', 'hub-verdict-steps');
        for (const item of top) {
            const row = el('div', 'hub-verdict-step');
            row.append(
                el('span', '', el('strong', '', item.domain), ` · ${item.count}×`),
                btn(tr('Odblokuj (wyjątek)', 'Allow'), 'hub-btn hub-btn-xs hub-btn-ghost', e => runAction(e.currentTarget, async () => {
                    await hubApi.addSiteRule(item.domain, 'whitelist', 'global:', tr('Wyjątek z szybkiej odpowiedzi', 'Allowed from quick answer'));
                    await refreshAll();
                    toast(tr(`Dodano ${item.domain} do wyjątków`, `Allowed ${item.domain}`));
                }))
            );
            list.append(row);
        }
        renderInlineAnswer(tr('Najczęściej blokowane dziś przez router', 'Top websites blocked today'), [list]);
    }

    function handleIntentSubmission(rawQuery) {
        const q = String(rawQuery || '').trim();
        const lower = q.toLocaleLowerCase(lang);
        if (!q) {
            openCommandPalette('');
            return;
        }
        if (/(dlaczego|nie działa|nie dziala|why|sprawdź|sprawdz|check)/.test(lower)) {
            const domainMatch = lower.match(/([a-z0-9-]+\.[a-z]{2,}|youtube|tiktok|facebook|instagram|roblox)/);
            const matchedUser = state.users.find(u => {
                const fn = String(u.display_name || '').toLocaleLowerCase(lang).split(/\s+/)[0];
                return (fn.length >= 3 && lower.includes(fn)) || lower.includes(u.username.toLowerCase());
            });
            const domMap = { youtube: 'youtube.com', tiktok: 'tiktok.com', facebook: 'facebook.com', instagram: 'instagram.com', roblox: 'roblox.com' };
            const preDom = domainMatch ? (domMap[domainMatch[1]] || domainMatch[1]) : '';
            renderInlineAccessDebugger(preDom, matchedUser ? `user:${matchedUser.username}` : '');
            return;
        }
        if (/(pobiera|ruch|traffic|bandwidth|pasmo)/.test(lower)) {
            renderInlineTrafficAnswer();
            return;
        }
        if (/(co zablok|zablokowane|blocked)/.test(lower) && !/^(?:zablokuj|block)\s+/.test(lower)) {
            renderInlineBlockedAnswer();
            return;
        }
        const parsed = parseIntentCommands(q);
        const instant = parsed.find(p => p.action);
        if (instant) {
            renderInlineAnswer(tr('Gotowe do wykonania', 'Ready to run'), [
                el('p', 'hub-muted', instant.title),
                el('div', 'hub-list-row-actions',
                    btn(tr('Wykonaj teraz', 'Run now'), 'hub-btn hub-btn-sm hub-btn-primary', e => runAction(e.currentTarget, async () => {
                        await instant.run();
                        closeInlineAnswer();
                    })),
                    btn(tr('Więcej wyników (Ctrl+K)', 'More options (Ctrl+K)'), 'hub-btn hub-btn-sm hub-btn-ghost', () => openCommandPalette(q))
                ),
            ]);
            return;
        }
        openCommandPalette(q);
    }

    byId('hub-intent-form').addEventListener('submit', e => {
        e.preventDefault();
        handleIntentSubmission(byId('hub-intent-input').value);
    });

    all('[data-intent-chip]').forEach(chip => {
        chip.addEventListener('click', () => {
            const kind = chip.dataset.intentChip;
            if (kind === 'diagnose') renderInlineAccessDebugger();
            else if (kind === 'traffic') renderInlineTrafficAnswer();
            else if (kind === 'guest-qr') openSheet({ type: 'wifi', id: state.wifi?.networks?.[0]?.id || 'wifi-main' });
            else if (kind === 'blocked-today') renderInlineBlockedAnswer();
        });
    });

    all('[data-hub-scene]').forEach(sceneBtn => {
        sceneBtn.addEventListener('click', () => runAction(sceneBtn, async () => {
            const sc = sceneBtn.dataset.hubScene;
            if (sc === 'family-break') {
                const kids = state.users.filter(u => resolveUserPreset(u) === 'child');
                if (!kids.length) {
                    openSheet({ type: 'wizard', id: 'quick-pause' });
                    return;
                }
                const allPaused = kids.every(u => u.internet_paused);
                for (const kid of kids) {
                    await toggleUserInternet(kid, !allPaused, allPaused ? null : 45);
                }
            } else if (sc === 'guests') {
                const nets = state.wifi?.networks || [];
                openSheet({ type: 'wifi', id: (wifiWording(nets).guest || nets[0])?.id || 'wifi-main' });
            } else if (sc === 'study') {
                openSheet({ type: 'wizard', id: 'policy-recipe', recipeId: 'study_mode' });
            } else if (sc === 'banking') {
                openShields();
            }
        }));
    });

    function applyDensity(mode) {
        const expert = mode === 'expert';
        const resolved = expert ? 'expert' : 'home';
        document.documentElement.dataset.hubDensity = resolved;
        const btnEl = byId('hub-density-toggle');
        const lblEl = byId('hub-density-label');
        if (btnEl) btnEl.setAttribute('aria-pressed', String(expert));
        if (lblEl) lblEl.textContent = expert ? tr('Tryb: Ekspert', 'Mode: Expert') : tr('Tryb: Dom', 'Mode: Home');
        try { localStorage.setItem('gadnet-hub-density', resolved); } catch (_) {}
        if (state.dashboard) renderAll();
        if (state.hintsReady) syncGuideDock(true);
    }

    applyDensity(document.documentElement.dataset.hubDensity || 'home');
    byId('hub-density-toggle')?.addEventListener('click', () => {
        applyDensity(document.documentElement.dataset.hubDensity === 'expert' ? 'home' : 'expert');
    });

    all('[data-hub-wizard]').forEach(node => {
        node.addEventListener('click', () => openSheet({ type: 'wizard', id: node.dataset.hubWizard }));
    });
    byId('hub-mobile-act').addEventListener('click', () => openCommandPalette(''));

    byId('hub-notif-open').addEventListener('click', () => openSheet({ type: 'notifications' }));
    byId('hub-triage-all-btn').addEventListener('click', () => openSheet({ type: 'notifications' }));
    byId('hub-status-pill').addEventListener('click', () => openSheet({ type: 'notifications' }));
    byId('hub-advanced-open').addEventListener('click', () => openSheet({ type: 'advanced' }));

    function applyTheme(dark) {
        document.documentElement.dataset.theme = dark ? 'dark' : 'light';
        const cs = document.querySelector('meta[name="color-scheme"]');
        if (cs) cs.content = dark ? 'dark' : 'light';
        const label = dark ? tr('Motyw: ciemny (przełącz na jasny)', 'Theme: dark (switch to light)')
            : tr('Motyw: jasny (przełącz na ciemny)', 'Theme: light (switch to dark)');
        byId('hub-theme-name').textContent = dark ? tr('Ciemny', 'Dark') : tr('Jasny', 'Light');
        const toggle = byId('hub-theme-toggle');
        toggle.title = label;
        toggle.setAttribute('aria-label', label);
    }

    applyTheme(document.documentElement.dataset.theme === 'dark');
    byId('hub-theme-toggle').addEventListener('click', () => {
        const dark = document.documentElement.dataset.theme !== 'dark';
        applyTheme(dark);
        try { localStorage.setItem('gadnet-theme-preference', dark ? 'dark' : 'light'); } catch (_) {}
    });

    all('.hub-segmented [data-home-mode]').forEach(b => b.addEventListener('click', () => setHomeMode(b.dataset.homeMode)));
    all('[data-home-filter]').forEach(b => {
        b.addEventListener('click', () => {
            state.homeFilter = b.dataset.homeFilter;
            all('[data-home-filter]').forEach(x => x.classList.toggle('is-active', x === b));
            renderHomeZonesView();
        });
    });
    byId('hub-home-search').addEventListener('input', e => {
        state.homeSearch = e.target.value;
        renderHomeZonesView();
    });

    byId('hub-cat-scope').addEventListener('change', e => {
        state.rulesCatScope = e.target.value || 'global:';
        renderRulesView();
    });
    byId('hub-quick-site-form').addEventListener('submit', e => {
        e.preventDefault();
        const input = byId('hub-quick-site-input');
        const submitBtn = e.currentTarget.querySelector('button[type="submit"]');
        runAction(submitBtn, async () => {
            const res = await hubApi.addSiteRule(input.value, 'blacklist', byId('hub-quick-site-scope').value);
            input.value = '';
            await refreshAll();
            siteRuleToast(res);
        }, tr('Wpisz poprawny adres strony.', 'Enter a valid domain name.'));
    });

    all('[data-hud-filter]').forEach(b => {
        b.addEventListener('click', () => {
            state.hudFilter = b.dataset.hudFilter || 'all';
            all('[data-hud-filter]').forEach(x => x.classList.toggle('is-active', x === b));
            renderStartHudTimeline();
        });
    });

    all('[data-log-filter]').forEach(b => {
        b.addEventListener('click', () => {
            state.logFilter = b.dataset.logFilter;
            state.logShown = LOG_PAGE;
            all('[data-log-filter]').forEach(x => {
                x.classList.toggle('is-active', x === b);
                x.setAttribute('aria-pressed', String(x === b));
            });
            renderActivityLog();
        });
    });

    const hubHints = {
        enabled: true,
        activeEl: null,
        showTimer: 0,
        hideTimer: 0,
        lastKey: '',
        lastContextKey: '',
        pageByContext: new Map(),
        viaFocus: false,
    };
    function clearPendingHint() {
        clearTimeout(hubHints.showTimer);
        clearTimeout(hubHints.hideTimer);
        hubHints.showTimer = 0;
        hubHints.hideTimer = 0;
        hubHints.activeEl = null;
        hubHints.lastKey = '';
        mascotApi?.setLookTarget?.(null);
    }
    const CONTEXT_HINT_KEYS = {
        'start:control': ['control:family-break', 'control:study', 'control:schedules', 'control:pause-person', 'control:block-site'],
        'start:decisions': ['goal:decisions', 'tool:notif', 'tool:refresh'],
        'start:wifi': ['wifi:qr', 'wifi:settings'],
        'start:diagnose': ['diagnose:internet', 'diagnose:site', 'diagnose:device'],
        'start:people': ['people:add-device', 'people:add-person', 'people:move-zone', 'people:board'],
        'start:safety': ['safety:banking', 'safety:stats', 'rules:shields'],
        'start:router': ['router:updates', 'router:backup', 'router:wifi-settings', 'router:power'],
        'start:map': ['goal:map', 'tab:home'],
        'home:base': ['home:mode-board', 'zone:trusted', 'zone:iot', 'zone:guest', 'person:pause'],
        'rules:base': ['rules:recipes', 'rules:quick-site', 'rules:shields', 'rules:safe-search', 'rules:active-policies'],
        'stats:base': ['stats:traffic', 'stats:categories', 'stats:internet-use', 'stats:ai-use', 'stats:top-domains', 'stats:health', 'stats:audit'],
    };
    function currentHintContextKey() {
        return `${state.activeView}:${state.activeView === 'start' ? (state.homeGoal || 'base') : 'base'}`;
    }
    function hintKeyVisible(key) {
        return [...document.querySelectorAll(`[data-hub-hint="${CSS.escape(key)}"]`)].some(node => node.offsetParent || node.getClientRects().length);
    }
    function contextHintDeck() {
        const base = baseContextHint();
        const deck = [{ key: 'base', title: base.title, body: base.body, todo: '', how: '' }];
        const seenTitles = new Set([base.title]);
        for (const key of CONTEXT_HINT_KEYS[currentHintContextKey()] || []) {
            if (!hintKeyVisible(key)) continue;
            const resolved = resolveLiveHint(key, null);
            if (!resolved || seenTitles.has(resolved.title)) continue;
            seenTitles.add(resolved.title);
            deck.push({ key, ...resolved });
        }
        return deck;
    }
    try {
        if (localStorage.getItem('gadnet-hub-hints') === 'off') hubHints.enabled = false;
    } catch (_) {}

    function resolveLiveHint(key, targetEl) {
        const base = Guide.getUiHint ? Guide.getUiHint(key, isPl) : null;
        if (!base) return null;
        let { title, body } = base;
        const { todo, how } = base;
        const devOf = node => {
            const mac = node?.closest?.('[data-mac]')?.dataset?.mac;
            return mac ? state.devices.find(d => d.mac_address === mac) : null;
        };
        const userOf = node => {
            const name = node?.closest?.('[data-username]')?.dataset?.username;
            return name ? state.users.find(u => u.username === name) : null;
        };
        if (key === 'goal:decisions') {
            const urgent = state.notifications?.urgent_count || 0;
            body += urgent
                ? ` ${tr(`Teraz czeka ${urgent} ${plForm(urgent, 'sprawa', 'sprawy', 'spraw')}.`, `${urgent} ${urgent === 1 ? 'item is' : 'items are'} waiting now.`)}`
                : ` ${tr('Teraz wszystko jest załatwione.', 'All caught up right now.')}`;
        } else if (key === 'goal:control' || key === 'goal:wifi' || key === 'goal:safety') {
            body += ` ${goalRemark(key.slice(5))}`;
        } else if (key === 'goal:router' && state.updates?.pending) {
            body += ` ${tr('Czeka nowa wersja systemu.', 'A new system version is waiting.')}`;
        } else if (key === 'control:family-break') {
            const kids = state.users.filter(u => resolveUserPreset(u) === 'child');
            if (kids.length) {
                const names = kids.map(k => (k.display_name || k.username).split(' ')[0]).join(', ');
                body += ` ${tr(`Dotyczy: ${names}.`, `Applies to: ${names}.`)}`;
            } else {
                body += ` ${tr('Otworzy wybór osoby, bo nie ma jeszcze profilu dziecka.', 'Opens the person picker because no child profile exists yet.')}`;
            }
        } else if (key === 'goal:people') {
            const onlineCount = state.devices.filter(d => d.online && !d.blocked).length;
            const orphans = state.devices.filter(d => !d.owner && !d.awaiting && !d.switch_only).length;
            body += ` ${tr(`W sieci: ${onlineCount}, bez właściciela: ${orphans}.`, `Online: ${onlineCount}, no owner: ${orphans}.`)}`;
        } else if (key === 'status:dot') {
            const now = byId('hub-home-status-dot')?.dataset?.state;
            const said = { ok: tr('zielona', 'green'), attention: tr('pomarańczowa', 'orange'), danger: tr('czerwona', 'red') }[now];
            if (said) body = `${tr(`Teraz: ${said}.`, `Now: ${said}.`)} ${body}`;
        } else if (key.startsWith('cat:')) {
            const scopeInfo = parseScopeKey(state.rulesCatScope);
            body += ` ${tr(`Wybrany zakres: ${scopeInfo.label} (${scopeInfo.deviceCount} urz.).`, `Selected scope: ${scopeInfo.label} (${scopeInfo.deviceCount} dev.).`)}`;
        } else if (key === 'device:card' || key === 'device:move' || key === 'map:device' || key === 'people:device-details') {
            const dev = devOf(targetEl);
            if (dev) {
                title = dev.name || dev.mac_address;
                const owner = dev.owner ? ownerLabel(dev.owner) : tr('bez właściciela', 'no owner');
                const now = dev.awaiting ? tr('czeka na zgodę', 'awaiting approval')
                    : dev.blocked ? tr('zablokowane', 'blocked')
                    : dev.online ? tr('w sieci', 'online') : tr('poza siecią', 'offline');
                body = tr(`Strefa: ${zoneLabel(dev.zone)} · właściciel: ${owner} · ${now}.`, `Zone: ${zoneLabel(dev.zone)} · owner: ${owner} · ${now}.`);
            }
        } else if (key === 'map:owner' || key === 'people:person') {
            const user = userOf(targetEl);
            if (user) {
                title = user.display_name || user.username;
                const count = state.devices.filter(d => d.owner === user.username).length;
                body = user.internet_paused
                    ? tr(`Urządzenia: ${count}. Internet tej osoby jest teraz wstrzymany.`, `Devices: ${count}. This person’s internet is paused now.`)
                    : tr(`Urządzenia: ${count}. Internet działa.`, `Devices: ${count}. Internet is on.`);
            }
        } else if (key === 'safety:choose-people' || key === 'safety:banking') {
            body += ` ${tr('Teraz', 'Now')}: ${shieldSummary(bankingShield())}.`;
        } else if (key.startsWith('decision:')) {
            const subject = targetEl?.closest?.('.hub-triage-item')?.querySelector('h3')?.textContent;
            if (subject) body = `${subject}. ${body}`;
        }
        return { title, body, todo, how };
    }

    function baseContextHint() {
        if (state.activeView === 'start' && state.homeGoal) {
            if (state.homeGoal === 'diagnose' && state.diagnoseMode === 'internet') {
                return { title: tr('Sprawdzam internet', 'Checking the internet'), body: tr('Router sprawdza kabel od operatora, połączenie i odpowiedź stron. Poniżej zobaczysz prostą przyczynę i radę.', 'The router checks the provider cable, connection and internet response. See the likely cause and next step below.') };
            }
            if (state.homeGoal === 'diagnose' && state.diagnoseMode === 'site') {
                return { title: tr('Nie działa jedna strona', 'One website does not work'), body: tr('Wybierz osobę lub urządzenie i wpisz adres strony. Sprawdzę, czy blokuje ją filtr, harmonogram czy pauza.', 'Pick a person or device and enter the website address. I check whether a filter, schedule or pause blocks it.') };
            }
            if (state.homeGoal === 'diagnose' && state.diagnoseMode === 'device') {
                return { title: tr('Nie działa jedno urządzenie', 'One device does not work'), body: tr('Wybierz sprzęt z listy, a sprawdzę, czy jest w sieci, czy ma dobry sygnał i czy coś go nie zatrzymuje.', 'Pick a device from the list to check whether it is online, has a good signal and is not paused.') };
            }
            const goalTitles = {
                decisions: tr('Sprawy do decyzji', 'Items to review'),
                control: tr('Zatrzymaj lub ogranicz internet', 'Pause or limit internet'),
                wifi: tr('Domowe Wi-Fi', 'Home Wi-Fi'),
                diagnose: tr('Rozwiąż problem', 'Fix a problem'),
                people: tr('Urządzenia i domownicy', 'Devices and people'),
                safety: tr('Bezpieczeństwo', 'Safety'),
                router: tr('Router i ustawienia', 'Router and settings'),
                map: tr('Mapa sieci', 'Network map'),
            };
            return {
                title: goalTitles[state.homeGoal] || tr('Kameleon podpowiada', 'Chameleon tip'),
                body: goalRemark(state.homeGoal),
            };
        }
        if (state.activeView === 'home') {
            if (state.homeMode === 'people') {
                return { title: tr('Domownicy', 'People'), body: tr('Kliknij „Wstrzymaj”, aby zatrzymać internet jednej osobie na wybrany czas, albo „Profil”, żeby przypisać jej urządzenia.', 'Click Pause to stop one person’s internet for a while, or Profile to assign their devices.') };
            }
            if (state.homeMode === 'devices') {
                return { title: tr('Wszystkie urządzenia', 'All devices'), body: tr('Sprzęt pogrupowany według rodzaju. Kliknij nazwę urządzenia po szczegóły albo filtruj listę u góry.', 'Hardware grouped by type. Click a device name for details or filter the list at the top.') };
            }
            const orphans = state.devices.filter(d => !d.owner && !d.awaiting && !d.switch_only).length;
            return {
                title: tr('Tablica stref', 'Zone board'),
                body: orphans
                    ? tr(`Każda kolumna to strefa z innymi uprawnieniami. ${orphans} ${plForm(orphans, 'urządzenie nie ma', 'urządzenia nie mają', 'urządzeń nie ma')} jeszcze właściciela — warto go ustawić.`, `Each column is a zone with its own permissions. ${orphans} ${orphans === 1 ? 'device has' : 'devices have'} no owner yet.`)
                    : tr('Każda kolumna to strefa z innymi uprawnieniami. Najedź na element albo kliknij „Zmień”, aby przenieść urządzenie.', 'Each column is a zone with its own permissions. Hover any item or press Change to move a device.'),
            };
        }
        if (state.activeView === 'rules') {
            return { title: tr('Zasady', 'Rules'), body: tr('Najprościej zacząć od gotowego scenariusza u góry. Przy kategoriach stron najpierw wybierz „Dla kogo”, potem włącz przełącznik.', 'Start with a ready scenario at the top. For website categories, pick who it applies to first, then toggle the switch.') };
        }
        if (state.activeView === 'stats') {
            return { title: tr('Statystyki', 'Statistics'), body: tr('Większość zablokowanych prób to reklamy i śledzenie — nie musisz na nie reagować. Jeśli znana strona przestała działać, dodaj wyjątek.', 'Most blocked attempts are ads and trackers — nothing to do. If a known site broke, allow it as an exception.') };
        }
        return {
            title: tr('Kameleon podpowiada', 'Chameleon tip'),
            body: tr('Najedź na dowolny element lub przycisk, aby zobaczyć co robi i jak działa.', 'Hover over any item or button to see what it does and how it works.'),
        };
    }

    const HINT_LABELS = {
        todo: () => tr('Co zrobić:', 'What to do:'),
        how: () => tr('Jak to działa:', 'How it works:'),
    };
    function hintUnits(hint) {
        const sentences = text => (String(text || '').match(/[^.!?]+[.!?]+[”"»)]*\s*|[^.!?]+$/g) || [])
            .map(part => part.trim()).filter(Boolean);
        const units = sentences(hint.body).map(text => ({ part: 'body', text }));
        if (hint.todo) units.push({ part: 'todo', text: hint.todo });
        if (hint.how) units.push({ part: 'how', text: hint.how });
        return units;
    }
    function renderHintPage(box, units) {
        const groups = [];
        for (const unit of units) {
            const last = groups[groups.length - 1];
            if (last && last.part === unit.part) last.texts.push(unit.text);
            else groups.push({ part: unit.part, texts: [unit.text] });
        }
        box.replaceChildren(...groups.map(group => {
            const line = el('p', group.part === 'body' ? 'hub-hint-body' : 'hub-hint-line');
            if (group.part !== 'body') line.append(el('strong', '', HINT_LABELS[group.part]()), ' ');
            line.append(group.texts.join(' '));
            return line;
        }));
    }
    function paginateHint(box, hint) {
        const units = hintUnits(hint);
        const height = box.clientHeight;
        if (!units.length || !height || !box.clientWidth) return [units];
        const probe = box.cloneNode(false);
        probe.removeAttribute('id');
        probe.setAttribute('aria-hidden', 'true');
        Object.assign(probe.style, {
            position: 'absolute', visibility: 'hidden', pointerEvents: 'none', left: '0', top: '0',
            width: `${box.clientWidth}px`, height: `${height}px`, maxHeight: 'none', overflow: 'hidden',
        });
        box.parentElement.append(probe);
        const fits = list => {
            renderHintPage(probe, list);
            return probe.scrollHeight <= height + 1;
        };
        const pages = [];
        let page = [];
        for (const unit of units) {
            if (fits([...page, unit])) {
                page.push(unit);
                continue;
            }
            if (page.length) pages.push(page);
            page = [];
            if (fits([unit])) {
                page.push(unit);
                continue;
            }
            let chunk = [];
            for (const word of unit.text.split(/\s+/)) {
                if (!chunk.length || fits([{ ...unit, text: [...chunk, word].join(' ') }])) chunk.push(word);
                else {
                    pages.push([{ ...unit, text: chunk.join(' ') }]);
                    chunk = [word];
                }
            }
            page = [{ ...unit, text: chunk.join(' ') }];
        }
        if (page.length) pages.push(page);
        probe.remove();
        return pages.length ? pages : [[]];
    }
    const hintPlainText = hint => [hint.body, hint.todo && `${HINT_LABELS.todo()} ${hint.todo}`, hint.how && `${HINT_LABELS.how()} ${hint.how}`]
        .filter(Boolean).join(' ');

    function hintPanel(parts) {
        const view = { mode: 'deck', pages: [], idx: 0, items: [], onStep: null };
        const paint = () => {
            const { surface, kicker, box, count, prev, next, status, pager } = parts();
            if (!surface || !box) return;
            const total = Math.max(1, view.pages.length);
            const page = view.pages[view.idx] || { title: '', units: [] };
            const statusText = view.mode === 'hover'
                ? tr('O tym, co wskazujesz', 'About what you point at')
                : tr('Wskazówki do tego ekranu', 'Tips for this screen');
            const sig = JSON.stringify([view.mode, view.idx, total, page.title, page.units, statusText, isPl]);
            if (surface.dataset.sig === sig) return;
            surface.dataset.sig = sig;
            if (kicker) kicker.textContent = page.title || tr('Kameleon podpowiada', 'Chameleon tip');
            renderHintPage(box, page.units);
            if (count) count.textContent = `${view.idx + 1} / ${total}`;
            if (pager) pager.style.visibility = total > 1 ? '' : 'hidden';
            if (prev) prev.disabled = total <= 1;
            if (next) next.disabled = total <= 1;
            if (status) status.textContent = statusText;
            surface.classList.toggle('is-highlighting', view.mode === 'hover');
        };
        const load = (items, mode, idx = 0) => {
            const { box } = parts();
            if (!box) return;
            view.items = items;
            view.mode = mode;
            view.pages = [];
            for (const item of items) {
                for (const units of paginateHint(box, item)) view.pages.push({ title: item.title, key: item.key, units });
            }
            const total = Math.max(1, view.pages.length);
            view.idx = ((idx % total) + total) % total;
            paint();
        };
        const step = delta => {
            const total = view.pages.length;
            if (total <= 1) return;
            view.idx = (view.idx + delta + total) % total;
            paint();
            view.onStep?.(view);
        };
        const relayout = () => {
            if (!view.items.length) return;
            const key = view.pages[view.idx]?.key;
            const at = view.pages.slice(0, view.idx).filter(p => p.key === key).length;
            const { surface } = parts();
            if (surface) surface.dataset.sig = '';
            load(view.items, view.mode, 0);
            const first = view.pages.findIndex(p => p.key === key);
            if (first >= 0) {
                view.idx = Math.min(first + at, view.pages.length - 1);
                paint();
            }
        };
        return { view, load, step, paint, relayout };
    }

    const guidedTip = hintPanel(() => ({
        surface: byId('hub-guided-live-tip'),
        kicker: byId('hub-guided-live-tip-kicker'),
        box: byId('hub-guided-live-tip-text'),
        count: byId('hub-guided-tip-count'),
        prev: byId('hub-guided-tip-prev'),
        next: byId('hub-guided-tip-next'),
        status: byId('hub-guided-tip-status'),
        pager: byId('hub-guided-tip-count')?.parentElement,
    }));
    const dockTip = hintPanel(() => {
        const dock = byId('hub-guide-dock');
        return {
            surface: dock?.querySelector('.hub-guide-dock-bubble'),
            kicker: byId('hub-guide-dock-kicker'),
            box: byId('hub-guide-dock-text'),
            count: byId('hub-guide-dock-count'),
            prev: byId('hub-guide-dock-prev'),
            next: byId('hub-guide-dock-next'),
            status: byId('hub-guide-dock-status'),
            pager: byId('hub-guide-dock-count')?.parentElement,
        };
    });
    for (const panel of [guidedTip, dockTip]) {
        panel.view.onStep = view => {
            if (view.mode !== 'deck') return;
            hubHints.pageByContext.set(currentHintContextKey(), view.idx);
            hubHints.activeEl = null;
            hubHints.lastKey = '';
            mascotApi?.setLookTarget?.(null);
        };
    }
    let relayoutTimer = 0;
    window.addEventListener('resize', () => {
        clearTimeout(relayoutTimer);
        relayoutTimer = setTimeout(() => {
            for (const panel of [guidedTip, dockTip, touchTip]) panel.relayout();
            welcomeStage?.relayoutHint?.();
        }, 150);
    });

    function placeGuideDock(dock) {
        const head = document.querySelector(`#hub-view-${state.activeView} .hub-view-head`);
        if (!head || dock.parentElement === head) return;
        closePerchChat();
        head.append(dock);
    }

    function ensureDockMascot() {
        const dock = byId('hub-guide-dock');
        if (!dock || dock.querySelector('.hub-mascot-btn--perch')) return;
        const perched = mascotButton('perch', tickled => {
            if (!tickled && perchChat.panel && perchChat.trigger === perched) {
                closePerchChat();
                return;
            }
            if (!tickled) {
                mascotApi.react('tail');
                wakeMascot();
            }
            openPerchChat(dock, tickled, [], perched);
        });
        perched.setAttribute('aria-expanded', 'false');
        dock.append(perched);
    }

    function syncHintsToggleUi() {
        const hint = Guide.getUiHint?.('mascot:hints-toggle', isPl);
        for (const id of ['hub-guide-hints-toggle', 'hub-home-hints-toggle']) {
            const toggle = byId(id);
            if (!toggle) continue;
            toggle.setAttribute('aria-pressed', String(hubHints.enabled));
            toggle.textContent = hubHints.enabled
                ? tr('Podpowiedzi: włączone', 'Tips: on')
                : tr('Podpowiedzi: wyłączone', 'Tips: off');
            if (hint) toggle.title = `${hint.body} ${hint.how}`;
        }
        const askHint = Guide.getUiHint?.('mascot:ask', isPl);
        const ask = byId('hub-guide-dock-ask');
        if (ask && askHint) ask.title = askHint.body;
        const pagerHint = Guide.getUiHint?.('mascot:pager', isPl);
        if (pagerHint) {
            for (const id of ['hub-guided-tip-prev', 'hub-guided-tip-next', 'hub-guide-dock-prev', 'hub-guide-dock-next']) {
                const node = byId(id);
                if (node) node.title = pagerHint.todo;
            }
        }
    }

    function setGuidedLiveTip(items, mode, idx = 0) {
        const tip = byId('hub-guided-live-tip');
        if (!tip) return;
        const show = !isExpertMode() && state.activeView === 'start' && Boolean(state.homeGoal);
        if (!show) {
            tip.hidden = true;
            return;
        }
        if (tip.hidden) tip.hidden = false;
        guidedTip.load(items, mode, idx);
    }

    function setDockContent(items, mode, idx = 0) {
        dockTip.load(items, mode, idx);
    }

    function syncGuideDock(force = false) {
        const dock = byId('hub-guide-dock');
        syncHintsToggleUi();
        const ctxKey = currentHintContextKey();
        const contextChanged = ctxKey !== hubHints.lastContextKey;
        if (force || contextChanged) {
            clearPendingHint();
            hubHints.lastContextKey = ctxKey;
        }
        if (!force && !contextChanged && hubHints.lastKey && hubHints.activeEl && !hubHints.activeEl.isConnected) {
            const twin = [...document.querySelectorAll(':hover')].reverse().find(node => node.dataset?.hubHint === hubHints.lastKey);
            if (twin) hubHints.activeEl = twin;
        }
        const keepActive = !force && !contextChanged && Boolean(hubHints.activeEl && hubHints.activeEl.isConnected && hubHints.lastKey);
        const showDock = !isExpertMode() && state.activeView !== 'start';
        const deck = contextHintDeck();
        const saved = hubHints.pageByContext.get(ctxKey) || 0;
        if (dock) {
            if (!showDock) {
                dock.hidden = true;
            } else {
                placeGuideDock(dock);
                ensureDockMascot();
                if (dock.hidden) dock.hidden = false;
                if (!keepActive) setDockContent(deck, 'deck', saved);
                ensureMascotGaze();
            }
        }
        if (!keepActive) setGuidedLiveTip(deck, 'deck', saved);
        else if (hubHints.activeEl) showLiveHint(hubHints.activeEl, hubHints.lastKey, { refresh: true });
    }

    function clearWelcomeHint() {
        welcomeStage?.clearHoverHint?.();
    }

    function describeForScreenReader(target, hint) {
        let node = byId('hub-hint-sr');
        if (!node) {
            node = el('div', 'hub-sr-only');
            node.id = 'hub-hint-sr';
            document.body.append(node);
        }
        node.textContent = `${hint.title}. ${hintPlainText(hint)}`;
        const ids = (target.getAttribute('aria-describedby') || '').split(/\s+/).filter(Boolean);
        if (!ids.includes('hub-hint-sr')) target.setAttribute('aria-describedby', [...ids, 'hub-hint-sr'].join(' '));
    }

    function showLiveHint(elTarget, key, { refresh = false, touch = false } = {}) {
        if (!hubHints.enabled || isExpertMode()) return;
        const hint = resolveLiveHint(key, elTarget);
        if (!hint) return;
        hubHints.activeEl = elTarget;
        hubHints.lastKey = key;
        if (!refresh) mascotApi?.setLookTarget?.(elTarget);
        if (hubHints.viaFocus) describeForScreenReader(elTarget, hint);
        const item = { key, ...hint };

        if (touch) {
            showTouchHint(item);
            return;
        }

        if (sheetEl?.classList.contains('is-open') && sheetEl.contains(elTarget)) {
            sheetTip.load([item], 'hover');
            return;
        }

        if (state.activeView === 'start' && !state.homeGoal && welcomeStage?.wrap?.isConnected) {
            welcomeStage.showHoverHint?.(item);
            return;
        }

        if (state.activeView === 'start' && state.homeGoal) {
            const same = guidedTip.view.mode === 'hover' && guidedTip.view.items[0]?.key === key;
            setGuidedLiveTip([item], 'hover', same ? guidedTip.view.idx : 0);
            return;
        }

        const same = dockTip.view.mode === 'hover' && dockTip.view.items[0]?.key === key;
        setDockContent([item], 'hover', same ? dockTip.view.idx : 0);
    }

    function restoreBaseHint() {
        hubHints.activeEl = null;
        hubHints.lastKey = '';
        mascotApi?.setLookTarget?.(null);
        clearWelcomeHint();
        if (sheetTip.view.mode === 'hover' && sheetTip.base) sheetTip.load([sheetTip.base], 'deck');
        const deck = contextHintDeck();
        const saved = hubHints.pageByContext.get(currentHintContextKey()) || 0;
        if (state.activeView === 'start' && state.homeGoal) setGuidedLiveTip(deck, 'deck', saved);
        if (!byId('hub-guide-dock')?.hidden) setDockContent(deck, 'deck', saved);
    }

    function scheduleShowHint(target) {
        if (!hubHints.enabled || isExpertMode()) return;
        const host = target instanceof Element ? target.closest('[data-hub-hint]') : null;
        if (!host) return;
        const key = host.dataset.hubHint;
        if (!key || host === hubHints.activeEl) return;
        clearTimeout(hubHints.hideTimer);
        clearTimeout(hubHints.showTimer);
        hubHints.showTimer = setTimeout(() => showLiveHint(host, key), 280);
    }

    function scheduleHideHint(e) {
        const related = e.relatedTarget instanceof Element ? e.relatedTarget : null;
        const next = related?.closest('[data-hub-hint]') || null;
        if (next && next === hubHints.activeEl) return;
        if (!next && hubHints.activeEl && related?.closest('[data-hint-surface]')) {
            clearTimeout(hubHints.showTimer);
            clearTimeout(hubHints.hideTimer);
            return;
        }
        clearTimeout(hubHints.showTimer);
        clearTimeout(hubHints.hideTimer);
        hubHints.hideTimer = setTimeout(() => {
            if (!next) restoreBaseHint();
        }, 400);
    }

    document.addEventListener('pointerover', e => {
        if (e.pointerType === 'touch') return;
        hubHints.viaFocus = false;
        scheduleShowHint(e.target);
    });
    document.addEventListener('pointerout', e => {
        if (e.pointerType === 'touch') return;
        scheduleHideHint(e);
    });
    document.addEventListener('focusin', e => {
        if (!(e.target instanceof Element) || !e.target.matches(':focus-visible')) return;
        hubHints.viaFocus = true;
        scheduleShowHint(e.target);
    });
    document.addEventListener('focusout', e => {
        if (e.target instanceof Element && e.target.hasAttribute('aria-describedby')) {
            const ids = e.target.getAttribute('aria-describedby').split(/\s+/).filter(id => id && id !== 'hub-hint-sr');
            if (ids.length) e.target.setAttribute('aria-describedby', ids.join(' '));
            else e.target.removeAttribute('aria-describedby');
        }
        scheduleHideHint(e);
    });

    const touchHintEl = (() => {
        const panel = el('aside', 'hub-perch-bubble hub-touch-hint');
        panel.id = 'hub-touch-hint';
        panel.hidden = true;
        panel.setAttribute('role', 'dialog');
        panel.setAttribute('aria-label', tr('Podpowiedź kameleona', 'Chameleon tip'));
        panel.dataset.hintSurface = 'touch';
        const kicker = el('span', 'hub-guided-live-tip-kicker');
        const close = btn(tr('Zamknij', 'Close'), 'hub-link-btn', () => hideTouchHint());
        const box = el('div', 'hub-guided-live-tip-text');
        const count = el('span', 'hub-welcome-page-count', '1 / 1');
        const prev = btn('←', 'hub-welcome-page-btn', () => touchTip.step(-1));
        prev.setAttribute('aria-label', tr('Poprzednia strona', 'Previous page'));
        const next = btn('→', 'hub-welcome-page-btn', () => touchTip.step(1));
        next.setAttribute('aria-label', tr('Następna strona', 'Next page'));
        const pager = el('div', 'hub-perch-pager', prev, count, next);
        const status = el('span', 'hub-perch-status');
        panel.append(
            el('div', 'hub-perch-bubble-head', kicker, close),
            box,
            el('div', 'hub-perch-bubble-foot', pager, status)
        );
        document.body.append(panel);
        return { panel, kicker, box, count, prev, next, status, pager };
    })();
    const touchTip = hintPanel(() => ({ surface: touchHintEl.panel, ...touchHintEl }));
    function showTouchHint(item) {
        touchHintEl.panel.hidden = false;
        touchTip.load([item], 'hover');
    }
    function hideTouchHint() {
        if (touchHintEl.panel.hidden) return;
        touchHintEl.panel.hidden = true;
        hubHints.activeEl = null;
        hubHints.lastKey = '';
        mascotApi?.setLookTarget?.(null);
    }
    const press = { timer: 0, host: null, fired: false, x: 0, y: 0 };
    const LONG_PRESS_MS = 500;
    document.addEventListener('pointerdown', e => {
        if (e.pointerType !== 'touch') return;
        if (!touchHintEl.panel.contains(e.target)) hideTouchHint();
        if (!hubHints.enabled || isExpertMode()) return;
        try {
            if (!localStorage.getItem('gadnet-hub-touch-hint-told')) {
                localStorage.setItem('gadnet-hub-touch-hint-told', '1');
                toast(tr('Przytrzymaj palec na przycisku, a kameleon powie, co on robi.', 'Hold your finger on a button and the chameleon says what it does.'));
            }
        } catch (_) {}
        const host = e.target instanceof Element ? e.target.closest('[data-hub-hint]') : null;
        clearTimeout(press.timer);
        press.fired = false;
        press.host = host;
        if (!host) return;
        press.x = e.clientX;
        press.y = e.clientY;
        press.timer = setTimeout(() => {
            press.fired = true;
            showLiveHint(host, host.dataset.hubHint, { touch: true });
        }, LONG_PRESS_MS);
    }, { passive: true });
    document.addEventListener('pointermove', e => {
        if (e.pointerType === 'touch' && press.timer && Math.hypot(e.clientX - press.x, e.clientY - press.y) > 10) {
            clearTimeout(press.timer);
            press.timer = 0;
        }
    }, { passive: true });
    for (const type of ['pointerup', 'pointercancel']) {
        document.addEventListener(type, () => {
            clearTimeout(press.timer);
            press.timer = 0;
        }, { passive: true });
    }
    document.addEventListener('click', e => {
        if (!press.fired) return;
        press.fired = false;
        if (press.host?.contains(e.target)) {
            e.preventDefault();
            e.stopImmediatePropagation();
        }
    }, true);
    document.addEventListener('contextmenu', e => {
        if (press.host && e.target instanceof Element && press.host.contains(e.target)) e.preventDefault();
    });

    function onHintsToggle() {
        hubHints.enabled = !hubHints.enabled;
        try { localStorage.setItem('gadnet-hub-hints', hubHints.enabled ? 'on' : 'off'); } catch (_) {}
        syncHintsToggleUi();
        if (!hubHints.enabled) {
            hideTouchHint();
            restoreBaseHint();
        }
        syncGuideDock();
        toast(hubHints.enabled
            ? tr('Podpowiedzi kameleona włączone', 'Chameleon tips turned on')
            : tr('Podpowiedzi kameleona wyłączone', 'Chameleon tips turned off'));
    }
    byId('hub-guide-hints-toggle')?.addEventListener('click', onHintsToggle);
    byId('hub-home-hints-toggle')?.addEventListener('click', onHintsToggle);
    byId('hub-guided-tip-prev')?.addEventListener('click', () => guidedTip.step(-1));
    byId('hub-guided-tip-next')?.addEventListener('click', () => guidedTip.step(1));
    byId('hub-guide-dock-prev')?.addEventListener('click', () => dockTip.step(-1));
    byId('hub-guide-dock-next')?.addEventListener('click', () => dockTip.step(1));
    for (const [surfaceId, panel] of [['hub-guided-live-tip', guidedTip], ['hub-guide-dock', dockTip]]) {
        byId(surfaceId)?.addEventListener('keydown', e => {
            if (e.target instanceof HTMLInputElement || (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight')) return;
            e.preventDefault();
            panel.step(e.key === 'ArrowLeft' ? -1 : 1);
        });
    }

    byId('hub-guide-dock-ask')?.addEventListener('click', () => {
        const dock = byId('hub-guide-dock');
        const trigger = byId('hub-guide-dock-ask');
        if (!dock) return;
        if (perchChat.panel && perchChat.trigger === trigger) {
            closePerchChat();
            return;
        }
        openPerchChat(dock, null, [], trigger);
    });

    function buildSheetTipData(entry) {
        if (!entry) return null;
        if (entry.type === 'device') {
            const dev = state.devices.find(d => d.mac_address === entry.id);
            if (!dev) return null;
            if (dev.awaiting) {
                return {
                    title: tr('Nowe urządzenie czeka na zgodę', 'New device awaiting approval'),
                    body: tr('Jeśli rozpoznajesz ten sprzęt, przenieś go do strefy domowej, Gości albo Smart Home. Jeśli go nie znasz — zablokuj go.', 'If you recognise it, move it to the home zone, Guests or Smart Home. If not, block it.'),
                };
            }
            if (!dev.owner) {
                return {
                    title: tr('Urządzenie bez właściciela', 'Device without an owner'),
                    body: tr('Przypisz właściciela niżej, aby cisza nocna i blokady tej osoby automatycznie obejmowały ten sprzęt.', 'Assign an owner below so that person’s bedtime and blocks cover this device too.'),
                };
            }
            return {
                title: tr('Szczegóły urządzenia', 'Device details'),
                body: tr('Tu zmienisz nazwę, właściciela lub strefę urządzenia. Techniczne parametry są zwinięte na dole.', 'Change the device’s name, owner or zone here. Technical details are folded at the bottom.'),
            };
        }
        if (entry.type === 'zone') {
            const nid = normalizeZoneId(entry.id);
            const hint = Guide.getUiHint?.(`zone:${['trusted', 'iot', 'guest', 'quarantine'].includes(nid) ? nid : 'system'}`, isPl);
            return hint || { title: zoneLabel(nid), body: zoneHint(nid) };
        }
        if (entry.type === 'user') {
            return {
                title: tr('Profil domownika', 'Household member profile'),
                body: tr('Tu sprawdzisz urządzenia tej osoby, wstrzymasz jej internet, ustawisz godziny snu albo udostępnisz link do logowania.', 'Check this person’s devices, pause their internet, set bedtime hours or share a sign-in link.'),
            };
        }
        if (entry.type === 'wifi') {
            return {
                title: tr('Łączenie z Wi-Fi', 'Joining Wi-Fi'),
                body: tr('Wystarczy skierować aparat telefonu na kod QR. Jeśli chcesz połączyć gościa, pamiętaj, aby potem ustawić mu strefę Goście.', 'Point a phone camera at the QR code to join. For guests, move their device into the Guest zone.'),
            };
        }
        if (entry.type === 'notifications') {
            return {
                title: tr('Powiadomienia i decyzje', 'Notifications & decisions'),
                body: tr('Na samej górze są sprawy, które czekają na Twój wybór. Nieznane urządzenia możesz bezpiecznie zablokować i później cofnąć.', 'Items needing your choice sit at the top. You can safely block unknown devices and undo it later.'),
            };
        }
        return null;
    }

    const sheetTip = (() => {
        let nodes = null;
        const panel = hintPanel(() => nodes ? { surface: nodes.root, ...nodes } : {});
        panel.mount = (base) => {
            const kicker = el('span', 'hub-sheet-chameleon-tip-kicker');
            const box = el('div', 'hub-sheet-chameleon-tip-text');
            const count = el('span', 'hub-welcome-page-count', '1 / 1');
            const prev = btn('←', 'hub-welcome-page-btn', () => panel.step(-1));
            prev.setAttribute('aria-label', tr('Poprzednia strona', 'Previous page'));
            const next = btn('→', 'hub-welcome-page-btn', () => panel.step(1));
            next.setAttribute('aria-label', tr('Następna strona', 'Next page'));
            const pager = el('div', 'hub-perch-pager', prev, count, next);
            const root = el('div', 'hub-sheet-chameleon-tip',
                el('div', 'hub-sheet-chameleon-tip-body', el('div', 'hub-sheet-chameleon-tip-head', kicker, pager), box));
            root.dataset.hintSurface = 'sheet';
            nodes = { root, kicker, box, count, prev, next, pager, status: null };
            panel.base = base;
            return root;
        };
        return panel;
    })();

    function injectSheetTip(entry) {
        if (isExpertMode() || !hubHints.enabled) return;
        const data = buildSheetTipData(entry);
        if (!data || !sheetBody.firstElementChild) return;
        const base = { key: 'sheet', title: data.title, body: data.body, todo: data.todo || '', how: data.how || '' };
        sheetBody.prepend(sheetTip.mount(base));
        sheetTip.load([base], 'deck');
    }

    state.hintsReady = true;
    syncGuideDock();
    byId('hub-refresh-btn').addEventListener('click', e => runAction(e.currentTarget, async () => {
        await refreshAll();
        toast(tr('Odświeżono dane panelu', 'Dashboard refreshed'));
    }));
    byId('hub-home-refresh-btn')?.addEventListener('click', e => runAction(e.currentTarget, async () => {
        await refreshAll();
        toast(tr('Odświeżono dane panelu', 'Dashboard refreshed'));
    }));

    byId('hub-reset-demo')?.addEventListener('click', e => runAction(e.currentTarget, async () => {
        await api.post('/preview/reset', {});
        await refreshAll();
        toast(tr('Przywrócono początkowe dane testowe', 'Restored initial test data'));
    }));

    // --- Data kept fresh in the background ---
    const LIVE_CHANNELS = 'devices,zones,firewall,connections,users,audit,system';
    const LIVE_EVENTS = [
        'device_added', 'device_removed', 'device_updated', 'device_authorized', 'device_blocked',
        'device_revoked', 'device_isolated', 'device_auto_isolated', 'device_zone_assigned', 'device_rename',
        'zone_changed', 'zone_change_progress', 'zone_created', 'zone_updated', 'zone_deleted',
        'firewall_rule_added', 'firewall_rule_removed', 'rule_added', 'rule_removed', 'rule_reordered',
        'user_changed', 'audit_event', 'update_available', 'update_state_changed',
    ];
    const BACKGROUND_EVERY_MS = 60000;
    const BACKGROUND_MIN_GAP_MS = 10000;
    const BACKGROUND_SKIP = new Set(['trafficDestinations']);
    let sseSource = null;
    let liveTimer = 0;
    let backgroundBusy = false;
    let backgroundAt = Date.now();
    let lastKeyAt = 0;
    document.addEventListener('keydown', () => { lastKeyAt = Date.now(); }, true);

    function repaintWouldDisturb() {
        if (cmdDialog.open || byId('hub-sheet').getAttribute('aria-hidden') === 'false') return true;
        if (window.lockScreen?.locked) return true;
        const active = document.activeElement;
        if (active?.matches?.('textarea, select, input:not([type=checkbox]):not([type=radio]):not([type=range])')
            && (active.value || Date.now() - lastKeyAt < 30000)) return true;
        return Boolean(active?.matches?.(':focus-visible')) && Date.now() - lastKeyAt < 30000;
    }

    async function refreshInBackground() {
        if (backgroundBusy || document.hidden || repaintWouldDisturb()) return;
        backgroundBusy = true;
        try {
            const { byKey, failed } = await settleSpecs(refreshSpecs().filter(([key]) => !BACKGROUND_SKIP.has(key)));
            backgroundAt = Date.now();
            if (!Object.keys(byKey).length) return;
            applyResults(byKey);
            if (repaintWouldDisturb()) {
                backgroundAt = 0;
                return;
            }
            const degraded = failed.filter(key => CRITICAL_KEYS.has(key));
            publish(degraded);
            if (!degraded.length) saveCachedState();
        } finally {
            backgroundBusy = false;
        }
    }

    function refreshSoon() {
        if (liveTimer) return;
        const wait = Math.max(1500, backgroundAt + BACKGROUND_MIN_GAP_MS - Date.now());
        liveTimer = setTimeout(() => {
            liveTimer = 0;
            refreshInBackground();
        }, wait);
    }

    function connectEvents() {
        if (typeof window.EventSource !== 'function') return;
        try {
            sseSource = new window.EventSource(`/admin/api/events?channels=${LIVE_CHANNELS}`);
            for (const name of LIVE_EVENTS) sseSource.addEventListener(name, refreshSoon);
        } catch (_) {}
    }

    setInterval(() => {
        if (document.hidden || Date.now() - backgroundAt < BACKGROUND_EVERY_MS) return;
        refreshInBackground().then(() => {
            if (sseSource?.readyState === 2) connectEvents();
        });
    }, 5000);
    document.addEventListener('visibilitychange', () => {
        if (!document.hidden && Date.now() - backgroundAt >= BACKGROUND_MIN_GAP_MS) refreshInBackground();
    });
    window.addEventListener('online', refreshSoon);
    window.addEventListener('pageshow', evt => {
        if (!evt.persisted) return;
        connectEvents();
        refreshInBackground();
    });
    window.addEventListener('pagehide', () => {
        clearTimeout(liveTimer);
        liveTimer = 0;
        if (welcomeTimer) {
            clearInterval(welcomeTimer);
            welcomeTimer = 0;
        }
        if (sseSource) {
            sseSource.close();
            sseSource = null;
        }
    });

    const OLD_TABS = { people: ['home', 'people'], devices: ['home', 'devices'], protection: ['rules'], router: ['stats'] };
    function applyRouteFromUrl() {
        const params = new URLSearchParams(window.location.search);
        const [tab, oldSub] = OLD_TABS[params.get('tab')] || [params.get('tab')];
        const sub = params.get('sub') || params.get('mode') || oldSub;
        setHomeMode(sub || 'board', false);
        switchView(VIEW_LIST.includes(tab) ? tab : 'start', false);
        if (state.activeView === 'start') {
            const goal = params.get('goal');
            state.homeGoal = HOME_GOALS.includes(goal) ? goal : null;
            state.diagnoseMode = null;
        }
        if (state.hintsReady) syncGuideDock(true);
    }

    applyRouteFromUrl();
    syncUrl(false);
    window.addEventListener('popstate', () => {
        applyRouteFromUrl();
        if (state.activeView === 'home') renderHomeZonesView();
        if (state.activeView === 'start' && state.dashboard) renderHomeGuidedView();
    });
    window.addEventListener('gadnet:locale-changed', () => {
        if (!state.dashboard) return;
        state.notifications = synthesizeNotifications();
        renderAll();
    });

    if (!restoreCachedState()) {
        try {
            renderStartView();
        } catch (err) {
            console.warn('Home Hub: early Start render failed', err);
        }
    }
    refreshAll()
        .then(() => connectEvents())
        .catch(err => {
            if (!state.dashboard) {
                const msg = tr('Nie udało się wczytać danych routera.', 'Could not load router data.');
                const heroHead = byId('hub-hero-headline');
                if (heroHead) heroHead.textContent = msg;
                const homeHead = byId('hub-home-headline');
                if (homeHead) homeHead.textContent = msg;
                const homeDot = byId('hub-home-status-dot');
                if (homeDot) homeDot.dataset.state = 'danger';
            }
            toast(err.message);
            connectEvents();
        });
})();
