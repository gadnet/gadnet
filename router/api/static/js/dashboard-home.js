(function (global) {
    'use strict';
    let current = null;
    const copy = {
        assignedDevices: ['Urządzenia', 'Devices'], zoneOwners: ['Przypisani właściciele', 'Assigned owners'],
        editZone: ['Edytuj strefę', 'Edit zone'], zonePeers: ['Dostęp do innych stref', 'Access to other zones'],
        noZonePeers: ['Brak dozwolonych stref', 'No zones allowed'], savedRules: ['Zapisane reguły', 'Saved rules'],
        eventDetails: ['Otwórz dziennik ze szczegółami', 'Open detailed audit log'],
        occurrences: ['Liczba zdarzeń', 'Occurrences'],
        tlsHandshake: ['Nawiązano szyfrowane połączenie', 'Encrypted connection established'],
        tlsHandshakeNote: ['Zapis parametrów połączenia TLS z panelem Gadnet.', 'Records the TLS connection parameters used to reach Gadnet.'],
        ipSpoof: ['Zablokowano niedozwolony adres urządzenia', 'Unauthorized device address blocked'],
        ipSpoofNote: ['Zapora odrzuciła ruch z adresem niezgodnym z przypisaniem urządzenia. Sprawdź konfigurację urządzenia.', 'The firewall dropped traffic whose address did not match the device assignment. Check the device configuration.'],
        blocklistRefreshed: ['Odświeżono listę blokowanych domen', 'Domain blocklist refreshed'],
        blocklistRefreshedNote: ['Zakończono aktualizację listy używanej przez filtr DNS.', 'The domain list used by the DNS filter was updated.'],
        echObserved: ['Wykryto szyfrowany ClientHello (ECH)', 'Encrypted ClientHello (ECH) detected'],
        echObservedNote: ['W połączeniu TLS wykryto ECH, które ukrywa docelową nazwę serwera. Sam wpis nie oznacza blokady ani ataku.', 'ECH was detected in a TLS connection, hiding the destination server name. This entry alone does not indicate a block or an attack.'],
        system: ['System i logi', 'System and logs'], members: ['Właściciele urządzeń', 'Device owners'],
        managePeople: ['Zarządzaj osobami', 'Manage people'], ownerNote: ['Przypisania zapisane przy urządzeniach. Nie oznaczają obecności osób w domu.', 'Owners recorded for devices; this does not indicate who is at home.'],
        devices: ['Urządzenia w domu', 'Devices at home'], allDevices: ['Zarządzaj urządzeniami', 'Manage devices'],
        zoneDevices: ['Urządzenia w tej strefie', 'Devices in this zone'],
        computers: ['Komputery', 'Computers'], phones: ['Telefony', 'Phones'],
        tablets: ['Tablety', 'Tablets'], televisions: ['Telewizory', 'Televisions'],
        printers: ['Drukarki', 'Printers'], cameras: ['Kamery', 'Cameras'],
        servers: ['Serwery i dyski sieciowe', 'Servers and network storage'],
        smartHome: ['Smart Home', 'Smart home'], otherDevices: ['Pozostałe urządzenia', 'Other devices'],
        zone: ['Strefa', 'Zone'], connection: ['Połączenie', 'Connection'], owner: ['Właściciel', 'Owner'], search: ['Znajdź urządzenie', 'Find a device'],
        protection: ['Bezpieczeństwo domu', 'Home security'], separateSources: ['Filtry · alerty · dostęp do usług AI', 'Filters · alerts · AI service access'],
        rules: ['Dostęp i zasady', 'Access and rules'], events: ['Zdarzenia i wyjaśnienia', 'Activity and investigation'],
        eventsNote: ['Logowania i zmiany administracyjne mają osobną historię od blokad DNS i alertów nietypowego ruchu.', 'Sign-ins and administrative changes have a separate history from DNS blocks and anomaly alerts.'],
        all: ['Wszystkie', 'All'], cable: ['Kabel', 'Cable'], unknown: ['Nie ustalono', 'Unknown'], noOwner: ['Bez właściciela', 'Unassigned'],
        online: ['W sieci', 'Online'], offline: ['Poza siecią', 'Offline'], missing: ['Oczekiwanie na odczyt', 'Waiting for a reading'], lastRead: ['Ostatni udany odczyt', 'Last successful reading'], refreshing: ['Aktualizuję dane…', 'Refreshing data…'],
        noDevices: ['Brak urządzeń pasujących do filtrów.', 'No devices match these filters.'], details: ['Pełne szczegóły urządzenia', 'Full device details'],
        detected: ['Wykryte bez autoryzacji', 'Discovered, not authorized'], adminPending: ['Wnioski o zaufanie administracyjne', 'Admin trust requests'],
        ownerCount: ['Przypisani właściciele', 'Assigned owners'], onlineCount: ['Urządzenia w sieci', 'Devices online'],
        dnsTitle: ['Filtry stron i połączeń', 'Website and connection filters'], dnsBlocked: ['Zablokowane zapytania DNS · 24 h', 'Blocked DNS lookups · 24 h'],
        dnsQueries: ['Wszystkie zapytania DNS · 24 h', 'All DNS lookups · 24 h'],
        dnsNote: ['To zapytania o adresy stron, nie liczba ataków ani odwiedzonych stron. Widok zbiorczy nie rozdziela wyniku na phishing, malware, podejrzane strony i reklamy. Zakres ochrony zależy od włączonych źródeł oraz wyjątków.', 'These are address lookups, not attacks or visited pages. This summary does not split counts into phishing, malware, suspicious sites and ads. Coverage depends on enabled sources and exceptions.'],
        categories: ['Phishing, malware i pozostałe kategorie', 'Phishing, malware and other categories'], dnsStats: ['Statystyki i blokowane domeny', 'Statistics and blocked domains'],
        detectionTitle: ['Wykrywanie zagrożeń', 'Threat detection'], failedAuth: ['Nieudane logowania · 24 h', 'Failed sign-ins · 24 h'],
        tlsBlocked: ['Połączenia odrzucone przez filtr TLS · 24 h', 'Connections blocked by the TLS filter · 24 h'],
        anomaly: ['Otwarte alerty nietypowego ruchu', 'Open anomaly alerts'],
        detectionNote: ['Alerty pochodzą z reguł wykrywania oraz, gdy jest dostępny, modelu uczenia maszynowego. Alert wymaga sprawdzenia; nie jest potwierdzeniem ataku ani zablokowania urządzenia. Działanie IPS sprawdzisz na liście odizolowanych urządzeń.', 'Alerts come from detection rules and, when available, the machine-learning model. An alert needs investigation; it does not confirm an attack or a blocked device. Check the isolated-device list for IPS enforcement.'],
        modelReady: ['Model ML wytrenowany', 'ML model trained'], modelLearning: ['Model ML nie jest jeszcze wytrenowany', 'ML model not yet trained'], modelStale: ['Model ML wymaga odświeżenia', 'ML model needs refreshing'], modelUnknown: ['Stan modelu ML jest niedostępny', 'ML model status unavailable'],
        anomalyPage: ['Zobacz alerty i ich szczegóły', 'View alerts and their details'], audit: ['Logowania i zmiany', 'Sign-ins and changes'],
        aiTitle: ['Dostęp do usług AI', 'Access to AI services'], aiQueries: ['Żądania do usług AI · dzisiaj', 'AI service requests · today'], aiBlocked: ['Odmowy dostępu · dzisiaj', 'Access denied · today'],
        aiNote: ['Licznik rejestruje żądania rozpoznanych usług, w tym odmowy. Nie mierzy wiadomości, czasu korzystania ani treści rozmów. To odrębna funkcja od wykrywania nietypowego ruchu przez model AI.', 'Counts requests to recognized services, including denials. It does not measure messages, time spent or conversation content. This is separate from anomaly detection by the AI model.'],
        aiOff: ['Zliczanie usług AI jest wyłączone.', 'AI service counting is disabled.'], aiPage: ['Usługi AI, reguły i wyjątki', 'AI services, rules and exceptions'],
        zones: ['Strefy i ich konfiguracja', 'Zones and configuration'], connectionRules: ['Połączenia między urządzeniami', 'Connections between devices'],
        internetRules: ['Dostęp do Internetu', 'Internet access'], wifi: ['Sieci Wi-Fi', 'Wi-Fi networks'], internetOn: ['Internet: dozwolony', 'Internet: allowed'], internetOff: ['Internet: zablokowany', 'Internet: blocked'], internetUnknown: ['Internet: stan niepotwierdzony', 'Internet: unconfirmed'], internetAllowlist: ['Internet: tylko wybrane cele', 'Internet: selected destinations only'],
        inventoryError: ['Nie udało się odczytać listy urządzeń. Spróbuj odświeżyć dane.', 'Could not read devices. Try refreshing.'],
        stale: ['Ostatni poprawny odczyt; odświeżenie nie powiodło się.', 'Last successful read; refresh failed.'], zonesError: ['Konfiguracja stref jest niedostępna.', 'Zone configuration unavailable.'],
        updated: ['Urządzenia odczytano o', 'Devices read at'], showing: ['Pokazano', 'Showing'], of: ['z', 'of'],
        noPeople: ['Brak zapisanych przypisań właścicieli.', 'No device owners have been assigned.'],
        filterOwner: ['Wybrano właściciela — filtr dotyczy listy poniżej.', 'Owner selected — filters the device list below.'],
        topServices: ['Najczęstsze usługi (żądania)', 'Top services (requests)'], noServices: ['Brak zarejestrowanego użycia dzisiaj.', 'No usage recorded today.'],
        title: ['Domownicy, urządzenia i bezpieczeństwo', 'People, devices and protection'],
        networkState: ['Status połączenia nieznany', 'Connection status unknown'],
        technical: ['System', 'System'], logs: ['Logi', 'Logs'], resources: ['Zasoby rutera', 'Router resources'],
        cpu: ['Procesor', 'Processor'], memory: ['Pamięć RAM', 'Memory'], disk: ['Miejsce na dysku', 'Disk space'],
        hardware: ['Sprzęt i oprogramowanie', 'Hardware and software'], model: ['Model', 'Model'], version: ['Wersja Gadnet', 'Gadnet version'],
        temperature: ['Temperatura', 'Temperature'], uptime: ['Czas pracy', 'Uptime'], checks: ['Stan usług', 'Service checks'],
        systemNote: ['Dane z tego samego odczytu co pulpit. Wykresy i pełna diagnostyka są w widoku kart.', 'From the same snapshot as the dashboard. Charts and full diagnostics are available in the card view.'],
        filteringTitle: ['Filtrowanie stron', 'Website filtering'],
        effectiveNames: ['Obowiązujące polityki', 'Policies in effect'],
        openFiltering: ['Otwórz pełne ustawienia filtrowania', 'Open full filtering settings'],
        noPolicies: ['Brak zdefiniowanych polityk.', 'No defined policies.'],
        actionBlock: ['Blokuj', 'Block'],
        actionAllow: ['Zezwalaj', 'Allow'],
        actionLog: ['Rejestruj', 'Log'],
        definedPolicies: ['Zdefiniowane polityki', 'Defined policies'],
        assignedPolicy: ['Przypisana bezpośrednio', 'Directly assigned'],
        applyPolicy: ['Zastosuj dla tej osoby', 'Apply to this person'],
        removePolicy: ['Usuń przypisanie tej osoby', 'Remove this person’s assignment'],
        inheritedNote: ['Pozostałe polityki strefy, roli i urządzenia nadal obowiązują. Można przypisać jedną politykę bezpośrednio do osoby.', 'Zone, role and device policies still apply. One policy can be assigned directly to a person.'],
        temporaryUnavailable: ['Czasowe przypisanie nie jest obsługiwane przez obecną wersję routera.', 'Temporary assignment is not supported by this router version.'],
        replacePolicy: ['Zastąpić dotychczasowe przypisanie tej osoby wybraną polityką?', 'Replace this person’s current assignment with the selected policy?'],
        confirmRemove: ['Usunąć bezpośrednie przypisanie tej osoby? Pozostałe polityki nadal obowiązują.', 'Remove this person’s direct assignment? Other policies still apply.'],
        safeSearchLabel: ['Bezpieczne wyszukiwanie', 'Safe search'],
        allowedDomains: ['Dozwolone domeny', 'Allowed domains'],
        blockedDomains: ['Blokowane domeny', 'Blocked domains'],
        filteringEdit: ['Filtrowanie stron — zasady i edycja', 'Website filtering — policies and editing'],
        categoriesDetail: ['Kategorie i działanie', 'Categories and actions'],
        exceptionsDetail: ['Wyjątki i własne blokady', 'Exceptions and custom blocks'],
        closePanel: ['Zamknij panel', 'Close panel'],
        generated: ['Czas odczytu', 'Snapshot time'], classic: ['Wykresy i pełny widok kart', 'Charts and full card view'],
        previousLayout: ['Poprzedni widok pulpitu', 'Previous dashboard layout'],
        settings: ['Ustawienia rutera', 'Router settings'], maintenance: ['Kopie i konserwacja', 'Backups and maintenance'],
        auditFull: ['Pełny dziennik logowań i zmian', 'Full sign-in and changes log'],
        logsNote: ['Ostatnie zdarzenia administracyjne i sieciowe. Powtarzające się wpisy są grupowane. Otwórz pełny dziennik, aby sprawdzić parametry zdarzenia.', 'Recent administrative and network events. Repeated entries are grouped. Open the full audit log to inspect event parameters.'],
        noEvents: ['Brak ostatnich zdarzeń w tym odczycie.', 'No recent events in this snapshot.'],
        severityCritical: ['Krytyczna', 'Critical'], severityHigh: ['Wysoka', 'High'], severityMedium: ['Średnia', 'Medium'],
        severityWarning: ['Ostrzeżenie', 'Warning'], severityLow: ['Niska', 'Low'], severityInfo: ['Informacja', 'Info'], severityError: ['Błąd', 'Error'], severityUnknown: ['Nieokreślona', 'Unspecified'],
        severityNote: ['Ważność pochodzi z dziennika i nie potwierdza ataku. Liczniki podsumowują pokazane grupy; liczba powtórzeń jest podana przy zdarzeniu.', 'Severity comes from the audit log and does not confirm an attack. Counters summarize the displayed groups; repetitions are listed with each event.'],
        recentEntries: ['Ostatnie wpisy w dzienniku', 'Recent audit entries'], logUnavailable: ['Ważność ostatnich zdarzeń jest niedostępna.', 'Recent event severity unavailable.'],
        blockedState: ['Zablokowano', 'Blocked'], reviewState: ['Do sprawdzenia', 'Review needed'],
        criticalState: ['Poziom krytyczny', 'Critical level'], highState: ['Wysoki poziom zagrożenia', 'High threat level'],
        normalState: ['Brak otwartych alertów', 'No open alerts'], modelAttention: ['Model AI wymaga uwagi', 'AI model needs attention'],
        noBlocks: ['Brak blokad w tym okresie', 'No blocks in this period'], noDenials: ['Brak odmów dzisiaj', 'No denials today'],
        filterWorked: ['Zatrzymano przez filtry', 'Stopped by filters'], aiDenied: ['Odmowy według reguł', 'Denied by rules'], pendingState: ['Czeka na decyzję', 'Decision needed'],
        tlsNote: ['Licznik TLS dotyczy połączeń odrzuconych przez filtr odcisków TLS. Nie jest sumą blokad całej zapory ani prób logowania do panelu.', 'The TLS counter covers connections rejected by TLS fingerprint filtering. It is not the total of firewall blocks or panel sign-in attempts.'],
        tlsPage: ['Filtr połączeń TLS i jego blokady', 'TLS connection filter and blocks'], ipsBlockedPage: ['Urządzenia odizolowane przez IPS', 'Devices isolated by IPS'],
        signinTitle: ['Logowania do Gadnet', 'Gadnet sign-ins'], signinNote: ['Próby uwierzytelnienia w Gadnet. Ich liczba jest odrębna od alertów wykrywania zagrożeń i blokad połączeń.', 'Authentication attempts in Gadnet. These are separate from threat-detection alerts and connection blocks.'],
        noFailedSignins: ['Brak nieudanych logowań · 24 h', 'No failed sign-ins · 24 h'],
        modelTitle: ['Model wykrywania anomalii (ML)', 'Anomaly-detection model (ML)'], modelNote: ['Stan techniczny modelu używanego do wykrywania anomalii. Dostęp domowników do usług AI ma osobne reguły na stronie „Dostęp do usług AI”.', 'Technical status of the anomaly-detection model. Household access to AI services has separate rules on the AI Access page.'],
        modelPage: ['Stan modelu wykrywania anomalii', 'Anomaly-detection model health'], ipsSettingsPage: ['Ustawienia wykrywania i IPS', 'Detection and IPS settings'],
        trained: ['Wytrenowany', 'Trained'], modelStaleness: ['Model wymaga odświeżenia', 'Model needs refreshing'], drift: ['Zmiana wzorca ruchu', 'Traffic pattern drift'], modelAge: ['Wiek modelu', 'Model age'], yes: ['Tak', 'Yes'], no: ['Nie', 'No'], alertLevels: ['Ważność otwartych alertów', 'Open-alert severity'],
        modelDrift: ['Wykryto zmianę wzorca ruchu', 'Traffic pattern drift detected'],
    };
    function tr(key) {
        const pl = (document.documentElement.lang || '').toLowerCase().startsWith('pl');
        return copy[key] ? copy[key][pl ? 0 : 1] : key;
    }
    function el(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined) node.textContent = String(text);
        return node;
    }
    function icon(name) {
        const node = el('img');
        node.src = '/static/images/gadnet-home/gadnet-' + name + '.svg?v=home-20261106-6';
        node.alt = ''; node.width = 28; node.height = 28;
        return node;
    }
    function link(text, href, name) {
        const a = el('a'); a.href = href;
        if (href.startsWith('/admin/anomaly#') || href === '/admin/dns-filter?tab=tls-fp') a.setAttribute('data-router-skip', '');
        if (name) a.appendChild(icon(name));
        a.appendChild(el('span', '', text)); return a;
    }
    function count(value) { return typeof value === 'number' && Number.isFinite(value) && value >= 0 ? value.toLocaleString() : '—'; }
    function conn(device) { return ['wifi', 'ethernet'].includes(device.connection_type) ? device.connection_type : 'unknown'; }
    function status(device) { return typeof device.is_online === 'boolean' ? tr(device.is_online ? 'online' : 'offline') : tr('networkState'); }
    function deviceName(device) { return global.GadnetDeviceLabel ? global.GadnetDeviceLabel.label(device) : (device.name || device.hostname || device.mac_address || tr('unknown')); }
    function deviceHref(device) { return device.mac_address ? '/admin/devices?mac=' + encodeURIComponent(device.mac_address) : null; }
    function safePanel(panel) { return panel && !panel.unavailable ? panel : {}; }
    const measured = value => typeof value === 'number' && Number.isFinite(value) && value >= 0;
    function auditSeverity(value) {
        const levels = {
            critical: ['critical', 'severityCritical'], fatal: ['critical', 'severityCritical'],
            high: ['high', 'severityHigh'], error: ['high', 'severityError'],
            medium: ['warning', 'severityMedium'], warning: ['warning', 'severityWarning'], warn: ['warning', 'severityWarning'],
            low: ['info', 'severityLow'], info: ['info', 'severityInfo'], informational: ['info', 'severityInfo'], debug: ['info', 'severityInfo'], notice: ['info', 'severityInfo']
        };
        const key = String(value || '').trim().toLowerCase();
        const result = Object.hasOwn(levels, key) ? levels[key] : ['unknown', 'severityUnknown'];
        return { tone: result[0], label: result[1] };
    }
    function alertTone(security) {
        if (security.anomaly_available !== true || !measured(security.anomaly_active)) return 'unknown';
        if (security.anomaly_active === 0) return 'ok';
        const levels = security.anomaly_severity || {};
        if (measured(levels.critical) && levels.critical > 0) return 'critical';
        if (measured(levels.high) && levels.high > 0) return 'high';
        return 'warning';
    }
    function metricTone(key, value, security) {
        if (!measured(value)) return 'unknown';
        if (key === 'anomaly') return alertTone(security);
        if (value > 0 && ['dnsBlocked', 'tlsBlocked', 'aiBlocked'].includes(key)) return 'blocked';
        if (value > 0 && key === 'failedAuth') return 'warning';
        return 'neutral';
    }
    function modelStatus(security) {
        if (security.anomaly_available !== true) return 'modelUnknown';
        if (security.ml_model_stale === true) return 'modelStale';
        if (security.ml_drift_detected === true) return 'modelDrift';
        return security.ml_model_trained === true ? 'modelReady' : security.ml_model_trained === false ? 'modelLearning' : 'modelUnknown';
    }
    function badge(tone, label) {
        const node = el('span', 'gn-status-badge', tr(label)); node.dataset.tone = tone; return node;
    }
    function severitySummary(activities) {
        const summary = el('div', 'gn-log-summary');
        if (!Array.isArray(activities)) { summary.appendChild(el('p', 'gn-note', tr('logUnavailable'))); return summary; }
        const counts = new Map();
        activities.slice(0, 12).forEach(a => {
            const level = auditSeverity(a.severity);
            const entry = counts.get(level.label) || { ...level, count: 0 };
            entry.count += 1; counts.set(level.label, entry);
        });
        counts.forEach(level => {
            const item = badge(level.tone, level.label); item.appendChild(el('strong', '', level.count)); summary.appendChild(item);
        });
        return summary;
    }
    function replaceLinks(target, children) {
        const active = target.contains(document.activeElement) ? document.activeElement : null;
        const href = active?.tagName === 'A' ? active.getAttribute('href') : null;
        target.replaceChildren(...children);
        if (href) Array.from(target.querySelectorAll('a')).find(a => a.getAttribute('href') === href)?.focus({ preventScroll: true });
    }

    function deviceCategory(type) {
        if (/laptop|desktop|computer/.test(type)) return 'computers';
        if (/phone|mobile/.test(type)) return 'phones';
        if (type.includes('tablet')) return 'tablets';
        if (/^tv$|television/.test(type)) return 'televisions';
        if (type.includes('printer')) return 'printers';
        if (type.includes('camera')) return 'cameras';
        if (/server|^nas$/.test(type)) return 'servers';
        if (/iot|sensor|lock|speaker|purifier/.test(type)) return 'smartHome';
        return 'otherDevices';
    }

    class Home {
        constructor(root) {
            this.root = root; this.devices = null; this.zones = []; this.lastRead = 0; this.lastAttempt = 0;
            this.controller = new AbortController(); this.loading = null; this.disposed = false;
            this.filters = { zone: 'all', connection: 'all', owner: 'all', search: '' };
            this.news = global.GadnetSecurityNews?.mount(document.getElementById('gn-security-news'));
            this.bind();
            this.bindAura();
        }
        bindAura() {
            const mode = new URLSearchParams(global.location.search).get('view');
            const aura = this.$('aura');
            const previous = this.$('aura-previous-link');
            if (previous) previous.hidden = mode !== 'previous';
            if (!aura || mode === 'previous' || mode === 'original') return;
            const signal = this.controller.signal;
            const recent = this.$('aura-recent');
            const field = this.$('aura-search');
            const form = this.$('aura-search-form');
            const toggle = this.$('aura-recent-toggle');
            const list = this.$('aura-recent-list');
            const clear = this.$('aura-recent-clear');
            const empty = this.$('aura-recent-empty');
            const key = 'gadnet-dashboard-recent-searches';
            const limit = 6;
            let searches = [];
            try {
                const stored = JSON.parse(global.localStorage.getItem(key));
                if (Array.isArray(stored)) searches = stored.filter(value => typeof value === 'string' && value.trim()).slice(0, limit);
            } catch {}

            const openRecent = open => {
                recent.hidden = !open;
                toggle.setAttribute('aria-expanded', String(open));
            };
            const paintRecent = () => {
                list.replaceChildren(...searches.map(value => {
                    const row = el('li');
                    const button = el('button', '', value);
                    button.type = 'button';
                    button.addEventListener('click', () => { field.value = value; form.requestSubmit(); });
                    row.appendChild(button);
                    return row;
                }));
                clear.hidden = !searches.length;
                empty.hidden = !!searches.length;
            };
            const saveRecent = values => {
                searches = values;
                try { global.localStorage.setItem(key, JSON.stringify(searches)); } catch {}
                paintRecent();
            };

            form.addEventListener('submit', event => {
                event.preventDefault();
                const term = field.value.trim();
                if (!term) return;
                const query = term.toLocaleLowerCase();
                saveRecent([term, ...searches.filter(value => value.toLocaleLowerCase() !== query)].slice(0, limit));
                openRecent(false);
                const zone = this.zones.find(item => [item.zone_id, item.zone_name, item.name].some(value => value?.toLocaleLowerCase() === query));
                this.filters.zone = zone?.zone_id || 'all';
                this.filters.owner = 'all';
                this.filters.connection = 'all';
                this.filters.search = zone ? '' : term;
                ['zone', 'owner', 'connection', 'search'].forEach(filter => { this.$(filter).value = this.filters[filter]; });
                this.renderDevices();
                this.markOwners();
                this.$('search').focus({ preventScroll: true });
                this.$('devices-title').scrollIntoView({ block: 'start' });
            }, {signal});
            toggle.addEventListener('click', () => openRecent(recent.hidden), {signal});
            field.addEventListener('click', () => { if (searches.length) openRecent(true); }, {signal});
            clear.addEventListener('click', () => { toggle.focus(); saveRecent([]); }, {signal});
            form.addEventListener('keydown', event => {
                if (event.key === 'Escape' && !recent.hidden) {
                    event.preventDefault();
                    if (recent.contains(event.target)) toggle.focus();
                    openRecent(false);
                } else if (event.key === 'ArrowDown' && event.target === field && searches.length) {
                    event.preventDefault();
                    openRecent(true);
                    list.querySelector('button').focus();
                }
            }, {signal});
            document.addEventListener('pointerdown', event => {
                if (!form.contains(event.target)) openRecent(false);
            }, {signal});
            form.addEventListener('focusout', event => {
                if (event.relatedTarget && !form.contains(event.relatedTarget)) openRecent(false);
            }, {signal});
            paintRecent();

            const voice = this.$('aura-voice');
            const voiceTrigger = this.$('aura-voice-open');
            const voiceForm = document.getElementById('gnVoiceBar');
            if (voiceForm) {
                voice.append(voiceForm);
                voiceTrigger.addEventListener('click', () => voice.showModal(), {signal});
                voice.addEventListener('close', () => voiceTrigger.focus(), {signal});
            } else {
                voiceTrigger.hidden = true;
            }
            aura.querySelectorAll('[data-gn-trigger]').forEach(button => {
                button.addEventListener('click', () => document.getElementById(button.dataset.gnTrigger)?.click(), {signal});
            });
            aura.hidden = false;
            form.hidden = false;
            this.aura = true;
        }
        $(id) { return document.getElementById('gn-' + id); }
        bind() {
            ['zone', 'connection', 'owner', 'search'].forEach(key => {
                this.$(key).addEventListener(key === 'search' ? 'input' : 'change', () => {
                    this.filters[key] = this.$(key).value; this.renderDevices(); this.markOwners();
                }, { signal: this.controller.signal });
            });
            this.$('system-open').addEventListener('click', () => this.openSystem(), { signal: this.controller.signal });
            const drawer = this.$('system-drawer');
            this.$('system-close').addEventListener('click', () => drawer.close(), { signal: this.controller.signal });
            drawer.addEventListener('close', () => this.$('system-open')?.focus(), { signal: this.controller.signal });
            ['system', 'logs'].forEach((tab, index, tabs) => {
                const button = this.$('tab-' + tab);
                button.addEventListener('click', () => this.setDrawerTab(tab), { signal: this.controller.signal });
                button.addEventListener('keydown', event => {
                    let next;
                    if (event.key === 'ArrowRight' || event.key === 'ArrowLeft') next = tabs[1 - index];
                    else if (event.key === 'Home') next = tabs[0];
                    else if (event.key === 'End') next = tabs[1];
                    if (next) { event.preventDefault(); this.setDrawerTab(next); this.$('tab-' + next).focus(); }
                }, { signal: this.controller.signal });
            });
            const attention = document.querySelector('[data-card-id="next-action"]');
            if (attention) {
                attention.classList.remove('bento-card'); attention.classList.add('gn-card');
                const header = attention.querySelector('.bento-header');
                if (header) { header.removeAttribute('draggable'); header.removeAttribute('role'); header.removeAttribute('tabindex'); header.removeAttribute('aria-label'); }
                attention.querySelector('.bento-resize-btn')?.remove();
                this.$('attention-slot').appendChild(attention);
            }
        }
        openSystem() {
            const drawer = this.$('system-drawer');
            if (!drawer.open) drawer.showModal();
            this.$('system-close').focus();
        }
        setDrawerTab(selected) {
            ['system', 'logs'].forEach(tab => {
                const active = selected === tab;
                this.$('tab-' + tab).setAttribute('aria-selected', String(active));
                this.$('tab-' + tab).tabIndex = active ? 0 : -1;
                this.$('panel-' + tab).hidden = !active;
            });
        }
        localize() {
            [...this.root.querySelectorAll('[data-gn-copy]'), ...this.$('system-open').querySelectorAll('[data-gn-copy]'), ...this.$('system-drawer').querySelectorAll('[data-gn-copy]')].forEach(n => {
                if (n !== this.$('devices-title') || !this.aura || this.filters.zone === 'all') n.textContent = tr(n.dataset.gnCopy);
            });
            (this.$('system-title-copy') || this.$('system-title')).textContent = tr('system');
            this.$('system-close').setAttribute('aria-label', (document.documentElement.lang || '').startsWith('pl') ? 'Zamknij panel' : 'Close panel');
            const title = document.getElementById('overview-title'); if (title) title.textContent = tr('title');
            const opts = this.$('connection').options;
            opts[0].textContent = tr('all'); opts[2].textContent = tr('cable'); opts[3].textContent = tr('unknown');
            this.links('rule-links', [['zones', '/admin/zones', 'network'], ['connectionRules', '/admin/connection-rules', 'home-protection'], ['internetRules', '/admin/internet-access', 'router'], ['wifi', '/admin/wifi', 'wifi']]);
            this.links('event-links', [['audit', '/admin/audit-logs', 'logs'], ['dnsStats', '/admin/dns-filter?tab=statistics', 'web-protection'], ['anomalyPage', '/admin/anomaly#anomaly-alerts-label', 'attention']]);
            const systemLinks = [['settings', '/admin/settings', 'settings'], ['maintenance', '/admin/settings#settings-maintenance', 'refresh'], ['classic', '/admin?view=classic', 'layout']];
            if (this.aura) systemLinks.push(['previousLayout', '/admin?view=previous', 'layout']);
            this.links('system-links', systemLinks);
            this.$('system-links').querySelectorAll('a[href^="/admin?view="]').forEach(anchor => anchor.setAttribute('data-router-skip', ''));
            this.links('logs-links', [['auditFull', '/admin/audit-logs', 'logs'], ['tlsPage', '/admin/dns-filter?tab=tls-fp', 'web-protection'], ['ipsBlockedPage', '/admin/anomaly#anomaly-isolated-label', 'attention']]);
        }
        links(id, entries) {
            const target = this.$(id), items = entries.map(([key, href, name]) => [tr(key), href, name]);
            const signature = JSON.stringify(items);
            if (target.dataset.signature === signature) return;
            target.dataset.signature = signature;
            replaceLinks(target, items.map(([text, href, name]) => link(text, href, name)));
        }
        update(data) {
            this.snapshot = this.snapshot || (global.GadnetDashboardSnapshot ? new global.GadnetDashboardSnapshot() : null);
            this.data = this.snapshot ? this.snapshot.accept(data) : (data || {});
            const stale = this.data._retained_panels || [], note = this.$('data-state');
            if (note) {
                note.hidden = !stale.length;
                const times = stale.map(name => this.data._data_freshness?.[name]?.last_success_at).filter(Number.isFinite);
                note.textContent = stale.length ? tr('lastRead') + (times.length ? ': ' + new Date(Math.min(...times)).toLocaleTimeString() : '') + ' · ' + tr('refreshing') : '';
            }
            this.localize(); this.renderSummary(); this.renderTelemetry(); this.renderProtection(); this.renderSignins(); this.renderSystem(); this.renderHomeActivity();
            if (!this.loading && Date.now() - this.lastAttempt > 30000) this.refresh();
        }
        async refresh(force) {
            if (this.disposed) return;
            if (this.loading) { if (force) this.refreshAgain = true; return this.loading; }
            this.lastAttempt = Date.now();
            const signal = this.controller.signal;
            const readDevices = async () => {
                const devices = []; let offset = 0;
                for (let page = 0; page < 100; page++) {
                    const result = await global.APIClient.get('/devices?limit=1000&offset=' + offset, { signal, silentError: true });
                    if (!result || !Array.isArray(result.devices)) throw new Error('Invalid device inventory');
                    devices.push(...result.devices);
                    if (!result.has_more) return devices;
                    if (!result.devices.length) throw new Error('Device pagination did not advance');
                    offset += result.devices.length;
                }
                throw new Error('Device inventory incomplete');
            };
            this.loading = Promise.allSettled([readDevices(), global.APIClient.get('/zones', { signal, silentError: true })]).then(results => {
                if (this.disposed || !this.root.isConnected) return;
                const [inventory, zones] = results;
                this.inventoryError = inventory.status !== 'fulfilled'; this.zoneError = zones.status !== 'fulfilled' || !Array.isArray(zones.value?.zones);
                if (!this.inventoryError) { this.devices = inventory.value; this.lastRead = Date.now(); }
                this.zones = this.zoneError ? [] : zones.value.zones;
                this.renderInventory();
            }).finally(() => {
                this.loading = null;
                if (this.refreshAgain && !this.disposed) { this.refreshAgain = false; this.refresh(); }
            });
            return this.loading;
        }
        zoneName(id) { const z = this.zones.find(zone => zone.zone_id === id); return z ? (z.zone_name || z.name || id) : (id || tr('unknown')); }
        options(id, values) {
            const select = this.$(id), previous = this.filters[id];
            select.replaceChildren(...values.map(([value, label]) => { const o = el('option', '', label); o.value = value; return o; }));
            select.value = values.some(([v]) => v === previous) ? previous : 'all'; this.filters[id] = select.value;
        }
        renderInventory() {
            let note = this.devices ? tr('updated') + ' ' + new Date(this.lastRead).toLocaleTimeString() + '.' : tr('inventoryError');
            if (this.devices && this.inventoryError) note += ' ' + tr('stale');
            if (this.zoneError) note += ' ' + tr('zonesError');
            this.$('inventory-state').textContent = note;
            this.$('inventory-state').dataset.tone = this.inventoryError || this.zoneError ? 'warning' : 'neutral';
            if (this.devices) {
                const zones = [...new Set([...this.zones.map(z => z.zone_id), ...this.devices.map(d => d.zone).filter(Boolean)])];
                this.options('zone', [['all', tr('all')], ...zones.map(id => [id, this.zoneName(id)])]);
                const owners = [...new Set(this.devices.map(d => d.owner).filter(Boolean))].sort();
                this.options('owner', [['all', tr('all')], ...owners.map(name => [name, name]), ['unassigned', tr('noOwner')]]);
                this.renderOwners(); this.renderDevices();
            } else this.$('device-list').replaceChildren(el('p', 'gn-note', tr('inventoryError')));
            replaceLinks(this.$('zone-rules'), this.zones.map(zone => {
                const zoneIcons = { guest: 'users', trusted: 'home-protection', admin: 'admin-key', isolation: 'lock', quarantine: 'lock', iot: 'cpu' };
                const row = el('a', 'gn-rule'); row.href = '/admin/zones?edit=' + encodeURIComponent(zone.zone_id); row.setAttribute('data-router-skip', ''); row.appendChild(icon(zoneIcons[zone.zone_id] || 'network'));
                const text = el('div', 'gn-rule-body'); text.appendChild(el('strong', '', zone.zone_name || zone.zone_id));
                const state = zone.internet_effective;
                const states = { on: 'internetOn', off: 'internetOff', blocked: 'internetOff', allowlist: 'internetAllowlist' };
                text.appendChild(el('small', '', tr(states[state?.state] || 'internetUnknown')));
                const devices = this.devices && !this.inventoryError ? this.devices.filter(d => d.zone === zone.zone_id) : null;
                const stats = el('div', 'gn-zone-stats');
                stats.appendChild(el('span', '', tr('assignedDevices') + ': ' + count(measured(zone.device_count) ? zone.device_count : devices?.length)));
                stats.appendChild(el('span', '', tr('zoneOwners') + ': ' + count(devices ? new Set(devices.map(d => d.owner).filter(Boolean)).size : null)));
                text.appendChild(stats);
                if (zone.inter_zone_access && typeof zone.inter_zone_access === 'object') {
                    const peers = Object.entries(zone.inter_zone_access).filter(([, allowed]) => allowed === true).map(([id]) => this.zoneName(id));
                    text.appendChild(el('small', '', tr('savedRules') + ' · ' + tr('zonePeers') + ': ' + (peers.join(', ') || tr('noZonePeers'))));
                }
                row.appendChild(text); row.appendChild(el('span', 'gn-rule-edit', tr('editZone') + ' →')); return row;
            }));
            if (this.zoneError) this.$('zone-rules').appendChild(el('p', 'gn-note', tr('zonesError')));
            this.renderSummary();
        }
        renderOwners() {
            const zone = this.aura ? this.filters.zone : 'all';
            const roster = zone === 'all' ? this.devices : this.devices.filter(device => device.zone === zone);
            this.ownerZone = zone;
            const card = this.$('members-card');
            if (this.aura && card) {
                if (zone === 'all') this.$('devices-title').closest('.gn-card').before(card);
                else this.$('attention-slot').after(card);
            }
            const focusedOwner = this.$('members').contains(document.activeElement) ? document.activeElement.dataset.owner : null;
            const owners = [...new Set(roster.map(device => device.owner).filter(Boolean))].sort();
            const entries = owners.map(name => [name, name]);
            if (roster.some(d => !d.owner)) entries.push(['unassigned', tr('noOwner')]);
            this.$('members').replaceChildren(...entries.map(([value, label]) => {
                const button = el('button', 'gn-person'); button.type = 'button'; button.dataset.owner = value;
                button.setAttribute('aria-controls', 'gn-device-list'); button.appendChild(icon('users'));
                const text = el('span', '', label), devices = roster.filter(d => value === 'unassigned' ? !d.owner : d.owner === value);
                text.appendChild(el('small', '', devices.length + ' · ' + tr('online') + ': ' + devices.filter(d => d.is_online === true).length)); button.appendChild(text);
                button.addEventListener('click', () => {
                    this.filters.owner = this.filters.owner === value ? 'all' : value;
                    this.$('owner').value = this.filters.owner; this.renderDevices(); this.markOwners();
                    this.$('devices-title').scrollIntoView({ block: 'nearest', behavior: 'instant' });
                });
                return button;
            }));
            if (!entries.length) this.$('members').appendChild(el('p', 'gn-note', tr('noPeople')));
            this.markOwners();
            if (focusedOwner) Array.from(this.$('members').querySelectorAll('button')).find(b => b.dataset.owner === focusedOwner)?.focus({ preventScroll: true });
        }
        markOwners() { this.$('members').querySelectorAll('button').forEach(b => b.setAttribute('aria-pressed', String(b.dataset.owner === this.filters.owner))); }
        renderDevices() {
            if (!this.devices) return;
            if (this.aura && this.ownerZone !== this.filters.zone) this.renderOwners();
            this.renderSelectedPerson();
            this.renderHomeActivity();
            const query = this.filters.search.toLocaleLowerCase();
            const devices = this.devices.filter(d => (this.filters.zone === 'all' || d.zone === this.filters.zone)
                && (this.filters.connection === 'all' || conn(d) === this.filters.connection)
                && (this.filters.owner === 'all' || (this.filters.owner === 'unassigned' ? !d.owner : d.owner === this.filters.owner))
                && (!query || [deviceName(d), d.ip_address, d.mac_address, d.owner].some(v => String(v || '').toLocaleLowerCase().includes(query))));
            const list = this.$('device-list');
            const grouped = this.aura && this.filters.zone !== 'all';
            const signature = JSON.stringify([devices, this.zones, tr('details'), grouped]);
            this.$('devices-title').textContent = grouped ? tr('zoneDevices') + ' (' + devices.length + ')' : tr('devices');
            this.$('filter-state').textContent = tr('showing') + ' ' + devices.length + ' ' + tr('of') + ' ' + this.devices.length + '. ' + (this.filters.owner !== 'all' ? tr('filterOwner') : '');
            if (signature === this.listSignature) return;
            this.listSignature = signature;
            const opened = new Set(Array.from(list.querySelectorAll('details[open]')).map(n => n.dataset.device));
            const active = list.contains(document.activeElement) ? document.activeElement : null;
            const focused = active?.closest('details')?.dataset.device;
            const focusedLink = active?.tagName === 'A';
            const scroll = list.scrollTop;
            const groups = new Map();
            const rows = devices.map(d => {
                const row = el('details', 'gn-device'), key = d.device_uuid || d.mac_address;
                row.dataset.device = key; row.open = opened.has(key);
                const summary = el('summary'), type = String(d.device_type || '').toLowerCase();
                const image = type.includes('phone') || type.includes('mobile') ? 'smartphone' : type.includes('tablet') ? 'tablet' : type.includes('tv') || type.includes('television') ? 'tv' : type.includes('printer') ? 'printer' : type.includes('router') ? 'router' : type.includes('speaker') ? 'speaker' : type.includes('purifier') ? 'purifier' : /laptop|desktop|computer/.test(type) ? 'laptop' : 'network';
                if (this.aura && /camera|server|^nas$|desktop/.test(type)) {
                    const asset = type.includes('camera') ? 'camera' : type.includes('desktop') ? 'monitor' : 'server';
                    const deviceIcon = el('img', 'gn-aura-device-icon');
                    deviceIcon.src = '/static/images/icons/24/' + asset + '.png';
                    deviceIcon.alt = '';
                    summary.appendChild(deviceIcon);
                } else {
                    summary.appendChild(icon(image));
                }
                const name = el('span', 'gn-device-name'); name.appendChild(el('strong', '', deviceName(d)));
                name.appendChild(el('small', '', (d.owner || tr('noOwner')) + ' · ' + this.zoneName(d.zone)));
                summary.appendChild(name);
                summary.appendChild(el('span', 'gn-device-state' + (d.is_online === true ? '' : ' offline'), status(d) + ' · ' + (conn(d) === 'wifi' ? 'Wi-Fi' : tr(conn(d) === 'ethernet' ? 'cable' : 'unknown'))));
                const chevron = icon('chevron-right'); chevron.className = 'gn-chevron'; chevron.setAttribute('aria-hidden', 'true'); summary.appendChild(chevron); row.appendChild(summary);
                const body = el('div', 'gn-device-body'), facts = el('dl', 'gn-facts');
                [['IP', d.ip_address, true], ['MAC', d.mac_address, true], [tr('owner'), d.owner || tr('noOwner')], [tr('zone'), this.zoneName(d.zone)]].forEach(([label, value, address]) => {
                    const fact = el('div'); fact.appendChild(el('dt', '', label)); fact.appendChild(el('dd', address ? 'gn-address' : '', value || tr('missing'))); facts.appendChild(fact);
                });
                body.appendChild(facts);
                const href = deviceHref(d);
                if (href) {
                    const a = link(tr('details'), href, 'arrow-right');
                    a.setAttribute('data-router-skip', ''); body.appendChild(a);
                }
                row.appendChild(body);
                if (grouped) {
                    const category = deviceCategory(type);
                    if (!groups.has(category)) groups.set(category, []);
                    groups.get(category).push(row);
                }
                return row;
            });
            list.replaceChildren(...(grouped ? [...groups].map(([category, entries]) => {
                const group = el('section', 'gn-aura-device-group');
                group.append(el('h3', '', tr(category) + ' (' + entries.length + ')'), ...entries);
                return group;
            }) : rows));
            if (!devices.length) list.appendChild(el('p', 'gn-note', tr('noDevices')));
            list.scrollTop = scroll;
            if (focused) {
                const row = Array.from(list.querySelectorAll('details[data-device]')).find(n => n.dataset.device === focused);
                row?.querySelector(focusedLink ? 'a' : 'summary')?.focus({ preventScroll: true });
            }
        }
        renderSelectedPerson() {
            const list = this.$('device-list');
            let layout = this.$('person-layout');
            if (!layout) {
                layout = el('div', 'gn-person-layout'); layout.id = 'gn-person-layout';
                list.before(layout); layout.appendChild(list);
                const pane = el('section', 'gn-person-info'); pane.id = 'gn-person-info'; pane.hidden = true;
                layout.appendChild(pane);
            }
            const owner = this.filters.owner;
            const selected = owner !== 'all' && owner !== 'unassigned';
            const pane = this.$('person-info');
            layout.classList.toggle('has-person', selected); pane.hidden = !selected;
            if (!selected) { this.personSelection = null; pane.replaceChildren(); return; }
            const devices = this.devices.filter(d => d.owner === owner);
            const signature = JSON.stringify([owner, devices, this.inventoryError]);
            if (signature === this.personSelection) return;
            this.personSelection = signature; this.personPolicies = []; this.personUsername = null;
            pane.replaceChildren(el('h3', '', owner));
            const clear = el('button', 'btn btn-secondary', tr('allDevices')); clear.type = 'button';
            clear.onclick = () => { this.filters.owner = 'all'; this.$('owner').value = 'all'; this.renderDevices(); this.markOwners(); };
            pane.appendChild(clear);
            const facts = el('div', 'gn-person-facts');
            [['managePeople', '/admin/users'], ['devices', '/admin/devices'], ['internetRules', '/admin/internet-access'], ['categories', '/admin/dns-filter?tab=categories']].forEach(([key, href]) => facts.appendChild(link(tr(key), href)));
            pane.appendChild(facts);
            const counts = devices.every(d => typeof d.is_online === 'boolean') ? devices.filter(d => d.is_online).length : null;
            pane.appendChild(el('p', 'gn-note', tr('onlineCount') + ': ' + count(this.inventoryError ? null : counts)));
            const policies = el('div'); pane.appendChild(policies);
            policies.appendChild(el('p', 'gn-note', tr('missing')));
            const selection = signature;
            global.APIClient.get('/users?limit=500&search=' + encodeURIComponent(owner), { signal: this.controller.signal, silentError: true }).then(result => {
                if (this.disposed || this.personSelection !== selection || !pane.isConnected) return;
                const users = Array.isArray(result.users) ? result.users : [];
                const exact = users.filter(u => u.username === owner);
                const matches = exact.length ? exact : users.filter(u => u.display_name === owner);
                policies.replaceChildren();
                if (matches.length !== 1 || !global.PolicySummary) { policies.appendChild(el('p', 'gn-note', tr('missing'))); return; }
                this.personUsername = matches[0].username;
                const contexts = devices.filter(d => d.device_uuid).map(d => ({ username: matches[0].username, deviceUuid: d.device_uuid, zoneId: d.zone }));
                if (!contexts.length) contexts.push({ username: matches[0].username });
                this.personPolicies = [];
                contexts.forEach(ctx => {
                    const item = el('div'); policies.appendChild(item);
                    global.PolicySummary.fetch(ctx).then(effective => {
                        if (this.disposed || this.personSelection !== selection || !item.isConnected) return;
                        global.PolicySummary.render(item, effective);
                        if (effective) this.personPolicies.push(effective);
                    }).catch(() => item.replaceChildren(el('p', 'gn-note', tr('missing'))));
                });
            }).catch(() => { if (this.personSelection === selection) policies.replaceChildren(el('p', 'gn-note', tr('missing'))); });
            const edit = el('button', 'btn btn-secondary gn-person-policy-edit', tr('filteringEdit')); edit.type = 'button';
            edit.onclick = () => this.openPolicyEditor(policies); pane.appendChild(edit);
        }
        openPolicyEditor(policies) {
            let dialog = this.$('policy-editor');
            if (!dialog) {
                dialog = el('dialog', 'gn-policy-editor'); dialog.id = 'gn-policy-editor';
                const header = el('header', 'gn-heading');
                const title = el('h2', '', tr('filteringEdit')); title.id = 'gn-policy-editor-title';
                dialog.setAttribute('aria-labelledby', title.id);
                const close = el('button', 'btn btn-secondary', '×'); close.type = 'button'; close.setAttribute('aria-label', tr('closePanel'));
                close.onclick = () => dialog.close(); header.append(title, close);
                const content = el('div'); content.id = 'gn-policy-editor-content';
                dialog.append(header, content); this.root.appendChild(dialog);
            }
            const content = this.$('policy-editor-content'); content.replaceChildren();
            this.$('policy-editor-title').textContent = tr('filteringTitle') + ' · ' + this.filters.owner;
            const names = [...new Set((this.personPolicies || []).flatMap(effective => (effective.policies_applied || []).map(id => effective.policy_names?.[id] || id)))];
            if (names.length) {
                const summary = el('section', 'gn-policy-effective');
                summary.append(el('strong', '', tr('effectiveNames')), el('p', '', names.join(' · ')));
                content.appendChild(summary);
            }
            const footer = el('footer', 'gn-policy-footer'); footer.appendChild(link(tr('openFiltering'), '/admin/dns-filter?tab=categories'));
            content.appendChild(footer);
            dialog.showModal();
            this.loadPolicyCatalog(content);
        }
        async loadPolicyCatalog(content) {
            const username = this.personUsername, selection = this.personSelection;
            const catalog = el('section', 'gn-defined-policies'); content.querySelector('.gn-policy-footer').before(catalog);
            catalog.append(el('h3', '', tr('definedPolicies')), el('p', 'gn-note', tr('missing')));
            if (!username) return;
            try {
                const [definitions, assignments] = await Promise.all([
                    global.APIClient.get('/dns-filter/policies?include_templates=false', { signal: this.controller.signal }),
                    global.APIClient.get('/dns-filter/policy-assignments?scope=user', { signal: this.controller.signal })
                ]);
                if (this.disposed || this.personSelection !== selection || !catalog.isConnected) return;
                if (!Array.isArray(definitions.policies) || !Array.isArray(assignments.assignments)) throw new Error('Invalid policy response');
                const assigned = assignments.assignments.find(a => a.username === username);
                catalog.replaceChildren(el('h3', '', tr('definedPolicies')), el('p', 'gn-note', tr('inheritedNote')));
                const available = definitions.policies.filter(p => !p.is_template);
                if (!available.length) catalog.appendChild(el('p', 'gn-note', tr('noPolicies')));
                available.forEach(policy => {
                    const card = el('article', 'gn-defined-policy');
                    card.appendChild(el('h4', '', policy.name));
                    const rules = el('dl', 'gn-policy-details');
                    (policy.category_rules || []).forEach(rule => rules.append(el('dt', '', rule.category), el('dd', '', tr({ block: 'actionBlock', allow: 'actionAllow', log: 'actionLog' }[rule.action] || 'unknown'))));
                    rules.append(el('dt', '', tr('safeSearchLabel')), el('dd', '', tr(policy.safe_search ? 'yes' : 'no')),
                        el('dt', '', tr('allowedDomains')), el('dd', '', (policy.custom_whitelist || []).join(', ') || '—'),
                        el('dt', '', tr('blockedDomains')), el('dd', '', (policy.custom_blacklist || []).join(', ') || '—'));
                    card.appendChild(rules);
                    const current = assigned?.policy_id === policy.policy_id;
                    if (current) card.appendChild(el('span', 'gn-status-badge', tr('assignedPolicy')));
                    const action = el('button', 'btn btn-secondary', tr(current ? 'removePolicy' : 'applyPolicy')); action.type = 'button'; action.disabled = !policy.enabled;
                    action.onclick = async () => {
                        if (!global.confirm(tr(current ? 'confirmRemove' : 'replacePolicy'))) return;
                        action.disabled = true;
                        try {
                            if (current) await global.APIClient.delete('/dns-filter/policy-assignments/' + encodeURIComponent(assigned.assignment_id));
                            else {
                                const body = { policy_id: policy.policy_id, scope: 'user', username };
                                if (assigned) ['excluded_device_uuids', 'excluded_usernames', 'allow_device_override', 'allow_user_override', 'override_direction'].forEach(key => { if (assigned[key] !== undefined) body[key] = assigned[key]; });
                                await global.APIClient.post('/dns-filter/policy-assignments', body);
                            }
                            if (this.disposed || this.personSelection !== selection || !content.isConnected) return;
                            this.$('policy-editor').close();
                            this.personSelection = null; this.renderSelectedPerson();
                        } catch (error) { card.appendChild(el('p', 'gn-note', error.message || tr('missing'))); action.disabled = false; }
                    };
                    card.appendChild(action); catalog.appendChild(card);
                });
                catalog.appendChild(el('p', 'gn-note', tr('temporaryUnavailable')));
            } catch (error) { if (catalog.isConnected) catalog.replaceChildren(el('p', 'gn-note', error.message || tr('missing'))); }
        }
        renderHomeActivity() {
            let section = this.$('home-activity');
            if (!section) {
                const anchor = this.$('protection')?.closest('section.gn-card'); if (!anchor) return;
                section = el('section', 'gn-card'); section.id = 'gn-home-activity'; anchor.after(section);
            }
            const owner = this.filters.owner;
            const activities = this.data?.recent_activity;
            const rows = Array.isArray(activities) ? activities.filter(a => owner === 'all' || (owner !== 'unassigned' && a.username === owner)).slice(0, 5) : null;
            const signature = JSON.stringify([owner, rows]); if (signature === this.activitySignature) return;
            this.activitySignature = signature;
            section.replaceChildren(el('h2', '', tr('recentEntries')), el('p', 'gn-note', tr('eventsNote')));
            if (!rows || !rows.length) section.appendChild(el('p', 'gn-note', tr(rows ? 'noEvents' : 'missing')));
            rows?.forEach(activity => {
                const row = el('div', 'gn-home-event');
                const severity = auditSeverity(activity.severity); row.appendChild(badge(severity.tone, severity.label));
                const body = el('div'); const type = String(activity.event_type || 'unknown');
                const translate = typeof global.t === 'function' ? global.t : (key, fallback) => fallback;
                body.appendChild(el('strong', '', translate('dashboard.activity.event.' + type, type.replace(/_/g, ' '))));
                const date = new Date(activity.timestamp || '');
                body.appendChild(el('small', 'gn-note', (activity.username || '') + (Number.isFinite(date.getTime()) ? ' · ' + date.toLocaleString() : '')));
                row.append(body, link(tr('eventDetails'), '/admin/audit-logs')); section.appendChild(row);
            });
            section.appendChild(link(tr('auditFull'), '/admin/audit-logs'));
        }
        renderSummary() {
            const devices = this.devices;
            const knownOnline = devices && devices.every(d => typeof d.is_online === 'boolean');
            const owners = devices ? new Set(devices.map(d => d.owner).filter(Boolean)).size : null;
            const pending = this.data?.admin_device?.pending_count ?? this.data?.admin_device?.pending_devices?.length;
            const items = [
                ['ownerCount', owners, 'users'], ['onlineCount', knownOnline ? devices.filter(d => d.is_online).length : null, 'network'],
                ['detected', devices ? devices.filter(d => d.status === 'discovered').length : null, 'attention'], ['adminPending', pending, 'admin-key']
            ];
            this.$('summary').replaceChildren(...items.map(([key, value, image]) => {
                const stat = el('div', 'gn-stat'); stat.appendChild(icon(image));
                stat.dataset.tone = ['detected', 'adminPending'].includes(key) && measured(value) && value > 0 ? 'warning' : 'neutral';
                const text = el('div'); text.appendChild(el('strong', '', count(value))); text.appendChild(el('span', '', tr(key))); stat.appendChild(text); return stat;
            }));
        }
        renderTelemetry() {
            const bar = this.$('telemetry-bar');
            if (!bar) return;
            const data = this.data || {};
            const system = safePanel(data.system_info);
            const env = safePanel(data.environment);
            const cpu = system.cpu?.usage_percent;
            const mem = system.memory?.usage_percent;
            const temp = typeof env.cpu_temp_c === 'number' ? env.cpu_temp_c : system.cpu_temperature?.celsius;
            const uptime = env.uptime_formatted;

            const chips = [];
            if (typeof cpu === 'number' && Number.isFinite(cpu) && cpu >= 0) {
                const chip = el('div', 'gn-telemetry-chip');
                chip.appendChild(icon('cpu'));
                chip.appendChild(el('span', 'gn-telemetry-label', 'CPU'));
                chip.appendChild(el('strong', 'gn-telemetry-val', cpu.toFixed(1) + '%'));
                if (cpu >= 85) chip.dataset.level = 'critical';
                else if (cpu >= 70) chip.dataset.level = 'warning';
                chips.push(chip);
            }
            if (typeof mem === 'number' && Number.isFinite(mem) && mem >= 0) {
                const chip = el('div', 'gn-telemetry-chip');
                chip.appendChild(icon('layout'));
                chip.appendChild(el('span', 'gn-telemetry-label', 'RAM'));
                chip.appendChild(el('strong', 'gn-telemetry-val', mem.toFixed(1) + '%'));
                if (mem >= 90) chip.dataset.level = 'critical';
                else if (mem >= 75) chip.dataset.level = 'warning';
                chips.push(chip);
            }
            if (typeof temp === 'number' && Number.isFinite(temp)) {
                const chip = el('div', 'gn-telemetry-chip');
                chip.appendChild(el('span', 'gn-telemetry-label', 'SoC'));
                chip.appendChild(el('strong', 'gn-telemetry-val', temp.toFixed(1) + ' C'));
                if (temp >= 75) chip.dataset.level = 'critical';
                else if (temp >= 60) chip.dataset.level = 'warning';
                chips.push(chip);
            }
            if (uptime) {
                const chip = el('div', 'gn-telemetry-chip gn-telemetry-uptime');
                chip.appendChild(el('span', 'gn-telemetry-label', tr('uptime')));
                chip.appendChild(el('strong', 'gn-telemetry-val', uptime));
                chips.push(chip);
            }
            bar.replaceChildren(...chips);
        }
        renderProtection() {
            const data = this.data, dns = safePanel(data.dns_summary), security = safePanel(data.security_summary), ai = safePanel(data.ai_summary);
            const detectionTone = alertTone(security);
            const detectionLabel = detectionTone === 'critical' ? 'criticalState' : detectionTone === 'high' ? 'highState' : detectionTone === 'warning' ? 'reviewState' : detectionTone === 'ok' ? 'normalState' : 'missing';
            const filterBlocked = [dns.blocked_24h, data.blocked_today].some(value => measured(value) && value > 0);
            const filtersComplete = [dns.blocked_24h, data.blocked_today].every(measured);
            const cards = [
                { panels: ['dns_summary', 'blocked_today'], title: 'dnsTitle', image: 'web-protection', tone: filterBlocked ? 'blocked' : filtersComplete ? 'neutral' : 'unknown', stateLabel: filterBlocked ? 'filterWorked' : filtersComplete ? 'noBlocks' : 'missing', metrics: [['dnsBlocked', dns.blocked_24h], ['dnsQueries', dns.queries_24h], ['tlsBlocked', data.blocked_today]], notes: ['dnsNote', 'tlsNote'], links: [['categories', '/admin/dns-filter?tab=categories'], ['dnsStats', '/admin/dns-filter?tab=statistics'], ['tlsPage', '/admin/dns-filter?tab=tls-fp']] },
                { panels: ['security_summary'], title: 'detectionTitle', image: 'attention', tone: detectionTone, stateLabel: detectionLabel, metrics: [['anomaly', security.anomaly_available === true ? security.anomaly_active : null]], notes: ['detectionNote'], levels: security.anomaly_available === true ? security.anomaly_severity : null, links: [['anomalyPage', '/admin/anomaly#anomaly-alerts-label'], ['ipsBlockedPage', '/admin/anomaly#anomaly-ips-blocked-label']] },
                { panels: ['ai_summary'], title: 'aiTitle', image: 'ai-services', tone: ai.enabled === true && measured(ai.blocked_today) ? ai.blocked_today > 0 ? 'blocked' : 'neutral' : 'unknown', stateLabel: ai.enabled === false ? 'aiOff' : ai.enabled === true && measured(ai.blocked_today) ? ai.blocked_today > 0 ? 'aiDenied' : 'noDenials' : 'missing', metrics: [['aiQueries', ai.enabled === true ? ai.queries_today : null], ['aiBlocked', ai.enabled === true ? ai.blocked_today : null]], notes: [...(ai.enabled === false ? ['aiOff'] : []), 'aiNote'], links: [['aiPage', '/admin/ai-access']], services: ai.enabled === true && Array.isArray(ai.top_services) ? ai.top_services : null }
            ];
            const retained = this.data._retained_panels || [];
            const freshness = Object.entries(this.data._data_freshness || {}).filter(([name]) => retained.includes(name));
            const signature = JSON.stringify([cards, security.anomaly_severity, tr('dnsNote'), freshness]);
            if (signature === this.protectionSignature) return;
            this.protectionSignature = signature;
            replaceLinks(this.$('protection'), cards.map(card => {
                const section = el('article', 'gn-protection-card'), header = el('header'); section.dataset.source = card.title;
                header.appendChild(icon(card.image)); header.appendChild(el('h3', '', tr(card.title))); section.appendChild(header);
                const old = card.panels.filter(name => retained.includes(name));
                section.dataset.tone = card.tone; section.appendChild(badge(old.length ? 'unknown' : card.tone, old.length ? 'lastRead' : card.stateLabel));
                if (old.length) {
                    const times = old.map(name => this.data._data_freshness?.[name]?.last_success_at).filter(Number.isFinite);
                    section.appendChild(el('p', 'gn-panel-age', tr('lastRead') + (times.length ? ': ' + new Date(Math.min(...times)).toLocaleTimeString() : '') + ' · ' + tr('refreshing')));
                }
                const dl = el('dl'); card.metrics.forEach(([key, value]) => {
                    const metric = el('div', 'gn-metric'); metric.dataset.metric = key; metric.dataset.tone = metricTone(key, value, security);
                    metric.appendChild(el('dt', '', tr(key))); metric.appendChild(el('dd', '', count(value)));
                    const tone = metric.dataset.tone;
                    if (['blocked', 'warning', 'high', 'critical'].includes(tone)) {
                        const state = el('dd', 'gn-metric-state');
                        state.appendChild(badge(tone, tone === 'blocked' ? 'blockedState' : tone === 'critical' ? 'criticalState' : tone === 'high' ? 'highState' : 'reviewState'));
                        metric.appendChild(state);
                    }
                    dl.appendChild(metric);
                }); section.appendChild(dl);
                if (card.levels && typeof card.levels === 'object') {
                    const levels = el('div', 'gn-log-summary');
                    Object.entries(card.levels).forEach(([name, value]) => {
                        if (!measured(value) || value === 0) return;
                        const severity = auditSeverity(name), item = badge(severity.tone, severity.label);
                        item.appendChild(el('strong', '', count(value))); levels.appendChild(item);
                    });
                    if (levels.children.length) { section.appendChild(el('p', 'gn-note', tr('alertLevels'))); section.appendChild(levels); }
                }
                if (card.services) {
                    const services = el('p', '', tr('topServices') + ': ' + (card.services.length ? card.services.slice(0, 3).map(s => String(s.name || s.id || tr('unknown')) + ' (' + count(s.queries) + ')').join(', ') : tr('noServices')));
                    section.appendChild(services);
                }
                card.notes.forEach(note => section.appendChild(el('p', '', tr(note))));
                const nav = el('nav', 'gn-links'); card.links.forEach(([key, href]) => nav.appendChild(link(tr(key), href))); section.appendChild(nav); return section;
            }));
        }
        renderSignins() {
            const target = this.$('signin-content');
            if (!target) return;
            const security = safePanel(this.data.security_summary);
            const value = security.metrics_available === true ? security.failed_auth_24h : null;
            const tone = metricTone('failedAuth', value, security);
            const body = el('div'); body.appendChild(badge(tone, !measured(value) ? 'missing' : value > 0 ? 'reviewState' : 'noFailedSignins'));
            const dl = el('dl', 'gn-signin-metrics'), metric = el('div', 'gn-metric'); metric.dataset.metric = 'failedAuth'; metric.dataset.tone = tone;
            metric.appendChild(el('dt', '', tr('failedAuth'))); metric.appendChild(el('dd', '', count(value))); dl.appendChild(metric); body.appendChild(dl);
            body.appendChild(el('p', 'gn-note', tr('signinNote')));
            const nav = el('nav', 'gn-links'); nav.appendChild(link(tr('audit'), '/admin/audit-logs', 'logs')); body.appendChild(nav);
            replaceLinks(target, [body]);
        }
        renderSystem() {
            const data = this.data, system = safePanel(data.system_info), environment = safePanel(data.environment);
            const section = (title) => { const node = el('section', 'gn-drawer-card'); node.appendChild(el('h3', '', tr(title))); return node; };
            const facts = (items) => {
                const dl = el('dl', 'gn-drawer-facts');
                items.forEach(([name, value]) => {
                    const item = el('div'); item.appendChild(el('dt', '', name));
                    item.appendChild(el('dd', '', value === null || value === undefined || value === '' ? tr('missing') : value)); dl.appendChild(item);
                }); return dl;
            };
            const resources = section('resources');
            const metrics = el('div', 'gn-resource-list');
            [['cpu', system.cpu?.usage_percent], ['memory', system.memory?.usage_percent], ['disk', system.disk?.usage_percent]].forEach(([name, value]) => {
                const row = el('div', 'gn-resource');
                const valid = typeof value === 'number' && Number.isFinite(value) && value >= 0 && value <= 100;
                const heading = el('div', 'gn-resource-label'); heading.appendChild(el('span', '', tr(name)));
                heading.appendChild(el('strong', '', valid ? value.toFixed(1) + '%' : tr('missing'))); row.appendChild(heading);
                if (valid) { const meter = el('progress'); meter.max = 100; meter.value = value; meter.setAttribute('aria-label', tr(name)); row.appendChild(meter); }
                metrics.appendChild(row);
            }); resources.appendChild(metrics);
            const hardware = section('hardware');
            const temp = typeof environment.cpu_temp_c === 'number' ? environment.cpu_temp_c : system.cpu_temperature?.celsius;
            hardware.appendChild(facts([[tr('model'), environment.model || environment.hostname], [tr('version'), environment.app_version], ['Alpine Linux', environment.alpine_version], ['Kernel', environment.kernel_version], [tr('temperature'), typeof temp === 'number' && Number.isFinite(temp) ? temp.toFixed(1) + '°C' : null], [tr('uptime'), environment.uptime_formatted]]));
            const checks = section('checks'), health = safePanel(data.health_checks);
            const entries = Object.entries(health.checks || {});
            const translate = (key, fallback, params) => typeof global.t === 'function' ? global.t(key, fallback, params) : fallback;
            entries.forEach(([name, record]) => {
                const check = record || {};
                const row = el('div', 'gn-check-row'), status = check.status || 'unknown';
                const label = el('div', 'gn-check-label');
                label.appendChild(el('strong', '', translate('health.check.' + name, name.replace(/_/g, ' '))));
                label.appendChild(el('span', '', translate('health.status.' + status, status)));
                row.dataset.state = ['healthy', 'ok', 'pass'].includes(status) ? 'ok' : ['critical', 'error', 'unhealthy', 'down', 'failed'].includes(status) ? 'critical' : ['warning', 'degraded'].includes(status) ? 'warning' : 'unknown';
                row.appendChild(label);
                const message = check.reason ? translate('health.reason.' + check.reason, check.message || '', check.details) : (check.message || check.error);
                if (message) row.appendChild(el('p', '', String(message)));
                if (health._stale) row.appendChild(el('p', 'gn-warning', tr('stale')));
                checks.appendChild(row);
            });
            if (!entries.length) checks.appendChild(el('p', 'gn-note', tr('missing')));
            const note = el('p', 'gn-note', tr('systemNote'));
            const time = new Date(data._meta?.generated_at || '');
            if (Number.isFinite(time.getTime())) note.appendChild(el('span', 'gn-snapshot-time', tr('generated') + ': ' + time.toLocaleString()));
            const security = safePanel(data.security_summary), model = section('modelTitle'), state = modelStatus(security);
            const modelData = security.anomaly_available === true ? security : {};
            model.id = 'gn-detection-model'; model.appendChild(badge(state === 'modelReady' ? 'ok' : state === 'modelUnknown' ? 'unknown' : 'warning', state));
            model.appendChild(el('p', 'gn-note', tr('modelNote')));
            const bool = value => typeof value === 'boolean' ? tr(value ? 'yes' : 'no') : tr('missing');
            model.appendChild(facts([[tr('trained'), bool(modelData.ml_model_trained)], [tr('modelStaleness'), bool(modelData.ml_model_stale)], [tr('drift'), bool(modelData.ml_drift_detected)], [tr('modelAge'), measured(modelData.ml_model_age_hours) ? modelData.ml_model_age_hours.toFixed(1) + ' h' : null], ['PSI', measured(modelData.ml_drift_psi) ? modelData.ml_drift_psi.toFixed(3) : null]]));
            const modelLinks = el('nav', 'gn-links'); modelLinks.appendChild(link(tr('modelPage'), '/admin/anomaly#anomaly-model-health', 'ai-analysis')); modelLinks.appendChild(link(tr('ipsSettingsPage'), '/admin/anomaly#anomaly-ips-settings', 'settings')); model.appendChild(modelLinks);
            replaceLinks(this.$('system-content'), [note, resources, hardware, checks, model]);
            const logs = section('logs'); logs.appendChild(el('p', 'gn-note', tr('logsNote')));
            const activities = data.recent_activity;
            logs.appendChild(el('p', 'gn-note', tr('severityNote')));
            logs.appendChild(severitySummary(activities));
            const overview = this.$('events-severity');
            if (overview) {
                overview.replaceChildren(el('p', 'gn-note', tr('recentEntries')), severitySummary(activities));
            }
            if (!Array.isArray(activities)) logs.appendChild(el('p', 'gn-note', tr('missing')));
            else if (!activities.length) logs.appendChild(el('p', 'gn-note', tr('noEvents')));
            else activities.slice(0, 12).forEach(activity => {
                const row = el('div', 'gn-log-entry'), type = String(activity.event_type || 'unknown');
                const severity = auditSeverity(activity.severity); row.dataset.tone = severity.tone;
                const known = { tls_handshake: ['tlsHandshake', 'tlsHandshakeNote'], ip_spoof: ['ipSpoof', 'ipSpoofNote'], dns_blocklist_refreshed: ['blocklistRefreshed', 'blocklistRefreshedNote'], dns_ech_observed: ['echObserved', 'echObservedNote'] };
                const description = Object.hasOwn(known, type) ? known[type] : null;
                const name = description ? tr(description[0]) : translate('dashboard.activity.event.' + type, type.replace(/_/g, ' '));
                row.appendChild(badge(severity.tone, severity.label));
                row.appendChild(el('strong', '', name));
                if (description) row.appendChild(el('p', 'gn-log-description', tr(description[1])));
                const detail = el('span', 'gn-log-meta', activity.username || '');
                const date = new Date(activity.timestamp || '');
                if (Number.isFinite(date.getTime())) {
                    const time = el('time', '', date.toLocaleString()); time.dateTime = date.toISOString(); detail.appendChild(time);
                    const first = new Date(activity.first_timestamp || '');
                    if (activity.count > 1 && Number.isFinite(first.getTime()) && first < date) time.textContent = first.toLocaleString() + ' – ' + date.toLocaleString();
                }
                if (typeof activity.count === 'number' && activity.count > 1) detail.appendChild(el('span', '', tr('occurrences') + ': ' + count(activity.count)));
                row.appendChild(detail);
                row.appendChild(el('code', 'gn-log-type', type));
                row.appendChild(link(tr('eventDetails'), '/admin/audit-logs', null));
                logs.appendChild(row);
            });
            replaceLinks(this.$('logs-content'), [logs]);
        }
        destroy() {
            this.disposed = true; this.controller.abort();
            this.news?.destroy();
            this.$('policy-editor')?.remove();
            const drawer = this.$('system-drawer'); if (drawer?.open) drawer.close();
            const voice = this.$('aura-voice'); if (voice?.open) voice.close();
        }
    }
    if (new URLSearchParams(global.location.search).get('view') === 'classic') {
        const dashboard = document.getElementById('dashboard');
        const drawer = document.getElementById('gn-system-drawer');
        const cards = document.getElementById('dashboard-cards');
        const toggle = document.getElementById('dashboard-details-toggle');
        const toolbar = document.querySelector('.dashboard-toolbar');
        document.getElementById('gadnet-home')?.remove();
        document.querySelector('.gn-topbar')?.remove();
        if (dashboard && cards && toggle && drawer) {
            dashboard.append(toggle, cards);
            if (toolbar) dashboard.after(toolbar);
            document.getElementById('gn-legacy-workspace')?.remove();
            drawer.remove(); dashboard.classList.remove('gn-dashboard');
            const back = link((document.documentElement.lang || '').startsWith('pl') ? 'Wróć do widoku domu' : 'Back to the home view', '/admin');
            back.className = 'btn btn-secondary'; back.setAttribute('data-router-skip', '');
            document.getElementById('overview')?.prepend(back);
        }
        return;
    }
    function mountHome() {
        const root = document.getElementById('gadnet-home');
        if (!root) return null;
        if (!current || current.root !== root || current.disposed) { current?.destroy(); current = new Home(root); }
        return current;
    }

    global.GadnetHomeDashboard = {
        mount: mountHome,
        update(data) { mountHome()?.update(data); },
        refresh() { return current?.refresh(true); },
        destroy() { current?.destroy(); current = null; },
        helpers: { count, conn, deviceHref, safePanel, auditSeverity, alertTone, metricTone, modelStatus }
    };
})(window);
