function initDashboardVoice() {
    'use strict';
    const byId = (id) => document.getElementById(id);
    const bar = byId('gnVoiceBar');
    const auth = typeof window.GadnetAuth?.apiCall === 'function'
        ? window.GadnetAuth
        : window.SharedAuthService?.getInstance();
    if (!bar || !auth) return;
    if (bar.dataset.voiceInitialized) return;
    bar.dataset.voiceInitialized = 'true';

    const input = byId('voiceCommandInput');
    const transcript = byId('voiceConversation');
    const mic = byId('micBtn');
    const language = bar.dataset.language === 'pl' ? 'pl' : 'en';
    const status = byId('voiceResult');
    const controls = byId('voiceControls');
    const settings = byId('voiceSettings');
    const copy = (pl, en) => language === 'pl' ? pl : en;
    const preview = document.body.hasAttribute('data-voice-preview');
    const householdSignInLink = '/admin/onboarding-page?view=signin';
    const additionalRouterLinks = new Set([
        '/admin/?tab=start', '/admin/?tab=home', '/admin/?tab=rules',
        '/admin/?tab=stats', '/admin/?view=aura',
        householdSignInLink, '/auth/emergency-recovery',
    ]);
    let busy = false;
    let audioContext;
    let speechRequest;
    let audioSource;
    let sttReady = false;
    let conversationId;
    try { conversationId = window.sessionStorage.getItem('gadnet-voice-conversation'); } catch {}
    if (!/^[0-9a-f-]{36}$/i.test(conversationId || '')) {
        conversationId = window.crypto?.randomUUID?.() || 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, c => {
            const n = Math.floor(Math.random() * 16); return (c === 'x' ? n : (n & 3) | 8).toString(16);
        });
        try { window.sessionStorage.setItem('gadnet-voice-conversation', conversationId); } catch {}
    }

    function updateLanguage() {
        input.placeholder = copy('Zapytaj o ruter…', 'Ask about the router…');
        transcript.setAttribute('aria-label', copy('Rozmowa z asystentem', 'Conversation with the assistant'));
        input.lang = language;
        status.textContent = '';
        mic.setAttribute('aria-label', copy('Mikrofon', 'Microphone'));
        byId('voiceSubmit').textContent = copy('Wyślij', 'Send');
    }

    updateLanguage();

    const helpButton = byId('voiceHelp');
    helpButton.title = copy('Informacje i polecenia asystenta AI', 'AI assistant information and commands');
    helpButton.setAttribute('aria-label', helpButton.title);
    helpButton.addEventListener('click', () => {
        const dialog = document.createElement('dialog');
        dialog.className = 'modal voice-help-dialog';
        dialog.setAttribute('data-config-sheet', '');
        dialog.setAttribute('aria-labelledby', 'voiceHelpTitle');
        const content = document.createElement('div'); content.className = 'modal-content';
        const header = document.createElement('div'); header.className = 'modal-header';
        const title = document.createElement('h2'); title.id = 'voiceHelpTitle'; title.textContent = helpButton.title;
        const close = document.createElement('button'); close.type = 'button'; close.className = 'btn btn-secondary voice-help-close'; close.textContent = copy('Zamknij', 'Close');
        close.addEventListener('click', () => dialog.close());
        dialog.addEventListener('click', event => { if (event.target === dialog) dialog.close(); });
        header.append(title, close);
        const body = document.createElement('div'); body.className = 'modal-body';
        const intro = document.createElement('p');
        intro.textContent = copy('Wybierz przykład, aby wstawić go do rozmowy. Sprawdź nazwy i zakres, a następnie wyślij. Możesz połączyć pełne polecenia średnikami lub słowami „a następnie” (do 6 kroków).', 'Select an example to put it in the chat field. Review the names and scope, then send it. You can join full commands with semicolons or “and then” (up to 6 steps).');
        const note = document.createElement('p'); note.className = 'voice-capture-note';
        note.textContent = copy('Zmiany wymagają potwierdzenia i mogą wymagać klucza dostępu. „Przywróć poprzednie” działa tylko dla ustawienia zapamiętanego w tej rozmowie. Blokada urządzenia: na stałe, 60 lub 1440 minut. Czasowe reguły internetu: 1–1440 minut. Konta administratorów zmieniaj w panelu.', 'Changes require confirmation and may require a passkey. “Restore previous” needs a setting remembered in this conversation. Device blocking: permanent, 60 or 1440 minutes. Temporary internet rules: 1–1440 minutes. Manage administrator accounts in the panel.');
        const loading = document.createElement('p'); loading.setAttribute('role', 'status'); loading.textContent = copy('Pobieram bieżące nazwy i polecenia…', 'Loading current names and commands…');
        if (!preview) body.append(intro);
        body.append(loading); content.append(header, body); dialog.append(content); document.body.append(dialog);
        helpButton.disabled = true;
        let returnFocus = helpButton;
        dialog.addEventListener('close', () => { dialog.remove(); helpButton.disabled = false; returnFocus.focus(); }, {once: true});
        dialog.showModal(); close.focus();
        void auth.apiCall('/voice/assistant/help').then(result => {
            if (!dialog.open) return;
            loading.remove();
            const context = result.context || {};
            const unavailable = new Set(result.context_unavailable || []);
            const quote = name => name.includes('»') ? `"${name}"` : `«${name}»`;
            const pick = (kind, pl, en, skip = []) => {
                const name = context[kind]?.find(candidate =>
                    !skip.includes(candidate.toLowerCase()) && (!candidate.includes('»') || !candidate.includes('"')));
                return name ? quote(name) : copy(pl, en);
            };
            const device = pick('devices', '«nazwa urządzenia»', '«device name»');
            const peer = pick('devices', '«drugie urządzenie»', '«second device»', [device.slice(1, -1).toLowerCase()]);
            const user = pick('users', '«nazwa osoby»', '«person name»');
            const zone = pick('zones', '«nazwa strefy»', '«zone name»');
            const policy = pick('policies', '«nazwa polityki DNS»', '«DNS policy name»');
            const profile = pick('profiles', '«nazwa profilu internetu»', '«internet profile name»');
            const contextNote = document.createElement('p'); contextNote.className = 'voice-capture-note';
            contextNote.textContent = preview
                ? copy('Wybierz przykład, aby wstawić go do pola pytania. Wyniki pochodzą z danych przykładowych.', 'Select an example to fill in the question. Results come from sample data.')
                : copy('Przed wysłaniem zastąp przykładowe nazwy i adresy danymi z Twojej sieci.', 'Replace sample names and addresses with values from your network before sending.');
            body.append(contextNote);
            const detected = document.createElement('dl'); detected.className = 'voice-help-context';
            for (const [kind, pl, en] of [['devices', 'Urządzenia', 'Devices'], ['users', 'Osoby', 'People'], ['zones', 'Strefy', 'Zones'], ['policies', 'Polityki DNS', 'DNS policies'], ['profiles', 'Profile internetu', 'Internet profiles']]) {
                const label = document.createElement('dt'); label.textContent = copy(pl, en);
                const names = document.createElement('dd');
                names.textContent = unavailable.has(kind)
                    ? copy('Odczyt niedostępny. Wpisz nazwę w przykładzie.', 'Could not load names. Enter a name in the example.')
                    : context[kind]?.join(' · ') || copy('Brak — uzupełnij nazwę w przykładzie', 'None — fill in the example name');
                detected.append(label, names);
            }
            const connectionPl = `Utwórz jednokierunkowe połączenie z ${device} do ${peer}`;
            const connectionEn = `Create a one-way connection from ${device} to ${peer}`;
            const commands = [
                ['get_status', 'Stan rutera', 'Router status', 'Sprawdź stan internetu', 'Check internet status'],
                ['list_devices', 'Lista urządzeń', 'List devices', 'Pokaż urządzenia w sieci', 'List network devices'],
                ['list_devices', 'Moje urządzenia', 'My devices', 'Pokaż moje urządzenia', 'Show my devices', true],
                ['get_device', 'Szczegóły urządzenia', 'Device details', `Pokaż szczegóły urządzenia ${device}`, `Show details for device ${device}`],
                ['get_device', 'Adres IP tego urządzenia', 'IP address of this device', 'Mój adres IP', 'Show my IP address', true],
                ['list_users', 'Wszystkie konta', 'All accounts', 'Pokaż wszystkich użytkowników', 'List all users'],
                ['list_household_members', 'Konta domowników', 'Household accounts', 'Pokaż domowników', 'List household members'],
                ['list_zones', 'Lista stref', 'List zones', 'Pokaż strefy', 'List zones'],
                ['list_zone_devices', 'Urządzenia według stref', 'Devices by zone', 'Pokaż strefy i urządzenia w nich', 'Show zones and the devices in them'],
                ['list_policies', 'Lista polityk DNS', 'List DNS policies', 'Pokaż polityki DNS', 'List DNS policies'],
                ['list_internet_rules', 'Reguły dostępu do internetu', 'Internet access rules', 'Pokaż reguły dostępu do internetu', 'List internet access rules'],
                ['create_one_way_connection', 'Połączenie jednokierunkowe — cały ruch', 'One-way connection — all traffic', `${connectionPl} cały ruch`, `${connectionEn} all traffic`],
                ['create_one_way_connection', 'Połączenie jednokierunkowe — ping', 'One-way connection — ping', `${connectionPl} ping`, `${connectionEn} ping`],
                ['create_one_way_connection', 'Połączenie jednokierunkowe — port TCP lub UDP', 'One-way connection — TCP or UDP port', `${connectionPl} TCP 443`, `${connectionEn} TCP 443`],
                ['create_user', 'Utworzenie konta osoby', 'Create a person’s account', 'Utwórz użytkownika «nowa nazwa osoby»', 'Create user «new person name»'],
                ['create_user', 'Utworzenie profilu dziecka', 'Create a child profile', 'Utwórz profil dziecka «imię dziecka»', 'Create a child profile for «child’s name»'],
                ['create_user', 'Profil dziecka, przypisanie urządzenia i zmiana strefy', 'Create a child profile, assign a device and move it to a zone', `Utwórz profil dziecka «imię dziecka» i przypisz mu urządzenie ${device}, a następnie przenieś je do strefy ${zone}`, `Create a child profile for «child’s name» and assign device ${device} to them, then move it to zone ${zone}`],
                ['disable_user', 'Wyłączenie konta osoby', 'Disable a person’s account', `Wyłącz konto użytkownika ${user}`, `Disable user ${user}`],
                ['enable_user', 'Włączenie konta osoby', 'Enable a person’s account', `Włącz konto użytkownika ${user}`, `Enable user ${user}`],
                ['assign_owner', 'Przypisanie właściciela urządzenia', 'Assign a device owner', `Przypisz urządzenie ${device} do użytkownika ${user}`, `Assign device ${device} to user ${user}`],
                ['clear_owner', 'Usunięcie przypisania właściciela', 'Remove a device owner', `Usuń właściciela urządzenia ${device}`, `Clear owner of device ${device}`],
                ['move_device', 'Przeniesienie urządzenia do strefy', 'Move a device to a zone', `Przenieś urządzenie ${device} do strefy ${zone}`, `Move device ${device} to zone ${zone}`],
                ['rename_device', 'Zmiana nazwy urządzenia', 'Rename a device', `Zmień nazwę urządzenia ${device} na «nowa nazwa»`, `Rename device ${device} to «new name»`],
                ['block_device', 'Blokada urządzenia', 'Block a device', `Zablokuj urządzenie ${device} na 60 minut`, `Block device ${device} for 60 minutes`],
                ['authorize_device', 'Autoryzacja urządzenia w strefie', 'Authorize a device in a zone', `Autoryzuj urządzenie ${device} w strefie ${zone}`, `Authorize device ${device} in zone ${zone}`],
                ['assign_policy', 'Przypisanie polityki DNS', 'Assign a DNS policy', `Przypisz politykę DNS ${policy} do urządzenia ${device}`, `Assign DNS policy ${policy} to device ${device}`],
                ['remove_policy', 'Usunięcie przypisania polityki DNS', 'Remove a DNS policy assignment', `Usuń przypisanie polityki DNS dla urządzenia ${device}`, `Remove DNS policy assignment for device ${device}`],
                ['restore_policy', 'Przywrócenie poprzedniej polityki DNS', 'Restore a previous DNS policy', `Przywróć poprzednią politykę DNS dla urządzenia ${device}`, `Restore previous DNS policy for device ${device}`],
                ['pause_internet', 'Wstrzymanie dostępu do internetu', 'Pause internet access', `Wstrzymaj internet dla urządzenia ${device} na 30 minut`, `Pause internet for device ${device} for 30 minutes`],
                ['resume_internet', 'Zezwolenie na dostęp do internetu', 'Allow internet access', `Włącz internet dla urządzenia ${device}`, `Allow internet for device ${device}`],
                ['restore_internet', 'Przywrócenie poprzedniej reguły internetu', 'Restore a previous internet rule', `Przywróć poprzedni dostęp do internetu dla urządzenia ${device}`, `Restore previous internet access for device ${device}`],
                ['apply_internet_profile', 'Dostęp tylko do wybranego profilu internetu', 'Allow only a selected internet profile', `Ustaw dostęp tylko do profilu ${profile} dla urządzenia ${device}`, `Allow only internet profile ${profile} for device ${device}`],
            ];
            if (!preview) {
                const builtIn = new Set(commands.map(([operation]) => operation));
                const reads = Object.entries(result.read_examples || {})
                    .filter(([operation]) => !builtIn.has(operation))
                    .map(([operation, [pl, en]]) => [operation, '', '', pl, en]);
                commands.unshift(...reads);
            }
            const search = document.createElement('input');
            search.id = 'voiceHelpSearch';
            search.type = 'search';
            const searchLabel = document.createElement('label');
            searchLabel.setAttribute('for', search.id);
            searchLabel.className = 'voice-help-search';
            searchLabel.textContent = copy('Szukaj w przykładach', 'Search examples');
            searchLabel.append(search);
            body.append(searchLabel);
            const sections = [];
            const fold = value => value.toLocaleLowerCase(language)
                .normalize('NFD').replace(/\p{M}/gu, '').replaceAll('ł', 'l');
            const supported = new Set(result.operations);
            const available = commands.filter(([operation, , , , , routerOnly]) =>
                supported.has(operation) && !(preview && routerOnly));
            const isRead = ([operation]) => operation.startsWith('get_') || operation.startsWith('list_');
            const deviceReads = preview || !supported.has('get_device') ? []
                : Object.values(result.device_read_examples || {}).map(([pl, en]) =>
                    [null, '', '', pl, en]);
            const referenceExamples = rows => preview ? [] : (rows || []).map(({pl, en, keywords}) =>
                [null, '', '', pl, en, false, keywords]);
            const groups = [
                [copy('Sprawdzanie informacji', 'Look up information'), available.filter(isRead)],
                [copy('Diagnoza urządzenia', 'Device diagnostics'), deviceReads],
                [copy('Gdzie w panelu', 'Find in the admin panel'), referenceExamples(result.navigation_examples)],
                [copy('Sieci i bezpieczeństwo', 'Networking and security'), referenceExamples(result.knowledge_examples)],
                [copy('Zmiana ustawień', 'Change settings'), available.filter(row => !isRead(row))],
            ];
            for (const [heading, entries] of groups) {
                const section = document.createElement('section');
                const headingEl = document.createElement('h3'); headingEl.textContent = heading;
                const list = document.createElement('ul'); list.className = 'voice-help-commands';
                const items = [];
                for (const [op, pl, en, examplePl, exampleEn, , keywords = []] of entries) {
                    const row = document.createElement('li');
                    if (pl) {
                        const label = document.createElement('strong'); label.textContent = copy(pl, en);
                        row.append(label);
                    }
                    const example = document.createElement('button'); example.type = 'button'; example.className = 'voice-help-example'; example.textContent = copy(examplePl, exampleEn);
                    if (op) example.dataset.operation = op;
                    example.addEventListener('click', () => {
                        if (busy || controls.disabled) return;
                        input.value = example.textContent;
                        returnFocus = input;
                        dialog.close();
                    });
                    row.append(example); list.append(row);
                    items.push({row, text: fold([copy(pl, en), example.textContent, ...keywords].join(' '))});
                }
                if (list.childElementCount) {
                    section.append(headingEl, list); body.append(section);
                    sections.push({section, items});
                }
            }
            const empty = document.createElement('p');
            empty.textContent = copy('Brak pasujących przykładów.', 'No matching examples.');
            empty.setAttribute('role', 'status');
            empty.hidden = sections.length > 0;
            body.append(empty);
            search.addEventListener('input', () => {
                const terms = fold(search.value).trim().split(/\s+/);
                for (const {section, items} of sections) {
                    for (const {row, text} of items) row.hidden = !terms.every(term => text.includes(term));
                    section.hidden = items.every(({row}) => row.hidden);
                }
                empty.hidden = sections.some(({section}) => !section.hidden);
            });
            if (!preview) body.append(note);
            body.append(detected);
        }).catch(() => {
            loading.textContent = copy('Nie udało się pobrać pomocy. Zamknij okno i spróbuj ponownie.', 'Could not load help. Close this window and try again.');
        });
    });

    function applyAssistantState(enabled) {
        if (!enabled) stopReplySpeech();
        controls.disabled = !enabled;
        controls.hidden = !enabled;
        transcript.hidden = !enabled;
        bar.classList.toggle('voice-compact', !enabled);
        settings.hidden = enabled;
        bar.dataset.assistantEnabled = String(enabled);
    }

    if (bar.dataset.assistantEnabled === 'true' || bar.dataset.assistantEnabled === 'false') {
        applyAssistantState(bar.dataset.assistantEnabled === 'true');
    }

    async function requestWithPasskey(send, afterAuthentication = send) {
        try {
            return await send();
        } catch (error) {
            if (error.body?.detail?.error_code !== 'VOICE_STEP_UP_REQUIRED') throw error;
            status.textContent = copy('Potwierdź kluczem dostępu…', 'Confirm with your passkey…');
            const verifier = window.SharedAuthService.getInstance();
            if (!await verifier.webauthnLogin()) {
                throw new Error(copy('Potwierdzenie anulowane lub nieudane.', 'Passkey confirmation cancelled or unsuccessful.'));
            }
            await auth.getCSRFToken(true);
            status.textContent = copy('Wykonuję zatwierdzone zmiany…', 'Applying approved changes…');
            return await afterAuthentication();
        }
    }

    function appendResultData(body, results) {
        const zones = {admin: copy('Administracyjna', 'Administrator'), trusted: copy('Zaufana', 'Trusted'), isolated: copy('Izolowana', 'Isolated'), guest: copy('Gościnna', 'Guest')};
        const types = {phone: copy('Telefon', 'Phone'), mobile: copy('Telefon', 'Phone'), smartphone: copy('Telefon', 'Phone'), laptop: 'Laptop', tablet: 'Tablet'};
        const labels = {
            ip: copy('Adres IP', 'IP address'), zone: copy('Strefa', 'Zone'),
            owner: copy('Właściciel', 'Owner'), type: copy('Typ', 'Type'),
            roles: copy('Role', 'Roles'), scope: copy('Zakres', 'Scope'),
            mode: copy('Tryb', 'Mode'), enabled: copy('Aktywna', 'Enabled'),
            disabled: copy('Konto wyłączone', 'Account disabled'),
            device_count: copy('Zapisane przypisania', 'Recorded assignments'),
            online_count: copy('Urządzenia online', 'Devices online'),
            rule_id: copy('Identyfikator reguły', 'Rule ID')
        };
        const observedAddressLabels = {
            device_discovery: copy('Ostatnio zaobserwowany adres IP', 'Last observed IP address'),
            cached_inventory: copy('Ostatni znany adres IP', 'Last known IP address')
        };
        function renderRows(rows, {grouped = false, recentPresence = false} = {}) {
            const list = document.createElement('ul');
            list.className = grouped ? 'voice-result-list voice-zone-devices' : 'voice-result-list';
            for (const row of rows) {
                if (!row || typeof row !== 'object') continue;
                const name = row.name || row.hostname || row.display_name || row.username || row.target || row.id;
                const item = document.createElement('li');
                const fields = document.createElement('dl');
                for (const [key, text] of Object.entries(labels)) {
                    if (grouped && key === 'zone') continue;
                    let value = row[key];
                    if (Array.isArray(value) && key === 'roles') value = value.join(', ');
                    if (key === 'device_count' || key === 'online_count') {
                        if (value === null) value = copy('Brak odczytu', 'Unavailable');
                        else if (Number.isSafeInteger(value) && value >= 0) value = String(value);
                        else continue;
                    }
                    if (typeof value === 'boolean') value = value ? copy('Tak', 'Yes') : copy('Nie', 'No');
                    if (typeof value !== 'string' || !value) continue;
                    if (key === 'zone') value = zones[value] || value;
                    if (key === 'type') value = types[value] || value;
                    const label = document.createElement('dt');
                    label.textContent = key === 'ip' && Object.hasOwn(observedAddressLabels, row.ip_basis)
                        ? observedAddressLabels[row.ip_basis] : text;
                    if (key === 'online_count' && recentPresence) {
                        label.textContent = copy('Ostatnio widziane', 'Recently seen');
                    }
                    const detail = document.createElement('dd');
                    if (key === 'ip' || key === 'rule_id') {
                        const code = document.createElement('code');
                        code.textContent = value;
                        detail.append(code);
                    } else {
                        detail.textContent = value;
                    }
                    fields.append(label, detail);
                }
                if (typeof name === 'string' && name) {
                    const title = document.createElement('strong');
                    title.textContent = name;
                    item.append(title);
                }
                if (fields.childElementCount) item.append(fields);
                if (!grouped && Array.isArray(row.devices)) {
                    const devices = renderRows(row.devices, {grouped: true});
                    if (devices.childElementCount) {
                        item.append(devices);
                    } else {
                        const empty = document.createElement('p');
                        empty.className = 'voice-empty-zone';
                        empty.textContent = copy('Brak urządzeń', 'No devices');
                        item.append(empty);
                    }
                }
                if (item.childElementCount) list.append(item);
            }
            return list;
        }
        for (const result of results) {
            const data = result.data;
            const lanAddresses = Array.isArray(data?.lan_ipv4_addresses)
                ? data.lan_ipv4_addresses.map(row => ({name: row.interface, ip: `${row.address}/${row.prefix_length}`}))
                : null;
            const listed = data?.zone_online_counts ?? data?.zone_assignment_counts ?? data?.online_device_rows ?? lanAddresses;
            const rows = Array.isArray(listed) ? listed : Array.isArray(data) ? data : data ? [data] : [];
            const list = renderRows(rows, {recentPresence: data?.basis === 'recent_device_discovery'});
            if (list.childElementCount) body.append(list);
        }
    }

    function makeTurn(role, message) {
        const turn = document.createElement('article');
        turn.className = `voice-turn voice-turn--${role}`;
        const metadata = document.createElement('header');
        metadata.className = 'voice-turn-header';
        const author = document.createElement('strong');
        author.className = 'voice-turn-author';
        author.textContent = role === 'user' ? copy('Ty', 'You') : copy('Asystent', 'Assistant');
        const sentAt = new Date(Date.now());
        const options = {dateStyle: 'short', timeStyle: 'medium'};
        const timestamp = document.createElement('time');
        timestamp.dateTime = sentAt.toISOString();
        timestamp.textContent = window.GadnetFormat?.dateTime(sentAt, options)
            ?? sentAt.toLocaleString(language, options);
        metadata.append(author, timestamp);
        turn.append(metadata);
        const parts = String(message ?? '').split(/(?:^|\r?\n)```[\w+-]*[ \t]*\r?\n([\s\S]*?)\r?\n```(?=\r?\n|$)/);
        for (const [index, part] of parts.entries()) {
            if (!part.trim()) continue;
            if (index % 2 === 0) {
                const paragraph = document.createElement('p');
                paragraph.textContent = part.trim();
                turn.append(paragraph);
            } else {
                const block = document.createElement('pre');
                const code = document.createElement('code');
                code.textContent = part;
                block.append(code);
                turn.append(block);
            }
        }
        return turn;
    }

    function addTurn(turn, scroll = false) {
        const atEnd = transcript.scrollHeight - transcript.scrollTop - transcript.clientHeight < 48;
        transcript.append(turn);
        if (scroll || atEnd) transcript.scrollTop = transcript.scrollHeight;
    }

    function addReply(message, results, sources, navigation) {
        const turn = makeTurn('assistant', message);
        if (Array.isArray(results)) appendResultData(turn, results);
        if (Array.isArray(sources)) {
            const list = document.createElement('ul');
            for (const source of sources) {
                if (typeof source?.label !== 'string' || typeof source?.url !== 'string') continue;
                let href = source.url;
                if (href !== '/docs') {
                    let destination;
                    try { destination = new URL(href); } catch { continue; }
                    if (destination.protocol !== 'https:' || destination.username || destination.password) continue;
                    href = destination.href;
                }
                const link = document.createElement('a');
                link.href = href;
                link.textContent = source.label;
                link.target = '_blank';
                link.rel = 'noopener noreferrer';
                const item = document.createElement('li');
                item.append(link);
                list.append(item);
            }
            if (list.childElementCount) turn.append(list);
        }
        if (typeof navigation?.label === 'string' && typeof navigation.path === 'string'
            && (additionalRouterLinks.has(navigation.path)
                || /^\/admin(?:\/[a-z][a-z-]*)?(?:#[a-z][a-z0-9_-]*)?$/.test(navigation.path))) {
            const paragraph = document.createElement('p');
            const link = document.createElement('a');
            link.href = navigation.path;
            link.textContent = navigation.label;
            if (navigation.path === householdSignInLink) {
                link.target = '_blank';
                link.rel = 'noopener noreferrer';
                link.setAttribute('data-router-skip', '');
            }
            paragraph.append(link);
            turn.append(paragraph);
        }
        addTurn(turn);
    }

    function reviewPlan({message, steps = []}) {
        return new Promise(resolve => {
            const turn = makeTurn('assistant', message);
            if (steps.length) {
                const list = document.createElement('ol');
                for (const step of steps) { const item = document.createElement('li'); item.textContent = step; list.append(item); }
                turn.append(list);
            }
            const footer = document.createElement('div'); footer.className = 'voice-turn-actions';
            const cancel = document.createElement('button'); cancel.type = 'button'; cancel.className = 'btn btn-secondary'; cancel.textContent = copy('Anuluj', 'Cancel');
            cancel.setAttribute('data-voice-pending', '');
            const confirm = document.createElement('button'); confirm.type = 'button'; confirm.className = 'btn btn-primary'; confirm.textContent = copy('Potwierdź zmiany', 'Confirm changes');
            const finish = accepted => { footer.remove(); resolve(accepted); };
            cancel.addEventListener('click', () => finish(false), {once: true});
            confirm.addEventListener('click', () => finish(true), {once: true});
            footer.append(cancel, confirm);
            turn.append(footer);
            addTurn(turn, true);
            cancel.focus({preventScroll: true});
        });
    }

    async function executeCommand(prompt, mayRenewProof = true) {
        const started = Date.now();
        const updateProgress = () => {
            const seconds = Math.floor((Date.now() - started) / 1000);
            status.textContent = seconds >= 30
                ? copy('Sprawdzanie trwa dłużej. Poczekaj i nie wysyłaj zapytania ponownie.', 'Checking is taking longer. Please wait without resubmitting the request.')
                : `${copy('Sprawdzam dane', 'Checking data')}… ${seconds}s`;
        };
        updateProgress();
        const progressTimer = setInterval(updateProgress, 1000);
        let result;
        try {
            result = await auth.apiCall('/voice/assistant/plan', {
                method: 'POST', body: JSON.stringify({prompt, language, conversation_id: conversationId}), timeout: 300000,
            });
        } finally {
            clearInterval(progressTimer);
            status.textContent = '';
        }
        if (!result.requires_confirmation) return result;
        const body = JSON.stringify({conversation_id: conversationId, confirmation_token: result.confirmation_token});
        if (!bar.isConnected || !await reviewPlan(result)) {
            await auth.apiCall('/voice/assistant/cancel', {method: 'POST', body}).catch(() => {});
            return {success: false, message: copy('Anulowano. Nie wykonano zmian.', 'Cancelled. No changes were made.')};
        }
        status.textContent = copy('Wykonuję zatwierdzone zmiany…', 'Applying approved changes…');
        const confirm = () => auth.apiCall('/voice/assistant/confirm', {method: 'POST', body, timeout: 200000});
        return mayRenewProof
            ? requestWithPasskey(confirm, () => executeCommand(prompt, false))
            : confirm();
    }

    const historyMenu = byId('voiceHistoryMenu');
    const historyList = byId('voiceHistoryList');
    const historyClear = byId('voiceHistoryClear');
    byId('voiceHistoryTitle').textContent = copy('Ostatnie 10 zapytań', 'Last 10 queries');
    historyClear.textContent = copy('Wyczyść', 'Clear');
    historyMenu.querySelector('summary').title = copy('Historia zapytań', 'Query history');
    historyMenu.querySelector('summary').setAttribute('aria-label', copy('Historia zapytań', 'Query history'));
    byId('voiceSafetyNote').textContent = preview
        ? copy('Historia jest dostępna w tej karcie.', 'The history is available in this tab.')
        : copy(
            'To asystent konkretnych poleceń rutera, nie model do swobodnej rozmowy. Ze względów bezpieczeństwa obsługuje tylko dozwolone akcje. Wszystkie akcje są zapisywane w logu audytowym.',
            'This assistant handles specific router commands, not open-ended conversations. For security, only explicitly supported actions are allowed. All actions are recorded in the audit log.'
        );

    function renderHistory(items) {
        historyList.replaceChildren();
        for (const item of items.slice(0, 10)) {
            const row = document.createElement('li');
            const title = document.createElement('strong');
            title.textContent = item.prompt || item.action || copy('Polecenie', 'Command');
            const detail = document.createElement('small');
            detail.textContent = `${item.timestamp || ''} · ${item.speech_text || ''}`;
            row.append(title, detail);
            historyList.append(row);
        }
        if (!items.length) {
            const empty = document.createElement('li');
            empty.textContent = copy('Brak zapisanych zapytań.', 'No queries yet.');
            historyList.append(empty);
        }
    }

    function renderModelState(result) {
        const state = result.maintenance;
        const note = byId('voiceModelState');
        if (!note || !state?.updated_at) return;
        const age = Math.max(0, Math.floor(Date.now() / 1000 - state.updated_at));
        const parts = [copy(`Stan rutera odświeżony ${age} s temu`, `Router context updated ${age}s ago`)];
        if (state.measuring) parts.push(copy('Pomiar modelu w tle', 'Measuring the model in the background'));
        if (state.counts) parts.push(copy(`Urządzenia: ${state.counts.devices}`, `Devices: ${state.counts.devices}`));
        if (state.benchmark) {
            parts.push(state.benchmark.success
                ? copy(`Pomiar modelu: ${state.benchmark.seconds} s`, `Model measurement: ${state.benchmark.seconds}s`)
                : copy('Ostatni pomiar modelu nie powiódł się.', 'The last model measurement failed.'));
        }
        note.textContent = parts.join(' · ');
    }

    async function refreshHistory() {
        void auth.apiCall('/voice/status').then(renderModelState).catch(() => {});
        try {
            const result = await auth.apiCall('/voice/history');
            renderHistory(result.history || []);
        } catch {
            historyList.textContent = copy('Nie udało się pobrać historii.', 'Could not load history.');
        }
    }
    historyMenu.addEventListener('toggle', () => { if (historyMenu.open) void refreshHistory(); });
    document.addEventListener('click', event => { if (!historyMenu.contains(event.target)) historyMenu.open = false; });
    historyMenu.addEventListener('keydown', event => { if (event.key === 'Escape') historyMenu.open = false; });
    historyClear.addEventListener('click', async () => {
        if (busy) return;
        busy = true;
        historyClear.disabled = true;
        const previousValue = input.value;
        let errorMessage;
        try {
            await requestWithPasskey(() => auth.apiCall('/voice/history/clear', { method: 'POST' }));
            renderHistory([]);
        } catch (error) {
            errorMessage = error.message;
        } finally {
            busy = false;
            historyClear.disabled = false;
            input.value = previousValue;
        }
        status.textContent = errorMessage || '';
    });

    input.addEventListener('keydown', event => {
        if (event.key !== 'Enter' || event.shiftKey || event.isComposing) return;
        event.preventDefault();
        if (!busy && !controls.disabled) bar.requestSubmit();
    });

    function stopReplySpeech() {
        speechRequest?.abort();
        speechRequest = null;
        if (audioSource) {
            audioSource.stop();
            audioSource = null;
        }
    }

    function isSpeechBusy(error) {
        return error.status === 429 && error.body?.detail?.error_code === 'VOICE_TTS_BUSY';
    }

    function waitForSpeechRetry(delay, signal) {
        return new Promise(resolve => {
            const finish = () => {
                clearTimeout(timer);
                signal.removeEventListener('abort', finish);
                resolve();
            };
            const timer = setTimeout(finish, delay);
            signal.addEventListener('abort', finish, {once: true});
        });
    }

    async function requestReplyAudio(text, replyLanguage, signal, canPlay) {
        const delays = [0, 1000, 2000, 3000, 4000];
        for (const delay of delays) {
            if (delay) await waitForSpeechRetry(delay, signal);
            if (!canPlay()) return;
            try {
                const reply = await auth.apiCall('/voice/tts', {
                    method: 'POST',
                    headers: {Accept: 'application/json'},
                    body: JSON.stringify({text, language: replyLanguage}),
                    signal,
                    allowDuplicate: true,
                    suppressSessionModal: true,
                    timeout: 15000,
                });
                return reply.audio_base64;
            } catch (error) {
                if (!canPlay() || !isSpeechBusy(error) || delay === delays.at(-1)) throw error;
            }
        }
    }

    async function playReplySpeech(result, audioReady) {
        if ((!result.audio_base64 && !result.speech_pending) || !audioReady) return;
        const request = new AbortController();
        speechRequest = request;
        const canPlay = () => !request.signal.aborted && bar.isConnected && !bar.closest('dialog:not([open])');
        try {
            if (!canPlay()) return;
            if (audioContext.state !== 'running') {
                let cancelResume;
                const cancelled = new Promise(resolve => {
                    cancelResume = resolve;
                    request.signal.addEventListener('abort', cancelResume, {once: true});
                });
                try {
                    await Promise.race([audioReady, cancelled]);
                } finally {
                    request.signal.removeEventListener('abort', cancelResume);
                }
            }
            if (!canPlay() || audioContext.state !== 'running') return;
            let audio = result.audio_base64;
            if (!audio && result.speech_pending && result.speech_text) {
                const replyLanguage = ['pl', 'en'].includes(result.speech_language) ? result.speech_language : language;
                audio = await requestReplyAudio(result.speech_text, replyLanguage, request.signal, canPlay);
            }
            if (!audio || !canPlay()) return;
            const bytes = Uint8Array.from(atob(audio), character => character.charCodeAt(0));
            const buffer = await audioContext.decodeAudioData(bytes.buffer);
            if (!canPlay()) return;
            const source = audioContext.createBufferSource();
            source.buffer = buffer;
            source.connect(audioContext.destination);
            source.onended = () => { if (audioSource === source) audioSource = null; };
            source.start();
            audioSource = source;
        } catch (error) {
            if (!canPlay()) return;
            if (error.body?.detail?.error_code === 'VOICE_STEP_UP_REQUIRED') {
                status.textContent = copy(
                    'Aby odsłuchać odpowiedzi, zaloguj się ponownie kluczem dostępu.',
                    'Sign in again with your passkey to hear spoken replies.',
                );
            } else if (isSpeechBusy(error)) {
                status.textContent = copy('Synteza mowy jest nadal zajęta.', 'Speech synthesis is still busy.');
            }
        } finally {
            if (speechRequest === request) speechRequest = null;
        }
    }

    bar.closest('dialog')?.addEventListener('close', stopReplySpeech);
    bar.addEventListener('submit', async (event) => {
        event.preventDefault();
        const prompt = input.value.trim();
        if (!prompt || busy || controls.disabled) return;
        stopReplySpeech();
        busy = true;
        byId('voiceSubmit').disabled = true;
        status.textContent = '';
        mic.disabled = true;
        input.readOnly = true;
        input.value = '';
        addTurn(makeTurn('user', prompt), true);
        input.setAttribute('aria-busy', 'true');
        bar.classList.add('voice-checking');
        let audioReady;
        try {
            audioContext ??= new AudioContext();
            audioReady = audioContext.resume().catch(() => {});
        } catch {
        }
        let result;
        try {
            result = await executeCommand(prompt);
        } catch (error) {
            const messages = {
                403: copy('Brak uprawnień. Zaloguj się ponownie kluczem dostępu (np. Windows Hello) i spróbuj ponownie.', 'Access denied. Sign in again with your passkey (for example, Windows Hello), then retry.'),
                503: copy('Lokalny model jest niedostępny. Sprawdź jego instalację i logi asystenta.', 'The local model is unavailable. Check its installation and the assistant logs.'),
                504: copy('Sprawdzanie danych przekroczyło czas odpowiedzi. Spróbuj ponownie za chwilę.', 'Checking data timed out. Please try again shortly.'),
            };
            const connectionError = /failed to fetch|networkerror|network request failed|load failed/i.test(error.message ?? '');
            const connectionMessage = connectionError
                ? copy('Utracono połączenie z ruterem. Spróbuj ponownie za chwilę.', 'The connection to the router was lost. Please try again shortly.')
                : '';
            result = {message: messages[error.status] || connectionMessage || error.message || copy('Asystent jest niedostępny.', 'Voice assistant unavailable.')};
        } finally {
            busy = false;
            status.textContent = '';
            input.readOnly = false;
            input.removeAttribute('aria-busy');
            bar.classList.remove('voice-checking');
            byId('voiceSubmit').disabled = false;
            recorder?.setReady(sttReady);
        }
        if (!bar.isConnected) return;
        addReply(result.message, result.details?.results, result.details?.sources, result.details?.navigation);
        if (!bar.closest('dialog:not([open])')) input.focus({preventScroll: true});
        if (historyMenu.open) void refreshHistory();
        void playReplySpeech(result, audioReady);
    });

    const recorder = window.GadnetVoiceRecorder ? new window.GadnetVoiceRecorder({
        auth, bar, input, language, onStatus: message => { status.textContent = message; }
    }) : null;
    mic.disabled = true;
    mic.addEventListener('click', () => { if (!busy) void recorder?.open(); });

    auth.apiCall('/voice/status').then((result) => {
        renderModelState(result);
        applyAssistantState(result.enabled === true);
        sttReady = Boolean(result.enabled && result.stt_ready);
        recorder?.setReady(!busy && sttReady);
    }).catch(() => {
        settings.title = copy('Nie udało się sprawdzić stanu asystenta AI.', 'Could not check the AI assistant status.');
        if (!busy) {
            status.textContent = settings.title;
        }
    });
}

if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initDashboardVoice, { once: true });
} else {
    initDashboardVoice();
}
document.addEventListener('admin:page-ready', initDashboardVoice);
