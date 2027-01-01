const $ = id => document.getElementById(id);
const states = {
    ok: ['Odczyt potwierdza działanie ochrony sieci', 'Brak zadań wymagających reakcji. Sprawdź osobno stan ochrony domowników.', 'Brak spraw wymagających Twojej decyzji.'],
    request: ['Ochrona sieci działa', 'Jedna prośba czeka na Twoją decyzję.', 'Ania prosi o dostęp do zablokowanej strony z grami.'],
    senior: ['Sprawdź ochronę telefonu babci', 'Ochrona sieci działa, ale telefon nie potwierdza ochrony podczas rozmów.', 'Telefon Zofii nie przesłał potwierdzenia ochrony rozmów od 18 minut. To nie potwierdza oszustwa.'],
    failure: ['Filtrowanie stron wymaga naprawy', 'Internet działa. Blokowanie adresów przez filtr nie jest teraz potwierdzone.', 'Usługa filtrowania stron zgłosiła awarię.'],
    stale: ['Bieżący stan ochrony jest niepotwierdzony', 'Ostatni odczyt pochodzi sprzed 25 minut. Pokazane dane mogą być nieaktualne.', 'Nie otrzymano nowego wyniku kontroli.']
};
function show(title, text) { $('detail-title').textContent = title; $('detail-text').textContent = text; $('detail').showModal(); }
let selectedPerson = null;
function render() {
    const key = $('scenario').value, state = states[key];
    $('verdict-headline').textContent = state[0];
    $('verdict-secondary').textContent = state[1];
    $('attention').textContent = state[2];
    if (key !== 'ok') {
        const button = document.createElement('button'); button.textContent = key === 'request' ? 'Sprawdź prośbę Ani' : key === 'senior' ? 'Jak sprawdzić telefon?' : key === 'stale' ? 'Ponów odczyt w podglądzie' : 'Zobacz, co zrobić';
        button.style.margin = '14px 0'; button.onclick = () => {
            if (key === 'stale') { $('scenario').value = 'ok'; render(); return; }
            show(state[2], key === 'senior' ? 'Poproś Zofię o otwarcie aplikacji GADNET i sprawdzenie włączonej ochrony rozmów. Brak raportu może oznaczać zamkniętą aplikację lub brak łączności.' : key === 'request' ? 'Przykładowa prośba: gry.example, dostęp na 30 minut. W tym podglądzie możesz jedynie zobaczyć szczegóły — żadne uprawnienia nie są zmieniane.' : 'Sprawdź stan usługi filtrowania w diagnostyce routera. Ten podgląd nie wykonuje napraw.');
        }; $('attention').append(document.createElement('br'), button);
    }
    renderHomeEvents(key);
    $('people').replaceChildren();
    const people = [['Ania', 'Dziecko · tablet', 'Zasady: profil dziecka', 'Filtrowanie według ustawionych zasad'], ['Zofia', 'Seniorka · telefon', 'Zasady: profil wspomagany', key === 'senior' ? 'Ochrona rozmów: brak aktualnego raportu' : 'Ochrona rozmów: raport aktualny'], ['Marek', 'Dorosły · laptop', 'Zasady: profil dorosłego', 'Ochrona rozmów: nieskonfigurowana']];
    people.forEach(([name, device, rules, protection]) => {
        const card = document.createElement('button'); card.type = 'button'; card.className = 'gn-person preview-person';
        const img = document.createElement('img'); img.src = '/api/static/images/gadnet-home/gadnet-users.svg'; img.alt = ''; card.append(img);
        const body = document.createElement('span');
        const heading = document.createElement('strong'); heading.textContent = name; body.append(heading);
        const status = key === 'stale' ? 'Dane nieaktualne' : key === 'failure' ? 'Filtr wymaga sprawdzenia' : name === 'Zofia' ? (key === 'senior' ? 'Rozmowy: brak raportu' : 'Rozmowy: raport aktualny') : name === 'Ania' ? 'Profil dziecka' : 'Profil dorosłego';
        const note = document.createElement('small'); note.textContent = device + ' · w sieci'; body.append(note);
        const protectionNote = document.createElement('small'); protectionNote.textContent = status; body.append(protectionNote); card.append(body);
        card.setAttribute('aria-pressed', String(selectedPerson === name));
        card.setAttribute('aria-controls', 'person-layout');
        protectionNote.className = 'preview-state' + (key === 'stale' ? ' unknown' : key === 'failure' || (name === 'Zofia' && key === 'senior') ? ' warning' : '');
        card.onclick = () => { selectedPerson = selectedPerson === name ? null : name; render(); };
        $('people').append(card);
    });
    const inventory = [['Tablet Ani', 'Ania', 'tablet'], ['Telefon Zofii', 'Zofia', 'smartphone'], ['Laptop Marka', 'Marek', 'laptop'], ['Telewizor w salonie', 'Bez właściciela', 'tv']];
    $('person-layout').classList.toggle('selected', !!selectedPerson);
    $('person-info').hidden = !selectedPerson;
    $('clear-person').hidden = !selectedPerson;
    $('clear-person').onclick = () => { selectedPerson = null; render(); };
    const table = document.createElement('table'); table.className = 'preview-table';
    const thead = table.createTHead(), headings = thead.insertRow();
    ['Urządzenie', 'Właściciel', 'Połączenie'].forEach(text => { const th = document.createElement('th'); th.scope = 'col'; th.textContent = text; headings.append(th); });
    const tbody = table.createTBody();
    inventory.filter(row => !selectedPerson || row[1] === selectedPerson).forEach(([name, owner, image]) => {
        const row = tbody.insertRow(), label = row.insertCell();
        const icon = document.createElement('img'); icon.src = '/api/static/images/gadnet-home/gadnet-' + image + '.svg'; icon.alt = ''; label.append(icon, document.createTextNode(name));
        row.insertCell().textContent = owner;
        const state = row.insertCell(); state.className = 'preview-state'; state.textContent = 'W sieci · Wi-Fi';
    });
    $('devices').replaceChildren(table);
    $('person-info').replaceChildren();
    if (selectedPerson) {
        const person = people.find(row => row[0] === selectedPerson);
        const title = document.createElement('h3');
        const personLink = document.createElement('a'); personLink.textContent = selectedPerson;
        personLink.href = 'https://admin.gadnet.lan:8443/admin/users'; personLink.target = '_blank'; personLink.rel = 'noopener';
        title.append(personLink); $('person-info').append(title);
        const facts = [['Profil', person[2].replace('Zasady: ', '')], ['Urządzenia', '1 w sieci'], ['Internet', 'Dozwolony'], ['Filtrowanie stron', key === 'stale' ? 'Brak aktualnych danych' : key === 'failure' ? 'Wymaga sprawdzenia' : DemoPolicies.summary(selectedPerson)]];
        if (selectedPerson === 'Zofia') facts.push(['Ochrona rozmów', key === 'stale' ? 'Brak aktualnych danych' : key === 'senior' ? 'Brak raportu od 18 min' : 'Raport aktualny']);
        if (selectedPerson === 'Ania') facts.push(['Prośby o dostęp', key === 'request' ? '1 oczekuje na decyzję' : 'Brak oczekujących']);
        facts.forEach(([name, value]) => {
            const destinations = { 'Profil': '/admin/users', 'Urządzenia': '/admin/devices', 'Internet': '/admin/internet-access', 'Filtrowanie stron': '/admin/dns-filter', 'Prośby o dostęp': '/admin/users#guardian', 'Ochrona rozmów': '/admin/users' };
            const row = document.createElement('a'); row.className = 'person-fact';
            row.href = 'https://admin.gadnet.lan:8443' + destinations[name];
            row.target = '_blank'; row.rel = 'noopener';
            row.title = 'Otwórz stronę panelu: ' + name + ' (nowa karta)';
            const label = document.createElement('span'); label.textContent = name;
            const state = document.createElement('strong'); state.textContent = value;
            state.className = /Brak aktualnych|Wymaga|Brak raportu|oczekuje/.test(value) ? 'preview-state warning' : '';
            row.append(label, state); $('person-info').append(row);
        });
        const policies = document.createElement('button'); policies.type = 'button'; policies.className = 'policy-open';
        policies.textContent = 'Filtrowanie stron — zasady i edycja'; policies.onclick = () => DemoPolicies.open(selectedPerson);
        $('person-info').append(policies);
    }
}
$('scenario').addEventListener('change', render); render();

const drawer = $('gn-system-drawer');
$('gn-system-open').onclick = () => {
    const scenario = $('scenario').value;
    $('system-filter-state').textContent = scenario === 'failure' ? 'Awaria' : scenario === 'stale' ? 'Stan niepotwierdzony' : 'Działa';
    drawer.showModal(); $('gn-system-close').focus();
};
$('gn-system-close').onclick = () => drawer.close();
function selectSystemTab(name) {
    ['system', 'logs'].forEach(tab => {
        const selected = name === tab;
        $('gn-tab-' + tab).setAttribute('aria-selected', String(selected));
        $('gn-tab-' + tab).tabIndex = selected ? 0 : -1;
        $(tab + '-panel').hidden = !selected;
        $('gn-panel-' + tab).hidden = !selected;
    });
}
['system', 'logs'].forEach(name => {
    $('gn-tab-' + name).onclick = () => selectSystemTab(name);
    $('gn-tab-' + name).onkeydown = event => {
        if (['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) {
            event.preventDefault(); const next = event.key === 'Home' ? 'system' : event.key === 'End' ? 'logs' : name === 'system' ? 'logs' : 'system';
            selectSystemTab(next); $('gn-tab-' + next).focus();
        }
    };
});
const agentHistory = [];
$('gnVoiceBar').onsubmit = event => {
    event.preventDefault(); const query = $('voiceCommandInput').value.trim(); if (!query) return;
    agentHistory.unshift(query); agentHistory.splice(10);
    $('voiceResult').hidden = false;
    $('voiceResult').classList.remove('sr-only');
    $('voiceResult').textContent = 'Podgląd agenta: ' + states[$('scenario').value][0] + '. Polecenie nie zostało wykonane na routerze.';
};
$('micBtn').onclick = () => show('Mikrofon agenta', 'Nagrywanie nie jest uruchamiane w lokalnym podglądzie. Możesz wpisać przykładowe pytanie.');
$('voiceHistoryMenu').onclick = () => show('Ostatnie pytania w podglądzie', agentHistory.length ? agentHistory.join(' · ') : 'Nie zadano jeszcze pytań.');
document.querySelectorAll('[data-demo-section]').forEach(link => { link.onclick = event => { event.preventDefault(); show(link.dataset.demoSection, 'Widok demonstracyjny. Pełna konfiguracja jest dostępna w panelu routera.'); }; });

$('gn-inventory-state').textContent = 'Urządzenia odczytano przed chwilą';
$('overview-title').textContent = 'Domownicy, urządzenia i bezpieczeństwo';
$('voiceCommandInput').placeholder = 'Zapytaj agenta GADNET…';
$('voiceHelp').onclick = () => show('Agent GADNET', 'Lokalny podgląd. Wpisz przykładowe pytanie o stan domu.');

const telemetry = [['cpu', 'CPU', '21.0%'], ['layout', 'RAM', '47.7%'], [null, 'SoC', '46.9 C'], [null, 'Uptime', '1d 22h 36m']];
telemetry.forEach(([image, label, value]) => {
    const chip = document.createElement('div'); chip.className = 'gn-telemetry-chip';
    if (image) { const img = document.createElement('img'); img.src = '/api/static/images/gadnet-home/gadnet-' + image + '.svg'; img.alt = ''; chip.append(img); }
    const name = document.createElement('span'); name.className = 'gn-telemetry-label'; name.textContent = label;
    const number = document.createElement('strong'); number.className = 'gn-telemetry-val'; number.textContent = value;
    chip.append(name, number); $('gn-telemetry-bar').append(chip);
});
const demoNews = [
    ['Jak rozpoznać wiadomość podszywającą się pod bank?', 'Sprawdź nadawcę i nie podawaj kodów logowania rozmówcy.', 'Phishing'],
    ['Zanim zainstalujesz aplikację do pomocy zdalnej', 'Ustal, komu udostępniasz ekran i dostęp do urządzenia.', 'Ochrona seniorów'],
    ['Porozmawiaj z dzieckiem o prośbach o dostęp', 'Wyjaśnij zasady i wspólnie sprawdź zablokowaną stronę.', 'Rodzina']
];
let newsIndex = 0;
function renderDemoNews() {
    const item = demoNews[newsIndex];
    $('gn-news-item').hidden = false;
    $('gn-news-link').textContent = item[0];
    $('gn-news-link').onclick = event => { event.preventDefault(); show(item[0], item[1] + ' To przykładowa treść podglądu, nie aktualna wiadomość z kanału.'); };
    $('gn-news-category').textContent = item[2];
    $('gn-news-source').textContent = 'Przykładowy feed';
    $('gn-news-position').textContent = (newsIndex + 1) + ' / ' + demoNews.length;
    $('gn-news-fetch-status').textContent = 'Dane demonstracyjne · bez pobierania wiadomości';
}
$('gn-news-prev').onclick = () => { newsIndex = (newsIndex + demoNews.length - 1) % demoNews.length; renderDemoNews(); };
$('gn-news-next').onclick = () => { newsIndex = (newsIndex + 1) % demoNews.length; renderDemoNews(); };
['gn-news-read', 'gn-news-delete', 'gn-news-menu-toggle'].forEach(id => { $(id).onclick = () => show('Feed w podglądzie', 'To przykładowe wiadomości w oryginalnym komponencie. Ustawienia źródeł i zapis na routerze nie są wykonywane.'); });
renderDemoNews();

function originalSidebarLink(title, route, icon) {
    const link = document.createElement('a'); link.href = 'https://admin.gadnet.lan:8443' + route; link.target = '_blank'; link.rel = 'noopener';
    const image = document.createElement('img'); image.src = '/api/static/images/gadnet-home/gadnet-' + icon + '.svg'; image.alt = '';
    const text = document.createElement('span'); text.textContent = title; link.append(image, text); return link;
}
$('gn-signin-content').innerHTML = '<span class="gn-status-badge" data-tone="neutral">Brak nieudanych logowań · 24 h</span><dl class="gn-signin-metrics"><div class="gn-metric"><dt>Nieudane logowania · 24 h</dt><dd>0</dd></div></dl><p class="gn-note">Próby uwierzytelnienia w Gadnet. Ich liczba jest odrębna od alertów wykrywania zagrożeń i blokad połączeń.</p><nav class="gn-links" id="demo-signin-links"></nav>';
$('demo-signin-links').append(originalSidebarLink('Logowania i zmiany', '/admin/audit-logs', 'logs'));
const zones = [['Domownicy', 'trusted', 3, 3, 'home-protection'], ['Goście', 'guest', 0, 0, 'users'], ['Urządzenia domowe', 'iot', 1, 0, 'cpu']];
zones.forEach(([name, zone, devices, owners, icon]) => {
    const row = originalSidebarLink('', '/admin/zones?edit=' + zone, icon); row.className = 'gn-rule';
    const body = document.createElement('div'); body.className = 'gn-rule-body';
    const heading = document.createElement('strong'); heading.textContent = name;
    const state = document.createElement('small'); state.textContent = 'Internet: dozwolony';
    const stats = document.createElement('div'); stats.className = 'gn-zone-stats'; stats.textContent = 'Urządzenia: ' + devices + ' · Przypisani właściciele: ' + owners;
    const rules = document.createElement('small'); rules.textContent = 'Zapisane reguły · Dostęp do innych stref: brak dozwolonych stref';
    const edit = document.createElement('span'); edit.className = 'gn-rule-edit'; edit.textContent = 'Edytuj strefę →';
    body.append(heading, state, stats, rules); row.append(body, edit); $('gn-zone-rules').append(row);
});
[['Strefy i ich konfiguracja', '/admin/zones', 'network'], ['Połączenia między urządzeniami', '/admin/connection-rules', 'home-protection'], ['Dostęp do Internetu', '/admin/internet-access', 'router'], ['Sieci Wi-Fi', '/admin/wifi', 'wifi']].forEach(args => $('gn-rule-links').append(originalSidebarLink(...args)));
$('gn-events-severity').innerHTML = '<p class="gn-note">Ostatnie wpisy w dzienniku</p><div class="gn-log-summary"><span class="gn-status-badge" data-tone="info">Informacja <strong>2</strong></span></div>';
[['Logowania i zmiany', '/admin/audit-logs', 'logs'], ['Statystyki i blokowane domeny', '/admin/dns-filter?tab=statistics', 'web-protection'], ['Zobacz alerty i ich szczegóły', '/admin/anomaly#anomaly-alerts-label', 'attention']].forEach(args => $('gn-event-links').append(originalSidebarLink(...args)));

function renderHomeEvents(scenario) {
    const entries = [
        { time: '10:42', person: 'Ania', device: 'Tablet', title: 'Prośba o dostęp do strony', result: 'Oczekuje na decyzję', tone: 'warning', action: 'Rozpatrz', scenario: 'request', description: 'Ania prosi o dostęp do gry.example na 30 minut. To przykładowa prośba; decyzję podejmiesz w panelu opiekuna.' },
        { time: '09:18', person: 'Zofia', device: 'Telefon', title: 'Brak aktualnego raportu ochrony rozmów', result: 'Do sprawdzenia', tone: 'warning', action: 'Sprawdź', scenario: 'senior', description: 'Poproś Zofię o otwarcie aplikacji GADNET i sprawdzenie ochrony rozmów. Brak raportu nie potwierdza oszustwa.' },
        { time: '08:35', person: null, device: 'Nowe urządzenie', title: 'Wykryto urządzenie bez przypisanego właściciela', result: 'Do rozpoznania', tone: 'warning', action: 'Rozpoznaj', description: 'Sprawdź nazwę i adres urządzenia w panelu Urządzenia przed przypisaniem właściciela. Wpis jest przykładem; nie oznacza wykrycia intruza.' },
        { time: '08:12', person: 'Zofia', device: 'Telefon', title: 'Filtr odrzucił zapytanie o niebezpieczny adres', result: 'Zablokowano', tone: 'blocked', action: 'Szczegóły', description: 'Przykładowa blokada adresu phishing.example. Zablokowane zapytanie nie oznacza, że osoba świadomie otworzyła stronę.' },
        { time: '07:50', person: 'Marek', device: 'Laptop', title: 'Zmieniono przypisanie polityki filtrowania', result: 'Zapisano zmianę', tone: 'info', action: 'Zobacz zasady', policy: true, description: 'Przykładowa zmiana przypisania polityki.' },
        { time: '07:30', person: 'Ania', device: 'Tablet', title: 'Filtr odrzucił zapytanie według profilu dziecka', result: 'Zablokowano', tone: 'blocked', action: 'Szczegóły', description: 'Przykładowe zapytanie zablokowane według kategorii profilu dziecka. Nie jest to liczba odwiedzin ani potwierdzenie zagrożenia.' }
    ];
    const visible = entries.filter(entry => (!entry.scenario || entry.scenario === scenario) && (!selectedPerson || entry.person === selectedPerson)).slice(0, 5);
    $('home-events-scope').textContent = selectedPerson ? 'Osoba: ' + selectedPerson : 'Wszyscy domownicy';
    const list = $('home-events'); list.replaceChildren();
    if (!visible.length) { const empty = document.createElement('p'); empty.className = 'gn-note'; empty.textContent = 'Brak ważnych zdarzeń dla wybranej osoby w tym podglądzie.'; list.append(empty); }
    visible.forEach(entry => {
        const row = document.createElement('article'); row.className = 'home-event';
        const time = document.createElement('time'); time.textContent = entry.time;
        const body = document.createElement('div');
        const title = document.createElement('strong'); title.textContent = entry.person ? entry.person + ' · ' + entry.device : entry.device;
        const description = document.createElement('p'); description.textContent = entry.title;
        const badge = document.createElement('span'); badge.className = 'gn-status-badge'; badge.dataset.tone = entry.tone; badge.textContent = entry.result;
        const button = document.createElement('button'); button.type = 'button'; button.textContent = entry.action;
        button.onclick = () => entry.policy ? DemoPolicies.open(entry.person) : show(entry.title, entry.description);
        body.append(title, description, badge); row.append(time, body, button); list.append(row);
    });
}
