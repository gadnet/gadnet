(() => {
    'use strict';

    const M = window.GadnetHubMascot;
    const query = new URLSearchParams(location.search);
    const pl = (query.get('lang') || 'pl') === 'pl';
    const tr = (plText, enText) => (pl ? plText : enText);
    const byId = id => document.getElementById(id);
    document.documentElement.lang = pl ? 'pl' : 'en';

    function button(label, onClick, primary = false) {
        const b = document.createElement('button');
        b.type = 'button';
        b.className = primary ? 'hub-btn hub-btn-primary' : 'hub-btn hub-btn-ghost';
        b.textContent = label;
        b.addEventListener('click', onClick);
        return b;
    }

    const SITUATIONS = [
        {
            id: 'ok', mood: 'idle', kind: 'fact',
            label: tr('Wszystko działa', 'Everything works'),
            line: tr('Teraz w sieci jest 12 urządzeń. Chcesz zobaczyć, kto jest z kim połączony?', '12 devices are online right now. Want to see who connects to whom?'),
            action: tr('Pokaż mapę sieci', 'Show the network map'),
        },
        {
            id: 'news', mood: 'news', kind: 'news',
            label: tr('Nowe powiadomienie', 'A new notification'),
            line: tr('Nowe powiadomienie: znaleziono switch.', 'New notification: a switch was found.'),
            action: tr('Szczegóły', 'Details'),
        },
        {
            id: 'new-device', mood: 'decision', kind: 'decision',
            label: tr('Nowe urządzenie czeka na zgodę', 'A new device waits for approval'),
            line: tr('2 sprawy czekają na Twoją decyzję. Zajmie to chwilę.', '2 items are waiting for your decision. It only takes a moment.'),
            action: tr('Pokaż sprawy', 'Show them'),
        },
        {
            id: 'wan-down', mood: 'alert', kind: 'alert',
            label: tr('Brak internetu (WAN)', 'Internet down (WAN)'),
            line: tr('Nie ma połączenia z internetem. Sprawdźmy razem, co się stało.', 'The internet connection is down. Let’s check what happened.'),
            action: tr('Sprawdź połączenie', 'Check the connection'),
        },
        {
            id: 'threat', mood: 'alert', kind: 'alert',
            label: tr('Wykryto zagrożenie', 'A threat was detected'),
            line: tr('Zatrzymałem podejrzane połączenie. Zobacz, które to urządzenie.', 'I stopped a suspicious connection. See which device it was.'),
            action: tr('Pokaż urządzenie', 'Show the device'),
        },
        {
            id: 'service', mood: 'alert', kind: 'alert',
            label: tr('Usługa nie działa (np. zapora)', 'A service is down (e.g. firewall)'),
            line: tr('Zapora sieciowa nie działa jak trzeba. Pokażę Ci, co zrobić.', 'The firewall is not working properly. I’ll show you what to do.'),
            action: tr('Pokaż, co zrobić', 'Show what to do'),
        },
    ];
    const MOOD_NAMES = {
        idle: tr('spokój', 'calm'),
        news: tr('powiadomienie', 'notification'),
        decision: tr('decyzja', 'decision'),
        alert: tr('alarm', 'alert'),
        thinking: tr('myśli', 'thinking'),
    };

    let current = SITUATIONS[0];
    let thinkingTimer = 0;

    function showSituation(sit) {
        current = sit;
        clearTimeout(thinkingTimer);
        M.setMood(sit.mood);
        const bubble = byId('lab-bubble');
        bubble.dataset.kind = sit.kind;
        byId('lab-line').textContent = sit.line;
        byId('lab-actions').replaceChildren(button(sit.action, () => {}, true));
        for (const b of byId('lab-net').children) b.setAttribute('aria-pressed', String(b.dataset.id === sit.id));
    }

    function think() {
        clearTimeout(thinkingTimer);
        M.setMood('thinking');
        byId('lab-line').textContent = tr('Sprawdzam…', 'Checking…');
        thinkingTimer = setTimeout(() => showSituation(current), 3000);
    }

    function setup() {
        byId('lab-title').textContent = tr('Kameleon - stany (podgląd lokalny)', 'Chameleon - states (local preview)');
        byId('lab-sub').textContent = tr(
            'Ten sam kod co w Home Hubie. Przyciski udają sytuacje sieci; poruszaj myszą, żeby zobaczyć wzrok.',
            'The same code as the Home Hub. The buttons fake network situations; move the mouse to see the gaze.');
        byId('lab-heading').textContent = tr('Cześć!', 'Hi there!');
        byId('lab-head-title').textContent = tr('Wariant na nagłówku tematu', 'Topic header variant');
        byId('lab-head-sub').textContent = tr('Gdy otworzysz temat, kameleon stoi na karcie na czterech łapach. Ma ten sam stan.', 'With a topic open the chameleon stands on the card on all fours. It shares the same state.');
        byId('lab-net-title').textContent = tr('Sytuacja sieci', 'Network situation');
        byId('lab-net-sub').textContent = tr('Kolor wynika ze stanu routera: alarm > decyzja > powiadomienie > spokój.', 'The colour follows the router: alert > decision > notification > calm.');
        byId('lab-ev-title').textContent = tr('Zdarzenia', 'Events');
        byId('lab-ev-sub').textContent = tr('Poruszaj myszą: kameleon wodzi oczami i lekko oddycha. Głaskanie głowy mruży oczy, ogon porusza się lekko, a łaskotanie działa po 4 kliknięciach lub przycisku niżej.', 'Move the pointer: the chameleon tracks with its eyes and breathes gently. Stroking the head narrows its eyes, the tail sways subtly, and tickling runs only on 4 rapid clicks or the button below.');
        byId('lab-motion-title').textContent = tr('Ruch', 'Motion');
        byId('lab-motion-sub').textContent = tr(
            'Po ~20 s ruch ustaje (WCAG 2.2.2). Ograniczenie ruchu włącz w systemie albo w DevTools > Rendering > prefers-reduced-motion.',
            'Motion stops after ~20 s (WCAG 2.2.2). Turn on reduced motion in the OS or DevTools > Rendering > prefers-reduced-motion.');
        byId('lab-state-title').textContent = tr('Stan na żywo', 'Live state');
        byId('lab-gallery-title').textContent = tr('Wszystkie kolory naraz', 'All colours at once');
        byId('lab-gallery-sub').textContent = tr('Statyczne, bez ruchu - do porównania.', 'Static, no motion - for comparison.');

        byId('lab-net').replaceChildren(...SITUATIONS.map(sit => {
            const b = button(sit.label, () => showSituation(sit));
            b.dataset.id = sit.id;
            return b;
        }));
        byId('lab-events').replaceChildren(
            button(tr('Powitanie (machanie)', 'Greeting (wave)'), () => { M.wake(); M.wave(); }),
            button(tr('Asystent myśli (3 s)', 'Assistant thinking (3 s)'), think),
            button(tr('Akcja wykonana (kołysanie)', 'Action done (roll)'), () => M.celebrate()),
            button(tr('Pogłaszcz głowę', 'Stroke the head'), () => M.react('head')),
            button(tr('Połaskocz brzuch', 'Tickle the belly'), () => M.react('belly')),
            button(tr('Ogon', 'Tail'), () => M.react('tail')),
            button(tr('Mrugnij', 'Blink'), () => M.blink(Math.random() < 0.5)),
        );
        const themeBtn = button(tr('Motyw jasny / ciemny', 'Light / dark theme'), () => {
            const root = document.documentElement;
            root.dataset.theme = root.dataset.theme === 'dark' ? 'light' : 'dark';
        });
        byId('lab-motion').replaceChildren(
            button(tr('Ożyw na 20 s', 'Lively for 20 s'), () => M.wake(), true),
            button(tr('Uspokój teraz', 'Calm now'), () => M.calm()),
            themeBtn,
        );

        M.setGazeSpots(() => [byId('lab-net'), byId('lab-actions')]);
        byId('lab-stage').append(M.build('stand'));
        const perch = M.build('perch');
        byId('lab-head').prepend(perch);

        byId('lab-gallery').replaceChildren(...['idle', 'news', 'decision', 'alert'].map(mood => {
            const fig = document.createElement('figure');
            const box = document.createElement('div');
            box.className = 'hub-mascot';
            box.dataset.mood = mood;
            box.dataset.motion = 'calm';
            const rig = document.createElement('div');
            rig.className = 'hub-mascot-rig';
            const layer = part => {
                const img = document.createElement('img');
                img.className = `hub-mascot-${part}`;
                img.src = `/static/images/mascot/chameleon-${part}.png`;
                img.alt = '';
                return img;
            };
            rig.append(...M.parts.map(layer));
            box.append(rig);
            const cap = document.createElement('figcaption');
            cap.textContent = MOOD_NAMES[mood];
            fig.append(box, cap);
            return fig;
        }));

        showSituation(SITUATIONS[0]);
        const stateBox = byId('lab-state');
        setInterval(() => {
            const st = M.state();
            stateBox.innerHTML = '';
            for (const [k, v] of [
                [tr('ruch', 'motion'), st.motion === 'lively' ? tr('ożywiony', 'lively') : tr('spokojny', 'calm')],
                [tr('nastrój', 'mood'), MOOD_NAMES[st.mood] || st.mood],
                [tr('ograniczenie ruchu', 'reduced motion'), st.reducedMotion ? tr('tak', 'yes') : tr('nie', 'no')],
            ]) {
                const row = document.createElement('div');
                row.append(`${k}: `);
                const b = document.createElement('b');
                b.textContent = v;
                row.append(b);
                stateBox.append(row);
            }
        }, 250);
    }

    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', setup);
    else setup();
})();
