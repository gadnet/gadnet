const DemoPolicies = (() => {
    const rules = [
        { name: 'Niebezpieczne domeny', target: 'phishing.example, malware.example', kind: 'Blokuj domeny', scope: 'Wszyscy', layer: 'Sieć · DNS', until: 0 },
        { name: 'Strony dla dorosłych', target: 'adult.example', kind: 'Blokuj domeny', scope: 'Ania', layer: 'Sieć · DNS', until: 0 },
        { name: 'Blokowane słowa', target: 'przykładowe hasło', kind: 'Blokuj słowa', scope: 'Ania', layer: 'GADNET Browser', until: 0 }
    ];
    const catalog = [
        { id: 'child', name: 'Ochrona dziecka', details: 'Blokowane kategorie: treści dla dorosłych, hazard. Bezpieczne wyszukiwanie: włączone. Wyjątki: brak.', assigned: { Ania: { enabled: true, until: 0 } } },
        { id: 'fraud', name: 'Ochrona przed oszustwami', details: 'Blokowane kategorie: phishing, złośliwe oprogramowanie. Własne blokady: scam.example. Wyjątki: brak.', assigned: { Zofia: { enabled: true, until: 0 } } },
        { id: 'ads', name: 'Ograniczenie reklam', details: 'Blokowana kategoria: reklamy. Bezpieczne wyszukiwanie: bez zmiany. Wyjątki: brak.', assigned: {} }
    ];
    let person = null;
    const dialog = document.createElement('dialog'); dialog.id = 'policy-dialog';
    dialog.innerHTML = `<div class="gn-heading"><h2>Polityki i zasady filtrowania</h2><button id="policy-close" type="button">Zamknij</button></div><p id="policy-person"></p><p class="gn-note">Dane przykładowe. Zmiany dotyczą tego podglądu i znikają po odświeżeniu. Reguły dla wszystkich obowiązują również wybraną osobę.</p><h3>Zdefiniowane polityki</h3><p class="gn-note">Przykładowy katalog. Włączasz przypisanie do wybranej osoby, bez zmiany definicji polityki ani ochrony pozostałych osób.</p><div id="policy-catalog"></div><details><summary>Dodatkowe reguły i edycja własnych wpisów</summary><div id="policy-list"></div><h3 id="policy-editor-title">Dodaj zasadę</h3><form id="policy-editor"><label>Nazwa<input name="name" required maxlength="80"></label><label>Działanie<select name="kind"><option>Blokuj domeny</option><option>Blokuj słowa</option></select></label><label>Adresy lub słowa (oddziel przecinkami)<input name="target" required maxlength="500"></label><label>Obowiązuje dla<select name="scope"><option>Wszyscy</option><option>Ania</option><option>Zofia</option><option>Marek</option></select></label><p id="policy-error" role="alert"></p><button type="submit">Zapisz w podglądzie</button><button type="button" id="policy-reset">Anuluj edycję</button></form></details><p class="gn-note" id="policy-feedback" role="status"></p>`;
    document.querySelector('main .gn-home').append(dialog);
    const form = dialog.querySelector('form'); let editing = null;
    const node = (tag, text, className) => { const el = document.createElement(tag); el.textContent = text; if (className) el.className = className; return el; };
    function reset() { editing = null; form.reset(); form.elements.scope.value = person || 'Wszyscy'; dialog.querySelector('#policy-editor-title').textContent = 'Dodaj zasadę'; dialog.querySelector('#policy-error').textContent = ''; }
    function draw() {
        dialog.querySelector('#policy-person').textContent = 'Osoba: ' + person;
        const catalogList = dialog.querySelector('#policy-catalog'); catalogList.replaceChildren();
        catalog.forEach(policy => {
            const assignment = policy.assigned[person];
            const row = node('section', '', 'policy-rule');
            row.append(node('strong', policy.name));
            const definition = document.createElement('dl'); definition.className = 'policy-definition';
            policy.details.split('. ').filter(Boolean).forEach(part => {
                const separator = part.indexOf(':');
                const label = separator >= 0 ? part.slice(0, separator) : 'Opis';
                const value = separator >= 0 ? part.slice(separator + 1).trim() : part;
                definition.append(node('dt', label), node('dd', value));
            });
            row.append(definition);
            let status = !assignment ? 'Nieprzypisana' : assignment.enabled ? 'Włączona dla tej osoby' : 'Wyłączona dla tej osoby';
            if (assignment?.until) status += ' do ' + new Date(assignment.until).toLocaleTimeString('pl-PL') + '; potem ' + (assignment.previous ? 'włączona' : 'wyłączona');
            row.append(node('p', status, 'preview-state' + (assignment && !assignment.enabled ? ' warning' : '')));
            const actions = node('div', '', 'policy-actions');
            const duration = document.createElement('select'); duration.setAttribute('aria-label', 'Czas zastosowania polityki ' + policy.name);
            [[0, 'Bezterminowo'], [15, '15 minut'], [30, '30 minut'], [60, '1 godzina']].forEach(([value, label]) => { const option = node('option', label); option.value = value; duration.append(option); });
            const toggle = node('button', assignment?.enabled ? 'Wyłącz' : 'Włącz'); toggle.type = 'button';
            toggle.onclick = () => {
                const previous = !!assignment?.enabled, minutes = Number(duration.value);
                policy.assigned[person] = { enabled: !previous, previous, until: minutes ? Date.now() + minutes * 60000 : 0 };
                draw(); render();
            };
            actions.append(duration, toggle); row.append(actions); catalogList.append(row);
        });
        const list = dialog.querySelector('#policy-list'); list.replaceChildren();
        rules.filter(r => r.scope === 'Wszyscy' || r.scope === person).forEach(rule => {
            const paused = rule.until > Date.now(), row = node('section', '', 'policy-rule');
            row.append(node('strong', rule.name), node('p', rule.kind + ': ' + rule.target), node('small', 'Zakres: ' + rule.scope + ' · ' + rule.layer));
            row.append(node('p', paused ? 'Wyłączona do ' + new Date(rule.until).toLocaleTimeString('pl-PL') : 'Aktywna', 'preview-state' + (paused ? ' warning' : '')));
            const actions = node('div', '', 'policy-actions');
            const edit = node('button', 'Edytuj'); edit.type = 'button'; edit.onclick = () => { editing = rule; ['name', 'target', 'kind', 'scope'].forEach(key => { form.elements[key].value = rule[key]; }); dialog.querySelector('#policy-editor-title').textContent = 'Edytuj zasadę'; form.elements.name.focus(); };
            const duration = document.createElement('select'); duration.setAttribute('aria-label', 'Czas wyłączenia: ' + rule.name);
            [[15, '15 minut'], [30, '30 minut'], [60, '1 godzina']].forEach(([value, label]) => { const option = node('option', label); option.value = value; duration.append(option); });
            const toggle = node('button', paused ? 'Włącz teraz' : 'Wyłącz czasowo'); toggle.type = 'button';
            toggle.onclick = () => {
                if (!paused && rule.scope === 'Wszyscy' && !window.confirm('Ta zmiana wyłączy tę zasadę dla wszystkich domowników. Kontynuować w podglądzie?')) return;
                rule.until = paused ? 0 : Date.now() + Number(duration.value) * 60000; draw(); render();
            };
            if (paused) duration.hidden = true;
            actions.append(edit, duration, toggle); row.append(actions); list.append(row);
        });
    }
    form.onsubmit = event => {
        event.preventDefault(); const values = Object.fromEntries(new FormData(form));
        values.name = values.name.trim(); values.target = values.target.trim();
        const targets = values.target.split(',').map(x => x.trim());
        if (!values.name || targets.some(x => !x) || (values.kind === 'Blokuj domeny' && targets.some(x => !/^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$/i.test(x)))) {
            dialog.querySelector('#policy-error').textContent = 'Podaj nazwę i poprawne wpisy. Domeny wpisz bez https:// i ścieżki, np. gry.example.'; return;
        }
        if (values.scope === 'Wszyscy' && !window.confirm('Zasada będzie obowiązywać wszystkich domowników. Zapisać w podglądzie?')) return;
        values.layer = values.kind === 'Blokuj domeny' ? 'Sieć · DNS' : 'GADNET Browser';
        if (editing) Object.assign(editing, values); else rules.push({ ...values, until: 0 });
        reset(); draw(); render(); dialog.querySelector('#policy-feedback').textContent = 'Zapisano w podglądzie.';
    };
    dialog.querySelector('#policy-close').onclick = () => dialog.close(); dialog.querySelector('#policy-reset').onclick = reset;
    setInterval(() => {
        let changed = false;
        catalog.forEach(policy => Object.values(policy.assigned).forEach(assignment => {
            if (assignment.until && assignment.until <= Date.now()) { assignment.enabled = assignment.previous; assignment.until = 0; changed = true; }
        }));
        if (changed) { if (dialog.open) draw(); render(); }
        const expired = rules.some(r => r.until && r.until <= Date.now()); if (expired) { rules.forEach(r => { if (r.until <= Date.now()) r.until = 0; }); if (dialog.open) draw(); render(); } }, 1000);
    return {
        open(name) { person = name; reset(); draw(); dialog.querySelector('#policy-feedback').textContent = ''; dialog.showModal(); },
        summary(name) { const applicable = rules.filter(r => r.scope === 'Wszyscy' || r.scope === name); const active = applicable.filter(r => r.until <= Date.now()); const policies = catalog.filter(p => p.assigned[name]?.enabled).length; return policies + ' polityk · ' + active.length + ' aktywnych reguł'; }
    };
})();
