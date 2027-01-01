'use strict';

(() => {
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

    function errorBox(message) {
        return el('div', 'hub-error-box', message);
    }

    const DEVICE_TYPE_OPTIONS = [
        ['mobile', 'Telefon', 'Phone'],
        ['laptop', 'Laptop / PC', 'Laptop / PC'],
        ['tablet', 'Tablet', 'Tablet'],
        ['tv', 'Telewizor', 'Smart TV'],
        ['camera', 'Kamera', 'Camera'],
        ['printer', 'Drukarka', 'Printer'],
        ['iot', 'Smart Home', 'Smart Home'],
    ];

    const SITE_PRESETS = [
        ['tiktok.com', 'TikTok'],
        ['youtube.com', 'YouTube'],
        ['instagram.com', 'Instagram'],
        ['facebook.com', 'Facebook'],
        ['roblox.com', 'Roblox / Gry'],
        ['doubleclick.net', 'Reklamy'],
    ];

    const STUDY_TEMPLATE_ID = 'school-learning';

    function templateProfile(access, templateId) {
        return (access?.profiles || []).find(p => p.template_id === templateId)
            || (access?.templates || []).find(t => t.id === templateId)
            || null;
    }

    function profileDestinations(access, profile) {
        const lists = (profile?.dns_lists || []).map(id => (access?.dns_lists || []).find(l => l.list_id === id)?.name || id);
        return [...(profile?.domains || []), ...(profile?.cidrs || []), ...lists];
    }

    function profileSummary(access, profile, tr) {
        const items = profileDestinations(access, profile);
        const ports = profile.ports || [];
        return el('details', 'hub-shield-devices',
            el('summary', '', `${profile.name} (${items.length})`),
            el('div', 'hub-chip-group', ...items.map(item => el('span', 'hub-chip', item))),
            el('p', 'hub-muted', ports.length
                ? tr(`Razem z poddomenami, tylko porty: ${ports.join(', ')}.`, `Subdomains included, ports ${ports.join(', ')} only.`)
                : tr('Razem z poddomenami.', 'Subdomains included.')));
    }

    function profilesLink(tr) {
        const link = el('a', 'hub-link-btn', tr('Zmień listę w profilach →', 'Change the list in Profiles →'));
        link.href = '/admin/internet-access#profiles';
        return link;
    }

    const POLICY_RECIPES = [
        {
            id: 'night_quiet',
            titlePl: 'Cisza nocna',
            titleEn: 'Bedtime quiet hours',
            descPl: 'Wyłącza internet w nocy, aby dzieci mogły odpocząć.',
            descEn: 'Pauses internet overnight so kids can rest.',
            mode: 'block_all',
            defaultSchedule: { start: '21:30', end: '06:30' },
        },
        {
            id: 'study_mode',
            titlePl: 'Tryb nauki i szkoły',
            titleEn: 'Study & school mode',
            descPl: 'Pozwala tylko na strony z listy do nauki.',
            descEn: 'Allows only the websites on the learning list.',
            mode: 'allowlist',
            templateId: STUDY_TEMPLATE_ID,
        },
        {
            id: 'family_break',
            titlePl: 'Przerwa rodzinna (obiad / czas razem)',
            titleEn: 'Family break (dinner / together time)',
            descPl: 'Wstrzymuje internet wybranej osobie lub strefie na krótki czas.',
            descEn: 'Temporarily pauses internet for a person or zone.',
            mode: 'block_all',
            durationMinutes: 60,
        },
        {
            id: 'smart_home_safe',
            titlePl: 'Bezpieczny Smart Home',
            titleEn: 'Safe Smart Home',
            descPl: 'Urządzenia IoT i kamery łączą się tylko z usługami, które wybierzesz.',
            descEn: 'Smart devices and cameras only reach the services you pick.',
            mode: 'allowlist',
            pickProfiles: true,
            defaultScope: 'zone',
            defaultTarget: 'iot',
        },
        {
            id: 'custom_rule',
            titlePl: 'Własna zasada dostępu',
            titleEn: 'Custom access rule',
            descPl: 'Wybierz osobę, strefę lub urządzenie oraz tryb dostępu.',
            descEn: 'Choose a person, zone or device and an access mode.',
            mode: 'block_all',
        },
    ];

    function renderAddDeviceWizard(ctx, prefill = {}) {
        const { body, tr, state, api, refreshAll, toast, openProfile, closeSheet } = ctx;
        const container = el('div', 'hub-clean-list');
        const errSlot = el('div');

        const expert = Boolean(ctx.expert);
        const quarantined = (state.devices || []).filter(d => d.zone === 'quarantine');
        if (!expert) {
            const hint = el('section', 'hub-sheet-section hub-wiz-hint');
            hint.append(
                el('strong', '', tr('Najprościej: połącz urządzenie z domowym Wi-Fi', 'Easiest: connect the device to your home Wi-Fi')),
                el('p', 'hub-muted', tr(
                    'Router zobaczy je sam i pokaże tutaj jako nowe urządzenie. Wtedy wystarczy kliknąć „Wpuść” i wybrać, do kogo należy.',
                    'The router will spot it and list it here as a new device; then just press Allow and pick who it belongs to.'
                ))
            );
            container.append(hint);
        }
        if (quarantined.length && !prefill.skipQuarantine) {
            const qSection = el('section', 'hub-sheet-section');
            qSection.append(
                el('h3', '', tr('Nowe urządzenia czekające w kwarantannie', 'New devices waiting in quarantine')),
                el('p', 'hub-muted', tr('Możesz od razu wpuścić wykryte urządzenie do odpowiedniej strefy.', 'You can immediately approve a detected device into a zone.'))
            );
            for (const dev of quarantined) {
                const row = el('div', 'hub-list-row');
                const main = el('div', 'hub-list-row-main');
                main.append(
                    el('strong', '', dev.name || dev.mac_address),
                    el('small', '', expert
                        ? `${dev.ip_address || '—'} · ${dev.mac_address}`
                        : tr('Czeka na Twoją decyzję', 'Waiting for your decision'))
                );
                const actions = el('div', 'hub-list-row-actions');
                actions.append(
                    btn(tr('Wpuść do strefy domowej', 'Allow into home zone'), 'hub-btn hub-btn-sm hub-btn-primary', async () => {
                        await ctx.hubApi.authorizeDevice(dev.mac_address, 'trusted');
                        await refreshAll();
                        toast(tr('Urządzenie zostało wpuszczone do strefy domowej', 'Device approved into the home zone'));
                        closeSheet();
                    }),
                    btn(tr('Do Gości', 'To Guests'), 'hub-btn hub-btn-sm hub-btn-ghost', async () => {
                        await ctx.hubApi.authorizeDevice(dev.mac_address, 'guest');
                        await refreshAll();
                        toast(tr('Przeniesiono do sieci Gości', 'Moved to Guest network'));
                        closeSheet();
                    })
                );
                row.append(main, actions);
                qSection.append(row);
            }
            container.append(qSection);
        }

        if (!quarantined.length) {
            const empty = el('section', 'hub-sheet-section');
            empty.append(
                el('h3', '', tr('Na razie nic nie czeka', 'Nothing is waiting yet')),
                el('p', 'hub-muted', tr(
                    'Połącz nowe urządzenie z domowym Wi-Fi albo kablem. Gdy router je zobaczy, pojawi się tutaj do zatwierdzenia.',
                    'Connect the new device to your home Wi-Fi or by cable. Once the router sees it, it appears here for approval.'
                ))
            );
            container.append(empty);
        }
        body.replaceChildren(container);
    }

    function renderAddPersonWizard(ctx) {
        const { body, tr, api, refreshAll, toast, openProfile } = ctx;
        const form = el('form', 'hub-sheet-section');
        const errSlot = el('div');

        let preset = 'child';
        const presets = [
            { id: 'child', pl: 'Dziecko / Nastolatek', en: 'Child / Teen', descPl: 'Z ciszą nocną 21:30–06:30', descEn: 'With bedtime 21:30–06:30', night: true },
            { id: 'member', pl: 'Domownik dorosły', en: 'Adult household', descPl: 'Pełny dostęp z ochroną przed niebezpiecznymi stronami', descEn: 'Full access with harmful-site protection', night: false },
            { id: 'assisted', pl: 'Osoba wspierana', en: 'Assisted person', descPl: 'Prostsze zasady, np. dla seniora', descEn: 'Simpler rules, e.g. for a senior', night: false },
        ];

        const presetField = el('div', 'hub-field');
        presetField.append(el('label', '', tr('Dla kogo tworzysz profil?', 'Who is this profile for?')));
        const presetCards = el('div', 'hub-option-cards');
        const nightCheck = el('input');
        nightCheck.type = 'checkbox';
        nightCheck.checked = true;

        const cardButtons = [];
        for (const p of presets) {
            const card = btn('', 'hub-option-card' + (p.id === preset ? ' is-selected' : ''), () => {
                preset = p.id;
                nightCheck.checked = p.night;
                cardButtons.forEach(c => c.classList.toggle('is-selected', c === card));
            });
            card.append(el('strong', '', tr(p.pl, p.en)), el('small', '', tr(p.descPl, p.descEn)));
            cardButtons.push(card);
            presetCards.append(card);
        }
        presetField.append(presetCards);

        const nameField = el('div', 'hub-field');
        const nameId = 'hub-wiz-person-name';
        const nameLabel = el('label', '', tr('Imię lub nazwa profilu', 'Name or profile label'));
        nameLabel.htmlFor = nameId;
        const nameInput = el('input');
        nameInput.type = 'text';
        nameInput.id = nameId;
        nameInput.required = true;
        nameInput.placeholder = tr('np. Zosia Kowalska', 'e.g. Sophie Smith');
        nameField.append(nameLabel, nameInput);

        const nightWrap = el('label', 'hub-field');
        nightWrap.style.display = 'flex';
        nightWrap.style.alignItems = 'center';
        nightWrap.style.gap = '10px';
        nightCheck.style.width = '20px';
        nightCheck.style.minHeight = '20px';
        nightWrap.append(nightCheck, el('span', '', tr('Włącz automatyczną ciszę nocną (21:30 – 06:30)', 'Enable automatic bedtime quiet hours (21:30 – 06:30)')));

        const submitBtn = el('button', 'hub-btn hub-btn-primary', tr('Utwórz profil osoby', 'Create person profile'));
        submitBtn.type = 'submit';

        form.append(errSlot, presetField, nameField, nightWrap, submitBtn);
        form.addEventListener('submit', async event => {
            event.preventDefault();
            errSlot.replaceChildren();
            submitBtn.disabled = true;
            try {
                const displayName = nameInput.value.trim();
                const res = await ctx.hubApi.createPerson({ displayName, preset });
                const username = res.user?.username;
                if (username && nightCheck.checked) {
                    await api.put('/internet-access/rules', {
                        scope: 'user',
                        target: username,
                        mode: 'block_all',
                        profiles: [],
                        services: [],
                        schedule: buildWeeklySchedule(new Set(WEEKDAYS.map(w => w[0])), '21:30', '06:30'),
                        learn: false,
                        enabled: true,
                        note: tr(`Cisza nocna (${displayName})`, `Quiet night (${displayName})`),
                    });
                }
                await refreshAll();
                toast(tr(`Utworzono profil: ${res.user?.display_name || displayName}`, `Created profile: ${res.user?.display_name || displayName}`));
                if (username) openProfile('user', username, { replace: true });
            } catch (err) {
                errSlot.replaceChildren(errorBox(err.message || tr('Nie udało się utworzyć profilu.', 'Could not create profile.')));
                submitBtn.disabled = false;
            }
        });

        body.replaceChildren(form);
    }

    function renderMoveZoneWizard(ctx, preselectedMac = null) {
        const { body, tr, state, api, refreshAll, toast, closeSheet } = ctx;
        const form = el('form', 'hub-sheet-section');
        const errSlot = el('div');

        const devField = el('div', 'hub-field');
        const devId = 'hub-wiz-move-dev';
        const devLabel = el('label', '', tr('Wybierz urządzenie do przeniesienia', 'Select device to move'));
        devLabel.htmlFor = devId;
        const devSelect = el('select');
        devSelect.id = devId;
        for (const d of state.devices || []) {
            const opt = new Option(`${d.name || d.mac_address} (${ctx.zoneLabel(d.zone)})`, d.mac_address);
            devSelect.append(opt);
        }
        if (preselectedMac) devSelect.value = preselectedMac;
        devField.append(devLabel, devSelect);

        const currentDev = () => (state.devices || []).find(d => d.mac_address === devSelect.value);
        let targetZone = currentDev()?.zone === 'quarantine' ? 'trusted' : 'iot';

        const zoneField = el('div', 'hub-field');
        zoneField.append(el('label', '', tr('Docelowa strefa bezpieczeństwa', 'Target security zone')));
        const zoneGrid = el('div', 'hub-option-cards');
        const zoneCards = [];
        for (const z of state.zones || []) {
            const zid = z.zone_id || z.id;
            const card = btn('', 'hub-option-card' + (zid === targetZone ? ' is-selected' : ''), () => {
                targetZone = zid;
                zoneCards.forEach(c => c.classList.toggle('is-selected', c === card));
            });
            card.append(el('strong', '', ctx.zoneLabel(zid)), el('small', '', ctx.zoneHint(zid)));
            zoneCards.push(card);
            zoneGrid.append(card);
        }
        zoneField.append(zoneGrid);

        const submitBtn = el('button', 'hub-btn hub-btn-primary', tr('Przenieś do wybranej strefy', 'Move to selected zone'));
        submitBtn.type = 'submit';

        form.append(errSlot, devField, zoneField, submitBtn);
        form.addEventListener('submit', async event => {
            event.preventDefault();
            errSlot.replaceChildren();
            submitBtn.disabled = true;
            try {
                const mac = devSelect.value;
                const dev = (state.devices || []).find(d => d.mac_address === mac);
                const previousZone = dev?.zone;
                const name = dev?.name || mac;
                await ctx.hubApi.assignZone(mac, targetZone);
                await refreshAll();
                const undoFn = previousZone
                    ? async () => {
                          await ctx.hubApi.assignZone(mac, previousZone);
                          await refreshAll();
                      }
                    : null;
                toast(
                    tr(`Przeniesiono ${name} do: ${ctx.zoneLabel(targetZone)}`, `Moved ${name} to: ${ctx.zoneLabel(targetZone)}`),
                    undoFn
                );
                closeSheet();
            } catch (err) {
                errSlot.replaceChildren(errorBox(err.message || tr('Nie udało się przenieść urządzenia.', 'Could not move device.')));
                submitBtn.disabled = false;
            }
        });

        body.replaceChildren(form);
    }

    function renderBlockSiteWizard(ctx, preselectedScope = null, prefill = {}) {
        const { body, tr, state, api, refreshAll, toast, closeSheet } = ctx;
        const form = el('form', 'hub-sheet-section');
        const errSlot = el('div');

        const domainField = el('div', 'hub-field');
        const domId = 'hub-wiz-domain';
        const domLabel = el('label', '', tr('Adres strony lub link (np. tiktok.com)', 'Website address or URL (e.g. tiktok.com)'));
        domLabel.htmlFor = domId;
        const domInput = el('input');
        domInput.type = 'text';
        domInput.id = domId;
        domInput.required = true;
        domInput.placeholder = tr('np. https://www.tiktok.com', 'e.g. https://www.tiktok.com');
        if (prefill?.domain) domInput.value = prefill.domain;
        domainField.append(domLabel, domInput);

        const presetsWrap = el('div', 'hub-field');
        presetsWrap.append(el('label', '', tr('Popularne serwisy (kliknij aby wypełnić)', 'Popular services (click to fill)')));
        const chipRow = el('div', 'hub-chip-group');
        for (const [domain, label] of SITE_PRESETS) {
            chipRow.append(btn(label, 'hub-chip', () => { domInput.value = domain; domInput.focus(); }));
        }
        presetsWrap.append(chipRow);

        const scopeField = el('div', 'hub-field');
        const scopeId = 'hub-wiz-domain-scope';
        const scopeLabel = el('label', '', tr('Kogo dotyczy blokada?', 'Who should this block apply to?'));
        scopeLabel.htmlFor = scopeId;
        const scopeSelect = el('select');
        scopeSelect.id = scopeId;
        scopeSelect.append(new Option(tr('Cały dom (wszystkie urządzenia)', 'Whole home (all devices)'), 'global:'));
        for (const z of state.zones || []) {
            const zid = z.zone_id || z.id;
            scopeSelect.append(new Option(`${tr('Strefa', 'Zone')}: ${ctx.zoneLabel(zid)}`, `zone:${zid}`));
        }
        for (const u of state.users || []) {
            scopeSelect.append(new Option(`${tr('Osoba', 'Person')}: ${u.display_name || u.username}`, `user:${u.username}`));
        }
        for (const d of state.devices || []) {
            scopeSelect.append(new Option(`${tr('Urządzenie', 'Device')}: ${d.name || d.mac_address}`, `device:${d.mac_address}`));
        }
        if (preselectedScope) scopeSelect.value = preselectedScope;
        if (!scopeSelect.value) {
            const pick = new Option(tr('Wybierz, kogo dotyczy…', 'Choose who it applies to…'), '');
            pick.disabled = true;
            scopeSelect.prepend(pick);
            scopeSelect.value = '';
        }
        scopeField.append(scopeLabel, scopeSelect);

        const noteField = el('div', 'hub-field');
        const noteId = 'hub-wiz-domain-note';
        const noteLabel = el('label', '', tr('Powód lub notatka (opcjonalnie)', 'Reason or note (optional)'));
        noteLabel.htmlFor = noteId;
        const noteInput = el('input');
        noteInput.type = 'text';
        noteInput.id = noteId;
        noteInput.placeholder = tr('np. Rozprasza podczas nauki', 'e.g. Distraction during homework');
        noteField.append(noteLabel, noteInput);

        const submitBtn = el('button', 'hub-btn hub-btn-danger', tr('Zablokuj stronę teraz', 'Block website now'));
        submitBtn.type = 'submit';

        form.append(errSlot, domainField, presetsWrap, scopeField, noteField, submitBtn);
        form.addEventListener('submit', async event => {
            event.preventDefault();
            errSlot.replaceChildren();
            submitBtn.disabled = true;
            try {
                const res = await ctx.hubApi.addSiteRule(domInput.value, 'blacklist', scopeSelect.value, noteInput.value.trim() || tr('Zablokowano w Centrum Domu', 'Blocked in Home Hub'));
                await refreshAll();
                ctx.siteRuleToast(res);
                closeSheet();
            } catch (err) {
                errSlot.replaceChildren(errorBox(err.message || tr('Wpisz poprawny adres domeny.', 'Enter a valid domain address.')));
                submitBtn.disabled = false;
            }
        });

        body.replaceChildren(form);
    }

    function renderPolicyRecipeWizard(ctx, initialRecipeId = 'night_quiet') {
        const { body, tr, state, api, refreshAll, toast, closeSheet } = ctx;
        const form = el('form', 'hub-sheet-section');
        const errSlot = el('div');

        let selectedRecipe = POLICY_RECIPES.find(r => r.id === initialRecipeId) || POLICY_RECIPES[0];
        let familyDuration = 60;
        let customMode = 'block_all';
        const customProfiles = new Set();

        const recipeField = el('div', 'hub-field');
        recipeField.append(el('label', '', tr('1. Wybierz gotowy scenariusz', '1. Pick a scenario')));
        const recipeGrid = el('div', 'hub-option-cards');
        const targetSelect = el('select');
        const startInput = el('input');
        const endInput = el('input');
        const scheduleBox = el('div', 'hub-form-grid');
        const familyBox = el('div', 'hub-field');
        const customModeBox = el('div', 'hub-field');
        const customProfBox = el('div', 'hub-field');
        const allowedBox = el('div', 'hub-field');
        const customSchedWrap = el('div', 'hub-field');
        const customSchedCheck = el('input');
        customSchedCheck.type = 'checkbox';
        customSchedCheck.checked = false;

        function syncAllowedList() {
            const shown = selectedRecipe.templateId
                ? [templateProfile(state.access, selectedRecipe.templateId)].filter(Boolean)
                : customProfBox.hidden ? [] : (state.access?.profiles || []).filter(p => customProfiles.has(p.profile_id));
            allowedBox.hidden = !shown.length;
            allowedBox.replaceChildren(
                el('label', '', tr('Co będzie dozwolone', 'What will be allowed')),
                ...shown.map(p => profileSummary(state.access, p, tr)),
                profilesLink(tr)
            );
        }

        function syncRecipeUI() {
            const isNight = selectedRecipe.id === 'night_quiet';
            const isFamily = selectedRecipe.id === 'family_break';
            const isCustom = selectedRecipe.id === 'custom_rule';
            familyBox.hidden = !isFamily;
            customModeBox.hidden = !isCustom;
            customProfBox.hidden = !(selectedRecipe.pickProfiles || (isCustom && customMode === 'allowlist'));
            customSchedWrap.hidden = !isCustom;
            syncAllowedList();
            scheduleBox.hidden = !(isNight || (isCustom && customSchedCheck.checked));
            if (selectedRecipe.defaultTarget) {
                targetSelect.value = `${selectedRecipe.defaultScope || 'zone'}:${selectedRecipe.defaultTarget}`;
            }
        }

        const recipeCards = [];
        for (const rec of POLICY_RECIPES) {
            const card = btn('', 'hub-option-card' + (rec.id === selectedRecipe.id ? ' is-selected' : ''), () => {
                selectedRecipe = rec;
                recipeCards.forEach(c => c.classList.toggle('is-selected', c === card));
                syncRecipeUI();
            });
            card.append(el('strong', '', tr(rec.titlePl, rec.titleEn)), el('small', '', tr(rec.descPl, rec.descEn)));
            recipeCards.push(card);
            recipeGrid.append(card);
        }
        recipeField.append(recipeGrid);

        const targetField = el('div', 'hub-field');
        const targetId = 'hub-wiz-policy-target';
        const targetLabel = el('label', '', tr('2. Kogo ma dotyczyć polityka?', '2. Who should this policy apply to?'));
        targetLabel.htmlFor = targetId;
        targetSelect.id = targetId;
        for (const u of state.users || []) {
            targetSelect.append(new Option(`${tr('Osoba', 'Person')}: ${u.display_name || u.username}`, `user:${u.username}`));
        }
        for (const z of state.zones || []) {
            const zid = z.zone_id || z.id;
            targetSelect.append(new Option(`${tr('Strefa', 'Zone')}: ${ctx.zoneLabel(zid)}`, `zone:${zid}`));
        }
        for (const d of state.devices || []) {
            targetSelect.append(new Option(`${tr('Urządzenie', 'Device')}: ${d.name || d.mac_address}`, `device:${d.mac_address}`));
        }
        targetField.append(targetLabel, targetSelect);

        familyBox.append(el('label', '', tr('Czas trwania przerwy', 'Break duration')));
        const famRow = el('div', 'hub-chip-group');
        const famBtns = [];
        for (const [mins, pl, en] of [[30, '30 minut', '30 mins'], [60, '1 godzina', '1 hour'], [120, '2 godziny', '2 hours'], [480, 'Do jutra', 'Until tomorrow']]) {
            const c = btn(tr(pl, en), 'hub-chip' + (mins === familyDuration ? ' is-active' : ''), () => {
                familyDuration = mins;
                famBtns.forEach(b => b.classList.toggle('is-active', b === c));
            });
            famBtns.push(c);
            famRow.append(c);
        }
        familyBox.append(famRow);

        customModeBox.append(el('label', '', tr('Tryb działania zasady', 'Rule action mode')));
        const modeGrid = el('div', 'hub-option-cards');
        const modeBtns = [];
        for (const [mId, pl, en] of [
            ['block_all', 'Zablokuj internet', 'Block internet'],
            ['allowlist', 'Tylko wybrane usługi', 'Approved services only'],
            ['allow_all', 'Pełny dostęp', 'Full access'],
        ]) {
            const c = btn('', 'hub-option-card' + (mId === customMode ? ' is-selected' : ''), () => {
                customMode = mId;
                modeBtns.forEach(x => x.classList.toggle('is-selected', x === c));
                syncRecipeUI();
            });
            c.append(el('strong', '', tr(pl, en)));
            modeBtns.push(c);
            modeGrid.append(c);
        }
        customModeBox.append(modeGrid);

        customProfBox.append(el('label', '', tr('Dozwolone profile usług', 'Allowed service profiles')));
        const customProfChips = el('div', 'hub-day-chips');
        for (const prof of (state.access?.profiles || [])) {
            const pid = prof.profile_id;
            const chip = btn(prof.name || pid, 'hub-chip', () => {
                if (customProfiles.has(pid)) customProfiles.delete(pid);
                else customProfiles.add(pid);
                chip.classList.toggle('is-active', customProfiles.has(pid));
                syncAllowedList();
            });
            customProfChips.append(chip);
        }
        customProfBox.append(customProfChips);
        if (!(state.access?.profiles || []).length) {
            const link = el('a', 'hub-link-btn', tr('Utwórz profil usług →', 'Create a service profile →'));
            link.href = '/admin/internet-access';
            customProfBox.append(el('p', 'hub-muted', tr('Router nie ma jeszcze żadnego profilu. Profil to lista usług, z którymi urządzenie może się łączyć.', 'The router has no profile yet. A profile lists the services a device may reach.')), link);
        }

        const customSchedLabel = el('label', 'hub-check-row');
        customSchedLabel.append(customSchedCheck, el('span', '', tr('Ogranicz do wybranych godzin codziennie', 'Limit to daily hours')));
        customSchedCheck.addEventListener('change', syncRecipeUI);
        customSchedWrap.append(customSchedLabel);

        startInput.type = 'time';
        startInput.value = '21:30';
        endInput.type = 'time';
        endInput.value = '06:30';
        const f1 = el('div', 'hub-field');
        f1.append(el('label', '', tr('Początek blokady (godz.)', 'Start time')), startInput);
        const f2 = el('div', 'hub-field');
        f2.append(el('label', '', tr('Koniec blokady (rano)', 'End time')), endInput);
        scheduleBox.append(f1, f2);

        const noteField = el('div', 'hub-field');
        const noteInput = el('input');
        noteInput.type = 'text';
        noteInput.placeholder = tr('Opcjonalna nazwa zasady…', 'Optional policy note…');
        noteField.append(el('label', '', tr('Nazwa lub notatka', 'Label or note')), noteInput);

        const submitBtn = el('button', 'hub-btn hub-btn-primary', tr('Włącz tę politykę', 'Activate policy'));
        submitBtn.type = 'submit';

        syncRecipeUI();
        form.append(errSlot, recipeField, targetField, familyBox, customModeBox, customProfBox, allowedBox, customSchedWrap, scheduleBox, noteField, submitBtn);
        form.addEventListener('submit', async event => {
            event.preventDefault();
            errSlot.replaceChildren();
            const effMode = selectedRecipe.id === 'custom_rule' ? customMode : selectedRecipe.mode;
            const picksProfiles = selectedRecipe.id === 'custom_rule' || selectedRecipe.pickProfiles;
            let effProfiles = effMode === 'allowlist' && picksProfiles ? [...customProfiles] : [];
            if (effMode === 'allowlist' && picksProfiles && effProfiles.length === 0) {
                errSlot.replaceChildren(errorBox(tr('Wybierz co najmniej jeden profil usług dla trybu „Tylko wybrane”.', 'Choose at least one service profile for allowlist mode.')));
                return;
            }
            submitBtn.disabled = true;
            try {
                const splitIdx = targetSelect.value.indexOf(':');
                const scope = targetSelect.value.slice(0, splitIdx);
                const rawTarget = targetSelect.value.slice(splitIdx + 1);
                const target = scope === 'device' ? rawTarget.toLowerCase() : rawTarget;
                let schedule = null;
                let autoNote = tr(selectedRecipe.titlePl, selectedRecipe.titleEn);
                if (selectedRecipe.id === 'night_quiet' || (selectedRecipe.id === 'custom_rule' && customSchedCheck.checked)) {
                    schedule = buildWeeklySchedule(
                        new Set(WEEKDAYS.map(w => w[0])),
                        startInput.value.trim() || '21:30',
                        endInput.value.trim() || '06:30'
                    );
                } else if (selectedRecipe.id === 'family_break') {
                    const timed = buildTimedPauseSchedule(familyDuration);
                    schedule = timed.schedule;
                    autoNote = tr(`Przerwa rodzinna do ${timed.untilLabel}`, `Family break until ${timed.untilLabel}`);
                }
                if (selectedRecipe.templateId) {
                    let profile = templateProfile(state.access, selectedRecipe.templateId);
                    if (!profile) throw new Error(tr('Router nie ma listy stron do nauki. Utwórz profil i wybierz go w „Własna zasada dostępu”.', 'The router has no learning list. Create a profile and pick it under "Custom access rule".'));
                    if (!profile.profile_id) {
                        const { id, name, description, domains, cidrs, ports } = profile;
                        profile = (await api.post('/internet-access/profiles', { template_id: id, name, description, domains, cidrs, ports })).profile;
                    }
                    effProfiles = [profile.profile_id];
                }
                await api.put('/internet-access/rules', {
                    scope,
                    target,
                    mode: effMode,
                    profiles: effProfiles,
                    services: [],
                    schedule,
                    learn: false,
                    enabled: true,
                    note: noteInput.value.trim() || autoNote,
                });
                await refreshAll();
                toast(tr(`Włączono politykę: ${selectedRecipe.titlePl}`, `Activated policy: ${selectedRecipe.titleEn}`));
                closeSheet();
            } catch (err) {
                errSlot.replaceChildren(errorBox(err.message || tr('Nie udało się zapisać polityki.', 'Could not save policy.')));
                submitBtn.disabled = false;
            }
        });

        body.replaceChildren(form);
    }

    function renderQuickPauseWizard(ctx) {
        const { body, tr, state, api, refreshAll, toast } = ctx;
        const container = el('div', 'hub-clean-list');

        let duration = 60;
        let searchQuery = '';
        const durSection = el('section', 'hub-sheet-section');
        const expert = Boolean(ctx.expert);
        durSection.append(el('h3', '', expert
            ? tr('Czas trwania pauzy przy wstrzymaniu', 'Pause duration when blocking')
            : tr('1. Na jak długo?', '1. For how long?')));
        const durRow = el('div', 'hub-chip-group');
        const durBtns = [];
        for (const [mins, pl, en] of [[30, '30 minut', '30 mins'], [60, '1 godzina', '1 hour'], [480, 'Do jutra', 'Until tomorrow'], [null, 'Do odwołania', 'Until resumed']]) {
            const c = btn(tr(pl, en), 'hub-chip' + (mins === duration ? ' is-active' : ''), () => {
                duration = mins;
                durBtns.forEach(b => b.classList.toggle('is-active', b === c));
            });
            durBtns.push(c);
            durRow.append(c);
        }
        const searchInput = el('input');
        searchInput.type = 'search';
        searchInput.placeholder = tr('Filtruj osobę lub urządzenie…', 'Filter person or device…');
        durSection.append(durRow, searchInput);

        const peopleSec = el('section', 'hub-sheet-section');
        const devSec = el('section', 'hub-sheet-section');

        function renderLists() {
            const q = searchQuery.trim().toLowerCase();
            const people = (state.users || [])
                .filter(u => expert || (u.status !== 'disabled' && !['admin', 'guest', 'contractor'].includes(ctx.userPreset?.(u))))
                .filter(u => !q || String(u.display_name || u.username).toLowerCase().includes(q));
            const devices = (state.devices || []).filter(d => !q || [d.name, d.ip_address, d.mac_address].some(v => String(v || '').toLowerCase().includes(q)));

            peopleSec.replaceChildren(el('h3', '', expert
                ? `${tr('Domownicy', 'People')} (${people.length})`
                : tr('2. Komu wstrzymać internet?', '2. Whose internet should pause?')));
            if (!people.length) {
                peopleSec.append(el('p', 'hub-muted', tr('Brak pasujących domowników.', 'No matching people.')));
            } else {
                for (const u of people) {
                    const paused = Boolean(u.internet_paused);
                    const row = el('div', 'hub-list-row');
                    const main = el('div', 'hub-list-row-main');
                    main.append(
                        el('strong', '', u.display_name || u.username),
                        el('small', '', paused ? tr('Internet wstrzymany', 'Internet paused') : tr('Ma dostęp do internetu', 'Internet active'))
                    );
                    const toggle = btn(
                        paused ? tr('Wznów internet', 'Resume') : tr('Wstrzymaj', 'Pause'),
                        'hub-btn hub-btn-sm ' + (paused ? 'hub-btn-ok' : 'hub-btn-danger'),
                        async () => {
                            toggle.disabled = true;
                            try {
                                await ctx.toggleUserInternet(u, !paused, paused ? null : duration);
                                renderQuickPauseWizard(ctx);
                            } catch (err) {
                                toast(err?.message || tr('Nie udało się zmienić stanu.', 'Could not update state.'));
                                toggle.disabled = false;
                            }
                        }
                    );
                    row.append(main, toggle);
                    peopleSec.append(row);
                }
            }

            devSec.replaceChildren(el('h3', '', `${tr('Urządzenia (szybka blokada)', 'Devices (instant block)')} (${devices.length})`));
            if (!expert && !q) {
                devSec.append(el('p', 'hub-muted', tr('Chcesz zablokować jedno urządzenie? Wpisz jego nazwę w polu wyszukiwania powyżej.', 'Want to block a single device? Type its name in the search box above.')));
            } else if (!devices.length) {
                devSec.append(el('p', 'hub-muted', tr('Brak pasujących urządzeń.', 'No matching devices.')));
            } else {
                for (const d of devices) {
                    const blocked = Boolean(d.blocked);
                    const row = el('div', 'hub-list-row');
                    const main = el('div', 'hub-list-row-main');
                    main.append(
                        el('strong', '', d.name || d.mac_address),
                        el('small', '', expert ? `${ctx.zoneLabel(d.zone)} · ${d.ip_address || ''}` : ctx.zoneLabel(d.zone))
                    );
                    const toggle = btn(
                        blocked ? tr('Odblokuj', 'Unblock') : tr('Zablokuj', 'Block'),
                        'hub-btn hub-btn-sm ' + (blocked ? 'hub-btn-ok' : 'hub-btn-danger'),
                        async () => {
                            toggle.disabled = true;
                            try {
                                const span = !duration ? 'permanent' : duration <= 60 ? '1h' : duration <= 1440 ? '24h' : 'permanent';
                                await (blocked ? ctx.hubApi.unblockDevice(d.mac_address) : ctx.hubApi.blockDevice(d.mac_address, { duration: span }));
                                await refreshAll();
                                const spanLabel = { '1h': tr('na 1 godz.', 'for 1 hour'), '24h': tr('na dobę', 'for a day'), permanent: tr('do odwołania', 'until undone') }[span];
                                toast(blocked ? tr(`Odblokowano: ${d.name}`, `Unblocked: ${d.name}`) : tr(`Zablokowano ${spanLabel}: ${d.name}`, `Blocked ${spanLabel}: ${d.name}`));
                                renderQuickPauseWizard(ctx);
                            } catch (err) {
                                toast(err?.message || tr('Nie udało się zablokować urządzenia.', 'Could not update device.'));
                                toggle.disabled = false;
                            }
                        }
                    );
                    row.append(main, toggle);
                    devSec.append(row);
                }
            }
        }

        searchInput.addEventListener('input', () => {
            searchQuery = searchInput.value;
            renderLists();
        });
        renderLists();

        container.append(durSection, peopleSec, devSec);
        body.replaceChildren(container);
    }

    const WEEKDAYS = [
        ['monday', 'mon', 'Pn', 'Mon'],
        ['tuesday', 'tue', 'Wt', 'Tue'],
        ['wednesday', 'wed', 'Śr', 'Wed'],
        ['thursday', 'thu', 'Cz', 'Thu'],
        ['friday', 'fri', 'Pt', 'Fri'],
        ['saturday', 'sat', 'Sb', 'Sat'],
        ['sunday', 'sun', 'Nd', 'Sun'],
    ];

    function extractScheduleFields(schedule) {
        const out = { enabled: false, days: new Set(['monday', 'tuesday', 'wednesday', 'thursday', 'friday']), start: '21:30', end: '06:30' };
        if (!schedule || typeof schedule !== 'object') return out;
        out.enabled = true;

        if (Array.isArray(schedule.days)) {
            const mapped = new Set();
            for (const raw of schedule.days) {
                const key = String(raw).toLowerCase();
                const found = WEEKDAYS.find(w => w[0] === key || w[1] === key);
                if (found) mapped.add(found[0]);
            }
            if (mapped.size) out.days = mapped;
            if (schedule.start) out.start = schedule.start;
            if (schedule.end) out.end = schedule.end;
            return out;
        }

        const activeDays = new Set();
        let sampleSlots = null;
        for (const [full] of WEEKDAYS) {
            const slots = schedule[full];
            if (Array.isArray(slots) && slots.length) {
                activeDays.add(full);
                if (!sampleSlots) sampleSlots = slots;
            }
        }
        if (activeDays.size) out.days = activeDays;
        if (sampleSlots && sampleSlots.length) {
            if (
                sampleSlots.length === 2
                && sampleSlots[0].start === '00:00'
                && sampleSlots[1].end === '23:59'
            ) {
                out.start = sampleSlots[1].start || '22:00';
                out.end = sampleSlots[0].end || '06:00';
            } else {
                out.start = sampleSlots[0].start || '08:00';
                out.end = sampleSlots.at(-1).end || '17:00';
            }
        }
        return out;
    }

    function buildWeeklySchedule(daysSet, start, end) {
        const s = start || '21:30';
        const e = end || '06:30';
        const slots = s <= e
            ? [{ start: s, end: e }]
            : [{ start: '00:00', end: e }, { start: s, end: '23:59' }];
        const sched = { timezone: (typeof window !== 'undefined' && window.GADNET_TIMEZONE) || 'Europe/Warsaw' };
        for (const [full] of WEEKDAYS) {
            sched[full] = daysSet.has(full) ? slots.map(item => ({ ...item })) : [];
        }
        return sched;
    }

    function buildTimedPauseSchedule(durationMinutes) {
        const tz = (typeof window !== 'undefined' && window.GADNET_TIMEZONE) || 'Europe/Warsaw';
        const mins = Math.max(5, Math.min(24 * 60 - 5, Number(durationMinutes) || 60));
        const now = new Date();
        const end = new Date(now.getTime() + mins * 60_000);
        const weekdayMap = {
            monday: 'monday', tuesday: 'tuesday', wednesday: 'wednesday',
            thursday: 'thursday', friday: 'friday', saturday: 'saturday', sunday: 'sunday',
        };
        const fmtParts = dt => {
            const parts = new Intl.DateTimeFormat('en-US', {
                timeZone: tz,
                weekday: 'long',
                hour: '2-digit',
                minute: '2-digit',
                hourCycle: 'h23',
            }).formatToParts(dt);
            const byType = Object.fromEntries(parts.map(p => [p.type, p.value]));
            const day = weekdayMap[String(byType.weekday || '').toLowerCase()] || 'monday';
            const hh = String(byType.hour || '00').padStart(2, '0');
            const mm = String(byType.minute || '00').padStart(2, '0');
            return { day, hhmm: `${hh === '24' ? '00' : hh}:${mm}` };
        };
        const s = fmtParts(now);
        const e = fmtParts(end);
        const sched = { timezone: tz };
        for (const [full] of WEEKDAYS) sched[full] = [];
        if (s.day === e.day && s.hhmm <= e.hhmm) {
            sched[s.day] = [{ start: s.hhmm, end: e.hhmm }];
        } else {
            sched[s.day] = [{ start: s.hhmm, end: '23:59' }];
            sched[e.day] = [{ start: '00:00', end: e.hhmm }];
        }
        return { schedule: sched, untilLabel: e.hhmm };
    }

    function formatDayGroupLabel(dayList, tr) {
        const set = new Set(dayList);
        if (set.size === 7) return tr('Codziennie', 'Every day');
        if (set.size === 5 && ['monday', 'tuesday', 'wednesday', 'thursday', 'friday'].every(d => set.has(d))) {
            return tr('Pn–Pt', 'Mon–Fri');
        }
        if (set.size === 2 && set.has('saturday') && set.has('sunday')) {
            return tr('Weekend', 'Weekends');
        }
        return WEEKDAYS.filter(w => set.has(w[0])).map(w => tr(w[2], w[3])).join(', ');
    }

    function formatScheduleSummary(schedule, tr) {
        if (!schedule || typeof schedule !== 'object') {
            return tr('Cały czas (bez limitu godzin)', 'Always active (no schedule)');
        }
        if (Array.isArray(schedule.days)) {
            const info = extractScheduleFields(schedule);
            return `${formatDayGroupLabel([...info.days], tr)} · ${info.start}–${info.end}`;
        }
        const byRange = new Map();
        for (const [full] of WEEKDAYS) {
            const slots = schedule[full];
            if (!Array.isArray(slots) || !slots.length) continue;
            const sig = (slots.length === 2 && slots[0].start === '00:00' && slots[1].end === '23:59')
                ? `${slots[1].start}–${slots[0].end}`
                : slots.map(s => `${s.start}–${s.end}`).join(', ');
            if (!byRange.has(sig)) byRange.set(sig, []);
            byRange.get(sig).push(full);
        }
        if (!byRange.size) return tr('Cały czas (bez limitu godzin)', 'Always active (no schedule)');
        return [...byRange.entries()]
            .map(([sig, days]) => `${formatDayGroupLabel(days, tr)} ${sig}`)
            .join(' · ');
    }

    function renderEditRuleWizard(ctx, ruleId) {
        const { body, tr, state, api, refreshAll, toast, closeSheet } = ctx;
        const rule = (state.access?.rules || []).find(r => r.rule_id === ruleId);
        if (!rule) {
            body.replaceChildren(el('p', 'hub-muted', tr('Nie znaleziono wskazanej polityki dostępu.', 'Could not find this access policy.')));
            return;
        }

        const form = el('form', 'hub-sheet-section');
        const errSlot = el('div');

        const noteField = el('div', 'hub-field');
        const noteInput = el('input');
        noteInput.type = 'text';
        noteInput.value = rule.note || '';
        noteInput.placeholder = tr('np. Cisza nocna, Nauka szkolna, Limit wieczorny…', 'e.g. Bedtime, School focus, Evening cap…');
        noteField.append(el('label', '', tr('1. Nazwa lub opis polityki', '1. Policy name or note')), noteInput);

        const targetField = el('div', 'hub-field');
        const targetSelect = el('select');
        for (const u of state.users || []) {
            targetSelect.append(new Option(`${tr('Domownik', 'Person')}: ${u.display_name || u.username}`, `user:${u.username}`));
        }
        for (const z of state.zones || []) {
            const zid = z.zone_id || z.id;
            targetSelect.append(new Option(`${tr('Strefa', 'Zone')}: ${ctx.zoneLabel(zid)}`, `zone:${zid}`));
        }
        for (const d of state.devices || []) {
            targetSelect.append(new Option(`${tr('Urządzenie', 'Device')}: ${d.name || d.mac_address}`, `device:${d.mac_address}`));
        }
        let currentKey = `${rule.scope}:${rule.target}`;
        if (rule.scope === 'device') {
            const matchedDev = (state.devices || []).find(
                d => String(d.mac_address || '').toLowerCase() === String(rule.target || '').toLowerCase()
            );
            if (matchedDev) currentKey = `device:${matchedDev.mac_address}`;
        }
        if (![...targetSelect.options].some(o => o.value === currentKey)) {
            targetSelect.append(new Option(`${rule.scope}: ${rule.target}`, currentKey));
        }
        targetSelect.value = currentKey;
        targetField.append(el('label', '', tr('2. Kogo lub czego dotyczy?', '2. Applies to')), targetSelect);

        let selectedMode = rule.mode || 'block_all';
        const modeField = el('div', 'hub-field');
        modeField.append(el('label', '', tr('3. Co ma robić ta zasada?', '3. Action mode')));
        const modeGrid = el('div', 'hub-option-cards');
        const modeDefs = [
            ['block_all', tr('Zablokuj internet', 'Block internet'), tr('Całkowicie odcina dostęp w wybranym czasie', 'Blocks all internet traffic while active')],
            ['allowlist', tr('Tylko wybrane usługi', 'Approved services only'), tr('Przepuszcza wyłącznie zaznaczone kategorie poniżej', 'Allows only checked service profiles')],
            ['allow_all', tr('Pełny dostęp', 'Full access'), tr('Pozwala na cały ruch bez blokad harmonogramu', 'Allows full unrestricted access')],
        ];
        const profBox = el('div', 'hub-field');
        const syncModeUI = () => {
            profBox.hidden = selectedMode !== 'allowlist';
        };
        const modeCards = [];
        for (const [mId, mTitle, mDesc] of modeDefs) {
            const c = btn('', 'hub-option-card' + (selectedMode === mId ? ' is-selected' : ''), () => {
                selectedMode = mId;
                modeCards.forEach(x => x.classList.toggle('is-selected', x === c));
                syncModeUI();
            });
            c.append(el('strong', '', mTitle), el('small', '', mDesc));
            modeCards.push(c);
            modeGrid.append(c);
        }
        modeField.append(modeGrid);

        const selectedProfiles = new Set(rule.profiles || []);
        profBox.append(el('label', '', tr('Dozwolone profile usług (dla trybu „Tylko wybrane”)', 'Allowed service profiles')));
        const profChips = el('div', 'hub-day-chips');
        for (const prof of (state.access?.profiles || [])) {
            const pid = prof.profile_id;
            const chip = btn(prof.name || pid, 'hub-chip' + (selectedProfiles.has(pid) ? ' is-active' : ''), () => {
                if (selectedProfiles.has(pid)) selectedProfiles.delete(pid);
                else selectedProfiles.add(pid);
                chip.classList.toggle('is-active', selectedProfiles.has(pid));
            });
            profChips.append(chip);
        }
        profBox.append(profChips);
        syncModeUI();

        const schedParsed = extractScheduleFields(rule.schedule);
        const schedField = el('div', 'hub-field');
        const schedToggleLabel = el('label', 'hub-check-row');
        const schedToggle = el('input');
        schedToggle.type = 'checkbox';
        schedToggle.checked = schedParsed.enabled;
        schedToggleLabel.append(schedToggle, el('span', '', tr('Ogranicz działanie do wybranych dni i godzin', 'Restrict to specific days and hours')));

        const schedDetails = el('div', 'hub-clean-list');
        schedDetails.hidden = !schedParsed.enabled;

        const dayChipsWrap = el('div', 'hub-day-chips');
        const dayBtns = new Map();
        for (const [full, , lblPl, lblEn] of WEEKDAYS) {
            const c = btn(tr(lblPl, lblEn), 'hub-chip' + (schedParsed.days.has(full) ? ' is-active' : ''), () => {
                if (schedParsed.days.has(full)) schedParsed.days.delete(full);
                else schedParsed.days.add(full);
                c.classList.toggle('is-active', schedParsed.days.has(full));
            });
            dayBtns.set(full, c);
            dayChipsWrap.append(c);
        }
        const presetRow = el('div', 'hub-list-row-actions');
        const setDaysPreset = days => {
            schedParsed.days.clear();
            for (const d of days) schedParsed.days.add(d);
            for (const [k, b] of dayBtns) b.classList.toggle('is-active', schedParsed.days.has(k));
        };
        presetRow.append(
            btn(tr('Dni robocze (Pn–Pt)', 'Weekdays'), 'hub-btn hub-btn-xs hub-btn-ghost', () => setDaysPreset(['monday', 'tuesday', 'wednesday', 'thursday', 'friday'])),
            btn(tr('Cały tydzień', 'All week'), 'hub-btn hub-btn-xs hub-btn-ghost', () => setDaysPreset(WEEKDAYS.map(w => w[0])))
        );

        const timePair = el('div', 'hub-time-pair');
        const startInput = el('input');
        startInput.type = 'time';
        startInput.value = schedParsed.start;
        const endInput = el('input');
        endInput.type = 'time';
        endInput.value = schedParsed.end;
        const fStart = el('div', 'hub-field');
        fStart.append(el('label', '', tr('Godzina startu', 'Start time')), startInput);
        const fEnd = el('div', 'hub-field');
        fEnd.append(el('label', '', tr('Godzina końca', 'End time')), endInput);
        timePair.append(fStart, fEnd);

        schedToggle.addEventListener('change', () => {
            schedDetails.hidden = !schedToggle.checked;
        });
        schedDetails.append(dayChipsWrap, presetRow, timePair);
        schedField.append(schedToggleLabel, schedDetails);

        const activeLabel = el('label', 'hub-check-row');
        const activeCheck = el('input');
        activeCheck.type = 'checkbox';
        activeCheck.checked = rule.enabled !== false;
        activeLabel.append(activeCheck, el('span', '', tr('Polityka aktywna (włączona)', 'Policy active (enabled)')));

        const submitBtn = el('button', 'hub-btn hub-btn-primary', tr('Zapisz zmiany polityki', 'Save policy changes'));
        submitBtn.type = 'submit';

        form.append(errSlot, noteField, targetField, modeField, profBox, schedField, activeLabel, submitBtn);
        form.addEventListener('submit', async event => {
            event.preventDefault();
            errSlot.replaceChildren();
            if (schedToggle.checked && schedParsed.days.size === 0) {
                errSlot.replaceChildren(errorBox(tr('Wybierz przynajmniej jeden dzień tygodnia lub wyłącz harmonogram.', 'Select at least one weekday or disable the schedule.')));
                return;
            }
            const nextServices = selectedMode === 'games_vod' ? (rule.services || []) : [];
            if (selectedMode === 'allowlist' && selectedProfiles.size === 0 && nextServices.length === 0) {
                errSlot.replaceChildren(errorBox(tr('Wybierz co najmniej jeden profil usług lub wybierz tryb blokady internetu.', 'Choose at least one service profile, or switch to Block internet.')));
                return;
            }
            submitBtn.disabled = true;
            try {
                const splitIdx = targetSelect.value.indexOf(':');
                const scope = targetSelect.value.slice(0, splitIdx);
                const rawTarget = targetSelect.value.slice(splitIdx + 1);
                const target = scope === 'device' ? rawTarget.toLowerCase() : rawTarget;
                const schedule = schedToggle.checked
                    ? buildWeeklySchedule(schedParsed.days, startInput.value, endInput.value)
                    : null;
                const prevTarget = rule.scope === 'device' ? String(rule.target || '').toLowerCase() : rule.target;
                const targetChanged = scope !== rule.scope || target !== prevTarget;
                await api.put('/internet-access/rules', {
                    scope,
                    target,
                    mode: selectedMode,
                    profiles: selectedMode === 'allowlist' ? [...selectedProfiles] : [],
                    services: nextServices,
                    schedule,
                    learn: Boolean(rule.learn),
                    enabled: activeCheck.checked,
                    note: noteInput.value.trim(),
                });
                if (targetChanged && rule.rule_id) {
                    await api.del(`/internet-access/rules/${encodeURIComponent(rule.rule_id)}`);
                }
                await refreshAll();
                toast(tr('Zapisano zmiany w polityce dostępu', 'Saved access policy changes'));
                closeSheet();
            } catch (err) {
                errSlot.replaceChildren(errorBox(err.message || tr('Nie udało się zapisać zmian.', 'Could not save policy changes.')));
                submitBtn.disabled = false;
            }
        });

        body.replaceChildren(form);
    }

    const macOf = d => String(d.mac_address || '').trim().toLowerCase();
    const zoneIdOf = z => z.zone_id || z.id;

    function renderTargetSheet(ctx, { container, intro, extra = [], control, more, dirty, save, reload, onRefresh = () => {} }) {
        const { tr, state, toast, zoneLabel } = ctx;
        const updates = [onRefresh];
        const row = (kind, item, name, sub) => {
            const { node, update } = control(kind, item, name);
            const note = el('small');
            updates.push(() => {
                note.textContent = [sub, update()].filter(Boolean).join(' · ');
                note.hidden = !note.textContent;
            });
            return el('div', 'hub-shield-row', el('div', '', el('strong', '', name), note), node);
        };
        const ownerName = username => {
            const user = (state.users || []).find(u => u.username === username);
            return user?.display_name || username || '';
        };
        const section = (title, rows) => (rows.length
            ? el('section', 'hub-sheet-section', el('h3', '', title), el('div', 'hub-shield-people', ...rows)) : null);
        const devices = ctx.householdDevices();
        const deviceRows = devices.map(d => row('device', d, d.name || d.mac_address, ownerName(d.owner) || zoneLabel(d.zone)));
        const deviceSec = section(tr('Urządzenia', 'Devices'), deviceRows);
        if (deviceRows.length > 8) {
            const search = el('input');
            search.type = 'search';
            search.placeholder = tr('Szukaj urządzenia…', 'Search devices…');
            search.setAttribute('aria-label', tr('Szukaj urządzenia', 'Search devices'));
            search.addEventListener('input', () => {
                const q = search.value.trim().toLowerCase();
                devices.forEach((d, i) => {
                    deviceRows[i].hidden = Boolean(q) && ![d.name, ownerName(d.owner), d.ip_address, d.mac_address]
                        .some(v => String(v || '').toLowerCase().includes(q));
                });
            });
            deviceSec.querySelector('h3').after(search);
        }
        const people = (state.users || []).filter(u => u.status !== 'disabled').map(u =>
            row('user', u, u.display_name || u.username, `${tr('Urządzenia', 'Devices')}: ${devices.filter(d => d.owner === u.username).length}`));
        const zoneRows = (state.zones || []).map(z => row('zone', z, zoneLabel(zoneIdOf(z)), ''));

        const errSlot = el('div');
        errSlot.setAttribute('role', 'alert');
        const saveBtn = btn(tr('Zapisz', 'Save'), 'hub-btn hub-btn-primary', async () => {
            saveBtn.disabled = true;
            saveBtn.textContent = tr('Zapisuję…', 'Saving…');
            errSlot.replaceChildren();
            container.inert = true;
            try {
                await save();
                toast(tr('Zapisano ustawienia', 'Settings saved'));
                if (container.isConnected) await reload();
            } catch (err) {
                errSlot.replaceChildren(errorBox(err?.message || tr('Nie udało się zapisać.', 'Could not save.')));
            } finally {
                container.inert = false;
                saveBtn.textContent = tr('Zapisz', 'Save');
                refresh();
            }
        });
        const refresh = () => {
            updates.forEach(fn => fn());
            saveBtn.disabled = !dirty();
        };
        container.replaceChildren(...[
            el('p', 'hub-muted', intro),
            el('section', 'hub-sheet-section',
                row('home', null, tr('Cały dom', 'Whole home'), tr('Każde urządzenie, także nowe', 'Every device, new ones too')), ...extra),
            deviceSec,
            section(tr('Osoby', 'People'), people),
            zoneRows.length ? el('section', 'hub-sheet-section',
                el('details', 'hub-shield-devices', el('summary', '', `${tr('Strefy', 'Zones')} (${zoneRows.length})`), ...zoneRows)) : null,
            el('div', 'hub-sheet-save', errSlot,
                btn(more.label, 'hub-btn hub-btn-sm hub-btn-ghost', () => ctx.openPanelPage(more.href)), saveBtn),
        ].filter(Boolean));
        refresh();
        return refresh;
    }

    function loadTargetSheet(ctx, load, draw) {
        const { body, tr } = ctx;
        const container = el('div', 'hub-clean-list');
        const reload = async () => draw(container, await load(), reload);
        const open = () => {
            container.replaceChildren(el('p', 'hub-muted', tr('Wczytuję ustawienia…', 'Loading settings…')));
            reload().catch(err => container.replaceChildren(
                errorBox(err?.message || tr('Nie udało się wczytać ustawień.', 'Could not load the settings.')),
                btn(tr('Spróbuj ponownie', 'Try again'), 'hub-btn hub-btn-sm', open)));
        };
        body.replaceChildren(container);
        open();
    }

    const REVIEW_FEATURES = {
        upload_rate_mibps: ['wysyłanie', 'upload'],
        upload_rate: ['wysyłanie', 'upload'],
        download_rate_mibps: ['pobieranie', 'download'],
        connections: ['aktywne połączenia', 'active connections'],
        connections_per_second: ['nowe połączenia', 'new connections'],
        destinations: ['liczba adresów docelowych', 'number of destinations'],
    };
    const REVIEW_SERVICE_KINDS = {
        cloud_storage: ['dysk w chmurze', 'cloud storage'],
        backup: ['kopia zapasowa', 'backup'],
        video_call: ['rozmowy wideo', 'video calls'],
        video_upload: ['wysyłanie filmów', 'video upload'],
        streaming: ['transmisja na żywo', 'live streaming'],
        developer: ['usługi dla programistów', 'developer services'],
        printer_cloud: ['chmura drukarek 3D', '3D printer cloud'],
    };

    function renderEventReview(ctx, review, { withAction = true, router = false } = {}) {
        const { tr } = ctx;
        const pct = v => `${Math.round((Number(v) || 0) * 100)}%`;
        const country = code => {
            if (!code) return '';
            try {
                return new Intl.DisplayNames([document.documentElement.lang || 'en'], { type: 'region' }).of(code) || code;
            } catch {
                return code;
            }
        };
        const feature = f => {
            const name = String(f || '');
            const [scope, ...rest] = name.split('_');
            const scoped = ['internet', 'local'].includes(scope);
            const pair = REVIEW_FEATURES[scoped ? rest.join('_') : name];
            if (!pair) return name;
            if (!scoped) return tr(pair[0], pair[1]);
            return scope === 'internet'
                ? tr(`${pair[0]} do internetu`, `internet ${pair[1]}`)
                : tr(`${pair[0]} w sieci domowej`, `local ${pair[1]}`);
        };
        const kind = k => (REVIEW_SERVICE_KINDS[k] ? tr(...REVIEW_SERVICE_KINDS[k]) : '');
        const line = r => {
            switch (r.code) {
            case 'rules_agree': return tr('Osobna reguła routera też zgłosiła to urządzenie w tym samym czasie.',
                'A separate router rule flagged this device at the same time.');
            case 'other_alerts': return tr(`To urządzenie ma jeszcze poważne zdarzenia: ${r.count}.`,
                `This device has other serious events: ${r.count}.`);
            case 'router_acted': return tr('Router już zablokował to urządzenie.', 'The router has already blocked this device.');
            case 'known_service': return tr(`${pct(r.share)} wysłanych danych trafiło do ${r.service} (${kind(r.kind)}).`,
                `${pct(r.share)} of the uploaded data went to ${r.service} (${kind(r.kind)}).`);
            case 'unknown_destination': return tr(`${pct(r.share)} wysłanych danych trafiło do ${r.name}. Router nie zna tej usługi.`,
                `${pct(r.share)} of the uploaded data went to ${r.name}. The router does not recognise this service.`);
            case 'trusted_destination': return tr(`${pct(r.share)} wysłanych danych trafiło do ${r.name}. To cel, któremu ufasz na tym urządzeniu.`,
                `${pct(r.share)} of the uploaded data went to ${r.name}, a destination you trust for this device.`);
            case 'persistent_service': return tr(
                `Adres i port należą do ${r.name} (${kind(r.kind)}, ${r.host}). Aplikacja tej usługi stale utrzymuje takie połączenie.`,
                `The address and port belong to ${r.name} (${kind(r.kind)}, ${r.host}). Its app keeps such a connection open all the time.`);
            case 'unfamiliar_country': return tr(
                `Dane szły do kraju, z którym to urządzenie zwykle się nie łączy: ${country(r.country_code)}${r.share != null ? ` (${pct(r.share)})` : ''}.`,
                `Data went to a country this device does not usually contact: ${country(r.country_code)}${r.share != null ? ` (${pct(r.share)})` : ''}.`);
            case 'single_measure': return tr(`Zmieniła się tylko jedna rzecz: ${feature(r.feature)}. Reszta zachowania urządzenia wygląda jak zwykle.`,
                `Only one thing changed: ${feature(r.feature)}. The rest of the device's behaviour looks as usual.`);
            case 'several_measures': return tr(`Naraz zmieniło się kilka rzeczy w zachowaniu urządzenia: ${r.count}.`,
                `Several things in the device's behaviour changed at once: ${r.count}.`);
            case 'signal_weak': return tr('Sygnał jest słaby: wynik ledwo przekroczył próg ostrzeżenia.',
                'The signal is weak: the score only just crossed the warning line.');
            case 'signal_clear': return tr('Sygnał jest wyraźny, ale nie sięga progu wysokiej ważności.',
                'The signal is clear but does not reach the high-severity line.');
            case 'signal_strong': return tr('Sygnał jest silny: przekroczył próg wysokiej ważności.',
                'The signal is strong: it crossed the high-severity line.');
            case 'signed_in': return tr(
                `Na tym urządzeniu ktoś był wtedy zalogowany${r.actor ? ` (${r.actor})` : ''}, więc ktoś z niego korzystał.`,
                `Someone was signed in on this device at the time${r.actor ? ` (${r.actor})` : ''}, so it was in use.`);
            case 'seen_before': return tr(`Podobne wysyłanie było już w ${r.days} z ${r.of} poprzednich dni, więc to raczej nawyk (np. kopia zapasowa).`,
                `A similar upload happened on ${r.days} of the previous ${r.of} days, so it looks like a habit (a backup, for example).`);
            case 'first_time': return r.of
                ? tr(`W ${r.of} poprzednich dniach takiego wysyłania nie było.`, `No upload like this in the previous ${r.of} days.`)
                : '';
            case 'sustained': return tr(`Trwało około ${r.minutes} min (pomiarów: ${r.occurrences}), więc to jedno dłuższe działanie, a nie pojedynczy skok.`,
                `It lasted about ${r.minutes} min (${r.occurrences} measurements): one longer activity rather than a single spike.`);
            default: return '';
            }
        };
        const VERDICTS = {
            expected: ['ok', tr('Prawdopodobnie nic złego', 'Probably nothing wrong'),
                tr('Według routera to zdarzenie nie wymagało Twojej uwagi.', 'In the router\'s view this event did not need your attention.'),
                tr('Jeśli ktoś w tym czasie wysyłał pliki, robił kopię zapasową albo rozmawiał przez wideo, kliknij „To było normalne”. Router zapisze to jako fałszywy alarm.',
                    'If someone was uploading files, making a backup or on a video call at the time, choose "It was normal". The router records it as a false alarm.')],
            check: ['warn', tr('Warto sprawdzić', 'Worth a check'),
                tr('Router nie umie sam tego wyjaśnić.', 'The router cannot explain this on its own.'),
                router ? tr('Sprawdź, czy internet działał wtedy normalnie. Jeśli tak, zamknij zdarzenie. Jeśli zdarzenie wraca co dzień, uruchom router ponownie.',
                    'Check whether the internet worked normally then. If it did, close the event. If it comes back every day, restart the router.') : tr('Zapytaj osobę, która używa tego urządzenia, czy wtedy coś wysyłała (pliki, kopia, wideo). Jeśli nie, otwórz urządzenie i odetnij mu internet.',
                    'Ask whoever uses this device whether they were sending something then (files, a backup, video). If not, open the device and cut its internet.')],
            suspicious: ['danger', tr('Wygląda podejrzanie', 'Looks suspicious'),
                tr('Kilka sygnałów wskazuje na problem.', 'Several signals point to a problem.'),
                tr('Otwórz urządzenie i odetnij mu internet, a potem sprawdź je programem antywirusowym.',
                    'Open the device and cut its internet, then scan it with antivirus software.')],
        };
        const [tone, headline, attention, action] = VERDICTS[review.verdict] || VERDICTS.check;
        const pill = el('span', 'hub-pill-tag', headline);
        pill.dataset.tone = tone;
        const reasons = (review.reasons || []).map(line).filter(Boolean);
        return [
            el('h4', '', tr('Analiza routera', 'Router\'s review'), pill),
            el('p', '', attention),
            reasons.length ? el('ul', '', ...reasons.map(text => el('li', '', text))) : null,
            withAction ? el('p', '', el('strong', '', `${tr('Co zrobić', 'What to do')}: `), action) : null,
        ].filter(Boolean);
    }

    const TRAFFIC_RANGES = [['1h', '1 h', 3600], ['24h', '24 h', 86400], ['7d', '7 dni|7 days', 7 * 86400], ['30d', '30 dni|30 days', 30 * 86400]];

    const mbps = (bytes, step) => (Number(bytes) || 0) * 8 / Math.max(1, step) / 1e6;

    function trafficChart(ctx, data) {
        const { tr } = ctx;
        const NS = 'http://www.w3.org/2000/svg';
        const svgEl = (tag, attrs = {}) => {
            const node = document.createElementNS(NS, tag);
            for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, String(v));
            return node;
        };
        const points = data.points || [];
        const step = data.step_seconds || 900;
        const up = points.map(p => mbps(p.internet_out, step));
        const down = points.map(p => mbps(p.internet_in, step));
        const W = 560, H = 170, L = 44, R = 10, T = 10, B = 24;
        const max = Math.max(0.01, ...up, ...down) * 1.1;
        const t0 = Date.parse(data.since), t1 = Date.parse(data.until);
        const x = t => L + (Math.min(Math.max(t, t0), t1) - t0) / Math.max(1, t1 - t0) * (W - L - R);
        const y = v => T + (1 - v / max) * (H - T - B);
        const svg = svgEl('svg', { viewBox: `0 0 ${W} ${H}`, class: 'hub-traffic-svg', role: 'img',
            'aria-label': tr('Wykres wysyłania i pobierania urządzenia', 'Device upload and download chart') });
        for (const frac of [0, 0.5, 1]) {
            const yy = y(max * frac);
            svg.append(svgEl('line', { x1: L, x2: W - R, y1: yy, y2: yy, class: 'hub-traffic-grid' }));
            const label = svgEl('text', { x: L - 6, y: yy + 4, class: 'hub-traffic-axis', 'text-anchor': 'end' });
            label.textContent = `${(max * frac).toFixed(max * frac >= 10 ? 0 : 1)}`;
            svg.append(label);
        }
        for (const a of data.alerts || []) {
            const x1 = x(Date.parse(a.first)), x2 = Math.max(x(Date.parse(a.last)), x1 + 3);
            const band = svgEl('rect', { x: x1, y: T, width: x2 - x1, height: H - T - B, class: 'hub-traffic-alert' });
            const title = svgEl('title');
            title.textContent = tr('Zdarzenie: ', 'Event: ') + `${ctx.formatWhen(a.first)} – ${ctx.formatWhen(a.last)}`;
            band.append(title);
            svg.append(band);
        }
        const xs = points.map(p => x(Date.parse(p.start) + step * 500));
        const area = (vals, cls) => {
            if (!vals.length) return;
            const line = vals.map((v, i) => `${i ? 'L' : 'M'}${xs[i].toFixed(1)},${y(v).toFixed(1)}`).join('');
            svg.append(svgEl('path', { d: `${line}L${xs[xs.length - 1].toFixed(1)},${y(0)}L${xs[0].toFixed(1)},${y(0)}Z`, class: `${cls}-fill` }));
            svg.append(svgEl('path', { d: line, class: cls }));
        };
        area(down, 'hub-traffic-down');
        area(up, 'hub-traffic-up');
        for (const s of data.sign_ins || []) {
            const xx = x(Date.parse(s.at));
            const mark = svgEl('path', { d: `M${xx},${H - B + 2}l-5,9h10z`, class: 'hub-traffic-signin' });
            const title = svgEl('title');
            title.textContent = tr('Logowanie: ', 'Sign-in: ') + `${ctx.formatWhen(s.at)}${s.actor ? ` · ${s.actor}` : ''}`;
            mark.append(title);
            svg.append(mark);
        }
        const fmtAxis = t => {
            const d = new Date(t);
            const short = (t1 - t0) <= 86400 * 1000 + 60000;
            return d.toLocaleString(document.documentElement.lang || undefined, short
                ? { hour: '2-digit', minute: '2-digit' } : { day: '2-digit', month: '2-digit' });
        };
        for (const [t, anchor] of [[t0, 'start'], [(t0 + t1) / 2, 'middle'], [t1, 'end']]) {
            const label = svgEl('text', { x: x(t), y: H - 6, class: 'hub-traffic-axis', 'text-anchor': anchor });
            label.textContent = fmtAxis(t);
            svg.append(label);
        }
        return svg;
    }

    function renderDeviceTrafficSection(ctx, mac) {
        const { tr, api, state } = ctx;
        const key = String(mac || '').toLowerCase();
        const focus = state.trafficFocus?.mac === key ? state.trafficFocus : null;
        if (focus) state.trafficFocus = null;
        const age = focus ? Date.now() - Date.parse(focus.at) : 0;
        let range = !focus ? '24h' : (TRAFFIC_RANGES.find(([, , span]) => age * 1.2 < span * 1000)?.[0] || '30d');
        if (focus && range === '1h') range = '24h';

        const sec = el('section', 'hub-sheet-section hub-traffic');
        const tabs = el('div', 'hub-traffic-ranges');
        tabs.setAttribute('role', 'group');
        tabs.setAttribute('aria-label', tr('Okres wykresu', 'Chart period'));
        const chart = el('div', 'hub-traffic-chart');
        const caption = el('p', 'hub-muted hub-traffic-caption', '\u00a0');
        const legend = el('div', 'hub-traffic-legend',
            el('span', 'hub-traffic-key hub-traffic-key-up', tr('Wysyłanie (Mb/s)', 'Upload (Mb/s)')),
            el('span', 'hub-traffic-key hub-traffic-key-down', tr('Pobieranie (Mb/s)', 'Download (Mb/s)')),
            el('span', 'hub-traffic-key hub-traffic-key-alert', tr('Zdarzenie', 'Event')),
            el('span', 'hub-traffic-key hub-traffic-key-signin', tr('Logowanie z urządzenia', 'Sign-in from the device')));
        const buttons = TRAFFIC_RANGES.map(([id, label]) => {
            const [pl, en] = label.includes('|') ? label.split('|') : [label, label];
            const b = btn(tr(pl, en), 'hub-chip', () => load(id));
            b.dataset.range = id;
            return b;
        });
        tabs.append(...buttons);
        sec.append(el('h3', '', tr('Ruch w internecie', 'Internet traffic')), tabs, chart, legend, caption);

        const fmtBytes = b => {
            const v = Number(b) || 0;
            const [n, u] = v >= 1e9 ? [v / 1e9, 'GB'] : v >= 1e6 ? [v / 1e6, 'MB'] : [v / 1e3, 'kB'];
            return `${n.toLocaleString(document.documentElement.lang || undefined, { maximumFractionDigits: 1 })} ${u}`;
        };
        let seq = 0;
        async function load(id) {
            range = id;
            const mine = ++seq;
            buttons.forEach(b => b.setAttribute('aria-pressed', String(b.dataset.range === id)));
            chart.setAttribute('aria-busy', 'true');
            try {
                const data = await api.get(`/traffic-destinations/history?device_mac=${encodeURIComponent(key)}&range=${id}`);
                if (mine !== seq) return;
                const points = data.points || [];
                const sent = points.reduce((a, p) => a + (p.internet_out || 0), 0);
                const got = points.reduce((a, p) => a + (p.internet_in || 0), 0);
                if (!data.enabled && !sent && !got) {
                    chart.replaceChildren(el('p', 'hub-muted', tr('Liczenie ruchu urządzeń jest wyłączone w ustawieniach prywatności.',
                        'Per-device traffic counting is off in the privacy settings.')));
                    caption.textContent = '\u00a0';
                    return;
                }
                chart.replaceChildren(trafficChart(ctx, data));
                const parts = [`${tr('Wysłane', 'Sent')}: ${fmtBytes(sent)}`, `${tr('Pobrane', 'Received')}: ${fmtBytes(got)}`];
                if (data.first_data_at && Date.parse(data.first_data_at) - Date.parse(data.since) > (data.step_seconds || 900) * 2000) {
                    parts.push(tr(`dane od ${ctx.formatWhen(data.first_data_at)}`, `data since ${ctx.formatWhen(data.first_data_at)}`));
                }
                if (!sent && !got) parts.push(tr('brak ruchu w tym okresie', 'no traffic in this period'));
                caption.textContent = parts.join(' · ');
            } catch (err) {
                if (mine !== seq) return;
                chart.replaceChildren(el('p', 'hub-muted', err?.message || tr('Nie udało się wczytać ruchu.', 'Could not load the traffic.')));
                caption.textContent = '\u00a0';
            } finally {
                if (mine === seq) chart.removeAttribute('aria-busy');
            }
        }
        load(range);
        if (focus) requestAnimationFrame(() => sec.scrollIntoView({ block: 'start' }));
        return sec;
    }

    function renderNetworkEventsSheet(ctx) {
        const { tr, api, state } = ctx;
        const READ_LIMIT = 500;

        function group(alerts) {
            const groups = new Map();
            for (const alert of alerts) {
                const subject = alert.metadata?.subject || {};
                const text = window.GadnetAnomalyWorkspace.describe(alert);
                const mac = String(subject.mac || '').toLowerCase();
                const device = mac ? (state.devices || []).find(d => macOf(d) === mac) : null;
                const who = device?.name || (subject.kind === 'router' ? tr('Router', 'Router')
                    : subject.label || tr('Nieznane urządzenie', 'Unknown device'));
                const title = text.title || tr('Nietypowa aktywność', 'Unusual activity');
                const key = `${title}|${mac || who}`;
                const found = groups.get(key);
                const info = alert.metadata?.level === 'info';
                const at = alert.metadata?.last_detected_at || alert.detected_at;
                if (found) {
                    found.ids.push(alert.id);
                    found.count += Number(alert.metadata?.occurrences) || 1;
                    found.ml = found.ml || alert.source === 'tier2_ml';
                    found.info = found.info && info;
                    if (String(at) > String(found.at)) Object.assign(found, { at, latestId: alert.id });
                    continue;
                }
                groups.set(key, {
                    title, who, device, at,
                    zone: device?.zone || subject.zone || '',
                    router: subject.kind === 'router',
                    info,
                    infoReason: alert.metadata?.level_reason || '',
                    mutable: Boolean(mac || subject.kind === 'router')
                        && Boolean(alert.metadata?.tier1?.rule || alert.metadata?.confirmed_traffic_patterns?.length),
                    ids: [alert.id],
                    latestId: alert.id,
                    ml: alert.source === 'tier2_ml',
                    count: Number(alert.metadata?.occurrences) || 1,
                    urgent: Boolean(text.urgent) || alert.severity === 'critical',
                    summary: text.title ? text.summary
                        : tr('Zachowanie różni się od tego, co router widzi na co dzień.', 'This differs from what the router normally sees.'),
                    action: text.action || '',
                });
            }
            return [...groups.values()].sort((a, b) => Number(b.urgent) - Number(a.urgent));
        }

        async function closeEvents(ids, reload, { normal = false, done = '' } = {}) {
            try {
                for (const id of ids) {
                    const alertId = encodeURIComponent(id);
                    if (normal) await api.post(`/anomaly/alerts/${alertId}/feedback`, { classification: 'false_positive' }).catch(() => null);
                    await api.post(`/anomaly/alerts/${alertId}/resolve`);
                }
            } finally {
                await reload();
            }
            ctx.toast(done || tr('Zamknięto. Nic nie zostało odblokowane ani zmienione.', 'Closed. Nothing was unblocked or changed.'));
        }

        const DURATIONS = [[1, tr('1 dzień', '1 day')], [7, tr('7 dni', '7 days')], [30, tr('30 dni', '30 days')], [null, tr('Na stałe', 'Always')]];

        function exceptionsSection(records, reload) {
            const rows = records.map(r => {
                const device = (state.devices || []).find(d => macOf(d) === r.subject);
                const who = r.subject === 'router' ? tr('Router', 'Router') : device?.name || r.label || r.subject;
                const what = r.kind === 'trust'
                    ? tr(`Zaufany cel: ${r.destination}`, `Trusted destination: ${r.destination}`)
                    : tr(`Wyciszone: ${signalName(r.signals)}`, `Muted: ${signalName(r.signals)}`);
                const until = r.until ? tr(`do ${ctx.formatWhen(r.until)}`, `until ${ctx.formatWhen(r.until)}`) : tr('na stałe', 'always');
                const undo = btn(tr('Ostrzegaj znowu', 'Warn again'), 'hub-btn hub-btn-sm', async () => {
                    undo.disabled = true;
                    try {
                        await api.del(`/anomaly/exceptions/${encodeURIComponent(r.id)}`);
                        ctx.toast(tr('Router znów będzie o tym ostrzegać.', 'The router will warn about this again.'));
                        await reload();
                    } catch (err) {
                        undo.disabled = false;
                        ctx.toast(err?.message || tr('Nie udało się tego cofnąć.', 'Could not undo this.'));
                    }
                });
                undo.setAttribute('aria-label', `${tr('Ostrzegaj znowu', 'Warn again')}: ${what}, ${who}`);
                return el('div', 'hub-event-exception', el('span', '', el('strong', '', what), el('small', 'hub-muted', `${who} · ${until}`)), undo);
            });
            return el('section', 'hub-sheet-section hub-event-exceptions', el('h3', '', tr('Wyciszone i zaufane', 'Muted and trusted')), ...rows);
        }

        function signalName(signals) {
            const names = {
                internet_upload: tr('duże wysyłanie do internetu', 'large internet upload'),
                local_fanout: tr('wiele połączeń w sieci domowej', 'many home network connections'),
                new_destination_long_session: tr('długie połączenie z nową siecią', 'long connection to a new network'),
                threshold_breach: tr('duże obciążenie', 'high load'),
                zscore_outlier: tr('nietypowe pomiary', 'unusual measurements'),
            };
            return (signals || []).map(s => names[s.split(':')[0]] || s).join(', ');
        }

        loadTargetSheet(ctx, () => Promise.all([
            api.get(`/anomaly/alerts?limit=${READ_LIMIT}`),
            api.get('/anomaly/exceptions').catch(() => null),
        ]), (container, [answer, quiet], reload) => {
            const alerts = (Array.isArray(answer) ? answer : []).filter(a => !a.resolved);
            const exceptions = quiet?.exceptions?.length ? exceptionsSection(quiet.exceptions, reload) : null;
            ctx.setOpenEvents(alerts.filter(a => a.metadata?.level !== 'info').length);
            const more = btn(tr('Szczegóły techniczne', 'Technical details'), 'hub-btn hub-btn-sm hub-btn-ghost', () => ctx.openPanelPage('/admin/anomaly'));
            if (!alerts.length) {
                container.replaceChildren(...[el('section', 'hub-sheet-section',
                    el('h3', '', tr('Nie ma nic do sprawdzenia', 'Nothing to check')),
                    el('p', '', tr('Router nie ma teraz otwartych zdarzeń. Nie musisz nic robić.', 'The router has no open events now. You do not need to do anything.'))), exceptions].filter(Boolean));
                return;
            }
            const groups = group(alerts);
            const closing = (ids, opts) => async ev => {
                const button = ev.currentTarget;
                button.disabled = true;
                try {
                    await closeEvents(ids, reload, opts);
                } catch (err) {
                    button.disabled = false;
                    ctx.toast(err?.message || tr('Nie udało się zamknąć zdarzenia.', 'Could not close the event.'));
                }
            };
            const INFO_REASONS = {
                muted: tr('Wyciszone przez Ciebie', 'Muted by you'),
                trusted: tr('Zaufany cel', 'Trusted destination'),
            };
            const quietMenu = g => {
                const save = body => async ev => {
                    const button = ev.currentTarget;
                    button.disabled = true;
                    try {
                        await api.post(`/anomaly/alerts/${encodeURIComponent(g.latestId)}/exception`, body);
                    } catch (err) {
                        button.disabled = false;
                        ctx.toast(err?.message || tr('Nie udało się tego zapisać.', 'Could not save this.'));
                        return;
                    }
                    try {
                        await closeEvents(g.ids, reload, { done: tr('Zapisano. Takie zdarzenia trafią do informacji, bez alertu.',
                            'Saved. Events like this will be listed for information, without an alert.') });
                    } catch (err) {
                        ctx.toast(err?.message || tr('Nie udało się zamknąć zdarzenia.', 'Could not close the event.'));
                    }
                };
                const trust = el('div', 'hub-event-trust');
                const menu = el('details', 'hub-event-quiet',
                    el('summary', '', tr('Nie ostrzegaj mnie o tym', 'Do not warn me about this')),
                    el('p', 'hub-muted', tr(`Wycisz takie zdarzenia: ${g.who}. Nadal zobaczysz je na liście „Do informacji”. Gdy zdarzenie wygląda na atak, router ostrzeże mimo wyciszenia.`,
                        `Mute events like this: ${g.who}. They stay in the "For information" list. If an event looks like an attack, the router warns you anyway.`)),
                    el('div', 'hub-list-row-actions', ...DURATIONS.map(([days, label]) => btn(label, 'hub-btn hub-btn-sm', save({ kind: 'mute', days })))),
                    trust);
                return {
                    menu,
                    offerTrust(name) {
                        trust.replaceChildren(
                            el('p', 'hub-muted', tr(`Albo zaufaj tylko celowi ${name}. Wysyłanie gdzie indziej nadal wywoła alert.`,
                                `Or trust only the destination ${name}. Uploads to other places still warn you.`)),
                            btn(tr(`Ufaj celowi ${name}`, `Trust ${name}`), 'hub-btn hub-btn-sm', save({ kind: 'trust', days: null, destination: name })));
                    },
                };
            };
            const card = g => {
                const badge = el('span', 'hub-pill-tag', g.info ? INFO_REASONS[g.infoReason] || tr('Raczej w porządku', 'Probably fine')
                    : g.urgent ? tr('Sprawdź najpierw', 'Check first') : tr('Do sprawdzenia', 'To check'));
                badge.dataset.tone = g.info ? 'ok' : g.urgent ? 'danger' : 'info';
                const quietly = g.mutable && !g.urgent && !g.info ? quietMenu(g) : null;
                const times = g.count > 1 ? ` · ${tr('powtórzeń', 'times')}: ${g.count}` : '';
                const owner = g.device?.owner
                    ? ((state.users || []).find(u => u.username === g.device.owner)?.display_name || g.device.owner) : '';
                const who = [
                    `${tr('Urządzenie', 'Device')}: ${g.who}`,
                    owner ? `${tr('Osoba', 'Person')}: ${owner}` : (g.device ? tr('Bez przypisanej osoby', 'No person assigned') : ''),
                    g.zone ? `${tr('Strefa', 'Zone')}: ${ctx.zoneLabel(g.zone)}` : '',
                ].filter(Boolean).join(' · ');
                const review = el('div', 'hub-event-review', el('p', 'hub-muted', tr('Router analizuje to zdarzenie…', 'The router is reviewing this event…')));
                review.setAttribute('aria-live', 'polite');
                const normal = btn(g.ml ? tr('To było normalne, zamknij', 'It was normal, close') : tr('Sprawdzone, zamknij', 'Checked, close'),
                    'hub-btn hub-btn-sm hub-btn-primary', closing(g.ids, { normal: g.ml }));
                const show = g.device ? btn(tr('Pokaż urządzenie i ruch', 'Show the device and traffic'), 'hub-btn hub-btn-sm', () => {
                    state.trafficFocus = { mac: macOf(g.device), at: g.at };
                    ctx.openProfile('device', g.device.mac_address);
                }) : null;
                api.get(`/anomaly/alerts/${encodeURIComponent(g.latestId)}/review`).then(answer => {
                    review.replaceChildren(...renderEventReview(ctx, answer, { withAction: !g.action, router: g.router }));
                    const target = g.router ? null : answer.facts?.destinations?.items?.[0];
                    if (quietly && target?.name && target.share >= 0.5) quietly.offerTrust(target.name);
                    if (answer.verdict === 'expected' && !g.urgent && !g.info) {
                        badge.textContent = tr('Raczej w porządku', 'Probably fine');
                        badge.dataset.tone = 'ok';
                    }
                    if (answer.verdict === 'suspicious' && show) {
                        show.className = 'hub-btn hub-btn-sm hub-btn-primary';
                        normal.className = 'hub-btn hub-btn-sm';
                    }
                }).catch(() => review.replaceChildren(
                    el('p', 'hub-muted', tr('Router nie zdołał teraz przeanalizować tego zdarzenia.', 'The router could not review this event now.')),
                    el('p', '', el('strong', '', `${tr('Co zrobić', 'What to do')}: `),
                        tr('Zapytaj osobę, która używa tego urządzenia, czy robiła wtedy coś nowego. Jeśli tak, zamknij zdarzenie.',
                            'Ask whoever uses this device whether they did something new then. If so, close the event.'))));
                return el('section', 'hub-sheet-section hub-event',
                    el('div', 'hub-list-row-actions', badge, el('small', 'hub-muted', `${ctx.formatWhen(g.at)}${times}`)),
                    el('h3', '', `${g.title}: ${g.who}`),
                    el('p', 'hub-muted hub-event-who', who),
                    el('p', '', g.summary),
                    g.action ? el('p', '', el('strong', '', `${tr('Co zrobić', 'What to do')}: `), g.action) : null,
                    review,
                    el('div', 'hub-list-row-actions', show, normal),
                    quietly?.menu);
            };
            const pressing = groups.filter(g => !g.info);
            const informational = groups.filter(g => g.info);
            const infoList = informational.length ? el('details', 'hub-sheet-section hub-event-info',
                el('summary', '', `${tr('Do informacji', 'For information')} (${informational.length})`),
                el('p', 'hub-muted', tr('Router uznał te zdarzenia za zwykłe albo je wyciszono. Nie musisz nic robić.',
                    'The router found these events ordinary, or they are muted. You do not need to do anything.'))) : null;
            infoList?.addEventListener('toggle', () => infoList.append(...informational.map(card)), { once: true });
            container.replaceChildren(...[
                pressing.length ? el('p', 'hub-muted', tr('To sygnały do sprawdzenia, a nie dowód ataku. Zamknięcie zdarzenia niczego nie odblokowuje.',
                    'These are signals to check, not proof of an attack. Closing an event unblocks nothing.'))
                    : el('section', 'hub-sheet-section',
                        el('h3', '', tr('Nie ma nic do sprawdzenia', 'Nothing to check')),
                        el('p', '', tr('Żadne zdarzenie nie wymaga Twojej uwagi.', 'No event needs your attention.'))),
                ...pressing.map(card),
                infoList,
                exceptions,
                el('div', 'hub-sheet-save', more,
                    groups.length > 1 ? btn(tr('Zamknij wszystkie', 'Close all'), 'hub-btn hub-btn-sm', closing(alerts.map(a => a.id))) : null)].filter(Boolean));
        });
    }

    const SAFE_SEARCH_FIELDS = { user: 'safe_search_usernames', device: 'safe_search_device_uuids', zone: 'safe_search_zones' };

    function renderSafeSearchSheet(ctx) {
        const { tr, api, state, zoneLabel, normalizeZoneId } = ctx;
        const keysOf = (kind, item) => {
            if (kind === 'user') return [item.username];
            if (kind === 'zone') return [normalizeZoneId(zoneIdOf(item))];
            return [String(item.device_uuid || '').toLowerCase(), macOf(item)].filter(Boolean);
        };
        const storedKey = (kind, value) => (kind === 'zone' ? normalizeZoneId(value) : kind === 'device' ? String(value).toLowerCase() : value);
        const names = (kind, value, item) => keysOf(kind, item).includes(storedKey(kind, value));
        const has = (list, kind, item) => (list || []).some(value => names(kind, value, item));
        const readSettings = async () => (await api.get('/dns-filter/settings')).settings || {};
        let unapplied = false;

        loadTargetSheet(ctx, async () => {
            const [settings, policies, assignments] = await Promise.all([
                readSettings(),
                api.get('/dns-filter/policies?include_templates=false').then(r => r.policies || []),
                api.get('/dns-filter/policy-assignments').then(r => r.assignments || []),
            ]);
            const wanted = new Set(policies.filter(p => p.enabled !== false && p.safe_search).map(p => p.policy_id));
            return { settings, byPolicy: assignments.filter(a => a.enabled !== false && wanted.has(a.policy_id)) };
        }, (container, { settings, byPolicy }, reload) => {
            const draft = { home: Boolean(settings.safe_search_router_wide), strict: Boolean(settings.safe_search_youtube_strict) };
            const changes = { user: new Map(), device: new Map(), zone: new Map() };
            const policyTargets = {
                user: byPolicy.map(a => a.username).filter(Boolean),
                device: byPolicy.map(a => a.device_uuid).filter(Boolean),
                zone: byPolicy.map(a => a.zone_id).filter(Boolean),
            };
            const roles = new Set([...(settings.safe_search_roles || []), ...byPolicy.map(a => a.role).filter(Boolean)]);
            const saved = (kind, item) => has(settings[SAFE_SEARCH_FIELDS[kind]], kind, item);
            const isOn = (kind, item) => changes[kind].get(keysOf(kind, item)[0])?.on ?? saved(kind, item);
            const coveredBy = (kind, item) => {
                if (kind === 'home') return null;
                if (draft.home) return tr('cały dom', 'the whole home');
                if (has(policyTargets[kind], kind, item)) return tr('zasada filtrowania', 'a filtering policy');
                if (kind === 'user' && (item.policy_roles || []).some(r => roles.has(r))) return tr('grupa domowników', 'a household group');
                if (kind !== 'device') return null;
                const owner = (state.users || []).find(u => u.username === item.owner);
                if (owner && (isOn('user', owner) || coveredBy('user', owner))) return owner.display_name || owner.username;
                const zone = (state.zones || []).find(z => normalizeZoneId(zoneIdOf(z)) === normalizeZoneId(item.zone));
                return zone && (isOn('zone', zone) || coveredBy('zone', zone)) ? zoneLabel(zoneIdOf(zone)) : null;
            };
            let refresh = () => {};
            const toggle = (name, read, write) => ctx.switchButton(false, name, async () => { write(!read()); refresh(); });
            const strictText = tr('Mocniejszy filtr YouTube', 'Stronger YouTube filter');
            const strict = toggle(strictText, () => draft.strict, on => { draft.strict = on; });

            refresh = renderTargetSheet(ctx, {
                container,
                reload,
                onRefresh: () => strict.setAttribute('aria-checked', String(draft.strict)),
                intro: tr('Ukrywa treści dla dorosłych w wyszukiwarkach i na YouTube. Włącz dla urządzenia, osoby albo całego domu.',
                    'Hides adult content in search engines and on YouTube. Turn it on for a device, a person or the whole home.'),
                extra: [el('div', 'hub-shield-row',
                    el('div', '', el('strong', '', strictText),
                        el('small', '', tr('Ukrywa więcej filmów wszędzie tam, gdzie ochrona jest włączona', 'Hides more videos wherever the protection is on'))),
                    strict)],
                more: { label: tr('Więcej opcji filtrowania', 'More filtering options'), href: '/admin/dns-filter#safesearch-panel' },
                control(kind, item, name) {
                    const read = () => (kind === 'home' ? draft.home : isOn(kind, item));
                    const node = toggle(name, read, on => {
                        if (kind === 'home') draft.home = on;
                        else if (on === saved(kind, item)) changes[kind].delete(keysOf(kind, item)[0]);
                        else changes[kind].set(keysOf(kind, item)[0], { on, item });
                    });
                    return {
                        node,
                        update() {
                            const cover = coveredBy(kind, item);
                            node.setAttribute('aria-checked', String(read() || Boolean(cover)));
                            node.disabled = Boolean(cover);
                            return cover ? `${tr('Działa przez', 'Covered by')}: ${cover}` : '';
                        },
                    };
                },
                dirty: () => unapplied || draft.home !== Boolean(settings.safe_search_router_wide)
                    || draft.strict !== Boolean(settings.safe_search_youtube_strict)
                    || Object.values(changes).some(map => map.size > 0),
                async save() {
                    const now = await readSettings();
                    const payload = { safe_search_router_wide: draft.home, safe_search_youtube_strict: draft.strict };
                    for (const [kind, field] of Object.entries(SAFE_SEARCH_FIELDS)) {
                        if (!changes[kind].size) continue;
                        let list = now[field] || [];
                        for (const { on, item } of changes[kind].values()) {
                            list = list.filter(value => !names(kind, value, item));
                            if (on) list.push(kind === 'zone' ? zoneIdOf(item) : keysOf(kind, item)[0]);
                        }
                        payload[field] = list;
                    }
                    await api.put('/dns-filter/settings', payload);
                    unapplied = true;
                    try {
                        await api.post('/dns-filter/apply-all');
                    } catch (err) {
                        throw new Error(tr(`Wybór jest zapisany, ale router jeszcze go nie stosuje. Za minutę naciśnij „Zapisz” jeszcze raz. (${err.message})`,
                            `Your choice is saved, but the router does not apply it yet. Press Save again in a minute. (${err.message})`));
                    }
                    unapplied = false;
                },
            });
        });
    }

    function renderAiAccessSheet(ctx) {
        const { tr, api, state, zoneLabel, normalizeZoneId } = ctx;
        const loadRules = async () => (await api.get('/ai-access')).rules || [];
        const keyOf = (kind, item) => ({ home: () => '', user: () => item.username, zone: () => zoneIdOf(item), device: () => macOf(item) })[kind]();
        const ruleFor = (rules, kind, item) => rules.find(r => {
            if (kind === 'home') return r.scope === 'all';
            if (r.scope !== kind) return false;
            if (kind === 'zone') return normalizeZoneId(r.target) === normalizeZoneId(zoneIdOf(item));
            if (kind === 'user') return r.target === item.username;
            return [macOf(item), String(item.device_uuid || '').toLowerCase()].includes(String(r.target).toLowerCase());
        }) || null;
        const modeOf = rule => (!rule ? '' : rule.enabled === false || rule.schedule || rule.mode === 'allow_selected' ? 'own' : rule.mode);

        loadTargetSheet(ctx, loadRules, (container, rules, reload) => {
            const changes = new Map();
            const id = (kind, item) => `${kind}:${keyOf(kind, item)}`;
            const modeNow = (kind, item) => changes.get(id(kind, item))?.mode ?? modeOf(ruleFor(rules, kind, item));
            const modeWord = { block_all: tr('zablokowane', 'blocked'), allow_all: tr('dozwolone', 'allowed'), own: tr('własna zasada', 'a custom rule') };
            const inherited = (kind, item) => {
                const owner = kind === 'device' ? (state.users || []).find(u => u.username === item.owner) : null;
                if (owner && modeNow('user', owner)) return [modeNow('user', owner), owner.display_name || owner.username];
                const person = kind === 'user' ? item : owner;
                const role = person && rules.find(r => r.scope === 'role' && r.enabled !== false && (person.policy_roles || []).includes(r.target));
                if (role) return [modeOf(role), tr('grupa domowników', 'a household group')];
                const zone = kind === 'device' ? (state.zones || []).find(z => normalizeZoneId(zoneIdOf(z)) === normalizeZoneId(item.zone)) : null;
                if (zone && modeNow('zone', zone)) return [modeNow('zone', zone), zoneLabel(zoneIdOf(zone))];
                return [modeNow('home', null) || 'allow_all', tr('cały dom', 'the whole home')];
            };
            let refresh = () => {};
            refresh = renderTargetSheet(ctx, {
                container,
                reload,
                intro: tr('Dotyczy ChatGPT, Claude, Gemini, Copilot i podobnych usług. Ustawienie urządzenia jest ważniejsze niż osoby, a osoby ważniejsze niż całego domu.',
                    'Covers ChatGPT, Claude, Gemini, Copilot and similar services. A device’s setting wins over its person’s, and a person’s over the whole home.'),
                more: { label: tr('Godziny i wybrane usługi', 'Hours and single services'), href: '/admin/ai-access' },
                control(kind, item, name) {
                    const saved = modeOf(ruleFor(rules, kind, item));
                    const node = el('select');
                    node.setAttribute('aria-label', name);
                    node.append(new Option(kind === 'home' ? tr('Bez ograniczeń', 'No limits') : tr('Domyślnie', 'Default'), ''));
                    if (kind !== 'home' || saved === 'allow_all') node.append(new Option(tr('Dozwolone', 'Allowed'), 'allow_all'));
                    node.append(new Option(tr('Zablokowane', 'Blocked'), 'block_all'));
                    if (saved === 'own') node.append(new Option(tr('Własna zasada', 'Custom rule'), 'own'));
                    node.value = saved;
                    node.addEventListener('change', () => {
                        if (node.value === saved) changes.delete(id(kind, item));
                        else changes.set(id(kind, item), { kind, item, mode: node.value });
                        refresh();
                    });
                    return {
                        node,
                        update() {
                            if (kind === 'home' || modeNow(kind, item)) return '';
                            const [mode, from] = inherited(kind, item);
                            return `${tr('Teraz', 'Now')}: ${modeWord[mode]} (${from})`;
                        },
                    };
                },
                dirty: () => changes.size > 0,
                async save() {
                    const now = await loadRules();
                    for (const [key, { kind, item, mode }] of [...changes]) {
                        const rule = ruleFor(now, kind, item);
                        if (mode) {
                            await api.put('/ai-access/rules', {
                                scope: kind === 'home' ? 'all' : kind,
                                target: kind === 'home' ? null : rule?.target || keyOf(kind, item),
                                mode,
                                enabled: true,
                            });
                        } else if (rule) {
                            await api.del(`/ai-access/rules/${encodeURIComponent(rule.rule_id)}`);
                        }
                        changes.delete(key);
                    }
                },
            });
        });
    }

    window.GadnetHubWizards = {
        ui: { el, btn, errorBox, loadTargetSheet },
        POLICY_RECIPES,
        STUDY_TEMPLATE_ID,
        profileSummary,
        profilesLink,
        WEEKDAYS,
        buildWeeklySchedule,
        buildTimedPauseSchedule,
        formatScheduleSummary,
        renderAddDeviceWizard,
        renderAddPersonWizard,
        renderMoveZoneWizard,
        renderBlockSiteWizard,
        renderPolicyRecipeWizard,
        renderEditRuleWizard,
        renderQuickPauseWizard,
        renderNetworkEventsSheet,
        renderDeviceTrafficSection,
        renderSafeSearchSheet,
        renderAiAccessSheet,
    };
})();
