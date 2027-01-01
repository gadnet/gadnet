'use strict';

(() => {
    const { el, btn, errorBox, loadTargetSheet } = window.GadnetHubWizards.ui;
    const enc = encodeURIComponent;
    const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
    const muted = text => el('p', 'hub-muted', text);
    const section = (title, ...children) => el('section', 'hub-sheet-section', title ? el('h3', '', title) : null, ...children);
    const primary = (text, onClick) => btn(text, 'hub-btn hub-btn-primary', onClick);
    const ghost = (text, onClick) => btn(text, 'hub-btn hub-btn-sm hub-btn-ghost', onClick);

    let fieldCount = 0;
    function field(label, input, help = '') {
        input.id = `hub-setting-${++fieldCount}`;
        const caption = el('label', '', label);
        caption.htmlFor = input.id;
        const hint = help ? el('small', 'hub-muted', help) : null;
        if (hint) {
            hint.id = `${input.id}-help`;
            input.setAttribute('aria-describedby', hint.id);
        }
        return el('div', 'hub-field', caption, input, hint);
    }

    function textInput(value = '', attrs = {}) {
        const input = el('input');
        input.type = 'text';
        Object.assign(input, attrs);
        input.value = value ?? '';
        return input;
    }

    function choice(options, value) {
        const select = el('select');
        for (const [id, label] of options) select.append(new Option(label, id));
        select.value = value;
        return select;
    }

    function infoRow(title, note, ...controls) {
        return el('div', 'hub-shield-row',
            el('div', '', el('strong', '', title), note ? el('small', '', note) : null),
            controls.length ? el('div', 'hub-list-row-actions', ...controls) : null);
    }

    function qrCode(text, label) {
        const host = el('div', 'hub-setting-qr');
        host.setAttribute('role', 'img');
        host.setAttribute('aria-label', label);
        if (window.QRCode) {
            new window.QRCode(host, { text, width: 200, height: 200, colorDark: '#000000', colorLight: '#ffffff', correctLevel: window.QRCode.CorrectLevel.M });
        }
        return host;
    }

    function footer(ctx, page, ...buttons) {
        const slot = el('div');
        slot.setAttribute('role', 'alert');
        const node = el('div', 'hub-sheet-save', slot,
            ghost(ctx.tr('Więcej opcji', 'More options'), () => ctx.openPanelPage(page)), ...buttons);
        return { slot, node };
    }

    async function confirmIdentity(tr, username) {
        const WA = window.WebAuthnUtils;
        const failed = tr('Nie udało się potwierdzić kluczem. Spróbuj ponownie.', 'The passkey confirmation did not succeed. Try again.');
        if (!WA?.isSupported() || !username) {
            throw new Error(tr('Ta przeglądarka nie obsługuje kluczy dostępu. Zaloguj się ponownie i spróbuj jeszcze raz.', 'This browser cannot use passkeys. Sign in again, then retry.'));
        }
        const begin = await fetch(`/auth/webauthn/authenticate/begin?username=${enc(username)}`, { method: 'POST', credentials: 'same-origin' });
        if (!begin.ok) throw new Error(failed);
        const data = await begin.json();
        const publicKey = WA.prepareAuthenticationOptions(data.options || data);
        const credential = await navigator.credentials.get({ publicKey }).catch(() => { throw new Error(failed); });
        const done = await fetch('/auth/webauthn/authenticate/complete', {
            method: 'POST',
            credentials: 'same-origin',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(WA.processAuthenticationResponse(credential)),
        });
        if (!done.ok || !(await done.json().catch(() => ({}))).success) throw new Error(failed);
    }

    async function act(ctx, root, slot, work) {
        const { tr } = ctx;
        slot.replaceChildren(muted(tr('Chwila, pracuję nad tym…', 'One moment, working on it…')));
        root.inert = true;
        try {
            const result = await work();
            slot.replaceChildren();
            return result;
        } catch (err) {
            if (typeof err?.stepUp === 'string') {
                const confirm = primary(tr('Potwierdź kluczem', 'Confirm with passkey'), () => act(ctx, root, slot, async () => {
                    await confirmIdentity(tr, err.stepUp);
                    return work();
                }));
                slot.replaceChildren(
                    el('p', '', tr('Ta zmiana wymaga potwierdzenia, że to Ty.', 'This change needs a confirmation that it is you.')),
                    el('div', 'hub-list-row-actions', confirm));
                root.inert = false;
                confirm.focus();
            } else {
                slot.replaceChildren(errorBox(err?.message || tr('Nie udało się. Spróbuj ponownie.', 'That did not work. Try again.')));
            }
            return null;
        } finally {
            root.inert = false;
        }
    }

    function askFirst(ctx, root, slot, text, label, work) {
        const go = btn(label, 'hub-btn hub-btn-sm hub-btn-danger', () => act(ctx, root, slot, work));
        slot.replaceChildren(
            el('p', '', text),
            el('div', 'hub-list-row-actions', ghost(ctx.tr('Anuluj', 'Cancel'), () => slot.replaceChildren()), go));
        go.focus();
    }

    async function poll(root, everyMs, step) {
        while (root.isConnected) {
            await sleep(everyMs);
            if (!root.isConnected || await step()) return;
        }
    }

    function powerMaintenance(on) {
        try { navigator.serviceWorker?.controller?.postMessage({ type: 'POWER_MAINTENANCE', on }); } catch (_) { }
    }

    const routerAnswers = () => fetch('/admin/api/system/control/status', {
        credentials: 'same-origin', cache: 'no-store', signal: AbortSignal.timeout(4000),
    }).then(res => res.status < 500, () => false);

    async function waitForReturn(ctx, root, minutes) {
        const { tr } = ctx;
        const line = muted(minutes);
        line.setAttribute('role', 'status');
        root.replaceChildren(section(tr('Router uruchamia się ponownie', 'The router is restarting'), line));
        const started = Date.now();
        let gone = false;
        await poll(root, 3000, async () => {
            const up = await routerAnswers();
            if (!up) gone = true;
            if (up && (gone || Date.now() - started > 120000)) {
                powerMaintenance(false);
                line.textContent = tr('Router znowu działa.', 'The router is back.');
                root.append(primary(tr('Odśwież panel', 'Reload the panel'), () => window.location.reload()));
                return true;
            }
            if (Date.now() - started > 600000) {
                powerMaintenance(false);
                line.textContent = tr('Router nie odpowiada od 10 minut. Sprawdź, czy jest włączony i czy to urządzenie jest w domowej sieci.',
                    'The router has not answered for 10 minutes. Check that it is on and that this device is on the home network.');
                return true;
            }
            return false;
        });
    }

    async function restartApp(ctx, root) {
        await ctx.api.post('/system/control/restart-app');
        waitForReturn(ctx, root, ctx.tr('Panel wróci za około minutę. Internet działa dalej.', 'The panel returns in about a minute. The internet keeps working.'));
    }

    function renderPower(ctx) {
        const { body, tr, api } = ctx;
        const root = el('div', 'hub-clean-list');
        const { slot, node } = footer(ctx, '/admin/settings#system-power-reboot');

        async function power(action) {
            powerMaintenance(true);
            try {
                await api.post('/system/control', { action });
            } catch (err) {
                powerMaintenance(false);
                throw err;
            }
            const line = muted(tr('Zapisuję ustawienia. Nie odłączaj zasilania.', 'Saving the settings. Do not unplug the router.'));
            line.setAttribute('role', 'status');
            root.replaceChildren(section(action === 'reboot' ? tr('Ponowne uruchamianie', 'Restarting') : tr('Wyłączanie', 'Shutting down'), line));
            let status = null;
            const started = Date.now();
            (async () => {
                await poll(root, 1000, async () => {
                    const next = await api.get('/system/control/status').catch(() => null);
                    if (!next) return true;
                    status = next;
                    return next.aborted || next.ready_to_power_off || Date.now() - started > 70000;
                });
                if (!root.isConnected) return;
                if (status?.aborted) {
                    powerMaintenance(false);
                    root.replaceChildren(errorBox(status.reason || tr('Router nie wykonał polecenia, bo nie udało się zapisać ustawień.', 'The router did not go ahead because the settings could not be saved.')),
                        ghost(tr('Wróć', 'Back'), () => renderPower(ctx)));
                    return;
                }
                const lost = status?.persist_degraded
                    ? ` ${tr('Część ostatnich zmian mogła się nie zapisać.', 'Some of the latest changes may not have been saved.')}` : '';
                if (action === 'reboot') {
                    await waitForReturn(ctx, root, tr('Internet i panel wrócą za kilka minut. Nie odłączaj zasilania.', 'The internet and the panel return in a few minutes. Do not unplug the router.') + lost);
                } else {
                    line.textContent = tr('Router się wyłącza. Odłącz zasilanie dopiero, gdy dioda przestanie migać.', 'The router is shutting down. Unplug it only after its light stops blinking.') + lost;
                }
            })();
        }

        const ask = (text, label, work) => askFirst(ctx, root, slot, text, label, work);
        root.replaceChildren(
            section('',
                infoRow(tr('Uruchom ponownie', 'Restart'), tr('Pomaga, gdy internet działa dziwnie. Przerwa trwa kilka minut.', 'Helps when the internet misbehaves. It takes a few minutes.'),
                    ghost(tr('Uruchom ponownie', 'Restart'), () => ask(
                        tr('Wszyscy w domu stracą internet na kilka minut. Uruchomić router ponownie?', 'Everyone at home loses the internet for a few minutes. Restart the router?'),
                        tr('Tak, uruchom ponownie', 'Yes, restart'), () => power('reboot')))),
                infoRow(tr('Odśwież tylko panel', 'Restart only the panel'), tr('Internet działa dalej. Panel wróci za około minutę.', 'The internet keeps working. The panel returns in about a minute.'),
                    ghost(tr('Odśwież', 'Restart'), () => ask(
                        tr('Panel zniknie na około minutę.', 'The panel goes away for about a minute.'),
                        tr('Tak, odśwież panel', 'Yes, restart the panel'), () => restartApp(ctx, root)))),
                infoRow(tr('Wyłącz router', 'Shut down'), tr('Przed odłączeniem zasilania. Włączysz go, podłączając zasilanie ponownie.', 'Before you unplug it. Turn it on again by plugging it back in.'),
                    ghost(tr('Wyłącz', 'Shut down'), () => ask(
                        tr('Cały dom straci internet, dopóki ktoś nie włączy routera ręcznie.', 'The whole home loses the internet until someone turns the router on by hand.'),
                        tr('Tak, wyłącz', 'Yes, shut down'), () => power('shutdown'))))),
            node);
        body.replaceChildren(root);
    }

    function renderUpdates(ctx) {
        const { tr, api, state } = ctx;
        const page = '/admin/settings#updates';
        loadTargetSheet(ctx, () => api.get('/updates/status'), (root, status, reload) => {
            state.updates = status;
            const { slot, node } = footer(ctx, page);
            const run = work => act(ctx, root, slot, work);
            const send = (path, body) => run(async () => {
                const res = await api.post(path, body);
                if (res.message) ctx.toast(res.message);
                await reload();
            });
            const installed = status.versions?.backend;
            const summary = ctx.updateSummary();
            const rows = [infoRow(tr('Zainstalowana wersja', 'Installed version'), installed || tr('nieznana', 'unknown')), el('p', '', summary.text)];
            const pending = status.pending;
            const server = status.enrollment?.status;

            const follow = () => window.GadnetUpdateInstall?.show({
                target: status.target_version || pending?.version || '',
                previous: installed || '',
                onDone: () => reload(),
            });
            if (status.in_flight) {
                if (window.GadnetUpdateInstall && !window.GadnetUpdateInstall.isOpen()) follow();
                rows.push(muted(tr('Nie odłączaj zasilania. Panel może na chwilę zniknąć i wróci sam.', 'Do not unplug the router. The panel may go away for a moment and returns by itself.')));
                rows.push(ghost(tr('Pokaż postęp instalacji', 'Show the install progress'), follow));
                poll(root, 5000, async () => {
                    const next = await api.get('/updates/status').catch(() => null);
                    if (!next || next.in_flight) return false;
                    await reload();
                    return true;
                });
            } else if (status.enabled && ['disconnected', 'error', 'pending', 'rejected'].includes(server)) {
                const code = textInput('', { maxLength: 64, autocomplete: 'off', spellcheck: false, placeholder: 'GAD-XXXX-XXXX-XXXX-XXXX' });
                rows.push(field(tr('Kod dostępu do aktualizacji', 'Access code for updates'), code,
                    tr('Kod dostajesz od pomocy GADNET. Bez kodu router czeka na ręczne zatwierdzenie.', 'GADNET support gives you the code. Without it the router waits until it is approved by hand.')));
                rows.push(primary(tr('Połącz z serwerem aktualizacji', 'Connect to the update server'),
                    () => send('/updates/connect', code.value.trim() ? { code: code.value.trim() } : {})));
            } else if (status.enabled) {
                if (pending?.summary) rows.push(muted(pending.summary));
                if (pending?.requires_offline_update) {
                    rows.push(muted(tr('Tę wersję instaluje się z karty SD. Instrukcja jest w „Więcej opcji”.', 'This version is installed from an SD card. The guide is under More options.')));
                } else if (pending) {
                    if (status.phase === 'scheduled') {
                        rows.push(infoRow(tr('Instalacja zaplanowana', 'Installation scheduled'),
                            status.scheduled_apply_at ? ctx.formatWhen(status.scheduled_apply_at) : `${status.window_start}–${status.window_end}`,
                            ghost(tr('Anuluj termin', 'Cancel'), () => send('/updates/schedule/cancel'))));
                    } else {
                        rows.push(ghost(tr(`Zainstaluj w nocy (${status.window_start}–${status.window_end})`, `Install overnight (${status.window_start}–${status.window_end})`),
                            () => send('/updates/schedule', { at: null })));
                    }
                    rows.push(primary(tr('Zainstaluj teraz', 'Install now'), () => askFirst(ctx, root, slot,
                        pending.reboot_required
                            ? tr('Router uruchomi się ponownie i internet zniknie na kilka minut.', 'The router restarts and the internet stops for a few minutes.')
                            : tr('Panel zniknie na kilka minut. Nie odłączaj zasilania.', 'The panel goes away for a few minutes. Do not unplug the router.'),
                        tr('Tak, zainstaluj', 'Yes, install'),
                        async () => {
                            await api.post('/updates/apply');
                            if (window.GadnetUpdateInstall) follow();
                            else await reload();
                        })));
                }
                rows.push(ghost(tr('Sprawdź, czy jest nowa wersja', 'Check for a new version'), () => send('/updates/check')));
            }
            root.replaceChildren(section('', ...rows), node);
        });
    }

    function renderBackup(ctx) {
        const { tr, api, state } = ctx;
        loadTargetSheet(ctx, () => api.get('/maintenance/backup/status'), (root, status, reload) => {
            state.backup = status;
            const { slot, node } = footer(ctx, '/admin/settings#settings-maintenance');
            const summary = ctx.backupSummary(status);
            const text = el('p', '', summary.text);
            const start = primary(tr('Utwórz kopię teraz', 'Back up now'), () => act(ctx, root, slot, async () => {
                await api.post('/maintenance/backup/run');
                await reload();
            }));
            start.disabled = Boolean(status.running);
            root.replaceChildren(section('', text,
                muted(tr('Router robi kopię ustawień każdej nocy. Zrób ją też przed większą zmianą.', 'The router backs up its settings every night. Make one before a bigger change too.')),
                status.offsite_configured ? null : muted(tr('Kopie są tylko na karcie w routerze. W „Więcej opcji” ustawisz wysyłanie ich w inne miejsce.', 'Backups are only on the card in the router. Under More options you can send them elsewhere too.')),
                start), node);
            if (status.running) {
                poll(root, 4000, async () => {
                    const next = await api.get('/maintenance/backup/status').catch(() => null);
                    if (!next || next.running) return false;
                    await reload();
                    return true;
                });
            }
        });
    }

    const WIFI_KEEP = ['channel', 'hidden', 'security_mode', 'country_code', 'max_clients', 'channel_width', 'tx_power_dbm', 'pmf_mode',
        'wmm_enabled', 'beacon_interval', 'dtim_period', 'ap_max_inactivity', 'rts_threshold', 'fragm_threshold', 'disable_legacy_rates'];
    const wifiQrText = (ssid, password) => {
        const safe = value => value.replace(/([\\;,:"])/g, '\\$1');
        return `WIFI:T:WPA;S:${safe(ssid)};P:${safe(password)};;`;
    };

    function renderWifi(ctx) {
        const { tr, api } = ctx;
        const load = () => Promise.all([api.get('/wifi/config'), api.get('/wifi/password').catch(() => ({}))]);
        loadTargetSheet(ctx, load, (root, [doc, stored]) => {
            const config = doc.config || {};
            const before = { ssid: doc.configured ? config.ssid || '' : '', password: doc.configured ? stored.password || '' : '' };
            const ssid = textInput(before.ssid, { maxLength: 32, autocomplete: 'off', spellcheck: false });
            const password = textInput(before.password, { type: 'password', maxLength: 63, autocomplete: 'new-password' });
            const reveal = ghost(tr('Pokaż hasło', 'Show password'), () => {
                const shown = password.type === 'text';
                password.type = shown ? 'password' : 'text';
                reveal.textContent = shown ? tr('Pokaż hasło', 'Show password') : tr('Ukryj hasło', 'Hide password');
            });

            const saved = (name, secret, sure) => {
                root.replaceChildren(
                    section(sure ? tr('Zapisane', 'Saved') : tr('Połączenie się przerwało', 'The connection dropped'),
                        el('p', '', sure
                            ? tr(`Router nadaje teraz sieć „${name}”. Połącz z nią to i pozostałe urządzenia.`, `The router now broadcasts “${name}”. Connect this and your other devices to it.`)
                            : tr(`Router najpewniej przełącza się już na sieć „${name}”. Połącz się z nią i sprawdź.`, `The router is most likely switching to “${name}” already. Connect to it and check.`)),
                        qrCode(wifiQrText(name, secret), tr('Kod QR nowej sieci Wi-Fi', 'QR code of the new Wi-Fi network')),
                        muted(tr('Telefony połączą się po zeskanowaniu kodu aparatem. Panel może poprosić o ponowne logowanie.', 'Phones connect after scanning the code with the camera. The panel may ask you to sign in again.'))));
            };
            const { slot, node } = footer(ctx, '/admin/wifi#wifi-page-edit-current', primary(tr('Zapisz', 'Save'), () => {
                const name = ssid.value.trim();
                const secret = password.value;
                if (!/^[\x20-\x7e]{1,32}$/.test(name)) {
                    slot.replaceChildren(errorBox(tr('Nazwa sieci może mieć do 32 znaków, bez polskich liter.', 'The network name can have up to 32 characters, without accented letters.')));
                    ssid.focus();
                    return;
                }
                if (!/^[\x20-\x7e]{8,63}$/.test(secret)) {
                    slot.replaceChildren(errorBox(tr('Hasło musi mieć od 8 do 63 znaków, bez polskich liter.', 'The password needs 8 to 63 characters, without accented letters.')));
                    password.focus();
                    return;
                }
                if (name === before.ssid && secret === before.password) {
                    slot.replaceChildren(muted(tr('Nic się nie zmieniło.', 'Nothing has changed.')));
                    return;
                }
                askFirst(ctx, root, slot,
                    tr('Wszystkie urządzenia rozłączą się z Wi-Fi i trzeba je będzie połączyć ponownie, także to.', 'Every device drops off the Wi-Fi and has to be connected again, this one too.'),
                    tr('Tak, zmień Wi-Fi', 'Yes, change the Wi-Fi'),
                    async () => {
                        const payload = { ssid: name, password: secret };
                        for (const key of WIFI_KEEP) if (config[key] !== undefined && config[key] !== null) payload[key] = config[key];
                        if (!payload.channel) payload.auto_channel = true;
                        try {
                            await api.put('/wifi/config', payload);
                        } catch (err) {
                            if (err.code === 'certificate_not_presented') {
                                throw new Error(tr('Nie zmieniono: przeglądarka nie pokazała certyfikatu tego urządzenia, a po zmianie Wi-Fi będzie potrzebny do logowania. Odśwież stronę i wybierz certyfikat, gdy o niego zapyta.',
                                    'Not changed: the browser did not present this device’s certificate, and signing in after a Wi-Fi change needs it. Reload the page and choose the certificate when asked.'));
                            }
                            if (!(err instanceof TypeError)) throw err;
                            saved(name, secret, false);
                            return;
                        }
                        saved(name, secret, true);
                        ctx.refreshAll().catch(() => {});
                    });
            }));
            root.replaceChildren(section('',
                field(tr('Nazwa sieci', 'Network name'), ssid),
                field(tr('Hasło', 'Password'), password, tr('Od 8 do 63 znaków. Im dłuższe, tym bezpieczniejsze.', '8 to 63 characters. Longer is safer.')),
                reveal), node);
        });
    }

    function deviceOf(userAgent, tr) {
        const ua = String(userAgent || '');
        const system = [[/iPhone/, 'iPhone'], [/iPad/, 'iPad'], [/Android/, 'Android'], [/Windows/, 'Windows'], [/Mac OS/, 'Mac'], [/Linux/, 'Linux']].find(([re]) => re.test(ua));
        const browser = [[/Edg/, 'Edge'], [/Firefox/, 'Firefox'], [/Chrome/, 'Chrome'], [/Safari/, 'Safari']].find(([re]) => re.test(ua));
        return [system?.[1], browser?.[1]].filter(Boolean).join(' · ') || tr('Nieznane urządzenie', 'Unknown device');
    }

    function renderNotifications(ctx) {
        const { tr, api } = ctx;
        const supported = 'Notification' in window && 'serviceWorker' in navigator && 'PushManager' in window;

        async function enable() {
            const permission = await Notification.requestPermission();
            if (permission !== 'granted') {
                throw new Error(tr('Przeglądarka blokuje powiadomienia. Zezwól na nie w ustawieniach tej strony i spróbuj ponownie.', 'The browser blocks notifications. Allow them in this site’s settings and try again.'));
            }
            const keyRes = await fetch('/api/v1/push/vapid-public-key', { credentials: 'same-origin', cache: 'no-store' });
            if (!keyRes.ok) throw new Error(tr('Router nie podał klucza powiadomień. Spróbuj za chwilę.', 'The router did not give its notification key. Try again in a moment.'));
            const options = { userVisibleOnly: true, applicationServerKey: (await keyRes.json()).public_key };
            await navigator.serviceWorker.register('/sw.js');
            const registration = await navigator.serviceWorker.ready;
            const subscription = await registration.pushManager.subscribe(options).catch(async err => {
                const old = await registration.pushManager.getSubscription();
                if (!old) throw err;
                await old.unsubscribe();
                return registration.pushManager.subscribe(options);
            });
            const res = await fetch('/api/v1/push/subscribe', {
                method: 'POST',
                credentials: 'same-origin',
                headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': ctx.csrfToken() },
                body: JSON.stringify({ endpoint: subscription.endpoint, keys: subscription.toJSON().keys, user_agent: navigator.userAgent }),
            });
            if (!res.ok) throw new Error(tr('Router nie zapisał tego urządzenia. Spróbuj ponownie.', 'The router did not save this device. Try again.'));
        }

        const load = async () => {
            const subs = await api.get('/push-protection/subscriptions');
            const registration = supported ? await navigator.serviceWorker.getRegistration().catch(() => null) : null;
            const here = Boolean(registration && Notification.permission === 'granted' && await registration.pushManager.getSubscription().catch(() => null));
            return { subs: Array.isArray(subs) ? subs : [], here };
        };
        loadTargetSheet(ctx, load, (root, { subs, here }, reload) => {
            const { slot, node } = footer(ctx, '/admin/push-protection#settings');
            const run = work => act(ctx, root, slot, work);
            root.replaceChildren(
                section(tr('To urządzenie', 'This device'),
                    el('p', '', here ? tr('Powiadomienia są włączone.', 'Notifications are on.')
                        : supported ? tr('Powiadomienia są wyłączone. Włącz je na każdym telefonie, który ma je dostawać.', 'Notifications are off. Turn them on from each phone that should get them.')
                            : tr('Ta przeglądarka nie obsługuje powiadomień. Na iPhonie dodaj najpierw panel do ekranu początkowego i otwórz go stamtąd.', 'This browser does not support notifications. On an iPhone, add the panel to the Home Screen first and open it from there.')),
                    supported && !here ? primary(tr('Włącz na tym urządzeniu', 'Turn on here'), () => run(async () => {
                        await enable();
                        ctx.toast(tr('Powiadomienia włączone', 'Notifications are on'));
                        await reload();
                    })) : null),
                section(tr('Kto dostaje powiadomienia', 'Who gets notifications'),
                    ...(subs.length ? subs.map(sub => {
                        const name = deviceOf(sub.user_agent, tr);
                        return infoRow(name, sub.last_delivery_at ? `${tr('Ostatnie', 'Last one')}: ${ctx.formatWhen(sub.last_delivery_at)}` : '',
                            ghost(tr('Usuń', 'Remove'), () => askFirst(ctx, root, slot,
                                tr(`${name} przestanie dostawać powiadomienia.`, `${name} stops getting notifications.`), tr('Tak, usuń', 'Yes, remove'),
                                async () => { await api.del(`/push-protection/subscriptions/${enc(sub.sub_id)}`); await reload(); })));
                    }) : [muted(tr('Jeszcze żadne urządzenie.', 'No device yet.'))]),
                    subs.length ? ghost(tr('Wyślij próbne powiadomienie', 'Send a test notification'), () => run(async () => {
                        const res = await api.post('/push-protection/test-notification');
                        ctx.toast(res.message || tr('Wysłano. Sprawdź telefon.', 'Sent. Check the phone.'));
                    })) : null),
                node);
        });
    }

    const settingValue = (descriptor, key) => (descriptor.fields || []).find(f => f.key === key)?.current_value;

    function renderLanguage(ctx) {
        const { tr, api } = ctx;
        loadTargetSheet(ctx, () => api.get('/settings/interface'), (root, descriptor) => {
            const current = settingValue(descriptor, 'UI_LANGUAGE') || 'en';
            const select = choice([['pl', 'Polski'], ['en', 'English']], current);
            const save = primary(tr('Zapisz', 'Save'), () => askFirst(ctx, root, slot,
                tr('Panel zniknie na około minutę i wróci w nowym języku. Internet działa dalej.', 'The panel goes away for about a minute and returns in the new language. The internet keeps working.'),
                tr('Tak, zmień język', 'Yes, change the language'),
                async () => {
                    await api.put('/settings/interface', { values: { UI_LANGUAGE: select.value } });
                    await restartApp(ctx, root);
                }));
            const { slot, node } = footer(ctx, '/admin/settings#settings-section-interface', save);
            const refresh = () => { save.disabled = select.value === current; };
            select.addEventListener('change', refresh);
            refresh();
            root.replaceChildren(section('', field(tr('Język panelu i stron routera', 'Language of the panel and router pages'), select,
                tr('Obowiązuje wszystkich domowników.', 'Applies to everyone at home.'))), node);
        });
    }

    function renderAssistant(ctx) {
        const { tr, api } = ctx;
        loadTargetSheet(ctx, () => api.get('/settings/voice_assistant'), (root, descriptor, reload) => {
            const on = settingValue(descriptor, 'VOICE_ASSISTANT_ENABLED') === true;
            const { slot, node } = footer(ctx, '/admin/settings#settings-section-voice_assistant');
            root.replaceChildren(section('',
                infoRow(tr('Asystent AI', 'AI assistant'),
                    on ? tr('Włączony. Pytaj kameleona o wszystko.', 'On. Ask the chameleon anything.')
                        : tr('Wyłączony. Kameleon odpowiada na najczęstsze pytania.', 'Off. The chameleon answers the most common questions.'),
                    ctx.switchButton(on, tr('Asystent AI', 'AI assistant'), () => act(ctx, root, slot, async () => {
                        await api.put('/settings/voice_assistant', { values: { VOICE_ASSISTANT_ENABLED: !on } });
                        ctx.setAssistant(!on);
                        await reload();
                    })))), node);
        });
    }

    function renderDeviceRoles(ctx, { page, load, master, setMaster, roles, keys, save, none, hint }) {
        const { tr } = ctx;
        loadTargetSheet(ctx, load, (root, [status, list], reload) => {
            const on = master.on(status);
            const { slot, node } = footer(ctx, page);
            const known = new Map(ctx.householdDevices().map(d => [String(d.mac_address || '').toLowerCase(), d]));
            const devices = (list.devices || []).map(d => {
                const own = known.get(String(d.device_mac).toLowerCase());
                return { ...d, name: own?.name || d.device_name || d.device_mac };
            }).filter(d => d.is_active !== false || d[keys[0]] || d[keys[1]]);
            const rank = d => (d[keys[0]] ? 0 : d[keys[1]] ? 1 : 2);
            devices.sort((a, b) => rank(a) - rank(b) || a.name.localeCompare(b.name));
            const roleOf = d => `${d[keys[0]] ? 1 : 0}${d[keys[1]] ? 1 : 0}`;
            const rows = devices.map(device => {
                const options = [['00', none], ['10', roles[0]], ['01', roles[1]]];
                if (roleOf(device) === '11') options.push(['11', `${roles[0]} + ${roles[1]}`]);
                const select = choice(options, roleOf(device));
                select.setAttribute('aria-label', `${device.name}: ${tr('rola', 'role')}`);
                select.addEventListener('change', () => act(ctx, root, slot, async () => {
                    const [first, second] = [...select.value].map(flag => flag === '1');
                    try {
                        await save(device.device_mac, { [keys[0]]: first, [keys[1]]: second });
                    } catch (err) {
                        select.value = roleOf(device);
                        throw err;
                    }
                    device[keys[0]] = first;
                    device[keys[1]] = second;
                    ctx.toast(tr(`Zapisano: ${device.name}`, `Saved: ${device.name}`));
                }));
                return el('div', 'hub-shield-row', el('div', '', el('strong', '', device.name), el('small', '', ctx.zoneLabel(device.zone_id))), select);
            });
            const search = rows.length > 8 ? textInput('', { type: 'search', placeholder: tr('Szukaj urządzenia…', 'Search devices…') }) : null;
            if (search) {
                search.setAttribute('aria-label', tr('Szukaj urządzenia', 'Search devices'));
                search.addEventListener('input', () => {
                    const q = search.value.trim().toLowerCase();
                    devices.forEach((d, i) => { rows[i].hidden = Boolean(q) && !`${d.name} ${d.device_mac}`.toLowerCase().includes(q); });
                });
            }
            root.replaceChildren(
                section('', infoRow(master.title, on ? master.onText : master.offText,
                    ctx.switchButton(on, master.title, () => act(ctx, root, slot, async () => { await setMaster(!on); await reload(); })))),
                section(tr('Urządzenia', 'Devices'), muted(hint), search,
                    rows.length ? el('div', 'hub-shield-people', ...rows) : muted(tr('Nie ma jeszcze żadnego urządzenia.', 'There are no devices yet.'))),
                node);
        });
    }

    function renderPrinter(ctx) {
        const { tr, api } = ctx;
        renderDeviceRoles(ctx, {
            page: '/admin/printing',
            load: () => Promise.all([api.get('/printing/status'), api.get('/printing/devices?candidates=true')]),
            master: {
                on: s => s.mode !== 'disabled',
                title: tr('Drukowanie w domu', 'Printing at home'),
                onText: tr('Włączone. Wskazane urządzenia widzą drukarkę.', 'On. The chosen devices can see the printer.'),
                offText: tr('Wyłączone. Nikt nie drukuje przez router.', 'Off. Nobody prints through the router.'),
            },
            setMaster: on => api.post('/printing/mode', { mode: on ? 'privacy' : 'disabled' }),
            keys: ['printer_target', 'printer_consumer'],
            roles: [tr('To jest drukarka', 'Is the printer'), tr('Może drukować', 'Can print')],
            none: tr('Nie drukuje', 'Does not print'),
            hint: tr('Wskaż drukarkę, a potem telefony i komputery, które mogą na niej drukować.', 'Choose the printer, then the phones and computers that may print on it.'),
            save: (mac, flags) => api.put(`/printing/devices/${enc(mac)}/capability`, flags),
        });
    }

    function renderCasting(ctx) {
        const { tr, api } = ctx;
        renderDeviceRoles(ctx, {
            page: '/admin/smart-home',
            load: () => Promise.all([api.get('/smart-home/status'), api.get('/smart-home/devices?candidates=true')]),
            master: {
                on: s => s.master_enabled === true,
                title: tr('Przesyłanie obrazu i dźwięku', 'Casting'),
                onText: tr('Włączone. Telefony znajdują wskazane ekrany i głośniki.', 'On. Phones find the chosen screens and speakers.'),
                offText: tr('Wyłączone. Telefony nie znajdą telewizora w innej strefie.', 'Off. Phones do not find a TV in another zone.'),
            },
            setMaster: on => api.post('/smart-home/reflector/toggle', { enabled: on }),
            keys: ['cast_receiver', 'cast_discoverer'],
            roles: [tr('TV lub głośnik', 'TV or speaker'), tr('Może przesyłać', 'Can cast')],
            none: tr('Nie używa', 'Not used'),
            hint: tr('Wskaż telewizor, głośnik lub Chromecast, a potem telefony, które mogą na nie przesyłać.', 'Choose the TV, speaker or Chromecast, then the phones that may cast to them.'),
            save: (mac, flags) => api.put(`/smart-home/devices/${enc(mac)}/capability`, flags),
        });
    }

    function renderCameras(ctx) {
        const { tr, api } = ctx;
        renderDeviceRoles(ctx, {
            page: '/admin/cameras',
            load: () => Promise.all([api.get('/cameras/status'), api.get('/cameras/devices?include_candidates=true')]),
            master: {
                on: s => s.mode !== 'disabled',
                title: tr('Kamery i rejestrator', 'Cameras and recorder'),
                onText: tr('Włączone. Rejestrator ma dostęp do wskazanych kamer.', 'On. The recorder can reach the chosen cameras.'),
                offText: tr('Wyłączone. Kamery są traktowane jak każde inne urządzenie.', 'Off. Cameras are treated like any other device.'),
            },
            setMaster: on => api.post('/cameras/mode', { mode: on ? 'discover' : 'disabled' }),
            keys: ['camera_target', 'camera_recorder'],
            roles: [tr('To jest kamera', 'Is a camera'), tr('Nagrywa kamery', 'Records cameras')],
            none: tr('Nie dotyczy', 'Neither'),
            hint: tr('Wskaż kamery i rejestrator (NAS lub NVR), który je nagrywa. Podgląd obrazu jest w „Więcej opcji”.', 'Choose the cameras and the recorder (NAS or NVR) that records them. Live preview is under More options.'),
            save: (mac, flags) => api.put(`/cameras/devices/${enc(mac)}/capability`, flags),
        });
    }

    function renderProvider(ctx) {
        const { tr, api } = ctx;
        const page = '/admin/ports';

        function watchSwitch(root) {
            const line = el('p', '', tr('Router łączy się z dostawcą na nowo. To potrwa do kilku minut.', 'The router is reconnecting to the provider. This takes up to a few minutes.'));
            const host = section(tr('Zmieniam połączenie', 'Changing the connection'), line);
            const { slot, node } = footer(ctx, page);
            line.setAttribute('role', 'status');
            root.replaceChildren(host, node);
            const keep = primary(tr('Internet działa, zachowaj', 'The internet works, keep it'), () => act(ctx, root, slot, async () => {
                await api.post('/ports/wan-switch/confirm');
                keep.remove();
            }));
            poll(root, 3000, async () => {
                const sw = (await api.get('/ports').catch(() => null))?.wan_switch;
                if (!sw) return false;
                if (sw.finished) {
                    keep.remove();
                    line.textContent = sw.result === 'ok'
                        ? tr('Gotowe. Nowe ustawienia łącza działają.', 'Done. The new connection settings are in use.')
                        : tr('Zmiana nie zadziałała i router wrócił do poprzednich ustawień.', 'The change did not work and the router went back to the previous settings.');
                    host.append(ghost(tr('Wróć do ustawień', 'Back to the settings'), () => renderProvider(ctx)));
                    return true;
                }
                if (sw.waiting && !sw.confirmed && !sw.auto_confirm && !keep.isConnected) {
                    line.textContent = tr('Sprawdź, czy internet działa. Bez potwierdzenia router wróci do poprzednich ustawień.', 'Check that the internet works. Without a confirmation the router goes back to the previous settings.');
                    host.append(keep);
                }
                return false;
            });
        }

        loadTargetSheet(ctx, () => api.get('/ports'), (root, ports, reload) => {
            if (ports.wan_switch && !ports.wan_switch.finished) {
                watchSwitch(root);
                return;
            }
            const cfg = ports.wan_config || {};
            const mode = choice([
                ['dhcp', tr('Automatycznie (najczęściej)', 'Automatic (most common)')],
                ['pppoe', tr('Login i hasło od dostawcy (PPPoE)', 'Login and password from the provider (PPPoE)')],
                ['static', tr('Stały adres od dostawcy', 'Fixed address from the provider')],
            ], cfg.mode || 'dhcp');
            const user = textInput(cfg.pppoe_user, { maxLength: 64, autocomplete: 'off' });
            const pass = textInput('', { type: 'password', maxLength: 128, autocomplete: 'new-password' });
            const address = textInput(cfg.static_address, { placeholder: 'a.b.c.d/24' });
            const gateway = textInput(cfg.static_gateway);
            const dns = textInput((cfg.static_dns || []).join(', '));
            const vlan = textInput(cfg.vlan_id, { type: 'number', min: 1, max: 4094 });
            const login = el('div', 'hub-clean-list',
                ports.pppoe_available === false ? errorBox(tr('Ten tryb wymaga najpierw aktualizacji routera.', 'This mode needs a router update first.')) : null,
                field(tr('Login', 'Login'), user),
                field(tr('Hasło', 'Password'), pass, cfg.pppoe_password_set ? tr('Zostaw puste, aby zachować zapisane hasło.', 'Leave empty to keep the saved password.') : ''));
            const fixed = el('div', 'hub-clean-list',
                field(tr('Adres z maską', 'Address with prefix'), address), field(tr('Brama', 'Gateway'), gateway),
                field('DNS', dns, tr('Oddziel przecinkami.', 'Separate with commas.')));
            const sync = () => { login.hidden = mode.value !== 'pppoe'; fixed.hidden = mode.value !== 'static'; };
            mode.addEventListener('change', sync);
            sync();

            const { slot, node } = footer(ctx, page, ports.wan ? primary(tr('Zapisz', 'Save'), () => askFirst(ctx, root, slot,
                tr('Internet zniknie na chwilę. Jeśli nowe ustawienia nie zadziałają, router wróci do poprzednich.', 'The internet stops for a moment. If the new settings do not work, the router goes back to the previous ones.'),
                tr('Tak, zmień', 'Yes, change it'),
                async () => {
                    const isStatic = mode.value === 'static';
                    const isPppoe = mode.value === 'pppoe';
                    await api.put('/ports/wan/config', {
                        mode: mode.value,
                        vlan_id: Number(vlan.value) || null,
                        mac_clone: cfg.mac_clone || '',
                        static_address: isStatic ? address.value.trim() : '',
                        static_gateway: isStatic ? gateway.value.trim() : '',
                        static_dns: isStatic ? dns.value.split(/[\s,]+/).filter(Boolean) : [],
                        pppoe_user: isPppoe ? user.value.trim() : '',
                        pppoe_password: isPppoe ? pass.value : '',
                        pppoe_mtu: cfg.pppoe_mtu || 1492,
                    });
                    watchSwitch(root);
                })) : null);

            const spare = (ports.ports || []).find(p => p.role === 'wan2');
            const failover = ports.failover?.settings;
            root.replaceChildren(
                ports.wan ? section(tr('Połączenie z dostawcą', 'Connection to the provider'),
                    field(tr('Jak łączy się dostawca?', 'How does the provider connect?'), mode, tr('Nie wiesz? Zostaw „Automatycznie” albo zapytaj dostawcę.', 'Not sure? Leave it on Automatic or ask your provider.')),
                    login, fixed,
                    field(tr('VLAN (tylko jeśli podał go dostawca)', 'VLAN (only if the provider gave you one)'), vlan))
                    : section('', el('p', '', tr('Router nie ma jeszcze portu internetu. Wybierzesz go w „Więcej opcji”.', 'The router has no internet port yet. Choose one under More options.'))),
                section(tr('Zapasowe łącze', 'Spare link'),
                    spare && failover
                        ? infoRow(tr('Przełączaj się przy awarii', 'Switch over on an outage'), tr('Gdy główny internet zniknie, router użyje zapasowego.', 'When the main internet fails, the router uses the spare one.'),
                            ctx.switchButton(Boolean(failover.enabled), tr('Zapasowe łącze', 'Spare link'), () => act(ctx, root, slot, async () => {
                                await api.put('/ports/wan/failover', { ...failover, check_ips: failover.check_ips || [], enabled: !failover.enabled });
                                await reload();
                            })))
                        : muted(tr('Podłącz drugi internet (np. modem LTE) do wolnego portu i wskaż ten port w „Więcej opcji”.', 'Plug a second internet (such as an LTE modem) into a free port and choose that port under More options.'))),
                node);
        });
    }

    const VPN_SERVICES = [
        ['443', 'Strona urządzenia (HTTPS)', 'Device web page (HTTPS)'],
        ['80', 'Strona urządzenia (HTTP)', 'Device web page (HTTP)'],
        ['445', 'Pliki na dysku sieciowym (NAS)', 'Files on a network drive (NAS)'],
        ['3389', 'Pulpit zdalny Windows', 'Windows Remote Desktop'],
        ['8123', 'Home Assistant', 'Home Assistant'],
        ['22', 'SSH', 'SSH'],
    ];

    function renderRemote(ctx) {
        const { tr, api } = ctx;
        loadTargetSheet(ctx, () => api.get('/remote-network'), (root, data, reload) => {
            const { slot, node } = footer(ctx, '/admin/remote-network');
            const server = data.server || {};
            const plan = server.plan || {};
            const settings = plan.settings || {};
            const run = work => act(ctx, root, slot, work);
            const finish = (pending, verb) => run(async () => {
                await api.post(`/remote-network/changes/${enc(pending.nonce)}/${verb}`);
                await reload();
            });

            if (data.server_available === false) {
                root.replaceChildren(section('', el('p', '', tr('Dostęp spoza domu działa tylko na routerze.', 'Access from outside works only on the router.'))), node);
                return;
            }
            if (server.pending) {
                root.replaceChildren(section(tr('Zmiana czeka na potwierdzenie', 'A change awaits confirmation'),
                    el('p', '', tr('Jeśli wszystko działa, zachowaj ją. Bez potwierdzenia router ją cofnie.', 'If everything works, keep it. Without a confirmation the router undoes it.')),
                    el('div', 'hub-list-row-actions',
                        ghost(tr('Cofnij', 'Undo'), () => finish(server.pending, 'undo')),
                        primary(tr('Zachowaj', 'Keep'), () => finish(server.pending, 'confirm')))), node);
                return;
            }

            const endpoint = textInput(settings.endpoint || data.ddns?.config?.hostname || '', { placeholder: 'dom.duckdns.org', autocomplete: 'off', spellcheck: false });
            const putServer = enabled => run(async () => {
                await api.put('/remote-network/server', {
                    enabled, endpoint: endpoint.value.trim(), listen_port: settings.listen_port || 51821, address: settings.address || '', mtu: settings.mtu || 1380,
                });
                await reload();
            });
            if (!settings.enabled) {
                root.replaceChildren(section(tr('Włącz dostęp spoza domu', 'Turn on access from outside'),
                    el('p', '', tr('Telefon lub laptop połączy się z domem szyfrowanym tunelem WireGuard.', 'A phone or laptop connects to the home through an encrypted WireGuard tunnel.')),
                    field(tr('Adres domu w internecie', 'Address of the home on the internet'), endpoint,
                        tr('Nazwa DNS albo stały publiczny adres IP. Darmową nazwę ustawisz w „Więcej opcji”.', 'A DNS name or a fixed public IP address. Set up a free name under More options.')),
                    muted(tr(`Jeśli przed routerem stoi modem dostawcy, przekieruj na nim port UDP ${settings.listen_port || 51821}.`, `If the provider’s modem sits in front of the router, forward UDP port ${settings.listen_port || 51821} on it.`)),
                    primary(tr('Włącz', 'Turn on'), () => {
                        if (endpoint.value.trim()) putServer(true);
                        else { slot.replaceChildren(errorBox(tr('Wpisz adres domu.', 'Enter the address of the home.'))); endpoint.focus(); }
                    })), node);
                return;
            }

            function showProfile(res) {
                const image = el('img', 'hub-setting-qr');
                image.src = `data:image/png;base64,${res.qr_png}`;
                image.alt = tr('Kod QR profilu WireGuard', 'QR code of the WireGuard profile');
                const file = URL.createObjectURL(new Blob([res.client_config], { type: 'text/plain' }));
                const download = el('a', 'hub-btn hub-btn-sm hub-btn-ghost', tr('Pobierz plik dla laptopa', 'Download the file for a laptop'));
                download.href = file;
                download.download = 'gadnet-wireguard.conf';
                const end = footer(ctx, '/admin/remote-network');
                const close = verb => act(ctx, root, end.slot, async () => {
                    await api.post(`/remote-network/changes/${enc(res.server.pending.nonce)}/${verb}`);
                    URL.revokeObjectURL(file);
                    await reload();
                });
                root.replaceChildren(section(tr('Zeskanuj w aplikacji WireGuard', 'Scan it in the WireGuard app'),
                    image, download,
                    el('p', '', tr('Ten kod pokazuję tylko raz. Traktuj go jak klucz do domu.', 'This code is shown only once. Treat it like a key to your home.')),
                    el('div', 'hub-list-row-actions',
                        ghost(tr('Anuluj', 'Cancel'), () => close('undo')),
                        primary(tr('Zeskanowane, zachowaj', 'Scanned, keep it'), () => close('confirm')))), end.node);
            }

            const name = textInput('', { maxLength: 64, placeholder: tr('np. Telefon Oli', 'e.g. Ola’s phone') });
            const targets = data.devices || [];
            const target = choice(targets.map(d => [d.device_mac, d.label || d.device_mac]), targets[0]?.device_mac || '');
            const service = choice(VPN_SERVICES.map(([port, pl, en]) => [port, tr(pl, en)]), '443');
            const peers = plan.peers || [];
            root.replaceChildren(
                section('', infoRow(tr('Dostęp spoza domu', 'Access from outside'), settings.endpoint,
                    ctx.switchButton(true, tr('Dostęp spoza domu', 'Access from outside'), () => askFirst(ctx, root, slot,
                        tr('Nikt spoza domu nie połączy się z siecią, dopóki nie włączysz tego ponownie.', 'Nobody can connect from outside until you turn it on again.'),
                        tr('Tak, wyłącz', 'Yes, turn off'),
                        async () => {
                            await api.put('/remote-network/server', { ...settings, enabled: false });
                            await reload();
                        })))),
                section(tr('Kto może się połączyć', 'Who can connect'),
                    ...(peers.length ? peers.map(peer => {
                        const seen = server.handshakes?.[peer.public_key];
                        return infoRow(peer.name, seen ? `${tr('Ostatnio', 'Last seen')}: ${ctx.formatWhen(new Date(seen * 1000).toISOString())}` : tr('Jeszcze się nie łączył', 'Has not connected yet'),
                            ghost(tr('Usuń', 'Remove'), () => askFirst(ctx, root, slot, tr(`${peer.name} straci dostęp od razu.`, `${peer.name} loses access at once.`), tr('Tak, usuń', 'Yes, remove'),
                                async () => { await api.del(`/remote-network/peers/${enc(peer.id)}`); await reload(); })));
                    }) : [muted(tr('Nikt. Dodaj telefon lub laptop poniżej.', 'Nobody. Add a phone or laptop below.'))])),
                section(tr('Dodaj telefon lub laptop', 'Add a phone or laptop'),
                    ...(targets.length ? [
                        field(tr('Nazwa', 'Name'), name),
                        field(tr('Do czego ma mieć dostęp?', 'What may it reach?'), target),
                        field(tr('Co ma tam otwierać?', 'What does it open there?'), service, tr('Kolejne urządzenia i inne porty dodasz w „Więcej opcji”.', 'Add more devices and other ports under More options.')),
                        primary(tr('Dodaj', 'Add'), () => {
                            if (!name.value.trim()) {
                                slot.replaceChildren(errorBox(tr('Wpisz nazwę.', 'Enter a name.')));
                                name.focus();
                                return;
                            }
                            run(async () => {
                                const res = await api.post('/remote-network/peers', {
                                    name: name.value.trim(), public_key: '',
                                    grants: [{ device_mac: target.value, protocol: 'tcp', port: Number(service.value) }],
                                });
                                if (res.client_config) showProfile(res);
                                else await reload();
                            });
                        }),
                    ] : [muted(tr('W domu nie ma teraz włączonego urządzenia, do którego można dać dostęp.', 'No device at home is on right now that access could be given to.'))])),
                node);
        });
    }

    function renderKeys(ctx) {
        const { tr, api } = ctx;
        const load = () => Promise.all([api.get('/credentials'), api.get('/webauthn/enrol-devices').catch(() => ({ devices: [] }))]);
        loadTargetSheet(ctx, load, (root, [doc, enrol], reload) => {
            const { slot, node } = footer(ctx, '/admin/credentials');
            const keys = doc.credentials || [];
            const name = textInput('', { maxLength: 64, placeholder: tr('np. Laptop do pracy', 'e.g. Work laptop') });

            async function addHere() {
                const WA = window.WebAuthnUtils;
                const label = name.value.trim() || deviceOf(navigator.userAgent, tr);
                if (!WA?.isSupported()) throw new Error(tr('Ta przeglądarka nie obsługuje kluczy dostępu.', 'This browser does not support passkeys.'));
                if (navigator.userActivation && !navigator.userActivation.isActive) {
                    throw new Error(tr('Potwierdzono, że to Ty. Naciśnij przycisk dodawania jeszcze raz, aby utworzyć klucz.', 'Confirmed that it is you. Press the add button once more to create the key.'));
                }
                const { options } = await api.post('/webauthn/register/begin', { credential_name: label });
                const preflight = await WA.relatedOriginsPreflight(options);
                if (preflight) throw preflight;
                let credential;
                try {
                    credential = await navigator.credentials.create({ publicKey: WA.prepareRegistrationOptions(options) });
                } catch (err) {
                    throw new Error(err.name === 'InvalidStateError'
                        ? tr('To urządzenie ma już klucz do tego konta.', 'This device already has a key for this account.')
                        : tr('Nie dodano klucza. Spróbuj ponownie.', 'The key was not added. Try again.'));
                }
                await api.post('/webauthn/register/complete', { ...WA.processRegistrationResponse(credential, label), device_name: label });
                ctx.toast(tr('Dodano klucz', 'Key added'));
                await reload();
            }

            async function addOn(device) {
                const link = await api.post('/webauthn/device-enrol-link', { mac: device.mac });
                const known = new Set(keys.map(k => k.credential_id));
                const line = muted('');
                line.setAttribute('role', 'status');
                const expires = new Date(link.expires_at).getTime();
                const url = textInput(link.enrol_guided_url, { readOnly: true });
                const end = footer(ctx, '/admin/credentials', ghost(tr('Wróć', 'Back'), reload));
                root.replaceChildren(section(link.device_name || device.name,
                    el('p', '', tr('Zeskanuj ten kod aparatem tego urządzenia i utwórz na nim klucz.', 'Scan this code with that device’s camera and create the key there.')),
                    qrCode(link.enrol_guided_url, tr('Kod QR do utworzenia klucza', 'QR code that creates the key')),
                    field(tr('Albo otwórz na nim ten adres', 'Or open this address there'), url), line), end.node);
                const say = () => {
                    const left = Math.max(0, Math.round((expires - Date.now()) / 60000));
                    line.textContent = expires > Date.now()
                        ? tr(`Czekam na klucz. Kod działa jeszcze około ${Math.max(1, left)} min.`, `Waiting for the key. The code works for about ${Math.max(1, left)} more min.`)
                        : tr('Kod wygasł. Wróć i utwórz nowy.', 'The code has expired. Go back and make a new one.');
                };
                say();
                poll(line, 4000, async () => {
                    say();
                    if (Date.now() > expires) return true;
                    const now = await api.get('/credentials').catch(() => null);
                    if (!(now?.credentials || []).some(k => !known.has(k.credential_id))) return false;
                    ctx.toast(tr('Dodano klucz', 'Key added'));
                    await reload();
                    return true;
                });
            }

            const reasons = {
                not_admin_zone: tr('Najpierw przenieś je do strefy administratora.', 'Move it to the admin zone first.'),
                offline: tr('Nie jest teraz połączone z routerem.', 'It is not connected to the router right now.'),
            };
            const others = (enrol.devices || []).filter(d => d.reason !== 'this_device');
            root.replaceChildren(
                section(tr('Twoje klucze', 'Your keys'),
                    ...(keys.length ? keys.map(k => infoRow(k.device_name || tr('Klucz', 'Key'), k.last_used ? `${tr('Ostatnio użyty', 'Last used')}: ${ctx.formatWhen(k.last_used)}` : tr('Jeszcze nieużyty', 'Not used yet')))
                        : [muted(tr('Nie masz jeszcze klucza dostępu.', 'You have no passkey yet.'))]),
                    keys.length === 1 ? muted(tr('Masz tylko jeden klucz. Gdy go zgubisz, zostanie Ci tylko fraza odzyskiwania.', 'You have only one key. If you lose it, only the recovery phrase is left.')) : null),
                section(tr('Dodaj na innym urządzeniu', 'Add on another device'),
                    ...(others.length ? others.map(d => infoRow(d.name, d.eligible ? d.zone_name || '' : reasons[d.reason] || '',
                        d.eligible ? ghost(tr('Pokaż kod', 'Show the code'), () => act(ctx, root, slot, () => addOn(d))) : ''))
                        : [muted(tr('Ustaw siebie jako właściciela drugiego urządzenia i przenieś je do strefy administratora. Pojawi się tutaj.', 'Set yourself as the owner of the second device and move it to the admin zone. It then appears here.'))])),
                section(tr('Dodaj na tym urządzeniu', 'Add on this device'),
                    field(tr('Nazwa klucza', 'Name of the key'), name, tr('Przeglądarka pozwoli też użyć klucza USB lub telefonu.', 'The browser also lets you use a USB key or a phone.')),
                    ghost(tr('Dodaj klucz', 'Add a key'), () => act(ctx, root, slot, addHere))),
                node);
        });
    }

    function renderRecovery(ctx) {
        const { tr, api } = ctx;
        loadTargetSheet(ctx, () => api.get('/admin/escrow/status'), (root, escrow) => {
            const { slot, node } = footer(ctx, '/admin/recovery');

            function showWords(words) {
                root.replaceChildren(section(tr('Zapisz te słowa na kartce', 'Write these words down'),
                    el('p', '', tr('Pokazuję je tylko raz. Schowaj kartkę w bezpiecznym miejscu, nie w telefonie ani w chmurze.', 'They are shown only once. Keep the paper somewhere safe, not on a phone or in the cloud.')),
                    el('ol', 'hub-setting-words', ...words.map(word => el('li', '', word))),
                    primary(tr('Mam je zapisane', 'I have written them down'), () => renderRecovery(ctx))));
            }

            root.replaceChildren(
                section(tr('Fraza odzyskiwania', 'Recovery phrase'),
                    el('p', '', tr('12 słów, którymi odzyskasz dostęp do panelu, gdy zgubisz telefon i klucze. Fraza działa raz.', '12 words that get you back into the panel if you lose the phone and the keys. The phrase works once.')),
                    muted(tr('Jeśli masz już frazę młodszą niż 90 dni, nadal jest ważna i router nie utworzy nowej.', 'If you already have a phrase less than 90 days old, it is still valid and the router does not create another.')),
                    primary(tr('Utwórz frazę', 'Create the phrase'), () => askFirst(ctx, root, slot,
                        tr('Przygotuj kartkę i długopis. Upewnij się, że nikt nie patrzy na ekran.', 'Get paper and a pen ready. Make sure nobody is watching the screen.'),
                        tr('Pokaż słowa', 'Show the words'),
                        async () => {
                            const { username } = await api.get('/verify-admin-access');
                            showWords((await api.post('/admin/generate-recovery-seed', { username })).data.seed_words);
                        }))),
                section(tr('Kopia kluczy routera', 'Copy of the router’s keys'),
                    el('p', '', escrow.escrowed ? tr('Zapisana poza routerem.', 'Stored outside the router.')
                        : tr('Jeszcze niezapisana. Bez niej nie odtworzysz kopii zapasowej po awarii karty. Pobierzesz ją w „Więcej opcji”.', 'Not stored yet. Without it a backup cannot be restored after the card fails. Download it under More options.'))),
                node);
        });
    }

    function renderBrowserInstall(ctx) {
        const { tr } = ctx;
        const load = () => fetch('/browser-install/apps/latest.json', { credentials: 'same-origin' }).then(res => (res.ok ? res.json() : null), () => null);
        loadTargetSheet(ctx, load, (root, data) => {
            const { node } = footer(ctx, '/admin/users#btn-install-browser');
            const host = data?.setup?.onboarding_host;
            const apps = Object.entries(data?.apps || {});
            if (!host || !apps.length) {
                root.replaceChildren(section('',
                    el('p', '', tr('Router nie ma jeszcze instalatora. Pobierze go razem z aktualizacją.', 'The router has no installer yet. It arrives with an update.')),
                    ghost(tr('Sprawdź aktualizacje', 'Check for updates'), () => ctx.openSetting('updates'))), node);
                return;
            }
            const url = `http://${host}/`;
            const fingerprint = (String(data.setup.ca_sha256 || '').toUpperCase().match(/.{1,4}/g) || []).join(' ');
            const address = textInput(url, { readOnly: true });
            root.replaceChildren(
                section(tr('1. Otwórz na urządzeniu domownika', '1. Open on the member’s device'),
                    el('p', '', tr('Urządzenie musi być w domowej sieci. Zeskanuj kod albo wpisz adres.', 'The device has to be on the home network. Scan the code or type the address.')),
                    qrCode(url, tr('Kod QR strony instalacji', 'QR code of the install page')),
                    field(tr('Adres', 'Address'), address),
                    muted(`${tr('Dostępne', 'Available')}: ${apps.map(([platform, app]) => `${platform} ${app.version}`).join(', ')}`)),
                section(tr('2. Połącz z domownikiem', '2. Connect it to the member'),
                    el('p', '', tr('Po instalacji przeglądarka poprosi o kod. Pokażesz go w „Więcej opcji”, przy osobie.', 'After installation the browser asks for a code. Show it under More options, next to the person.'))),
                fingerprint ? section(tr('Sprawdź bezpieczeństwo', 'Check that it is safe'),
                    muted(tr('Strona instalacji powinna pokazać ten sam odcisk:', 'The install page should show the same fingerprint:')),
                    el('p', 'hub-setting-code', fingerprint)) : '',
                node);
        });
    }

    const settings = ['USTAWIENIA ROUTERA', 'ROUTER SETTINGS'];
    const home = ['URZĄDZENIA W DOMU', 'DEVICES AT HOME'];
    const access = ['DOSTĘP I BEZPIECZEŃSTWO', 'ACCESS AND SECURITY'];
    window.GadnetHubSettings = {
        SHEETS: {
            'updates': { kicker: settings, title: ['Aktualizacje', 'Updates'], render: renderUpdates },
            'backup': { kicker: settings, title: ['Kopia zapasowa', 'Backup'], render: renderBackup },
            'wifi-settings': { kicker: settings, title: ['Nazwa i hasło Wi-Fi', 'Wi-Fi name and password'], render: renderWifi },
            'power': { kicker: settings, title: ['Zasilanie routera', 'Router power'], render: renderPower },
            'phone-notifications': { kicker: settings, title: ['Powiadomienia na telefonie', 'Notifications on the phone'], render: renderNotifications },
            'language': { kicker: settings, title: ['Język', 'Language'], render: renderLanguage },
            'assistant': { kicker: settings, title: ['Asystent AI', 'AI assistant'], render: renderAssistant },
            'printer': { kicker: home, title: ['Drukarka', 'Printer'], render: renderPrinter },
            'casting': { kicker: home, title: ['Telewizor, głośnik i Chromecast', 'TV, speaker and Chromecast'], render: renderCasting },
            'cameras': { kicker: home, title: ['Kamery', 'Cameras'], render: renderCameras },
            'provider': { kicker: home, title: ['Dostawca internetu', 'Internet provider'], render: renderProvider },
            'remote-access': { kicker: access, title: ['Dostęp spoza domu', 'Access from outside the home'], render: renderRemote },
            'admin-keys': { kicker: access, title: ['Klucze administratora', 'Administrator keys'], render: renderKeys },
            'recovery': { kicker: access, title: ['Odzyskiwanie dostępu', 'Recovering access'], render: renderRecovery },
            'browser-install': { kicker: access, title: ['Przeglądarka GADNET', 'GADNET Browser'], render: renderBrowserInstall },
        },
    };
})();
