(function () {
    'use strict';
    const pl = () => document.documentElement.lang.toLowerCase().startsWith('pl');
    const copy = (en, polish) => pl() ? polish : en;
    function formatMeasurement(metric, value) {
        if (typeof value !== 'number' || !Number.isFinite(value)) return '';
        metric = metric || '';
        const number = max => value.toLocaleString(document.documentElement.lang || undefined,
            { maximumFractionDigits: max });
        if (metric.endsWith('_mibps') || metric === 'upload_rate' || metric === 'bytes_per_second') {
            value *= metric === 'bytes_per_second' ? 8 / 1e6 : 8 * 1024 * 1024 / 1e6;
            return number(value < 0.01 ? 4 : 2) + ' Mb/s';
        }
        if (metric === 'bandwidth_mbps') return number(2) + ' Mb/s';
        if (['cpu_usage', 'memory_usage', 'bandwidth_utilization'].includes(metric)) {
            value *= 100;
            return number(1) + '%';
        }
        if (metric.endsWith('connections_per_second')) return number(2) + '/s';
        return number(3);
    }
    function destinationCountry(event) {
        const code = event.destination_country_code;
        if (typeof code !== 'string' || !/^[A-Z]{2}$/.test(code)) return '';
        let country = event.destination_country_name || code;
        if (typeof Intl.DisplayNames === 'function') {
            country = new Intl.DisplayNames([pl() ? 'pl' : 'en'], {type: 'region'}).of(code) || country;
        }
        if (event.destination_country_unfamiliar !== true) return country;
        return country + copy(' — unfamiliar for this device', ' — nowy cel dla tego urządzenia');
    }
    function describe(alert) {
        const md = alert.metadata || {}, evidence = md.tier1 || {}, event = md.event || {};
        const metric = evidence.metric || event.metric_name;
        if (metric === 'cpu_usage' || metric === 'memory_usage') {
            const cpu = metric === 'cpu_usage';
            return {
                title: copy(cpu ? 'Router under heavy load' : 'Router memory is running low', cpu ? 'Router jest mocno obciążony' : 'Kończy się wolna pamięć routera'),
                summary: copy('Measured usage: ', 'Zmierzone użycie: ') + (Number(evidence.observed || event.value) * 100).toFixed(1) + '%.',
                action: copy('Check whether the load persists. This measurement alone does not indicate an attack.', 'Sprawdź, czy obciążenie się utrzymuje. Sam pomiar nie wskazuje na atak.')
            };
        }
        if (evidence.rule === 'exfiltration_shape') return {
            title: copy('Large upload to review', 'Duże wysyłanie danych do sprawdzenia'),
            summary: copy('Measured rate ', 'Zmierzona prędkość ') + formatMeasurement(metric, event.upload_rate ?? evidence.observed) + '.',
            action: copy('If you are uploading files or making a backup, this may be expected. Otherwise, check the destination.', 'Jeśli wysyłasz pliki lub robisz kopię zapasową, to może być oczekiwane. W innym przypadku sprawdź cel połączenia.')
        };
        if (metric === 'connections') {
            const newer = event.event_type === 'device_traffic';
            const value = evidence.observed == null ? event.value : evidence.observed;
            return {
                title: copy('Connection activity changed', 'Zmieniła się aktywność połączeń'),
                summary: copy('Observed ', 'Wykryto ') + value + copy(newer ? ' new connections during the measurement.' : ' active connections on the router.', newer ? ' nowych połączeń w badanym pomiarze.' : ' aktywnych połączeń na routerze.'),
                action: copy('Using apps or waking a device can cause this. Check activity you do not recognise; this signal alone does not confirm a threat.', 'Uruchomienie aplikacji lub wybudzenie urządzenia może to wyjaśniać. Sprawdź nierozpoznaną aktywność; sam sygnał nie potwierdza zagrożenia.')
            };
        }
        const service = md.destination_service;
        if (evidence.rule === 'new_destination_long_session' && service && service.name) {
            const several = Number(event.novel_sessions) > 1;
            const kind = service.kind === 'printer_cloud' ? copy(' (3D printer cloud)', ' (chmura drukarek 3D)') : '';
            return {
                title: copy('Long connection to ', 'Długie połączenie z ') + service.name,
                summary: copy('The device stayed connected to ', 'Urządzenie utrzymywało połączenie z ') + service.name + kind
                    + copy(' for ', ' przez ') + Math.round(event.session_minutes || evidence.observed || 0) + ' min.',
                action: several
                    ? copy('This connection is explained, but the device had other long connections to new networks at the same time. Check what was running on it.',
                        'To połączenie jest wyjaśnione, ale urządzenie miało wtedy też inne długie połączenia z nowymi sieciami. Sprawdź, co na nim działało.')
                    : copy('Nothing, if you use this service. Its app keeps the connection open all the time it is running.',
                        'Nic, jeśli korzystasz z tej usługi. Jej aplikacja utrzymuje połączenie przez cały czas działania.')
            };
        }
        if (evidence.rule === 'new_destination_long_session') return {
            title: copy('A long connection to a new network', 'Długie połączenie z nową siecią'),
            summary: copy('Connection duration ', 'Czas połączenia ') + Math.round(event.session_minutes || evidence.observed || 0) + ' min'
                + (destinationCountry(event) ? ' · ' + destinationCountry(event) : '') + '.',
            action: copy('Check the destination. Messaging, VPNs and cloud apps can keep connections open for a long time.', 'Sprawdź cel połączenia. Komunikatory, VPN i aplikacje chmurowe mogą długo utrzymywać połączenia.')
        };
        if (metric === 'bandwidth_utilization') return {
            title: copy('Network traffic changed', 'Zmieniła się ilość ruchu w sieci'),
            summary: copy('Traffic differs from recently observed activity.', 'Ruch różni się od ostatnio obserwowanej aktywności.'),
            action: copy('Check downloads, uploads and backups. A volume change alone does not identify a threat.', 'Sprawdź pobieranie, wysyłanie i kopie zapasowe. Sama zmiana ilości danych nie wskazuje zagrożenia.')
        };
        if (alert.source === 'tier2_stale') return {
            title: copy('The router has stopped learning your network', 'Router przestał uczyć się Twojej sieci'),
            summary: copy('Detection of unusual activity uses old data. Other protection is not affected.', 'Wykrywanie nietypowej aktywności korzysta ze starych danych. Pozostała ochrona działa bez zmian.'),
            action: copy('Wait a day. The event closes by itself once learning resumes. If it stays, restart the router.', 'Poczekaj dzień. Zdarzenie zamknie się samo, gdy uczenie ruszy. Jeśli zostanie, uruchom router ponownie.')
        };
        const observed = Number(evidence.observed) || 0;
        if (evidence.rule === 'brute_force') return {
            urgent: true,
            title: copy('Many failed sign-ins', 'Wiele nieudanych logowań'),
            summary: copy('Failed attempts in a short time: ', 'Nieudane próby w krótkim czasie: ') + observed + '.',
            action: copy('If someone at home mistyped a password, close the event. Otherwise block the device and change the password.', 'Jeśli ktoś z domowników pomylił hasło, zamknij zdarzenie. W innym przypadku zablokuj urządzenie i zmień hasło.')
        };
        if (evidence.rule === 'port_scan') return {
            urgent: true,
            title: copy('A device is probing the network', 'Urządzenie przeszukuje sieć'),
            summary: copy('Different ports tried: ', 'Sprawdzone różne porty: ') + observed + '.',
            action: copy('Network scanner apps do this. If nobody at home used one, block the device and scan it for malware.', 'Tak działają aplikacje do skanowania sieci. Jeśli nikt w domu takiej nie używał, zablokuj urządzenie i sprawdź je programem antywirusowym.')
        };
        if (evidence.rule === 'volumetric_flood') return {
            urgent: true,
            title: copy('A device is sending very heavy traffic', 'Urządzenie wysyła bardzo dużo ruchu'),
            summary: copy('It exceeded the traffic limit set for one device.', 'Przekroczyło limit ruchu ustawiony dla jednego urządzenia.'),
            action: copy('Check for a large download, backup or game update. If there is none, block the device and restart it.', 'Sprawdź, czy trwa duże pobieranie, kopia zapasowa lub aktualizacja gry. Jeśli nie, zablokuj urządzenie i uruchom je ponownie.')
        };
        if (evidence.rule === 'admin_access_dropped') return {
            urgent: true,
            title: copy('Attempts to open the router panel', 'Próby wejścia do panelu routera'),
            summary: copy('The firewall stopped the attempts: ', 'Zapora zatrzymała próby: ') + observed + '.',
            action: copy('The attempts did not get through. If this is not your device, block it.', 'Próby się nie powiodły. Jeśli to nie Twoje urządzenie, zablokuj je.')
        };
        if (alert.type === 'tls_fingerprint_blocked') return {
            urgent: true,
            title: copy('A suspicious connection was blocked', 'Zablokowano podejrzane połączenie'),
            summary: copy('An app on the device matched a known threat.', 'Aplikacja na urządzeniu pasowała do znanego zagrożenia.'),
            action: copy('Scan the device for malware and remove apps you do not recognise.', 'Sprawdź urządzenie programem antywirusowym i usuń aplikacje, których nie znasz.')
        };
        const patterns = md.confirmed_traffic_patterns || [];
        const driver = name => (md.feature_evidence || []).find(e => String(e.feature || '').includes(name));
        if (alert.source === 'tier2_ml' && patterns.includes('internet_upload')) {
            const up = driver('upload');
            return {
                title: copy('Unusually large upload', 'Nietypowo duże wysyłanie danych'),
                summary: up
                    ? copy('The device sent ', 'Urządzenie wysyłało ') + formatMeasurement(up.feature, up.observed)
                        + copy(' to the internet; it usually sends ', ' do internetu; zwykle wysyła ') + formatMeasurement(up.feature, up.baseline_mean) + '.'
                    : copy('The device sent much more data to the internet than usual.', 'Urządzenie wysłało do internetu dużo więcej danych niż zwykle.'),
                action: ''
            };
        }
        if (alert.source === 'tier2_ml' && patterns.includes('local_fanout')) return {
            title: copy('Many connections to home devices', 'Dużo połączeń do urządzeń w domu'),
            summary: copy('The device contacted more devices on the home network than usual.', 'Urządzenie łączyło się z większą liczbą urządzeń w domu niż zwykle.'),
            action: ''
        };
        return {title: '', summary: alert.description || '', action: ''};
    }

    let activeButton;
    function activate(name) {
        let selected;
        document.querySelectorAll('[data-anomaly-tab]').forEach(n => {
            const active = n.dataset.anomalyTab === name;
            n.classList.toggle('active', active); n.setAttribute('aria-pressed', String(active));
            if (active) selected = n;
        });
        document.querySelectorAll('[data-anomaly-panel]').forEach(n => { n.hidden = !n.dataset.anomalyPanel.split(' ').includes(name); });
        if (selected && activeButton !== selected) {
            activeButton = selected;
            selected.dispatchEvent(new Event('anomaly:tab-open'));
        }
    }
    function reveal(id) {
        const tab = {
            'anomaly-alerts-label': 'events',
            'anomaly-ips-blocked-label': 'events',
            'anomaly-model-health': 'training',
            'anomaly-settings-form': 'settings',
            'anomaly-ips-settings': 'settings'
        }[id];
        if (tab) activate(tab);
    }
    async function init() {
        const form = document.getElementById('anomaly-settings-form');
        if (!form || form.dataset.bound) return;
        form.dataset.bound = 'true';
        const status = document.getElementById('anomaly-settings-status');
        const save = document.getElementById('anomaly-settings-save');
        const reset = document.getElementById('anomaly-settings-reset');
        const controls = [...form.querySelectorAll('[name]')];
        let saved = null, busy = false, revision = 0;
        const read = () => Object.fromEntries(controls.map(n => [n.name, n.type === 'checkbox' ? n.checked : Number(n.value)]));
        function dirty() {
            const changed = saved && JSON.stringify(read()) !== JSON.stringify(saved);
            save.disabled = busy || !changed;
            reset.disabled = busy || !changed;
            if (!busy && saved) status.textContent = changed ? copy('Unsaved changes', 'Masz niezapisane zmiany') : copy('Settings loaded. No unsaved changes.', 'Ustawienia wczytane. Brak niezapisanych zmian.');
        }
        function fill(data) {
            controls.forEach(n => {
                if (!(n.name in data)) throw new Error('Missing setting: ' + n.name);
                if (n.type === 'checkbox') n.checked = data[n.name];
                else {
                    if (n.tagName === 'SELECT' && ![...n.options].some(o => Number(o.value) === Number(data[n.name]))) {
                        n.add(new Option(String(data[n.name]), String(data[n.name])));
                    }
                    n.value = String(data[n.name]);
                }
                n.disabled = false;
            });
            saved = read();
            dirty();
        }
        async function request(method, body) {
            if (!window.APIClient || typeof window.APIClient[method] !== 'function') throw new Error(copy('The API client is unavailable. Reload the page.', 'Nie można połączyć się z panelem. Odśwież stronę.'));
            return method === 'get' ? window.APIClient.get('/admin/api/anomaly/settings', {absolute: true, silentError: true}) : window.APIClient.put('/admin/api/anomaly/settings', body, {absolute: true, silentError: true});
        }
        form.addEventListener('input', () => { revision++; dirty(); });
        reset.addEventListener('click', () => { revision++; fill(saved); });
        form.addEventListener('submit', async ev => {
            ev.preventDefault();
            if (busy || !saved || !form.reportValidity()) return;
            const values = read();
            if (values.min_training_samples > values.normal_buffer_size) {
                status.textContent = copy('The sample buffer must hold at least the minimum training samples.', 'Bufor musi mieścić co najmniej minimalną liczbę próbek treningowych.');
                return;
            }
            const submittedRevision = revision;
            busy = true; dirty();
            controls.forEach(n => { n.disabled = true; });
            status.textContent = copy('Saving…', 'Zapisywanie…');
            try {
                const result = await request('put', values);
                if (!form.isConnected) return;
                if (revision === submittedRevision) fill(result.settings);
                status.textContent = result.application_status === 'applied'
                    ? copy('Saved and applied. Training parameters take effect at the next successful training.', 'Zapisano i zastosowano. Parametry treningu zaczną działać po następnym udanym uczeniu.')
                    : copy('Saved. The model has not yet confirmed applying these settings.', 'Zapisano. Model nie potwierdził jeszcze zastosowania ustawień.');
            } catch (error) {
                if (form.isConnected) status.textContent = copy('Could not save: ', 'Nie udało się zapisać: ') + error.message;
            } finally {
                busy = false;
                if (form.isConnected) {
                    controls.forEach(n => { n.disabled = false; });
                    save.disabled = !saved || JSON.stringify(read()) === JSON.stringify(saved);
                    reset.disabled = save.disabled;
                }
            }
        });
        document.querySelector('[data-anomaly-tab="settings"]')?.addEventListener('anomaly:tab-open', async () => {
            if (saved || busy) return;
            busy = true;
            try {
                const result = await request('get');
                if (form.isConnected) {
                    fill(result.settings); form.setAttribute('aria-busy', 'false');
                    if (result.application_status !== 'applied') status.textContent = copy(
                        'Configured values loaded. Live application by the model is not yet confirmed.',
                        'Wczytano zapisane wartości. Model nie potwierdził jeszcze ich zastosowania.');
                }
            } catch (error) {
                if (form.isConnected) { status.textContent = copy('Could not load settings: ', 'Nie udało się wczytać ustawień: ') + error.message; form.setAttribute('aria-busy', 'false'); }
            } finally {
                busy = false;
            }
        });
        document.querySelectorAll('[data-anomaly-tab]').forEach(n => n.addEventListener('click', () => {
            const name = n.dataset.anomalyTab;
            activate(name);
            const url = new URL(location.href);
            url.hash = name === 'events' ? '' : name;
            history.replaceState(history.state?.url ? { ...history.state, url: url.href } : history.state, '', url.href);
        }));
        const hash = location.hash.slice(1);
        activate(hash.includes('settings') ? 'settings' : hash === 'training' || hash.includes('model') ? 'training' : 'events');
    }
    window.GadnetAnomalyWorkspace = {init, activate, describe, copy, reveal, formatMeasurement, destinationCountry};
})();
