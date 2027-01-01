'use strict';

(function () {
    function _(key, fallback) {
        if (typeof window.t === 'function') {
            const translated = window.t(key);
            if (translated && translated !== key) return translated;
        }
        return fallback;
    }

    const BASE = '/admin/api/geoblock';
    const $ = (id) => document.getElementById(id);

    let pageSignal = undefined;
    let uploadBusy = false;
    let selectedCountries = new Set();
    let draftCountries = new Set();
    let savedCountries = '';
    let directions = {};
    let savedDirections = {};
    let invertCountrySelection = false;
    const countryNames = new Map();
    const COUNTRY_CODES = ('AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW XK').split(' ');

    function locale() {
        return document.documentElement ? document.documentElement.lang || 'en' : 'en';
    }

    function countryName(code, language = locale()) {
        const key = language + ':' + code;
        if (countryNames.has(key)) return countryNames.get(key);
        try {
            const name = new Intl.DisplayNames([language], { type: 'region' }).of(code) || code;
            countryNames.set(key, name);
            return name;
        }
        catch (_) { return code; }
    }

    function normalize(value) {
        return value.toLocaleLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/ł/g, 'l');
    }

    function countryBadge(code) {
        const badge = document.createElement('span');
        badge.className = 'geoblock-country-code';
        badge.textContent = code;
        return badge;
    }

    function renderCountries() {
        const list = $('geoblock-country-list');
        if (!list) return;
        list.replaceChildren();
        const codes = [...selectedCountries].sort((a, b) => countryName(a).localeCompare(countryName(b), locale()));
        for (const code of codes) {
            const row = document.createElement('li');
            const name = document.createElement('strong');
            name.textContent = countryName(code);
            const remove = document.createElement('button');
            remove.type = 'button';
            remove.className = 'btn btn-secondary btn-sm';
            remove.textContent = _('admin.geoblock.removeCountry', 'Remove');
            remove.setAttribute('aria-label', remove.textContent + ': ' + name.textContent + ' (' + code + ')');
            remove.addEventListener('click', () => {
                selectedCountries.delete(code);
                delete directions[code];
                renderCountries();
                $('geoblock-edit-countries').focus();
            });
            const flows = document.createElement('div');
            flows.className = 'geoblock-country-flows';
            for (const flow of ['dst', 'src']) {
                const blocked = ['both', flow].includes(directions[code] || 'both');
                const button = document.createElement('button');
                button.type = 'button';
                button.className = 'geoblock-flow ' + (blocked ? 'is-blocked' : 'is-open');
                button.setAttribute('aria-pressed', String(blocked));
                const arrow = document.createElement('span');
                arrow.className = 'geoblock-flow-arrow';
                arrow.textContent = flow === 'dst' ? '→' : '←';
                arrow.setAttribute('aria-hidden', 'true');
                const label = document.createElement('span');
                label.className = 'geoblock-flow-label';
                label.textContent = flow === 'dst' ? _('admin.geoblock.toCountry', 'To country') : _('admin.geoblock.fromCountry', 'From country');
                const status = document.createElement('small');
                status.className = 'sr-only';
                status.textContent = blocked ? _('admin.geoblock.blocked', 'Blocked') : _('admin.geoblock.unblocked', 'Unblocked');
                label.append(document.createTextNode(' '), status);
                button.append(arrow, label);
                const description = (flow === 'dst' ? _('admin.geoblock.toCountry', 'To country') : _('admin.geoblock.fromCountry', 'From country')) + ': ' + status.textContent;
                button.setAttribute('aria-label', countryName(code) + ' — ' + description);
                button.title = description;
                button.addEventListener('click', () => {
                    const old = directions[code] || 'both';
                    const active = new Set(old === 'both' ? ['dst', 'src'] : old === 'none' ? [] : [old]);
                    if (active.has(flow)) active.delete(flow); else active.add(flow);
                    directions[code] = active.size === 2 ? 'both' : [...active][0] || 'none';
                    renderCountries();
                    const buttons = list.querySelectorAll('.geoblock-flow');
                    const index = codes.indexOf(code) * 2 + (flow === 'src' ? 1 : 0);
                    if (buttons[index]) buttons[index].focus();
                });
                flows.append(button);
            }
            row.append(countryBadge(code), name, flows, remove);
            if (directions[code] !== savedDirections[code]) {
                row.classList.add('geoblock-country-changed');
            }
            list.append(row);
        }
        $('geoblock-countries').value = codes.join(',');
        $('geoblock-country-count').textContent = String(codes.length);
        $('geoblock-country-empty').hidden = codes.length > 0;
        const dirty = [...selectedCountries].sort().join(',') !== savedCountries
            || codes.some(code => directions[code] !== savedDirections[code]);
        $('geoblock-country-dirty').hidden = !dirty;
        $('geoblock-country-savebar').classList.toggle('has-changes', dirty);
        const allDirections = $('geoblock-all-directions');
        if (allDirections) {
            allDirections.checked = codes.length > 0 && codes.every(code => directions[code] === 'both');
            allDirections.indeterminate = !allDirections.checked && codes.some(code => directions[code] !== 'none');
            allDirections.disabled = codes.length === 0;
        }
    }

    function renderCountryOptions() {
        const options = $('geoblock-country-options');
        const search = normalize($('geoblock-country-search').value.trim());
        const allCodes = [...new Set([...COUNTRY_CODES, ...selectedCountries])];
        const exactCode = allCodes.includes(search.toUpperCase());
        const codes = allCodes
            .filter(code => exactCode ? code === search.toUpperCase()
                : normalize(code + ' ' + countryName(code) + ' ' + countryName(code, 'en')).includes(search))
            .sort((a, b) => countryName(a).localeCompare(countryName(b), locale()));
        options.replaceChildren();
        for (const code of codes) {
            const row = document.createElement('label');
            row.className = 'geoblock-country-option';
            const input = document.createElement('input');
            input.type = 'checkbox';
            input.checked = draftCountries.has(code);
            const name = document.createElement('span');
            name.textContent = countryName(code);
            input.addEventListener('change', () => {
                if (input.checked) draftCountries.add(code); else draftCountries.delete(code);
                updateSelectedCount();
            });
            row.append(input, countryBadge(code), name);
            options.append(row);
        }
        $('geoblock-country-results-status').textContent = codes.length
            ? _('admin.geoblock.results', 'Countries found: {count}').replace('{count}', codes.length)
            : _('admin.geoblock.noResults', 'No matching countries. Try another name or code.');
        updateSelectedCount();
    }

    function updateSelectedCount() {
        const total = new Set([...COUNTRY_CODES, ...selectedCountries]).size;
        const count = invertCountrySelection ? total - draftCountries.size : draftCountries.size;
        $('geoblock-country-selected').textContent = _('admin.geoblock.blockCount', 'Countries to block: {count}').replace('{count}', count);
        $('geoblock-country-mode-help').textContent = invertCountrySelection
            ? _('admin.geoblock.exceptionHelp', 'Selected countries are exceptions. All other countries will be blocked.')
            : _('admin.geoblock.selectionHelp', 'Only selected countries will be added to the block list.');
        const all = $('geoblock-country-select-all');
        all.checked = draftCountries.size === total;
        all.indeterminate = draftCountries.size > 0 && draftCountries.size < total;
    }

    function initCountryPicker() {
        const dialog = $('geoblock-country-dialog');
        if (!dialog) return;
        invertCountrySelection = $('geoblock-country-invert').checked;
        $('geoblock-edit-countries').addEventListener('click', () => {
            const all = [...new Set([...COUNTRY_CODES, ...selectedCountries])];
            draftCountries = new Set(invertCountrySelection ? all.filter(code => !selectedCountries.has(code)) : selectedCountries);
            $('geoblock-country-search').value = '';
            renderCountryOptions();
            dialog.showModal();
            $('geoblock-country-search').focus();
        });
        $('geoblock-country-search').addEventListener('input', renderCountryOptions);
        $('geoblock-country-select-all').addEventListener('change', event => {
            draftCountries = event.target.checked ? new Set([...COUNTRY_CODES, ...selectedCountries]) : new Set();
            renderCountryOptions();
        });
        $('geoblock-country-invert').addEventListener('change', event => {
            invertCountrySelection = event.target.checked;
            updateSelectedCount();
        });
        $('geoblock-all-directions').addEventListener('change', event => {
            for (const code of selectedCountries) directions[code] = event.target.checked ? 'both' : 'none';
            renderCountries();
        });
        $('geoblock-country-close').addEventListener('click', () => dialog.close());
        $('geoblock-country-confirm').addEventListener('click', () => {
            selectedCountries = invertCountrySelection
                ? new Set([...new Set([...COUNTRY_CODES, ...selectedCountries])].filter(code => !draftCountries.has(code)))
                : new Set(draftCountries);
            for (const code of selectedCountries) {
                if (invertCountrySelection || !directions[code]) directions[code] = 'both';
            }
            for (const code of Object.keys(directions)) {
                if (!selectedCountries.has(code)) delete directions[code];
            }
            renderCountries();
            dialog.close();
        });
        dialog.addEventListener('close', () => $('geoblock-edit-countries').focus());
        if (pageSignal) pageSignal.addEventListener('abort', () => { if (dialog.open) dialog.close(); }, { once: true });
    }

    function applyStatus(data, updateCountries = true) {
        const toggle = $('geoblock-enabled-toggle');
        const countries = $('geoblock-countries');
        const direction = $('geoblock-direction');
        const csvStatus = $('geoblock-csv-status');
        if (toggle && updateCountries) toggle.checked = !!data.enabled;
        if (countries && updateCountries) {
            selectedCountries = new Set(data.countries || []);
            directions = Object.fromEntries([...selectedCountries].map(code => [code, (data.country_directions || {})[code] || data.direction || 'both']));
            savedDirections = { ...directions };
            savedCountries = [...selectedCountries].sort().join(',');
            countries.value = [...selectedCountries].join(',');
            renderCountries();
        }
        if (direction && data.direction && updateCountries) direction.value = data.direction;
        if (csvStatus) {
            csvStatus.textContent = data.csv_available
                ? _('admin.geoblock.csvReady', 'Database loaded.')
                : _('admin.geoblock.csvMissing', 'No database — upload the GeoLite2-Country-CSV archive.');
        }
        renderCsvBadge(data);
        renderFirewallStatus(data.firewall);
    }

    function renderDatabaseBadge(id, state, label, modifiedAt) {
        const badge = $(id);
        if (!badge) return;
        if (Number.isFinite(modifiedAt)) {
            const date = new Date(modifiedAt * 1000).toLocaleDateString(locale());
            label += ' · ' + _('admin.geoblock.badgeUpdated', 'updated {date}').replace('{date}', date);
        }
        badge.setAttribute('data-state', state);
        badge.textContent = label;
        badge.hidden = false;
    }

    function renderCsvBadge(data) {
        let label;
        let state = 'unknown';
        if (data?.csv_available === true) {
            state = 'ready';
            label = _('admin.geoblock.badgeLoaded', 'CSV loaded');
        } else if (data?.csv_available === false) {
            state = 'missing';
            label = _('admin.geoblock.badgeMissing', 'CSV missing');
        } else {
            label = _('admin.geoblock.badgeUnknown', 'CSV status unavailable');
        }
        renderDatabaseBadge('geoblock-csv-badge', state, label, data?.csv_modified_at);
    }

    function renderMmdbBadge(info) {
        if (info?.available) {
            renderDatabaseBadge('geoblock-mmdb-badge', 'ready',
                _('admin.geoip.badgeLoaded', 'MMDB active'), info.db_modified_at);
        } else if (info?.db_exists === false) {
            renderDatabaseBadge('geoblock-mmdb-badge', 'missing', _('admin.geoip.badgeMissing', 'MMDB missing'));
        } else {
            renderDatabaseBadge('geoblock-mmdb-badge', 'unknown', _('admin.geoip.badgeUnknown', 'MMDB status unavailable'));
        }
    }

    function renderFirewallStatus(state) {
        const node = $('geoblock-firewall-status');
        const list = $('geoblock-firewall-rules');
        if (list) list.replaceChildren();
        if (!node) return;
        if (!state || !state.available) {
            node.textContent = _('admin.geoblock.firewallUnknown', 'Could not verify the firewall. Protection status is unknown.');
            return;
        }
        const parts = [state.active
            ? _('admin.geoblock.firewallActive', 'Country blocking is active in the firewall.')
            : _('admin.geoblock.firewallInactive', 'No active country blocks in the firewall.')];
        parts.push(state.matches_config
            ? _('admin.geoblock.firewallMatches', 'The firewall matches the saved settings.')
            : _('admin.geoblock.firewallMismatch', 'The saved settings have not been fully applied. Retry saving the changes.'));
        parts.push(_('admin.geoblock.firewallCounters', 'Dropped packets: {packets}; bytes: {bytes}.')
            .replace('{packets}', state.packets).replace('{bytes}', state.bytes));
        if ((state.unmapped_countries || []).length) {
            parts.push(_('admin.geoblock.noCountryRanges', 'No address ranges in this database for: {countries}.')
                .replace('{countries}', state.unmapped_countries.join(', ')));
        }
        if (state.checked_at) {
            parts.push(_('admin.geoblock.firewallCheckedAt', 'Last checked: {time}.')
                .replace('{time}', new Date(state.checked_at * 1000).toLocaleTimeString()));
        }
        node.textContent = parts.join(' ');
        if (list) for (const rule of state.rules || []) {
            const row = document.createElement('li');
            const flow = rule.direction === 'dst'
                ? _('admin.geoblock.toCountry', 'To country')
                : _('admin.geoblock.fromCountry', 'From country');
            row.textContent = countryName(rule.country) + ' (' + rule.country + ') · '
                + rule.family.toUpperCase() + ' · ' + flow + ' · '
                + _('admin.geoblock.ruleCounters', '{prefixes} ranges; {packets} dropped packets')
                    .replace('{prefixes}', rule.prefixes).replace('{packets}', rule.packets);
            list.append(row);
        }
    }

    async function loadStatus(updateCountries = true) {
        const feedback = $('geoblock-feedback');
        try {
            let data;
            if (window.APIClient && typeof window.APIClient.get === 'function') {
                data = await window.APIClient.get(BASE + '/status',
                    { absolute: true, silentError: true, signal: pageSignal, timeout: 180000 });
            } else {
                const r = await fetch(BASE + '/status',
                    { credentials: 'same-origin', signal: pageSignal });
                if (!r.ok) throw new Error('status ' + r.status);
                data = await r.json();
            }
            applyStatus(data.data || data, updateCountries);
        } catch (err) {
            if (err && err.name === 'AbortError') return;
            if (feedback) {
                feedback.textContent =
                    _('admin.geoblock.loadFailed', 'Failed to load geo-block status')
                    + ': ' + err.message;
            }
            renderCsvBadge(null);
            renderFirewallStatus(null);
        }
    }

    function parseCountries(raw) {
        return (raw || '')
            .split(',')
            .map((s) => s.trim().toUpperCase())
            .filter((s) => /^[A-Z]{2}$/.test(s));
    }

    async function onApply() {
        const button = $('geoblock-apply');
        if (button && button.disabled) return;
        if (button) button.disabled = true;
        const feedback = $('geoblock-feedback');
        const payload = {
            enabled: !!$('geoblock-enabled-toggle').checked,
            countries: parseCountries($('geoblock-countries').value),
            country_directions: Object.fromEntries([...selectedCountries].map(code => [code, directions[code] || 'both'])),
            direction: $('geoblock-direction').value,
        };
        if (feedback) feedback.textContent = _('admin.geoblock.applying', 'Applying…');
        try {
            const data = await window.APIClient.put(BASE + '/config', payload,
                { absolute: true, silentError: true, signal: pageSignal, timeout: 180000 });
            const status = data.data || data;
            applyStatus(status);
            const last = status.last_apply || {};
            if (feedback) {
                feedback.textContent = status.firewall && status.firewall.available && status.firewall.matches_config
                    ? (last.applied
                    ? _('admin.geoblock.applied', 'Geo-blocking applied for') + ' '
                        + (last.countries || []).join(', ')
                    : _('admin.geoblock.unblockedVerified', 'Country blocks removed from the firewall.'))
                    : _('admin.geoblock.firewallMismatch', 'The saved settings have not been fully applied. Retry saving the changes.');
            }
        } catch (err) {
            if (err && err.name === 'AbortError') return;
            if (feedback) {
                feedback.textContent =
                    _('admin.geoblock.applyFailed', 'Failed to apply') + ': ' + err.message;
            }
            await loadStatus(false);
        } finally {
            if (button) button.disabled = false;
        }
    }

    async function onUpload() {
        if (uploadBusy) return;
        const feedback = $('geoblock-upload-feedback') || $('geoblock-feedback');
        const button = $('geoblock-csv-upload');
        const fileInput = $('geoblock-csv-file');
        const file = fileInput && fileInput.files && fileInput.files[0];
        if (!file) {
            if (feedback) feedback.textContent = _('admin.geoblock.pickFile', 'Choose a .zip archive first.');
            if (fileInput) fileInput.click();
            return;
        }
        if (!/\.zip$/i.test(file.name)) {
            if (feedback) feedback.textContent = _('admin.geoblock.zipRequired', 'Choose the GeoLite2-Country-CSV .zip archive.');
            return;
        }
        uploadBusy = true;
        const signal = pageSignal;
        const label = button && button.textContent;
        if (button) {
            button.disabled = true;
            button.setAttribute('aria-busy', 'true');
            button.textContent = _('admin.geoblock.uploading', 'Uploading…');
        }
        const started = performance.now();
        const update = () => {
            if (feedback) feedback.textContent = _('admin.geoblock.uploadProcessing', 'Uploading and unpacking the database…')
                + ' ' + Math.floor((performance.now() - started) / 1000) + ' s';
        };
        update();
        const timer = setInterval(update, 1000);
        const stopTimer = () => clearInterval(timer);
        if (signal) signal.addEventListener('abort', stopTimer, { once: true });
        try {
            const form = new FormData();
            form.append('file', file);
            const data = await window.APIClient.post(BASE + '/database/upload', form,
                { absolute: true, silentError: true, timeout: 180000, signal });
            applyStatus(data.data || data, false);
            if (feedback) feedback.textContent = _('admin.geoblock.uploaded', 'Database uploaded.');
        } catch (err) {
            if (err && err.name === 'AbortError') return;
            if (feedback) {
                feedback.textContent =
                    _('admin.geoblock.uploadFailed', 'Upload failed') + ': ' + err.message;
            }
            await loadStatus(false);
        } finally {
            stopTimer();
            if (signal) signal.removeEventListener('abort', stopTimer);
            uploadBusy = false;
            if (button) {
                button.disabled = false;
                button.removeAttribute('aria-busy');
                button.textContent = label;
            }
        }
    }

    const GEOIP_BASE = '/admin/api/geoip';

    function formatBytes(bytes) {
        if (!bytes && bytes !== 0) return '';
        const mb = bytes / (1024 * 1024);
        return (mb >= 1 ? mb.toFixed(1) + ' MB' : Math.round(bytes / 1024) + ' kB');
    }

    function applyGeoipStatus(data) {
        const node = $('geoip-mmdb-status');
        if (!node) return;
        const info = (data && data.data) || data || {};
        renderMmdbBadge(info);
        const remove = $('geoip-delete');
        if (remove) remove.hidden = !info.db_exists;

        if (!info.db_exists) {
            node.textContent = _('admin.geoip.missing',
                'No lookup database installed — connections show no country.');
            return;
        }
        const parts = [];
        parts.push(info.available
            ? _('admin.geoip.ready', 'Lookup database active')
            : _('admin.geoip.presentInactive', 'Database present but not loaded'));
        if (info.db_size_bytes) parts.push(formatBytes(info.db_size_bytes));
        if (info.db_modified_at) {
            const when = new Date(info.db_modified_at * 1000);
            parts.push(_('admin.geoip.updated', 'updated {when}')
                .replace('{when}', when.toLocaleDateString()));
        }
        node.textContent = parts.join(' · ');
    }

    async function loadGeoipStatus() {
        if (!$('geoip-mmdb-status')) return;
        try {
            const data = await window.APIClient.get(GEOIP_BASE + '/status',
                { absolute: true, silentError: true, signal: pageSignal });
            applyGeoipStatus(data);
        } catch (err) {
            if (err && err.name === 'AbortError') return;
            const node = $('geoip-mmdb-status');
            renderMmdbBadge(null);
            if (node) {
                node.textContent = _('admin.geoip.statusFailed',
                    'Could not read the lookup database status.');
            }
        }
    }

    async function onGeoipDownload() {
        const keyInput = $('geoip-license-key');
        const accountInput = $('geoip-account-id');
        const account = accountInput ? accountInput.value.trim() : '';
        const feedback = $('geoip-mmdb-status');
        const button = $('geoip-download');
        const key = keyInput ? keyInput.value.trim() : '';
        if (!key || !/^[0-9]{1,20}$/.test(account)) {
            const message = _('admin.geoip.needCredentials', 'Enter your MaxMind Account ID and license key from GeoIP.conf.');
            if (feedback) feedback.textContent = message;
            if (window.Toast) {
                window.Toast.warning(message);
            }
            return;
        }

        if (button) button.disabled = true;
        if (feedback) feedback.textContent = _('admin.geoip.downloading', 'Downloading and installing the lookup database…');
        try {
            const data = await window.APIClient.post(GEOIP_BASE + '/download',
                { account_id: account, license_key: key },
                { absolute: true, signal: pageSignal, timeout: 180000 });
            applyGeoipStatus(data);
            if (keyInput) keyInput.value = '';
            if (window.Toast) {
                window.Toast.success(_('admin.geoip.downloaded',
                    'Lookup database downloaded'));
            }
        } catch (err) {
            if (err && err.name === 'AbortError') return;
            const message = _('admin.geoip.downloadFailed', 'Download failed')
                + ': ' + (window.extractError ? window.extractError(err).message : err.message);
            if (feedback) feedback.textContent = message;
            if (window.Toast) {
                window.Toast.error(message);
            }
        } finally {
            if (button) button.disabled = false;
        }
    }

    async function onGeoipDelete() {
        const updatesEnabled = $('geoip-update-forget')?.hidden === false;
        const confirmed = window.confirm(updatesEnabled
            ? _('admin.geoip.autoDelete', 'Remove the lookup database? Automatic updates will download it again at the next check.')
            : _('admin.geoip.confirmDelete',
                'Remove the GeoIP lookup database? Connections will stop showing a country until it is downloaded again.'));
        if (!confirmed) return;

        try {
            await window.APIClient.delete(GEOIP_BASE + '/database',
                { absolute: true, signal: pageSignal });
            await loadGeoipStatus();
            if (window.Toast) {
                window.Toast.success(_('admin.geoip.removed', 'Lookup database removed'));
            }
        } catch (err) {
            if (err && err.name === 'AbortError') return;
            if (window.Toast) {
                window.Toast.error(window.extractError
                    ? window.extractError(err).message : err.message);
            }
        }
    }

    function applyGeoipUpdates(data) {
        const info = data.data || data;
        const savedCredentials = $('geoip-saved-credentials');
        const savedAccount = $('geoip-saved-account');
        const accountId = info.enabled && /^[0-9]{1,20}$/.test(info.account_id || '') ? info.account_id : '';
        if (savedCredentials) savedCredentials.hidden = !accountId;
        if (savedAccount) savedAccount.textContent = accountId;
        const save = $('geoip-update-save');
        save.textContent = info.enabled
            ? _('admin.geoip.autoSave', 'Save automatic update settings')
            : _('admin.geoip.autoEnable', 'Save encrypted key and enable updates');
        $('geoip-update-interval').value = String(info.interval_hours);
        $('geoip-update-forget').hidden = !info.enabled;
        const parts = [info.enabled
            ? _('admin.geoip.autoOn', 'Automatic updates enabled. The key is encrypted on this router.')
            : _('admin.geoip.autoOff', 'Automatic updates off. Enter your MaxMind credentials above to enable them.')];
        const results = {
            current: _('admin.geoip.autoCurrent', 'Database is current.'),
            updated: _('admin.geoip.autoUpdated', 'New database installed.'),
            checking: _('admin.geoip.autoChecking', 'Checking for a new database.'),
            credentials: _('admin.geoip.autoCredentials', 'MaxMind rejected the saved credentials.'),
            failed: _('admin.geoip.autoFailed', 'Update check failed. The existing database was kept.')
        };
        if (results[info.result]) parts.push(results[info.result]);
        if (info.next_check) {
            parts.push(_('admin.geoip.autoNext', 'Next check {when}.')
                .replace('{when}', new Date(info.next_check * 1000).toLocaleString()));
        }
        $('geoip-update-status').textContent = parts.join(' ');
        save.disabled = false;
    }

    async function manageGeoipUpdates(action) {
        const save = $('geoip-update-save');
        const forget = $('geoip-update-forget');
        if (!save || !forget) return;
        const options = { absolute: true, signal: pageSignal };
        const url = GEOIP_BASE + '/updates';
        save.disabled = forget.disabled = true;
        try {
            let data;
            if (action === 'save') {
                const account = $('geoip-account-id');
                const key = $('geoip-license-key');
                const body = { interval_hours: Number($('geoip-update-interval').value) };
                if (key.value.trim() || forget.hidden) {
                    const credentials = { account_id: account.value.trim(), license_key: key.value.trim() };
                    if (!credentials.license_key || !/^[0-9]{1,20}$/.test(credentials.account_id)) {
                        $('geoip-update-status').textContent = _('admin.geoip.needCredentials', 'Enter your MaxMind Account ID and license key from GeoIP.conf.');
                        return;
                    }
                    Object.assign(body, credentials);
                }
                data = await window.APIClient.put(url, body, options);
                key.value = '';
                account.value = '';
            } else if (action === 'forget') {
                if (!window.confirm(_('admin.geoip.confirmForget', 'Remove the saved MaxMind credentials and turn off automatic updates?'))) return;
                data = await window.APIClient.delete(url, options);
            } else {
                data = await window.APIClient.get(url, options);
            }
            applyGeoipUpdates(data);
        } catch (err) {
            if (err && err.name === 'AbortError') return;
            $('geoip-update-status').textContent = _('admin.geoip.autoSaveFailed', 'Could not read or change automatic update settings.');
        } finally {
            save.disabled = forget.disabled = false;
        }
    }

    function init(ctx) {
        pageSignal = ctx && ctx.signal;
        const section = $('settings-geoblock');
        if (!section) return;
        initCountryPicker();
        const apply = $('geoblock-apply');
        const upload = $('geoblock-csv-upload');
        if (apply) apply.addEventListener('click', onApply);
        if (upload) upload.addEventListener('click', onUpload);
        const refresh = $('geoblock-firewall-refresh');
        if (refresh) refresh.addEventListener('click', () => loadStatus(false));

        const geoipDownload = $('geoip-download');
        if (geoipDownload) geoipDownload.addEventListener('click', onGeoipDownload);
        const geoipDelete = $('geoip-delete');
        if (geoipDelete) geoipDelete.addEventListener('click', onGeoipDelete);
        const mmdbHelp = $('geoip-mmdb-help');
        if (mmdbHelp) mmdbHelp.textContent = _('admin.geoip.mmdbHelp', 'Separate from the CSV above, this database shows connection countries in the dashboard and logs.');
        const updateLabel = $('geoip-update-label');
        if (updateLabel) updateLabel.textContent = _('admin.geoip.autoInterval', 'Check for updates');
        const credentialsTitle = $('geoip-credentials-title');
        if (credentialsTitle) credentialsTitle.textContent = _('admin.geoip.credentialsTitle', 'MaxMind credentials');
        const savedAccountLabel = $('geoip-saved-account-label');
        if (savedAccountLabel) savedAccountLabel.textContent = _('admin.geoip.savedAccountId', 'Saved Account ID');
        const savedKeyLabel = $('geoip-saved-key-label');
        if (savedKeyLabel) savedKeyLabel.textContent = _('admin.geoip.savedLicenseKey', 'Saved license key');
        const savedKeyDescription = $('geoip-saved-key-description');
        if (savedKeyDescription) savedKeyDescription.textContent = _('admin.geoip.savedKeyDescription', 'Key stored securely');
        const updatesTitle = $('geoip-updates-title');
        if (updatesTitle) updatesTitle.textContent = _('admin.geoip.updatesTitle', 'Automatic updates');
        const updateSave = $('geoip-update-save');
        if (updateSave) updateSave.addEventListener('click', () => manageGeoipUpdates('save'));
        const updateForget = $('geoip-update-forget');
        if (updateForget) {
            updateForget.textContent = _('admin.geoip.autoForget', 'Remove MaxMind credentials');
            updateForget.addEventListener('click', () => manageGeoipUpdates('forget'));
        }

        loadStatus();
        loadGeoipStatus();
        manageGeoipUpdates('get');
    }

    if (window.registerPageBootstrap) {
        window.registerPageBootstrap('settings', init);
    } else if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
