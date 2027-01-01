(function () {
    'use strict';

    const SECTIONS_PATH = '/settings/sections';
    const SECTION_PATH_FOR = (id) => `/settings/${encodeURIComponent(id)}`;
    const SECTION_URL_FOR = (id) => `/admin/api/settings/${encodeURIComponent(id)}`;

    const mockOn = () => !!(window.MockDataService && window.MockDataService.useMockData);

    function readCsrfToken() {
        const cookie = document.cookie.match(/(?:^|;\s*)__Host-csrf_token=([^;]+)/)
            || document.cookie.match(/(?:^|;\s*)csrf_token=([^;]+)/);
        if (cookie) {
            return decodeURIComponent(cookie[1]);
        }
        const hidden = document.getElementById('csrf-token');
        if (hidden && hidden.value && hidden.value !== 'CSRF_MISSING') {
            return hidden.value;
        }
        return '';
    }

    async function refreshCsrfToken() {
        const auth = window.SharedAuthService && window.SharedAuthService.getInstance
            ? window.SharedAuthService.getInstance()
            : null;
        if (auth && typeof auth.getCSRFToken === 'function') {
            try {
                const fresh = await auth.getCSRFToken(true);
                if (fresh) return fresh;
            } catch (_e) { }
        }
        return readCsrfToken();
    }

    function apiGet(path, opts) {
        return window.APIClient.get(path, Object.assign({ silentError: true }, opts));
    }

    async function putSection(url, payload) {
        const doPut = (token) => {
            const headers = {
                Accept: 'application/json',
                'Content-Type': 'application/json',
            };
            if (token) headers['X-CSRF-Token'] = token;
            return fetch(url, {
                method: 'PUT',
                credentials: 'same-origin',
                headers,
                body: JSON.stringify(payload),
            });
        };
        let resp = await doPut(readCsrfToken());
        if (resp.status === 403) {
            resp = await doPut(await refreshCsrfToken());
        }
        let body = null;
        try { body = await resp.json(); } catch (_) { body = null; }
        if (!resp.ok) {
            const err = new Error(`HTTP ${resp.status}`);
            err.status = resp.status;
            err.body = body;
            throw err;
        }
        return body;
    }

    function showToast(message, type) {
        const t = type || 'info';
        if (window.Toast && typeof window.Toast[t] === 'function') {
            window.Toast[t](message);
        } else if (window.Toast && typeof window.Toast.info === 'function') {
            window.Toast.info(message);
        }
        const sr = document.getElementById('settings-aria-status');
        if (sr) sr.textContent = message;
    }

    function tr(key, fallback, params) {
        if (typeof window.t === 'function') {
            const translated = window.t(key, fallback, params);
            if (translated && translated !== key) return translated;
        }
        return String(fallback).replace(/\{(\w+)\}/g, (m, n) => (params && n in params ? String(params[n]) : m));
    }

    const UI_LANGUAGE_LABELS = { en: 'English', pl: 'Polski' };

    const Fields = window.GadnetSettingsFields;
    const SELECT_LABELS = { UI_LANGUAGE: UI_LANGUAGE_LABELS };

    function selectLabelsFor(section) {
        if (section.id !== 'alerts') return SELECT_LABELS;
        const levels = {
            off: tr('pushProtection.alertLevelOff', 'Off'),
            info: tr('pushProtection.alertLevelInfo', 'Information'),
            alert: tr('pushProtection.alertLevelAlert', 'Alert'),
        };
        const labels = { ...SELECT_LABELS };
        (section.fields || []).forEach((field) => { labels[field.key] = levels; });
        return labels;
    }

    function readFieldValue(input) {
        return Fields.readValue(input);
    }

    function clearFieldError(field, idPrefix) {
        const err = document.getElementById(`${idPrefix}-${field.key}-err`);
        if (err) err.textContent = '';
    }

    function setFieldError(field, idPrefix, message) {
        const err = document.getElementById(`${idPrefix}-${field.key}-err`);
        if (err) err.textContent = message;
    }

    function renderSection(section) {
        const card = document.createElement('section');
        card.className = 'card card-glass settings-section-card';
        card.id = `settings-section-${section.id}`;
        card.setAttribute('aria-labelledby', `settings-section-${section.id}-title`);

        const header = document.createElement('div');
        header.className = 'settings-section-header';
        const h3 = document.createElement('h3');
        h3.id = `settings-section-${section.id}-title`;
        h3.textContent = section.label;
        header.appendChild(h3);
        card.appendChild(header);

        if (section.description) {
            const p = document.createElement('p');
            p.className = 'description';
            p.textContent = section.description;
            card.appendChild(p);
        }

        if (section.read_only && (!section.fields || section.fields.length === 0)) {
            return card;
        }

        const form = document.createElement('form');
        form.dataset.sectionId = section.id;
        form.noValidate = true;
        const grid = document.createElement('div');
        grid.className = 'settings-form-grid';
        const idPrefix = `f-${section.id}`;

        if (section.read_only) {
            (section.fields || []).forEach((field) => {
                const wrap = document.createElement('div');
                wrap.className = 'settings-field';
                wrap.classList.add('settings-section-readonly');
                const label = document.createElement('div');
                label.textContent = field.label;
                label.style.fontWeight = '600';
                wrap.appendChild(label);
                const val = document.createElement('div');
                val.className = 'field-readonly-value';
                val.textContent = field.current_value !== null && field.current_value !== undefined ? String(field.current_value) : '-';
                wrap.appendChild(val);
                grid.appendChild(wrap);
            });
        } else {
            Fields.render(section, grid, idPrefix, { tr, labels: selectLabelsFor(section) });
            grid.querySelectorAll('[data-field-key]').forEach((input) => {
                input.dataset.savedValue = JSON.stringify(readFieldValue(input));
            });
        }

        form.appendChild(grid);

        if (!section.read_only && section.fields && section.fields.length > 0) {
            const footer = document.createElement('div');
            footer.className = 'settings-section-footer';
            const reset = document.createElement('button');
            reset.type = 'button';
            reset.className = 'btn btn-secondary';
            reset.textContent = tr('common.discard', 'Discard');
            reset.addEventListener('click', () => { loadSectionInto(section.id, card); });
            const save = document.createElement('button');
            save.type = 'submit';
            save.className = 'btn btn-primary';
            save.textContent = tr('common.saveApply', 'Save & Apply');
            footer.appendChild(reset);
            footer.appendChild(save);
            form.appendChild(footer);

            form.addEventListener('submit', (evt) => {
                evt.preventDefault();
                saveSection(section, form, save);
            });
        }

        card.appendChild(form);
        return card;
    }

    async function saveSection(section, form, saveBtn) {
        if (saveBtn.disabled) return;
        const idPrefix = `f-${section.id}`;
        const values = {};
        const expected_values = {};
        const inputs = form.querySelectorAll('[data-field-key]');
        inputs.forEach((input) => {
            const f = (section.fields || []).find((x) => x.key === input.dataset.fieldKey);
            if (!f) return;
            clearFieldError(f, idPrefix);
            const value = readFieldValue(input);
            if (JSON.stringify(value) !== input.dataset.savedValue) {
                values[input.dataset.fieldKey] = value;
                expected_values[input.dataset.fieldKey] = JSON.parse(input.dataset.savedValue);
            }
        });

        if (!Object.keys(values).length) {
            showToast(tr('settings.nothingChangedToast', 'No changes to save.'), 'info');
            return;
        }

        if (values.TRAFFIC_ACCT_PRESET === 'forensic') {
            const retentionInput = Array.from(inputs).find((input) => input.dataset.fieldKey === 'TRAFFIC_ACCT_FORENSIC_RETENTION_DAYS');
            const days = Number(retentionInput && readFieldValue(retentionInput)) || 30;
            const proceed = window.confirm(tr(
                'settings.forensicConsentPrompt',
                'Enabling forensic mode stores timestamped per-flow records for {d} days. This is behavioural PII - confirm you act on a documented lawful basis (GDPR Art. 6(1)(f) legitimate interest, incident response).'
            ).replace('{d}', String(days)));
            if (!proceed) {
                showToast(tr('settings.forensicConsentCancelled', 'Forensic mode change cancelled.'), 'info');
                return;
            }
        }

        const controls = Array.from(form.querySelectorAll('input, select, button'));
        const disabledBeforeSave = controls.map((control) => control.disabled);
        controls.forEach((control) => { control.disabled = true; });
        saveBtn.disabled = true;
        const originalLabel = saveBtn.textContent;
        saveBtn.textContent = tr('common.saving', 'Saving…');
        try {
            const resp = mockOn()
                ? await window.MockDataService.updateSettingsSection(section.id, values)
                : await putSection(SECTION_URL_FOR(section.id), { values, expected_values });
            await handleSaveSuccess(section, resp);
        } catch (e) {
            handleSaveFailure(e, section, idPrefix);
        } finally {
            controls.forEach((control, index) => { control.disabled = disabledBeforeSave[index]; });
            saveBtn.disabled = false;
            saveBtn.textContent = originalLabel;
        }
    }

    async function handleSaveSuccess(section, resp) {
        if (window.InstantCache && window.InstantCache.invalidate) {
            window.InstantCache.invalidate(CATALOG_CACHE_KEY);
            window.InstantCache.invalidate(CATALOG_SWR_KEY);
        }
        if (!resp || !Array.isArray(resp.changed)) {
            showToast(tr('settings.savedToast', 'Settings saved.'), 'success');
            return;
        }
        if (resp.changed.length === 0) {
            showToast(tr('settings.nothingChangedToast', 'No changes to save.'), 'info');
            return;
        }
        const banner = document.getElementById('settings-restart-banner');
        if (resp.restart_required && banner) {
            banner.hidden = false;
            banner.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
        }
        const count = resp.changed.length;
        const msg = resp.restart_required
            ? tr('settings.savedRestartToast', '{n} setting(s) saved - restart required for some.', { n: count })
            : tr('settings.savedCountToast', '{n} setting(s) saved.', { n: count });
        showToast(msg, 'success');
        if (resp.changed.includes('UI_LANGUAGE')) {
            if (resp.restart_required) {
                try { sessionStorage.setItem(RESTART_BANNER_FLAG, '1'); } catch (_) { }
            }
            setTimeout(() => window.location.reload(), 600);
            return;
        }
        const card = document.getElementById(`settings-section-${section.id}`);
        if (card) await loadSectionInto(section.id, card);
    }

    function handleSaveFailure(err, section, idPrefix) {
        if (err && err.status === 409) {
            showToast(tr('settings.conflict', 'These settings changed in another page. Discard to reload the current values, then apply your edit again.'), 'error');
            return;
        }
        if (err && err.status === 422 && err.body && err.body.detail) {
            const detail = err.body.detail;
            const fe = (detail.field_errors)
                || (detail.detail && detail.detail.field_errors)
                || null;
            const message = detail.message
                || (detail.detail && detail.detail.message)
                || tr('settings.validationFailed', 'One or more values failed validation.');
            if (fe && typeof fe === 'object') {
                Object.entries(fe).forEach(([key, msg]) => {
                    const field = (section.fields || []).find((f) => f.key === key);
                    if (field) setFieldError(field, idPrefix, String(msg));
                });
            }
            showToast(message, 'error');
            return;
        }
        if (err && err.status === 400 && err.body && err.body.detail) {
            const d = err.body.detail;
            const msg = typeof d === 'string' ? d : (d.message || JSON.stringify(d));
            showToast(msg, 'error');
            return;
        }
        if (err && err.status === 401) {
            const body = (err && err.body && err.body.detail) || {};
            if (body && body.step_up_required) {
                showToast(tr('settings.stepUpRequired', 'Re-verify with your passkey, then retry the change.'), 'error');
                return;
            }
            showToast(tr('common.sessionExpired', 'Session expired. Please sign in again.'), 'error');
            return;
        }
        showToast(tr('settings.saveFailed', 'Save failed. See console for details.'), 'error');
        // eslint-disable-next-line no-console
        console.error('[settings] save failed', err);
    }

    async function loadSectionInto(sectionId, oldCard) {
        try {
            const section = mockOn()
                ? await window.MockDataService.getSettingsSection(sectionId)
                : await apiGet(SECTION_PATH_FOR(sectionId));
            const fresh = renderSection(section);
            if (oldCard && oldCard.parentNode) {
                oldCard.parentNode.replaceChild(fresh, oldCard);
            }
        } catch (e) {
            // eslint-disable-next-line no-console
            console.error('[settings] reload failed', sectionId, e);
        }
    }

    const CATALOG_CACHE_KEY = 'settings:sections';
    const CATALOG_SWR_KEY = 'settings:sections:resp';

    const RESTART_BANNER_FLAG = 'gadnet:settings:restartBanner';

    function restoreRestartBanner() {
        try {
            if (sessionStorage.getItem(RESTART_BANNER_FLAG) !== '1') return;
            sessionStorage.removeItem(RESTART_BANNER_FLAG);
        } catch (_) {
            return;
        }
        const banner = document.getElementById('settings-restart-banner');
        if (banner) banner.hidden = false;
    }

    function tabButtons() {
        return Array.from(document.querySelectorAll('.settings-tab-nav [data-settings-tab]'));
    }

    function tabNames() {
        return tabButtons().map((btn) => btn.dataset.settingsTab);
    }

    function catalogHosts() {
        return Array.from(document.querySelectorAll('[data-settings-tab-host]'));
    }

    function hostForTab(tab) {
        return catalogHosts().find((h) => h.dataset.settingsTabHost === tab)
            || document.getElementById('settings-sections-host');
    }

    function switchTab(name, { focus = false, updateHash = true } = {}) {
        const names = tabNames();
        if (!names.includes(name)) return;
        for (const btn of tabButtons()) {
            const on = btn.dataset.settingsTab === name;
            btn.classList.toggle('active', on);
            btn.setAttribute('aria-selected', on ? 'true' : 'false');
            btn.tabIndex = on ? 0 : -1;
            if (on && focus) btn.focus();
            if (on && typeof btn.scrollIntoView === 'function') {
                btn.scrollIntoView({ block: 'nearest', inline: 'nearest' });
            }
        }
        for (const panel of document.querySelectorAll('.settings-tab-panel')) {
            const on = panel.id === `settings-tab-${name}`;
            panel.classList.toggle('active', on);
            panel.hidden = !on;
        }
        if (name === 'updates') wireSystemUpdates();
        if (name === 'network') window.NetworkDiagnostics?.init();
        if (name === 'general') {
            const maintenance = document.getElementById('maintenance-status');
            if (maintenance && !maintenance.dataset.opened) {
                maintenance.dataset.opened = 'true';
                wireMaintenance();
            }
        }
        if (!updateHash) return;
        try {
            const url = new URL(window.location.href);
            url.hash = name === names[0] ? '' : name;
            const state = history.state && history.state.url
                ? { ...history.state, url: url.toString() }
                : history.state;
            history.replaceState(state, '', url.toString());
        } catch (e) { }
    }

    function openTabFromHash() {
        const loc = window.location;
        const hash = ((loc && loc.hash) || '').replace(/^#/, '');
        if (!hash || !tabButtons().length) return false;
        if (tabNames().includes(hash)) {
            switchTab(hash, { updateHash: false });
            return true;
        }
        if (!/^(settings|updates|system-power)-[a-z_-]+$/.test(hash)) return false;
        const target = document.getElementById(hash);
        const panel = target && target.closest('.settings-tab-panel');
        if (!panel) return false;
        switchTab(panel.id.replace(/^settings-tab-/, ''), { updateHash: false });
        if (target.tagName === 'DETAILS') {
            target.open = true;
            const focusSummary = () => window.requestAnimationFrame(() => {
                if (window.location.hash === '#' + hash && target.isConnected) {
                    target.querySelector('summary')?.focus({ preventScroll: true });
                }
            });
            if (document.readyState === 'complete') focusSummary();
            else window.addEventListener('load', focusSummary, { once: true });
        }
        const updatesCard = hash.startsWith('updates-') && target.closest('#settings-system-updates');
        if (updatesCard && !target.getClientRects().length) {
            updatesCard.scrollIntoView({ block: 'start' });
            return true;
        }
        target.scrollIntoView({ block: 'start' });
        if (updatesCard && target.matches('button, input, select, a[href]')
            && !target.matches(':disabled, [aria-disabled="true"]')) {
            target.focus({ preventScroll: true });
        }
        return true;
    }

    function wireTabs(ctx) {
        const buttons = tabButtons();
        buttons.forEach((btn, idx) => {
            if (btn.dataset.settingsTabWired === '1') return;
            btn.dataset.settingsTabWired = '1';
            btn.addEventListener('click', () => switchTab(btn.dataset.settingsTab));
            btn.addEventListener('keydown', (e) => {
                let target = null;
                if (e.key === 'ArrowRight') target = buttons[(idx + 1) % buttons.length];
                else if (e.key === 'ArrowLeft') target = buttons[(idx - 1 + buttons.length) % buttons.length];
                else if (e.key === 'Home') target = buttons[0];
                else if (e.key === 'End') target = buttons[buttons.length - 1];
                if (!target) return;
                e.preventDefault();
                switchTab(target.dataset.settingsTab, { focus: true });
            });
        });
        const fromHash = () => {
            if (!openTabFromHash()) switchTab(tabNames()[0], { updateHash: false });
        };
        if (ctx?.addEventListener) ctx.addEventListener(window, 'hashchange', fromHash);
        else window.addEventListener('hashchange', fromHash);
        fromHash();
    }

    function catalogRendered() {
        return catalogHosts().some((h) => h.querySelector('.settings-section-card'));
    }

    function showCatalogError() {
        catalogHosts().forEach((h) => {
            h.textContent = '';
            const card = document.createElement('div');
            card.className = 'info-box info-box-danger';
            card.textContent = tr('settings.loadFailed', 'Failed to load settings. Refresh the page.');
            h.appendChild(card);
        });
    }

    function renderCatalog(host, data) {
        restoreRestartBanner();
        const hosts = catalogHosts();
        if (!hosts.length) hosts.push(host);
        const drafts = new Map();
        hosts.forEach((h) => h.querySelectorAll('.settings-section-card').forEach((card) => {
            const dirty = Array.from(card.querySelectorAll('[data-field-key]')).some((input) =>
                JSON.stringify(readFieldValue(input)) !== input.dataset.savedValue);
            const saving = card.querySelector('button[type="submit"]:disabled');
            if (dirty || saving) drafts.set(card.id, card);
        }));
        hosts.forEach((h) => { h.textContent = ''; });
        let rendered = 0;
        (data.sections || []).forEach((section) => {
            const card = drafts.get(`settings-section-${section.id}`) || renderSection(section);
            (hostForTab(section.tab) || host).appendChild(card);
            rendered += 1;
        });
        if (!rendered) {
            const empty = document.createElement('p');
            empty.className = 'description';
            empty.textContent = tr('settings.emptyCatalog', 'No editable settings available.');
            host.appendChild(empty);
        }
        if (/^#settings-section-[a-z_]+$/.test((window.location && window.location.hash) || '')) openTabFromHash();
    }

    /** Helper to handle system control POST requests */
    async function postSystemControl(action) {
        const doPost = (token) => {
            const headers = {
                'Content-Type': 'application/json',
                'Accept': 'application/json',
            };
            if (token) headers['X-CSRF-Token'] = token;
            return fetch('/admin/api/system/control', {
                method: 'POST',
                credentials: 'same-origin',
                headers,
                body: JSON.stringify({ action }),
            });
        };
        try {
            let resp = await doPost(readCsrfToken());
            if (resp.status === 403) {
                resp = await doPost(await refreshCsrfToken());
            }
            if (!resp.ok) {
                let msg = `HTTP ${resp.status}`;
                try { const b = await resp.json(); if (b && b.detail) msg = b.detail; } catch (e) {}
                showToast(tr('settings.powerActionFailedDetail', 'System action failed: {message}', { message: msg }), 'error');
                return false;
            }
            return true;
        } catch (e) {
            showToast(tr('settings.powerActionFailed', 'System action failed to execute.'), 'error');
            return false;
        }
    }

    async function postRestartApp() {
        const doPost = (token) => {
            const headers = {
                'Content-Type': 'application/json',
                'Accept': 'application/json',
            };
            if (token) headers['X-CSRF-Token'] = token;
            return fetch('/admin/api/system/control/restart-app', {
                method: 'POST',
                credentials: 'same-origin',
                headers,
                body: JSON.stringify({}),
            });
        };
        try {
            let resp = await doPost(readCsrfToken());
            if (resp.status === 403) {
                resp = await doPost(await refreshCsrfToken());
            }
            if (!resp.ok) {
                let msg = `HTTP ${resp.status}`;
                try { const b = await resp.json(); if (b && b.detail) msg = b.detail; } catch (e) {}
                showToast(tr('settings.powerActionFailedDetail', 'System action failed: {message}', { message: msg }), 'error');
                return false;
            }
            return true;
        } catch (e) {
            showToast(tr('settings.powerActionFailed', 'System action failed to execute.'), 'error');
            return false;
        }
    }

    const POWER_POLL_INTERVAL_MS = 3000;
    const APP_RESTART_MAX_POLL_ATTEMPTS = 40;
    const REBOOT_MAX_POLL_ATTEMPTS = 80;
    let _powerCountdownTimer = null;
    let _powerPollTimer = null;

    function setPowerMaintenance(on) {
        try {
            const sw = navigator.serviceWorker && navigator.serviceWorker.controller;
            if (sw) sw.postMessage({ type: 'POWER_MAINTENANCE', on: !!on });
        } catch (e) { }
    }

    const POWER_STATUS_POLL_INTERVAL_MS = 1000;
    const POWER_STATUS_MAX_MS = 70000;
    let _powerStatusTimer = null;
    let _powerSavingTimer = null;

    function _clearPowerTimers() {
        if (_powerCountdownTimer) { clearInterval(_powerCountdownTimer); _powerCountdownTimer = null; }
        if (_powerStatusTimer) { clearInterval(_powerStatusTimer); _powerStatusTimer = null; }
        if (_powerSavingTimer) { clearInterval(_powerSavingTimer); _powerSavingTimer = null; }
    }

    function _powerOverlayEls() {
        const overlay = document.getElementById('system-power-overlay');
        return {
            overlay,
            titleEl: document.getElementById('system-power-overlay-title'),
            msgEl: document.getElementById('system-power-overlay-message'),
            spinner: document.getElementById('system-power-spinner'),
            fallback: document.getElementById('system-power-fallback'),
        };
    }

    function showSavingOverlay(action) {
        const { overlay, titleEl, msgEl, spinner, fallback } = _powerOverlayEls();
        if (!overlay) return;
        overlay.classList.remove('hidden');
        if (spinner) spinner.classList.remove('hidden');
        if (fallback) fallback.classList.add('hidden');
        if (titleEl) titleEl.textContent = tr('settings.power.savingTitle', 'Saving settings…');

        const startedAt = Date.now();
        const savingText = tr('settings.power.savingMsg', 'Saving all settings to file…');
        const paintElapsed = () => {
            const secs = Math.floor((Date.now() - startedAt) / 1000);
            if (msgEl) msgEl.textContent = savingText + ' ' + secs + 's';
        };
        paintElapsed();
        _clearPowerTimers();
        _powerSavingTimer = setInterval(paintElapsed, 1000);

        let sawProgress = false;
        let sawDegraded = false;
        let degradedSteps = [];
        const finishSaved = () => {
            _clearPowerTimers();
            if (action === 'reboot') {
                showRestartingCountdown();
            } else {
                showPoweredOffOverlay(sawDegraded, degradedSteps);
            }
        };
        const finishUnconfirmed = () => {
            _clearPowerTimers();
            if (action === 'reboot' && sawProgress) {
                showRestartingCountdown();
            } else {
                showPowerStatusProblem(
                    tr('settings.power.unconfirmedTitle', 'Power action status unavailable'),
                    tr('settings.power.unconfirmedMsg', 'Check the device to confirm the operation before disconnecting power.'),
                );
            }
        };
        _powerStatusTimer = setInterval(async () => {
            if (Date.now() - startedAt >= POWER_STATUS_MAX_MS) { finishUnconfirmed(); return; }
            try {
                const res = await fetch(
                    '/admin/api/system/control/status?_=' + Date.now(),
                    { credentials: 'same-origin', cache: 'no-store' },
                );
                if (res.ok && !res.headers.get('X-Served-By')) {
                    sawProgress = true;
                    const data = await res.json().catch(() => null);
                    if (data && data.aborted) {
                        _clearPowerTimers();
                        showPowerStatusProblem(
                            tr('settings.powerActionFailed', 'System action failed to execute.'),
                            data.reason,
                        );
                        return;
                    }
                    if (data && data.persist_degraded) {
                        sawDegraded = true;
                        if (Array.isArray(data.degraded_steps)) degradedSteps = data.degraded_steps;
                    }
                    if (data && data.ready_to_power_off) { finishSaved(); return; }
                } else if (sawProgress && res.status >= 500) {
                    finishUnconfirmed();
                }
            } catch (e) {
                if (sawProgress) finishUnconfirmed();
            }
        }, POWER_STATUS_POLL_INTERVAL_MS);
    }

    function showPoweredOffOverlay(degraded, steps) {
        const { overlay, titleEl, msgEl, spinner, fallback } = _powerOverlayEls();
        if (!overlay) return;
        overlay.classList.remove('hidden');
        if (spinner) spinner.classList.add('hidden');
        if (degraded) {
            if (titleEl) {
                titleEl.textContent = tr(
                    'settings.power.savedDegradedTitle',
                    'Shutdown requested — save incomplete',
                );
            }
            if (msgEl) {
                const stepList = Array.isArray(steps) && steps.length ? steps.join(', ') : '';
                let base = tr(
                    'settings.power.savedDegradedMsg',
                    'The system accepted shutdown. The panel could not confirm every save step ({steps}). Check the device before disconnecting power.',
                );
                base = base.replace('{steps}', stepList);
                msgEl.textContent = base;
            }
            if (fallback) fallback.classList.remove('hidden');
            return;
        }
        if (fallback) fallback.classList.add('hidden');
        if (titleEl) {
            titleEl.textContent = tr('settings.power.savedTitle', 'Settings saved — shutdown requested');
        }
        if (msgEl) {
            msgEl.textContent = tr(
                'settings.power.savedMsg',
                'The system accepted shutdown. Confirm that the device has finished shutting down before disconnecting power.',
            );
        }
    }

    function showPowerStatusProblem(title, message) {
        const { overlay, titleEl, msgEl, spinner, fallback } = _powerOverlayEls();
        if (!overlay) return;
        overlay.classList.remove('hidden');
        if (spinner) spinner.classList.add('hidden');
        if (titleEl) titleEl.textContent = title;
        if (msgEl) msgEl.textContent = message || '';
        if (fallback) fallback.classList.remove('hidden');
    }

    function showRestartingCountdown() {
        const { overlay, titleEl, msgEl, spinner } = _powerOverlayEls();
        if (!overlay) return;
        overlay.classList.remove('hidden');
        if (spinner) spinner.classList.remove('hidden');
        if (titleEl) titleEl.textContent = tr('settings.power.restartingTitle', 'Device restarting');
        if (msgEl) {
            msgEl.textContent = tr('settings.power.reconnectingIn', 'Reconnecting in') + ' ';
            const span = document.createElement('span');
            span.id = 'system-power-countdown';
            span.textContent = '5';
            msgEl.appendChild(span);
            msgEl.appendChild(document.createTextNode('s…'));
        }
        const countdownEl = document.getElementById('system-power-countdown');
        let countdown = 5;
        if (countdownEl) countdownEl.textContent = String(countdown);
        if (_powerCountdownTimer) clearInterval(_powerCountdownTimer);
        _powerCountdownTimer = setInterval(() => {
            countdown -= 1;
            if (countdownEl) countdownEl.textContent = String(Math.max(countdown, 0));
            if (countdown <= 0) {
                clearInterval(_powerCountdownTimer);
                _powerCountdownTimer = null;
                pollRestartStatusReady(REBOOT_MAX_POLL_ATTEMPTS);
            }
        }, 1000);
    }

    function showAppRestartingOverlay(pollOpts) {
        const { overlay, titleEl, msgEl, spinner, fallback } = _powerOverlayEls();
        if (!overlay) return;
        overlay.classList.remove('hidden');
        if (spinner) spinner.classList.remove('hidden');
        if (fallback) fallback.classList.add('hidden');
        if (titleEl) {
            titleEl.textContent = tr('settings.power.restartAppTitle', 'Restarting application…');
        }
        if (msgEl) {
            msgEl.textContent = tr(
                'settings.power.restartAppMsg',
                'Reloading the GADNET software. The network stays up — this page reloads automatically once the app is back.',
            );
        }
        _clearPowerTimers();
        pollRestartStatusReady(undefined, pollOpts);
    }

    function showUpdateInstallView(opts) {
        window.GadnetUpdateInstall.show({ ...opts, onReboot: showRestartingCountdown });
    }

    function _fmtDuration(ms) {
        const total = Math.max(0, Math.floor(ms / 1000));
        const m = Math.floor(total / 60);
        const s = total % 60;
        return `${m}:${String(s).padStart(2, '0')}`;
    }

    function pollRestartStatusReady(maxAttempts, opts) {
        const ceiling = maxAttempts || APP_RESTART_MAX_POLL_ATTEMPTS;
        const abortWhen = opts && opts.abortWhen;
        const { overlay, fallback } = _powerOverlayEls();
        let attempts = 0;
        let sawDown = false;
        if (_powerPollTimer) clearInterval(_powerPollTimer);
        _powerPollTimer = setInterval(async () => {
            attempts += 1;
            try {
                const res = await fetch(
                    '/api/restart-status?_=' + Date.now(),
                    { credentials: 'same-origin', cache: 'no-store' },
                );
                if (res.ok && !res.headers.get('X-Served-By')) {
                    const data = await res.json().catch(() => null);
                    const restartDone = !(data && data.restart_in_progress);
                    const ready = data && data.redirect_ready && restartDone &&
                        (data.internet_ready === undefined || data.internet_ready);
                    if (ready && sawDown) {
                        clearInterval(_powerPollTimer);
                        _powerPollTimer = null;
                        setPowerMaintenance(false);
                        if (overlay) overlay.classList.add('hidden');
                        window.location.reload();
                        return;
                    }
                } else {
                    sawDown = true;
                }
            } catch (e) {
                sawDown = true;
            }
            if (abortWhen && !sawDown) {
                let abort = false;
                try { abort = await abortWhen(); } catch (e) { abort = false; }
                if (abort) {
                    clearInterval(_powerPollTimer);
                    _powerPollTimer = null;
                    setPowerMaintenance(false);
                    if (overlay) overlay.classList.add('hidden');
                    return;
                }
            }
            if (attempts >= ceiling) {
                clearInterval(_powerPollTimer);
                _powerPollTimer = null;
                if (fallback) fallback.classList.remove('hidden');
            }
        }, POWER_POLL_INTERVAL_MS);
    }

    function wireSystemPower() {
        const rebootBtn = document.getElementById('system-power-reboot');
        const shutdownBtn = document.getElementById('system-power-shutdown');
        const restartAppBtn = document.getElementById('system-power-restart-app');
        const dialog = document.getElementById('system-power-dialog');
        if (!rebootBtn || !shutdownBtn || !dialog) return;
        if (rebootBtn.dataset.powerWired === '1') return;
        rebootBtn.dataset.powerWired = '1';

        const titleEl = document.getElementById('system-power-dialog-title');
        const msgEl = document.getElementById('system-power-dialog-message');
        const cancelBtn = document.getElementById('system-power-cancel');
        const confirmBtn = document.getElementById('system-power-confirm');
        let pendingAction = null;

        async function runPendingAction() {
            const action = pendingAction;
            if (action !== 'reboot' && action !== 'shutdown' && action !== 'restart_app') return;
            rebootBtn.disabled = true;
            shutdownBtn.disabled = true;
            if (restartAppBtn) restartAppBtn.disabled = true;

            if (action === 'restart_app') {
                const okApp = await postRestartApp();
                if (!okApp) {
                    rebootBtn.disabled = false;
                    shutdownBtn.disabled = false;
                    if (restartAppBtn) restartAppBtn.disabled = false;
                    return;
                }
                setPowerMaintenance(true);
                showToast(tr('settings.restartingApp', 'Application is restarting…'), 'info');
                showAppRestartingOverlay();
                return;
            }

            const ok = await postSystemControl(action);
            if (!ok) {
                rebootBtn.disabled = false;
                shutdownBtn.disabled = false;
                if (restartAppBtn) restartAppBtn.disabled = false;
                return;
            }
            setPowerMaintenance(true);
            if (action === 'reboot') {
                showToast(tr('settings.rebooting', 'Device is restarting…'), 'info');
            } else {
                showToast(tr('settings.shuttingDown', 'Device is shutting down…'), 'info');
            }
            showSavingOverlay(action);
        }

        function openDialog(action) {
            pendingAction = action;
            if (action === 'restart_app') {
                if (titleEl) titleEl.textContent = tr('settings.power.confirmRestartAppTitle', 'Restart application?');
                if (msgEl) {
                    msgEl.textContent = tr(
                        'settings.power.confirmRestartAppMsg',
                        'This reloads only the GADNET software (about 1 minute). The network stays up and connected devices keep their internet. This page reloads automatically once it is back.',
                    );
                }
                if (confirmBtn) {
                    confirmBtn.textContent = tr('settings.power.confirmRestartAppBtn', 'Restart Application');
                    confirmBtn.className = 'btn btn-primary';
                }
            } else if (action === 'reboot') {
                if (titleEl) titleEl.textContent = tr('settings.power.confirmRestartTitle', 'Restart device?');
                if (msgEl) {
                    msgEl.textContent = tr(
                        'settings.power.confirmRestartMsg',
                        'The device will reboot. Network connectivity is lost for 1–2 minutes; this page reloads automatically once it is back.',
                    );
                }
                if (confirmBtn) {
                    confirmBtn.textContent = tr('settings.power.confirmRestartBtn', 'Restart');
                    confirmBtn.className = 'btn btn-primary';
                }
            } else {
                if (titleEl) titleEl.textContent = tr('settings.power.confirmShutdownTitle', 'Power off device?');
                if (msgEl) {
                    msgEl.textContent = tr(
                        'settings.power.confirmShutdownMsg',
                        'The device will shut down completely. You will need physical access to the hardware power button to turn it back on.',
                    );
                }
                if (confirmBtn) {
                    confirmBtn.textContent = tr('settings.power.confirmShutdownBtn', 'Power Off');
                    confirmBtn.className = 'btn btn-danger';
                }
            }
            if (typeof dialog.showModal === 'function') {
                dialog.showModal();
                if (cancelBtn) cancelBtn.focus();
            } else if (window.confirm((msgEl && msgEl.textContent) || '')) {
                runPendingAction();
            }
        }

        if (restartAppBtn) restartAppBtn.addEventListener('click', () => openDialog('restart_app'));
        rebootBtn.addEventListener('click', () => openDialog('reboot'));
        shutdownBtn.addEventListener('click', () => openDialog('shutdown'));
        if (cancelBtn) {
            cancelBtn.addEventListener('click', () => { if (dialog.open) dialog.close(); });
        }
        if (confirmBtn) {
            confirmBtn.addEventListener('click', () => {
                if (dialog.open) dialog.close();
                runPendingAction();
            });
        }
    }

    const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'negligible', 'unknown'];

    const CHECK_SLOW_NOTICE_MS = 8000;
    const CHECK_TIMEOUT_MS = 60000;
    const CHECK_LAND_POLL_MS = 5000;
    const CHECK_LAND_BUDGET_MS = 240000;

    const SERVER_STATES = ['pending', 'ok', 'down', 'unknown', 'off'];

    let lastCheckStamp = null;

    function updEl(id) { return document.getElementById(id); }

    function updSleep(ms) { return new Promise((resolve) => setTimeout(resolve, ms)); }

    function updWhen(iso) {
        return iso ? new Date(iso).toLocaleString() : tr('updates.never', 'never');
    }

    function setServerState(state, text) {
        const el = updEl('updates-server-line');
        if (!el) return;
        SERVER_STATES.forEach((name) => {
            el.classList.toggle('settings-updates__server--' + name, name === state);
        });
        el.dataset.state = state;
        el.textContent = text;
    }

    function renderServerReachability(data) {
        if (!data.enabled) {
            setServerState('off', tr('updates.serverOff',
                'Automatic updates are disabled — the router is not contacting the update server.'));
            return;
        }
        if (data.last_check_error) {
            const history = data.last_success_at
                ? tr('updates.serverLastOk', 'Last successful check: {when}.')
                    .replace('{when}', updWhen(data.last_success_at))
                : tr('updates.serverNeverOk', 'No check has ever succeeded on this device.');
            setServerState('down', tr('updates.serverDown',
                'Update server is not responding (last tried {when}): {error} {history}')
                .replace('{when}', updWhen(data.last_check_at))
                .replace('{error}', data.last_check_error)
                .replace('{history}', history));
            return;
        }
        if (!data.last_success_at && !data.last_check_at) {
            setServerState('unknown', tr('updates.serverUnchecked',
                'The update server has not been contacted yet — press Check now.'));
            return;
        }
        setServerState('ok', tr('updates.serverOk',
            'Update server reachable — last checked {when}.')
            .replace('{when}', updWhen(data.last_success_at || data.last_check_at)));
    }

    function updSetText(root, field, value) {
        const node = root && root.querySelector('[data-field="' + field + '"]');
        if (node) node.textContent = value || '—';
    }

    async function updFetch(path) {
        if (typeof window.APIClient === 'undefined' || typeof window.APIClient.get !== 'function') {
            return { data: null, error: tr('updates.noClient', 'admin API client unavailable') };
        }
        try {
            return { data: await window.APIClient.get(path), error: '' };
        } catch (err) {
            console.warn('[settings] updates fetch failed', path, err);
            return {
                data: null,
                error: (err && err.message) || tr('updates.noAnswer', 'no answer from the router'),
            };
        }
    }

    function renderPackageTrack(pkg, status) {
        const body = updEl('updates-packages-body');
        if (!body) return;
        body.textContent = '';

        const line = (text, cls) => {
            const el = document.createElement(cls ? 'div' : 'p');
            el.className = cls || 'settings-updates__meta';
            el.textContent = text;
            body.appendChild(el);
        };

        if (!pkg) {
            line(tr('updates.packages.unknown', 'Package update status is not available.'));
            return;
        }

        const slot = (status && status.window_start && status.window_end)
            ? status.window_start + '–' + status.window_end : '';
        line(!pkg.enabled
            ? tr('updates.packages.disabled', 'Automatic package upgrades are disabled.')
            : !pkg.background
            ? tr('updates.packages.withRelease',
                'System packages (OpenSSL, OpenSSH, unbound, hostapd…) are upgraded only together with a GADNET update, in the versions it was tested with. Every night {window} the router checks what is waiting and installs nothing.')
                .replace('{window}', slot)
            : tr('updates.packages.schedule',
                'Alpine packages (OpenSSL, unbound, hostapd, dnsmasq…) are upgraded automatically every night {window}, with a health check and rollback. The kernel, musl and busybox are only updated by reflashing.')
                .replace('{window}', slot));

        const results = {
            ok: tr('updates.packages.result.ok', 'Upgraded successfully'),
            no_updates: tr('updates.packages.result.noUpdates', 'No package upgrades were available'),
            available: tr('updates.packages.result.available', 'Newer packages are waiting for the next GADNET update'),
            offline: tr('updates.packages.result.offline', 'Skipped — the package mirror could not be reached'),
            disabled: tr('updates.packages.result.disabled', 'Skipped — disabled'),
            parse_error: tr('updates.packages.result.parseError', 'Failed — the upgrade list could not be read'),
            no_rollback_material: tr('updates.packages.result.noRollback', 'Skipped — no rollback copies could be downloaded'),
            rolled_back: tr('updates.packages.result.rolledBack', 'Rolled back after a failed health check'),
            rollback_failed: tr('updates.packages.result.rollbackFailed', 'Rollback failed — the package set may be inconsistent'),
            upgrade_failed: tr('updates.packages.result.upgradeFailed', 'Failed — the package upgrade did not complete'),
        };
        const known = Object.prototype.hasOwnProperty.call(results, pkg.last_result || '');
        const resultText = !pkg.last_result ? '—'
            : known ? results[pkg.last_result]
                : tr('updates.packages.result.unrecognised', 'Failed — unrecognised result "{result}"')
                    .replace('{result}', pkg.last_result);

        if (!pkg.last_run_at) {
            line(tr('updates.packages.never', 'Last run: not yet on this device.'));
            return;
        }
        line(tr('updates.packages.lastRun', 'Last run {when}: {result}')
            .replace('{when}', updWhen(pkg.last_run_at))
            .replace('{result}', resultText));

        if (pkg.changed && pkg.changed.length) {
            line(tr('updates.packages.changed', 'Packages: {list}')
                .replace('{list}', pkg.changed.join(', ')));
        }
        if (pkg.available && pkg.available.length) {
            line(tr('updates.packages.available', 'Waiting for the next GADNET update ({count}): {list}')
                .replace('{count}', String(pkg.available.length))
                .replace('{list}', pkg.available.join(', ')));
        }
        if (pkg.held_back && pkg.held_back.length) {
            line(tr('updates.packages.heldBack',
                'Waiting for a new image: {list}. These cannot be upgraded on a running router.')
                .replace('{list}', pkg.held_back.join(', ')));
        }
        const failed = pkg.needs_attention || (pkg.last_result && !known);
        if (pkg.last_error) {
            line(pkg.last_error, pkg.last_result === 'rollback_failed'
                ? 'info-box info-box-danger' : 'info-box info-box-warning');
        } else if (failed) {
            line(tr('updates.packages.attention',
                'The last package run needs attention. Check the system log for gadnet-apk-update.'),
            'info-box info-box-warning');
        }
    }

    let _rebootCountdownTimer = null;

    function _formatLocalTime(iso) {
        const t = Date.parse(iso);
        if (Number.isNaN(t)) return iso;
        return new Date(t).toLocaleString(undefined, {
            weekday: 'short', day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit',
        });
    }

    function renderRebootAndSchedule(data) {
        const info = updEl('updates-schedule-info');
        const cancelBtn = updEl('updates-schedule-cancel-btn');
        const box = updEl('updates-reboot-countdown');
        let scheduleText = '';
        if (data && !data.in_flight) {
            if (data.scheduled_apply_at) {
                scheduleText = tr('updates.schedule.at',
                    'Scheduled for {when}. The router installs the update and restarts by itself.')
                    .replace('{when}', _formatLocalTime(data.scheduled_apply_at));
            } else if (data.phase === 'scheduled') {
                scheduleText = tr('updates.schedule.window',
                    'Scheduled for the next maintenance window ({start}-{end}). The router installs the update and restarts by itself.')
                    .replace('{start}', data.window_start || '').replace('{end}', data.window_end || '');
            }
        }
        if (info) {
            info.textContent = scheduleText;
            info.classList.toggle('hidden', !scheduleText);
        }
        if (cancelBtn) cancelBtn.classList.toggle('hidden', !scheduleText);

        if (_rebootCountdownTimer) {
            clearInterval(_rebootCountdownTimer);
            _rebootCountdownTimer = null;
        }
        if (!box) return;
        if (!data || !data.reboot_pending) {
            box.classList.add('hidden');
            box.textContent = '';
            return;
        }
        box.classList.remove('hidden');
        if (!data.reboot_at) {
            box.textContent = data.auto_reboot
                ? tr('updates.reboot.soon', 'The router restarts shortly to finish the update.')
                : tr('updates.reboot.manual', 'Restart the router to finish the update. Automatic restarts are off.');
            return;
        }
        const offset = data.server_time ? Date.parse(data.server_time) - Date.now() : 0;
        const due = Date.parse(data.reboot_at) - (Number.isNaN(offset) ? 0 : offset);
        const tick = () => {
            const left = due - Date.now();
            box.textContent = left > 0
                ? tr('updates.reboot.in',
                    'The router restarts in {time} to finish the update. Every device loses its connection for about two minutes.')
                    .replace('{time}', _fmtDuration(left))
                : tr('updates.reboot.now', 'The router is restarting to finish the update…');
        };
        tick();
        _rebootCountdownTimer = setInterval(tick, 1000);
    }

    function _pad2(n) { return String(n).padStart(2, '0'); }

    function _localInputValue(d) {
        return d.getFullYear() + '-' + _pad2(d.getMonth() + 1) + '-' + _pad2(d.getDate())
            + 'T' + _pad2(d.getHours()) + ':' + _pad2(d.getMinutes());
    }

    function _nextWindowStart(hhmm) {
        const m = /^(\d{1,2}):(\d{2})$/.exec(hhmm || '');
        const d = new Date();
        d.setSeconds(0, 0);
        d.setHours(m ? Number(m[1]) : 3, m ? Number(m[2]) : 0);
        if (d.getTime() <= Date.now() + 60000) d.setDate(d.getDate() + 1);
        return d;
    }

    function askRebootChoice(status) {
        const dlg = document.getElementById('updates-reboot-dialog');
        if (!dlg || typeof dlg.showModal !== 'function') {
            return Promise.resolve(window.confirm(tr('updates.reboot.confirm',
                'This update restarts the router. Every device loses its connection for about two minutes. Install now?'))
                ? { mode: 'now' } : null);
        }
        const at = document.getElementById('updates-reboot-at');
        const confirmBtn = document.getElementById('updates-reboot-confirm');
        const cancelBtn = document.getElementById('updates-reboot-cancel');
        const err = document.getElementById('updates-reboot-dialog-error');
        const windowLabel = document.getElementById('updates-reboot-window-label');
        const radios = Array.from(dlg.querySelectorAll('input[name="updates-reboot-when"]'));
        if (windowLabel) {
            windowLabel.textContent = tr('updates.reboot.windowOption',
                'In the next maintenance window ({start}-{end})')
                .replace('{start}', status.window_start || '').replace('{end}', status.window_end || '');
        }
        const now = new Date();
        const latest = new Date(now.getTime() + 7 * 24 * 3600 * 1000);
        if (at) {
            at.min = _localInputValue(new Date(now.getTime() + 60000));
            at.max = _localInputValue(latest);
            at.value = _localInputValue(_nextWindowStart(status.window_start));
        }
        radios.forEach((r) => { r.checked = r.value === 'now'; });

        return new Promise((resolve) => {
            const mode = () => (radios.find((r) => r.checked) || {}).value || 'now';
            const sync = () => {
                if (at) at.disabled = mode() !== 'at';
                if (confirmBtn) {
                    confirmBtn.textContent = mode() === 'now'
                        ? tr('updates.reboot.installNow', 'Install now')
                        : tr('updates.reboot.schedule', 'Schedule');
                }
                if (err) { err.textContent = ''; err.classList.add('hidden'); }
            };
            const done = (value) => {
                radios.forEach((r) => r.removeEventListener('change', sync));
                confirmBtn.removeEventListener('click', onConfirm);
                cancelBtn.removeEventListener('click', onCancel);
                dlg.removeEventListener('cancel', onCancel);
                if (dlg.open) dlg.close();
                resolve(value);
            };
            const onCancel = (e) => { if (e) e.preventDefault(); done(null); };
            const onConfirm = () => {
                const m = mode();
                if (m !== 'at') { done({ mode: m }); return; }
                const t = at && at.value ? new Date(at.value) : null;
                if (!t || Number.isNaN(t.getTime()) || t.getTime() <= Date.now() || t > latest) {
                    if (err) {
                        err.textContent = tr('updates.reboot.badTime', 'Choose a time within the next seven days.');
                        err.classList.remove('hidden');
                    }
                    return;
                }
                done({ mode: 'at', at: t.toISOString() });
            };
            radios.forEach((r) => r.addEventListener('change', sync));
            confirmBtn.addEventListener('click', onConfirm);
            cancelBtn.addEventListener('click', onCancel);
            dlg.addEventListener('cancel', onCancel);
            sync();
            dlg.showModal();
        });
    }

    function renderUpdateStatus(res) {
        const data = res && res.data;
        renderRebootAndSchedule(data);
        const connectBtn = updEl('updates-connect-btn');
        const enrollmentStatus = data?.enrollment?.status;
        if (connectBtn) {
            const canConnect = data?.enabled
                && ['disconnected', 'error', 'pending', 'rejected'].includes(enrollmentStatus);
            connectBtn.classList.toggle('hidden', !canConnect);
            connectBtn.disabled = !canConnect || !!data.in_flight || connectBtn.dataset.connecting === '1';
            updEl('updates-access-code-field')?.classList.toggle('hidden', !canConnect);
        }
        const enrollment = updEl('updates-enrollment-status');
        const enrollmentLabels = {
            disconnected: tr('updates.enrollment.disconnected', 'Not connected to the update server. Type the access code and select Connect.'),
            approved: tr('updates.enrollment.approved', 'Registered with the update server.'),
            pending: tr('updates.enrollment.pending', 'Waiting for approval on the update server. An access code approves it right away.'),
            rejected: tr('updates.enrollment.rejected', 'Registration was rejected by the update server.'),
            error: tr('updates.enrollment.failed', 'Could not connect. Check the update server address and internet connection.'),
            invalid_configuration: tr('updates.enrollment.invalidConfiguration', 'Check the update server address in settings.'),
        };
        if (enrollment && data) {
            enrollment.textContent = data.enabled ? (enrollmentLabels[enrollmentStatus] || '') : '';
        }
        const rollbackBtn = updEl('updates-rollback-btn');
        const rollbackInfo = updEl('updates-rollback-info');
        const canRollback = !!(data && data.rollback_available && !data.in_flight);
        if (rollbackBtn) {
            rollbackBtn.classList.toggle('hidden', !canRollback);
            rollbackBtn.dataset.version = canRollback ? data.rollback_version : '';
        }
        if (rollbackInfo) {
            rollbackInfo.classList.toggle('hidden', !canRollback);
            rollbackInfo.textContent = canRollback
                ? tr('updates.rollback.info', 'Local copy of release {version}. Restore it without internet. Automatic updates will be paused.').replace('{version}', data.rollback_version) : '';
        }
        const body = updEl('updates-pending-body');
        const installBtn = updEl('updates-install-btn');

        if (!data) {
            setServerState('unknown', tr('updates.statusUnreadable',
                'Could not read update status from the router ({error}).')
                .replace('{error}', (res && res.error) || '-'));
            if (body) {
                body.textContent = '';
                const p = document.createElement('p');
                p.className = 'settings-updates__meta';
                p.textContent = tr('updates.statusUnknown',
                    'Status unknown. Reload the page, or press Check now to retry.');
                body.appendChild(p);
            }
            if (installBtn) installBtn.classList.add('hidden');
            renderPackageTrack(null, null);
            return;
        }

        lastCheckStamp = data.last_check_at || null;
        renderServerReachability(data);

        const versions = updEl('updates-versions');
        const v = data.versions || {};
        updSetText(versions, 'backend', v.backend);
        updSetText(versions, 'frontend', v.frontend);
        updSetText(versions, 'alpine', v.alpine);
        updSetText(versions, 'kernel', v.kernel);
        renderPackageTrack(data.packages, data);

        const channelLine = updEl('updates-channel-line');
        if (channelLine) {
            const succeeded = data.last_success_at
                || (data.last_check_error ? null : data.last_check_at);
            channelLine.textContent = data.enabled
                ? tr('updates.channelLine', 'Channel: {channel} · last successful check {when}')
                    .replace('{channel}', data.channel)
                    .replace('{when}', updWhen(succeeded))
                : tr('updates.disabled', 'Automatic updates are disabled.');
        }

        if (!body) return;
        body.textContent = '';

        if (data.in_flight) {
            const p = document.createElement('p');
            p.className = 'settings-updates__meta';
            p.textContent = tr('updates.inFlight', 'Update in progress: {phase}')
                .replace('{phase}', data.phase_label || data.phase);
            body.appendChild(p);
            if (installBtn) installBtn.classList.add('hidden');
            return;
        }

        if (data.needs_attention && data.last_error) {
            const warn = document.createElement('div');
            warn.className = 'info-box info-box-danger';
            warn.textContent = data.phase_label + ': ' + data.last_error;
            body.appendChild(warn);
        } else if (data.last_error && data.phase !== 'scheduled') {
            const warn = document.createElement('div');
            warn.className = 'info-box info-box-warning';
            warn.textContent = tr('updates.lastApplyFailed',
                'The last install attempt did not complete: {error}')
                .replace('{error}', data.last_error);
            body.appendChild(warn);
        }

        if (data.last_check_error) {
            const warn = document.createElement('div');
            warn.className = 'info-box info-box-warning';
            warn.textContent = tr('updates.lastCheckFailed',
                'Last update check failed: {error}')
                .replace('{error}', data.last_check_error);
            body.appendChild(warn);
        }

        if (data.reboot_required) {
            const note = document.createElement('div');
            note.className = 'info-box info-box-warning';
            note.textContent = tr('updates.rebootPending',
                'An installed update needs a restart of the device to finish.');
            const stale = (data.packages && data.packages.stale_processes) || [];
            if (stale.length) {
                note.textContent += ' ' + tr('updates.staleProcesses',
                    'Still running the replaced libraries: {list}.')
                    .replace('{list}', stale.join(', '));
            }
            body.appendChild(note);
        }

        if (!data.pending) {
            const p = document.createElement('p');
            p.className = 'settings-updates__meta';
            const answered = !data.last_check_error
                && (data.last_success_at || data.last_check_at);
            p.textContent = answered
                ? tr('updates.upToDate', 'The system is up to date.')
                : tr('updates.pendingUnknown',
                    'Unknown — the router could not reach the update server, so it does not know whether an update is available.');
            body.appendChild(p);
            if (installBtn) installBtn.classList.add('hidden');
            renderOfflineCard(null);
            return;
        }

        const pending = data.pending;
        renderOfflineCard(pending);
        const heading = document.createElement('p');
        heading.className = 'settings-updates__pending-version';
        const badge = document.createElement('span');
        badge.className = 'settings-updates__badge settings-updates__badge--' + pending.kind;
        badge.textContent = pending.kind === 'security'
            ? tr('updates.security', 'Security')
            : tr('updates.feature', 'Feature');
        heading.appendChild(badge);
        heading.appendChild(document.createTextNode(' ' + pending.version));
        body.appendChild(heading);

        if (pending.summary) {
            const summary = document.createElement('p');
            summary.className = 'settings-updates__meta';
            summary.textContent = pending.summary;
            body.appendChild(summary);
        }

        const notes = [];
        if (pending.reboot_required) {
            notes.push(tr('updates.rebootNote', 'Requires a restart of the device.'));
        }
        if (pending.requires_offline_update) {
            notes.push(tr('updates.offlineNote',
                'Cannot be installed over the network — use the SD card (below).'));
        }
        if (pending.system_libraries_size) {
            notes.push(tr('updates.systemLibrariesNote',
                'Also replaces system libraries ({size} MB). The install takes a few minutes longer; if it fails, the router returns to the current version.')
                .replace('{size}', String(Math.ceil(pending.system_libraries_size / 1048576))));
        }
        if (!pending.staged && !pending.requires_offline_update) {
            notes.push(tr('updates.notStaged', 'Not downloaded yet.'));
        }
        notes.push(tr('updates.reviewChanges',
            'What this update fixes and changes is listed under "Changes in version {version}" below.')
            .replace('{version}', pending.version));
        if (notes.length) {
            const ul = document.createElement('ul');
            ul.className = 'settings-updates__notes';
            notes.forEach((text) => {
                const li = document.createElement('li');
                li.textContent = text;
                ul.appendChild(li);
            });
            body.appendChild(ul);
        }

        if (installBtn) {
            const installable = pending.staged && !pending.requires_offline_update;
            installBtn.classList.toggle('hidden', !installable);
        }
    }

    let cveFindings = [];
    let uncheckedComponents = new Set();
    let suppressedComponents = new Set();
    let hasVerifiedReport = false;
    let sbomComponents = null;
    let sbomLoading = null;
    const sbomOpenGroups = new Set();
    const SEARCH_DEBOUNCE_MS = 150;

    function severityRank(sev) {
        const i = SEVERITY_ORDER.indexOf(sev);
        return i === -1 ? SEVERITY_ORDER.length : i;
    }

    function surfaceLabel(surface) {
        return {
            alpine: tr('updates.surface.alpine', 'Alpine system packages'),
            python: tr('updates.surface.python', 'Python runtime'),
            pwa: tr('updates.surface.buildTooling', 'Build tooling (not installed on the router)'),
        }[surface] || surface;
    }

    function severityLabel(sev) {
        return tr('updates.severity.' + sev, sev);
    }

    function sevChip(sev) {
        const chip = document.createElement('span');
        chip.className = 'settings-updates__chip settings-updates__chip--' + sev;
        chip.textContent = severityLabel(sev);
        return chip;
    }

    function itemField(label, value, extraClass) {
        const span = document.createElement('span');
        span.className = 'settings-updates__field' + (extraClass ? ' ' + extraClass : '');
        span.dataset.label = label;
        if (value && typeof value === 'object') span.appendChild(value);
        else span.textContent = value || '—';
        return span;
    }

    function matchesQuery(query, values) {
        if (!query) return true;
        return values.some((v) => v && String(v).toLowerCase().includes(query));
    }

    function debounce(fn, ms) {
        let timer = null;
        return (...args) => {
            clearTimeout(timer);
            timer = setTimeout(() => fn(...args), ms);
        };
    }

    function worstSeverityByPurl() {
        const worst = new Map();
        cveFindings.forEach((f) => {
            const prev = worst.get(f.purl);
            if (!prev || severityRank(f.severity) < severityRank(prev.severity)) {
                worst.set(f.purl, { severity: f.severity, count: (prev ? prev.count : 0) + 1 });
            } else {
                prev.count += 1;
            }
        });
        return worst;
    }

    function renderVulnerabilities(data) {
        const row = updEl('updates-severity-row');
        const countEl = updEl('updates-cve-count');
        const unmatched = updEl('updates-unmatchable');
        if (!row) return;

        renderAccepted(data);

        row.textContent = '';
        cveFindings = (data && data.findings) || [];
        uncheckedComponents = new Set(data?.unmatchable || []);
        suppressedComponents = new Set((data?.suppressed || []).map(c => c.purl));
        hasVerifiedReport = !!data?.summary?.report_version;
        if (unmatched) {
            unmatched.textContent = '';
            const summary = data?.summary || {};
            const unknown = data?.unmatchable || [];
            const matched = summary.matched_components || 0;
            const unique = summary.unique_components ?? matched + unknown.length;
            unmatched.classList.toggle('hidden', !unique);
            unmatched.classList.toggle('settings-updates__unmatched', unknown.length > 0);
            unmatched.classList.add('settings-updates__meta');
            if (unique) {
                const line = document.createElement('p');
                line.textContent = tr('updates.coverage', 'Report covers {matched} of {total} unique components ({percent}%). {unknown} have not been assessed by this report.')
                    .replace('{matched}', String(matched)).replace('{total}', String(unique))
                    .replace('{percent}', new Intl.NumberFormat(document.documentElement?.lang || 'en', { maximumFractionDigits: 1 }).format(100 * matched / unique))
                    .replace('{unknown}', String(unknown.length));
                unmatched.appendChild(line);
                const outcomes = document.createElement('p');
                outcomes.textContent = tr('updates.assessmentCounts', '{clean} without known vulnerabilities · {affected} with findings · {excepted} marked not affected · {unknown} not assessed')
                    .replace('{clean}', String(summary.no_known_vulnerabilities_components || 0))
                    .replace('{affected}', String(summary.affected_components || 0))
                    .replace('{excepted}', String(summary.not_affected_components || 0))
                    .replace('{unknown}', String(unknown.length));
                unmatched.appendChild(outcomes);
                if (unknown.length) {
                    const explanation = document.createElement('p');
                    const outside = unknown.some(purl => data.unmatchable_reasons?.[purl] === 'outside_report');
                    explanation.textContent = outside
                        ? tr('updates.scopeWhy', 'The signed report was generated for a different package set, for example a newer system image. Updating the application does not replace the system packages. These installed versions need a new scan and a signed report covering their exact identifiers; they cannot be declared safe or removed merely because they are absent from this report.')
                        : tr('updates.unknownWhy', 'A missing report or unresolved version prevents assessment. This is missing security evidence, not a count of confirmed vulnerabilities. Obtain a verified report for the installed package versions.');
                    unmatched.appendChild(explanation);
                    const details = document.createElement('details');
                    details.className = 'admin-disclosure';
                    const title = document.createElement('summary');
                    title.textContent = tr('updates.uncheckedList', 'Show unchecked components and reasons');
                    details.appendChild(title);
                    const search = document.createElement('input');
                    search.type = 'search'; search.className = 'form-input';
                    search.placeholder = tr('updates.searchUnchecked', 'Search unchecked components');
                    search.setAttribute('aria-label', search.placeholder);
                    const list = document.createElement('div');
                    list.className = 'settings-updates__coverage-list';
                    const pager = document.createElement('div'); pager.className = 'settings-updates__coverage-pager';
                    const previous = document.createElement('button'); previous.type = 'button'; previous.className = 'btn btn-secondary';
                    previous.textContent = tr('updates.previous', 'Previous');
                    const next = document.createElement('button'); next.type = 'button'; next.className = 'btn btn-secondary';
                    next.textContent = tr('updates.next', 'Next');
                    const count = document.createElement('span'); count.setAttribute('aria-live', 'polite');
                    const reasons = {
                        no_report: tr('updates.reason.noReport', 'No verified report'),
                        no_version: tr('updates.reason.noVersion', 'Version cannot be resolved'),
                        outside_report: tr('updates.reason.outsideReport', 'Outside the report scan scope'),
                        inventory_changed: tr('updates.reason.inventoryChanged', 'Package contents changed; inventory evidence needs a new scan'),
                    };
                    let pageIndex = 0;
                    const known = new Map((data.unmatchable_details || []).map(c => [c.purl, c]));
                    function draw() {
                        list.textContent = '';
                        const query = search.value.trim().toLowerCase();
                        const rows = unknown.filter(p => matchesQuery(query, [p, known.get(p)?.name]));
                        const start = pageIndex * 20;
                        for (const purl of rows.slice(start, start + 20)) {
                            const row = document.createElement('div'); row.className = 'settings-updates__unchecked-row';
                            const name = document.createElement('strong');
                            name.textContent = known.get(purl)?.name || purl.split('?')[0].split('/').pop();
                            const reason = document.createElement('span');
                            reason.textContent = reasons[data.unmatchable_reasons?.[purl]] || tr('updates.notAssessed', 'Not assessed');
                            const code = document.createElement('code'); code.textContent = purl;
                            row.append(name, reason, code); list.appendChild(row);
                        }
                        count.textContent = tr('updates.shownOf', 'Showing {shown} of {total}')
                            .replace('{shown}', rows.length ? `${start + 1}–${Math.min(start + 20, rows.length)}` : '0')
                            .replace('{total}', String(rows.length));
                        previous.disabled = pageIndex === 0; next.disabled = start + 20 >= rows.length;
                    }
                    search.addEventListener('input', () => { pageIndex = 0; draw(); });
                    previous.addEventListener('click', () => { pageIndex--; draw(); });
                    next.addEventListener('click', () => { pageIndex++; draw(); });
                    pager.append(previous, count, next); draw();
                    details.append(search, list, pager);
                    unmatched.appendChild(details);
                }
            }
        }

        if (!data) {
            const p = document.createElement('span');
            p.className = 'settings-updates__meta';
            p.textContent = tr('updates.cveUnavailable', 'Vulnerability data unavailable.');
            row.appendChild(p);
            if (countEl) countEl.textContent = '';
            renderCveList();
            return;
        }

        const counts = (data.summary && data.summary.counts) || {};
        const total = (data.summary && data.summary.total) || 0;

        if (!(data.summary && data.summary.report_version)) {
            if (countEl) countEl.textContent = '';
            const p = document.createElement('span');
            p.className = 'settings-updates__meta';
            p.textContent = tr('updates.noReport',
                'There is no verified vulnerability report for the installed version yet, so its components have not been checked.');
            row.appendChild(p);
            renderReportFacts(row, { summary: {}, report_error: data.report_error,
                report_error_at: data.report_error_at,
                report_error_kind: data.report_error_kind });
            renderCveList();
            if (sbomComponents) renderSbomGroups();
            return;
        }

        if (countEl) countEl.textContent = String(total);

        if (total === 0) {
            const p = document.createElement('span');
            p.className = 'settings-updates__meta';
            p.textContent = tr('updates.noFindingsInScope',
                'No actionable vulnerabilities were reported for the assessed components. Unchecked components remain unknown.');
            row.appendChild(p);
        } else {
            SEVERITY_ORDER.forEach((sev) => {
                if (!counts[sev]) return;
                const chip = sevChip(sev);
                chip.textContent = counts[sev] + ' ' + severityLabel(sev);
                row.appendChild(chip);
            });
        }

        renderReportFacts(row, data);

        renderCveList();

        if (sbomComponents) renderSbomGroups();
    }

    function appendReviewText(paragraph, text) {
        let offset = 0;
        for (const match of text.matchAll(/https:\/\/[^\s<>"'()[\]]+/gi)) {
            const address = match[0].replace(/[.,;:!?]+$/, '');
            let url;
            try {
                url = new URL(address);
            } catch {
                continue;
            }
            if (url.username || url.password) continue;
            paragraph.appendChild(document.createTextNode(text.slice(offset, match.index)));
            const link = document.createElement('a');
            link.href = url.href;
            link.target = '_blank';
            link.rel = 'noopener noreferrer';
            const page = url.pathname.split('/').filter(Boolean).pop();
            link.textContent = page ? url.hostname + ' · ' + page : url.hostname;
            paragraph.appendChild(link);
            offset = match.index + address.length;
        }
        paragraph.appendChild(document.createTextNode(text.slice(offset)));
    }

    function renderAccepted(data) {
        const block = updEl('updates-accepted-details');
        const list = updEl('updates-accepted-list');
        const countEl = updEl('updates-accepted-count');
        if (!block || !list) return;
        const items = (data && data.accepted) || [];
        block.classList.toggle('hidden', items.length === 0);
        const intro = updEl('updates-accepted-intro');
        if (intro) intro.textContent = tr('updates.acceptedIntro',
            'Release reviews for high and critical advisories. The severity describes the advisory. The assessment describes the installed package and version.');
        list.textContent = '';
        if (countEl) countEl.textContent = items.length ? String(items.length) : '';
        const reviewLabels = {
            not_affected: tr('updates.acceptedNotAffected', 'The publisher assessed this package version as not affected.'),
            waiver_expired: tr('updates.acceptedExpired', 'Assessed as not affected at release. The review expired and the finding is open again.'),
        };

        const frag = document.createDocumentFragment();
        items.forEach((v) => {
            const li = document.createElement('li');
            li.className = 'settings-updates__item';

            const head = document.createElement('span');
            head.className = 'settings-updates__item-head';
            const name = document.createElement('strong');
            name.textContent = v.component;
            head.appendChild(name);
            head.appendChild(sevChip(v.severity));
            li.appendChild(head);

            li.appendChild(itemField(tr('updates.col.installed', 'Installed'), v.version));
            li.appendChild(itemField(tr('updates.col.advisory', 'Advisory'),
                (v.cves || []).join(', ')));
            const reasons = document.createElement('div');
            reasons.className = 'settings-updates__reasons';
            const assessment = document.createElement('ul');
            assessment.className = 'settings-updates__assessment';
            const statuses = v.assessments || {};
            for (const cve of v.cves || []) {
                const item = document.createElement('li');
                const status = Object.hasOwn(statuses, cve) ? statuses[cve] : '';
                const verdict = status
                    ? (reviewLabels[status] || findingStatusLabel(status))
                    : tr('updates.acceptedReviewRecorded', 'Release review recorded. Current assessment unavailable.');
                item.textContent = (v.cves.length > 1 ? cve + ' · ' : '') + verdict;
                assessment.appendChild(item);
            }
            reasons.appendChild(assessment);
            if (v.reasons?.length) {
                const details = document.createElement('details');
                details.className = 'admin-disclosure';
                const summary = document.createElement('summary');
                summary.textContent = tr('updates.acceptedDetails', 'Review details and sources');
                details.appendChild(summary);
                for (const reason of v.reasons) {
                    const sentences = reason.split(/\n+|(?<=[.!?])\s+(?=[A-Z])/).filter(Boolean);
                    const notes = document.createElement('ul');
                    notes.className = 'settings-updates__review-notes';
                    for (const sentence of sentences) {
                        const note = document.createElement('li');
                        appendReviewText(note, sentence);
                        notes.appendChild(note);
                    }
                    details.appendChild(notes);
                }
                reasons.appendChild(details);
            }
            li.appendChild(reasons);
            frag.appendChild(li);
        });
        list.appendChild(frag);
    }

    function renderReportFacts(row, data) {
        const summary = data.summary || {};
        const note = (text, warn) => {
            const p = document.createElement('span');
            p.className = warn ? 'settings-updates__meta settings-updates__unmatched'
                : 'settings-updates__meta';
            p.textContent = text;
            row.appendChild(p);
        };

        const suppressed = summary.suppressed_total || 0;
        if (suppressed > 0) {
            note(tr('updates.suppressed',
                '{n} more finding(s) are marked not affected by the publisher (highest severity: {severity}); they are not counted above.')
                .replace('{n}', String(suppressed))
                .replace('{severity}', severityLabel(summary.suppressed_worst_severity || 'unknown')));
        }

        const generated = data.report_generated || summary.report_generated;
        if (generated) {
            note(tr('updates.reportGenerated', 'Vulnerability report generated {when}.')
                .replace('{when}', updWhen(generated)));
        }
        if (data.report_stale) {
            note(tr('updates.reportStale',
                'This report is {days} days old (limit {max}); newer vulnerabilities are not reflected.')
                .replace('{days}', String(data.report_age_days))
                .replace('{max}', String(data.report_max_age_days)), true);
        }
        if (data.report_error && data.report_error_kind === 'not_published') {
            note(tr('updates.reportNotPublished',
                'This version has not been published on the update server, so there is no signed vulnerability report for it yet (checked {when}).')
                .replace('{when}', updWhen(data.report_error_at)), true);
        } else if (data.report_error) {
            note(tr('updates.reportFetchFailed',
                'The last attempt to refresh the vulnerability report failed ({when}): {error}')
                .replace('{when}', updWhen(data.report_error_at))
                .replace('{error}', data.report_error), true);
        }
    }

    function renderCveList() {
        const list = updEl('updates-cve-list');
        const shown = updEl('updates-cve-shown');
        if (!list) return;
        const query = ((updEl('updates-cve-search') || {}).value || '').trim().toLowerCase();
        const sev = (updEl('updates-cve-severity') || {}).value || '';

        const rows = cveFindings
            .filter((f) => (!sev || f.severity === sev)
                && matchesQuery(query, [f.name, f.cve, f.version, f.fixed_in, f.purl]))
            .sort((a, b) => severityRank(a.severity) - severityRank(b.severity)
                || a.name.localeCompare(b.name) || a.cve.localeCompare(b.cve));

        list.textContent = '';
        const frag = document.createDocumentFragment();
        rows.forEach((f) => {
            const li = document.createElement('li');
            li.className = 'settings-updates__item';

            const head = document.createElement('span');
            head.className = 'settings-updates__item-head';
            head.appendChild(sevChip(f.severity));
            const name = document.createElement('strong');
            name.textContent = f.name;
            head.appendChild(name);
            const surface = document.createElement('span');
            surface.className = 'settings-updates__muted';
            surface.textContent = surfaceLabel(f.surface);
            head.appendChild(surface);
            li.appendChild(head);

            const url = (f.urls || []).find((u) => /^https:\/\//i.test(u));
            let advisory = f.cve;
            if (url) {
                advisory = document.createElement('a');
                advisory.href = url;
                advisory.target = '_blank';
                advisory.rel = 'noopener noreferrer';
                advisory.textContent = f.cve;
            }
            li.appendChild(itemField(tr('updates.col.advisory', 'Advisory'), advisory));
            li.appendChild(itemField(tr('updates.col.installed', 'Installed'), f.version));
            li.appendChild(itemField(tr('updates.col.fixedIn', 'Fixed in'), f.fixed_in));
            frag.appendChild(li);
        });
        list.appendChild(frag);

        if (shown) {
            shown.textContent = cveFindings.length
                ? tr('updates.shownOf', 'Showing {shown} of {total}')
                    .replace('{shown}', String(rows.length))
                    .replace('{total}', String(cveFindings.length))
                : '';
        }
    }

    function renderSbom(data) {
        const line = updEl('updates-sbom-line');
        const countEl = updEl('updates-sbom-count');
        if (!line) return;
        const warning = updEl('updates-inventory-warning');
        if (warning) {
            warning.classList.toggle('hidden', data?.kernel_inventory_matches !== false && !data?.observation_error && !data?.unverified_components);
            warning.textContent = data?.kernel_inventory_matches === false
                ? tr('updates.kernelDiskDrift', 'Installed kernel {recorded} differs from running kernel {running}. The inventory tracks the installed package and the running kernel separately.')
                    .replace('{recorded}', data.inventory_kernel).replace('{running}', data.runtime_kernel)
                    + ' ' + tr('updates.runningKernelAssessment', 'The running kernel needs its own matching assessment. A restart may be needed to activate the installed kernel.')
                : '';
            if (data?.observation_error || data?.unverified_components) {
                warning.textContent += ' ' + tr('updates.inventoryIncomplete', 'Some package contents could not be confirmed from the current system. These entries remain unassessed until inventory evidence is refreshed.');
            }
        }
        if (!data) {
            line.textContent = tr('updates.sbomUnavailable', 'Inventory unavailable.');
            if (countEl) countEl.textContent = '';
            return;
        }
        if (countEl) countEl.textContent = String(data.total || 0);
        const parts = Object.keys(data.by_surface || {})
            .filter((k) => data.by_surface[k] > 0)
            .map((k) => data.by_surface[k] + ' ' + surfaceLabel(k));
        line.textContent = parts.join(' · ') || '—';
        if (data.excluded_build_components) line.textContent += ' · ' + tr('updates.buildExcluded', '{n} build-only entries excluded').replace('{n}', String(data.excluded_build_components));
    }

    async function loadSbomComponents() {
        if (sbomComponents || sbomLoading) return sbomLoading;
        const shown = updEl('updates-sbom-shown');
        if (shown) shown.textContent = tr('updates.loading', 'Loading…');
        sbomLoading = (async () => {
            const res = await updFetch('/updates/sbom/components');
            sbomLoading = null;
            if (!res.data) {
                if (shown) {
                    shown.textContent = tr('updates.sbomListFailed',
                        'Could not load the component list ({error}).')
                        .replace('{error}', res.error || '-');
                }
                return;
            }
            sbomComponents = res.data.components || [];
            renderSbomGroups();
        })();
        return sbomLoading;
    }

    function renderSbomGroups() {
        const host = updEl('updates-sbom-groups');
        const shown = updEl('updates-sbom-shown');
        if (!host || !sbomComponents) return;
        const query = ((updEl('updates-sbom-search') || {}).value || '').trim().toLowerCase();
        const filter = (updEl('updates-sbom-filter') || {}).value || '';
        const worst = worstSeverityByPurl();

        const rows = sbomComponents.filter((c) => {
            if (filter === 'vulnerable' && !worst.has(c.purl)) return false;
            if (filter === 'unversioned' && c.resolvable) return false;
            if (filter === 'unchecked' && !uncheckedComponents.has(c.purl)) return false;
            return matchesQuery(query, [c.name, c.version, c.purl]);
        });

        const groups = new Map();
        rows.forEach((c) => {
            if (!groups.has(c.surface)) groups.set(c.surface, []);
            groups.get(c.surface).push(c);
        });

        host.textContent = '';
        const narrowed = Boolean(query || filter);
        groups.forEach((items, surface) => {
            const details = document.createElement('details');
            details.className = 'settings-updates__group';
            details.open = narrowed || sbomOpenGroups.has(surface) || groups.size === 1;
            details.addEventListener('toggle', () => {
                if (narrowed) return;
                if (details.open) sbomOpenGroups.add(surface);
                else sbomOpenGroups.delete(surface);
            });

            const summary = document.createElement('summary');
            summary.className = 'settings-updates__group-summary';
            const title = document.createElement('span');
            title.textContent = surfaceLabel(surface);
            const count = document.createElement('span');
            count.className = 'settings-updates__summary-count';
            count.textContent = String(items.length);
            summary.append(title, count);
            details.appendChild(summary);

            const ul = document.createElement('ul');
            ul.className = 'settings-updates__list settings-updates__list--sbom';
            const frag = document.createDocumentFragment();
            items.forEach((c) => {
                const li = document.createElement('li');
                li.className = 'settings-updates__item';

                const head = document.createElement('span');
                head.className = 'settings-updates__item-head';
                const bad = worst.get(c.purl);
                if (bad) {
                    const chip = sevChip(bad.severity);
                    chip.textContent = severityLabel(bad.severity) + (bad.count > 1 ? ' ×' + bad.count : '');
                    chip.title = tr('updates.componentVulns', '{n} known vulnerabilities')
                        .replace('{n}', String(bad.count));
                    head.appendChild(chip);
                }
                const name = document.createElement('strong');
                name.textContent = c.name;
                head.appendChild(name);
                li.appendChild(head);

                let version = c.version;
                if (!c.resolvable) {
                    version = document.createElement('span');
                    version.className = 'settings-updates__chip settings-updates__chip--unknown';
                    version.textContent = c.version || tr('updates.noVersion', 'no version');
                    version.title = tr('updates.notCheckable',
                        'Not checked against advisories: the version cannot be resolved.');
                }
                li.appendChild(itemField(tr('updates.col.version', 'Version'), version));
                if (!hasVerifiedReport || uncheckedComponents.has(c.purl) || !c.resolvable) {
                    const status = document.createElement('span');
                    status.className = 'settings-updates__chip settings-updates__chip--unknown';
                    status.textContent = tr('updates.notAssessed', 'Not assessed');
                    li.appendChild(status);
                } else if (!bad) {
                    const status = document.createElement('span');
                    status.className = 'settings-updates__meta';
                    status.textContent = suppressedComponents.has(c.purl)
                        ? tr('updates.componentNotAffected', 'Publisher marked not affected')
                        : tr('updates.componentNoKnown', 'No known vulnerabilities found in this scan');
                    li.appendChild(status);
                }

                const purl = document.createElement('code');
                purl.className = 'settings-updates__purl';
                purl.textContent = c.purl;
                li.appendChild(itemField('purl', purl, 'settings-updates__field--wide'));
                frag.appendChild(li);
            });
            ul.appendChild(frag);
            details.appendChild(ul);
            host.appendChild(details);
        });

        if (shown) {
            shown.textContent = rows.length
                ? tr('updates.shownOf', 'Showing {shown} of {total}')
                    .replace('{shown}', String(rows.length))
                    .replace('{total}', String(sbomComponents.length))
                : tr('updates.noMatches', 'Nothing matches.');
        }
    }

    let compareData = null;
    const compareGroupState = new Map([
        ['fixed', true], ['introduced', true], ['remaining', false],
        ['changed', false], ['added', false], ['removed', false],
        ['reclassified', false], ['system_fixed', false], ['system_introduced', false],
    ]);

    function findingStatusLabel(status) {
        return {
            affected: tr('updates.status.affected', 'affected'),
            not_affected: tr('updates.status.notAffected', 'marked not affected'),
            under_investigation: tr('updates.status.underInvestigation', 'under investigation'),
            waiver_expired: tr('updates.status.waiverExpired', 'waiver expired'),
        }[status] || status || '—';
    }

    function compareGroup(key, label, rows, renderRow, narrowed) {
        const details = document.createElement('details');
        details.className = 'settings-updates__group';
        details.open = rows.length > 0 && (narrowed || compareGroupState.get(key));
        details.addEventListener('toggle', () => {
            if (!narrowed) compareGroupState.set(key, details.open);
        });
        const summary = document.createElement('summary');
        summary.className = 'settings-updates__group-summary';
        const title = document.createElement('span');
        title.textContent = label;
        const count = document.createElement('span');
        count.className = 'settings-updates__summary-count settings-updates__summary-count--' + key;
        count.textContent = String(rows.length);
        summary.append(title, count);
        details.appendChild(summary);
        const ul = document.createElement('ul');
        ul.className = 'settings-updates__list settings-updates__list--' + key;
        const frag = document.createDocumentFragment();
        rows.forEach((row) => frag.appendChild(renderRow(row)));
        ul.appendChild(frag);
        details.appendChild(ul);
        return details;
    }

    function compareCveRow(c) {
        const li = document.createElement('li');
        li.className = 'settings-updates__item';
        const head = document.createElement('span');
        head.className = 'settings-updates__item-head';
        head.appendChild(sevChip(c.severity));
        const name = document.createElement('strong');
        name.textContent = c.name;
        head.appendChild(name);
        li.appendChild(head);
        const url = (c.urls || []).find((u) => /^https:\/\//i.test(u));
        let advisory = c.cve;
        if (url) {
            advisory = document.createElement('a');
            advisory.href = url;
            advisory.target = '_blank';
            advisory.rel = 'noopener noreferrer';
            advisory.textContent = c.cve;
        }
        li.appendChild(itemField(tr('updates.col.advisory', 'Advisory'), advisory));
        li.appendChild(itemField(tr('updates.col.fixedIn', 'Fixed in'), c.fixed_in));
        if (c.previous_status) {
            li.appendChild(itemField(tr('updates.col.triage', 'Triage'),
                findingStatusLabel(c.previous_status) + ' → ' + findingStatusLabel(c.status)));
        }
        return li;
    }

    function compareComponentRow(c) {
        const li = document.createElement('li');
        li.className = 'settings-updates__item';
        const head = document.createElement('span');
        head.className = 'settings-updates__item-head';
        const name = document.createElement('strong');
        name.textContent = c.name;
        head.appendChild(name);
        const surface = document.createElement('span');
        surface.className = 'settings-updates__muted';
        surface.textContent = surfaceLabel(c.surface);
        head.appendChild(surface);
        li.appendChild(head);
        li.appendChild(itemField(tr('updates.col.installed', 'Installed'), c.old_version));
        li.appendChild(itemField(tr('updates.col.new', 'New'), c.new_version));
        return li;
    }

    function renderCompare(data) {
        const box = updEl('updates-compare-details');
        if (!box) return;
        compareData = data && data.available ? data : null;
        box.classList.toggle('hidden', !compareData);
        if (!compareData) return;

        const title = updEl('updates-compare-title');
        if (title) {
            title.textContent = tr('updates.compare.title', 'Changes in version {version}')
                .replace('{version}', compareData.candidate_version || '');
        }

        const v = compareData.vulnerabilities || {};
        const c = compareData.components || {};
        const chips = updEl('updates-compare-chips');
        if (chips) {
            chips.textContent = '';
            const chip = (cls, text) => {
                const s = document.createElement('span');
                s.className = 'settings-updates__chip settings-updates__chip--' + cls;
                s.textContent = text;
                chips.appendChild(s);
            };
            if (v.comparable) {
                chip('fixed', tr('updates.compare.chipFixed', '{n} fixed')
                    .replace('{n}', String((v.fixed || []).length)));
                chip((v.introduced || []).length ? 'high' : 'fixed',
                    tr('updates.compare.chipNew', '{n} new')
                        .replace('{n}', String((v.introduced || []).length)));
                const system = (v.system_fixed || []).length + (v.system_introduced || []).length;
                if (system) {
                    chip('unknown', tr('updates.compare.chipSystem', '{n} in system components')
                        .replace('{n}', String(system)));
                }
            }
            if (c.comparable) {
                const moved = (c.changed || []).length + (c.added || []).length
                    + (c.removed || []).length;
                chip('unknown', tr('updates.compare.chipComponents', '{n} components change')
                    .replace('{n}', String(moved)));
            }
        }

        const meta = updEl('updates-compare-meta');
        if (meta) {
            const problems = [];
            if (compareData.sbom_error) {
                problems.push(tr('updates.compare.sbomError',
                    'The new version\'s component list could not be fetched or verified: {error}')
                    .replace('{error}', compareData.sbom_error));
            }
            if (compareData.cve_error) {
                problems.push(tr('updates.compare.cveError',
                    'The new version\'s vulnerability report could not be fetched or verified: {error}')
                    .replace('{error}', compareData.cve_error));
            }
            if (!compareData.installed_report) {
                problems.push(tr('updates.compare.noInstalledReport',
                    'There is no verified vulnerability report for the installed version, so fixed and new vulnerabilities cannot be told apart.'));
            }
            let text = problems.length
                ? problems.join(' ')
                : tr('updates.compare.meta',
                    'Installed {installed} → offered {offered}. Data signed by the publisher and verified by the router {when}.')
                    .replace('{installed}', compareData.installed_version || '—')
                    .replace('{offered}', compareData.candidate_version || '—')
                    .replace('{when}', updWhen(compareData.fetched_at));
            if ((compareData.vulnerabilities || {}).scope === 'update') {
                text += ' ' + tr('updates.compare.scopeUpdate',
                    'This update replaces the GADNET application only. Alpine packages and Python libraries change with a new image or the nightly package update, so their findings are listed separately.');
            }
            meta.textContent = text;
            meta.classList.toggle('settings-updates__unmatched', problems.length > 0);
        }
        renderCompareLists();
    }

    function renderCompareLists() {
        const vulnHost = updEl('updates-compare-vulns');
        const compHost = updEl('updates-compare-components');
        if (!vulnHost || !compHost || !compareData) return;
        const query = ((updEl('updates-compare-search') || {}).value || '').trim().toLowerCase();
        const narrowed = Boolean(query);
        const v = compareData.vulnerabilities || {};
        const c = compareData.components || {};
        const vulnMatch = (x) => matchesQuery(query, [x.name, x.cve, x.purl, x.fixed_in]);
        const compMatch = (x) => matchesQuery(query,
            [x.name, x.purl, x.old_version, x.new_version]);

        vulnHost.textContent = '';
        if (!v.comparable) {
            const p = document.createElement('p');
            p.className = 'settings-updates__meta';
            p.textContent = tr('updates.compare.vulnsUnavailable',
                'Cannot compare vulnerabilities: a verified report is missing for one of the versions.');
            vulnHost.appendChild(p);
        } else {
            [
                ['fixed', tr('updates.compare.fixed', 'Fixed by this update'), v.fixed],
                ['introduced', tr('updates.compare.introduced', 'New in this version'), v.introduced],
                ['remaining', tr('updates.compare.remaining', 'Still open after the update'), v.remaining],
            ].forEach(([key, label, rows]) => {
                vulnHost.appendChild(compareGroup(key, label,
                    (rows || []).filter(vulnMatch), compareCveRow, narrowed));
            });
            [
                ['reclassified', tr('updates.compare.reclassified',
                    'Re-triaged by the publisher (neither fixed nor new)'), v.reclassified],
                ['system_fixed', tr('updates.compare.systemFixed',
                    'Fixed in system components (needs a new image or the nightly package update, not this update)'), v.system_fixed],
                ['system_introduced', tr('updates.compare.systemIntroduced',
                    'New in system components (arrives with a new image or package update, not this update)'), v.system_introduced],
            ].forEach(([key, label, rows]) => {
                if (!(rows || []).length) return;
                vulnHost.appendChild(compareGroup(key, label,
                    rows.filter(vulnMatch), compareCveRow, narrowed));
            });
        }

        compHost.textContent = '';
        if (!c.comparable) {
            const p = document.createElement('p');
            p.className = 'settings-updates__meta';
            p.textContent = tr('updates.compare.componentsUnavailable',
                'Cannot compare components: the component list of one of the versions is missing.');
            compHost.appendChild(p);
        } else {
            [
                ['changed', tr('updates.compare.changed', 'Updated'), c.changed],
                ['added', tr('updates.compare.added', 'Added'), c.added],
                ['removed', tr('updates.compare.removed', 'Removed'), c.removed],
            ].forEach(([key, label, rows]) => {
                compHost.appendChild(compareGroup(key, label,
                    (rows || []).filter(compMatch), compareComponentRow, narrowed));
            });
        }
    }

    function wireInventoryLists() {
        const cveSearch = updEl('updates-cve-search');
        const cveSeverity = updEl('updates-cve-severity');
        const sbomDetails = updEl('updates-sbom-details');
        const sbomSearch = updEl('updates-sbom-search');
        const sbomFilter = updEl('updates-sbom-filter');

        if (cveSearch) cveSearch.addEventListener('input', debounce(renderCveList, SEARCH_DEBOUNCE_MS));
        if (cveSeverity) cveSeverity.addEventListener('change', renderCveList);
        if (sbomSearch) sbomSearch.addEventListener('input', debounce(renderSbomGroups, SEARCH_DEBOUNCE_MS));
        if (sbomFilter) sbomFilter.addEventListener('change', renderSbomGroups);
        const compareSearch = updEl('updates-compare-search');
        if (compareSearch) {
            compareSearch.addEventListener('input',
                debounce(renderCompareLists, SEARCH_DEBOUNCE_MS));
        }
        if (sbomDetails) {
            sbomDetails.addEventListener('toggle', () => {
                if (sbomDetails.open) loadSbomComponents();
            });
        }
    }

    function renderUpdateKeys(data) {
        const line = updEl('updates-keys-line');
        const offerBox = updEl('updates-key-offer');
        if (!data) return;

        if (data.preview) {
            if (line) line.textContent = tr('updates.keys.preview', 'Local preview: signing keys are not read from the router. This preview cannot verify or install updates.');
            if (offerBox) offerBox.classList.add('hidden');
            return;
        }

        if (line) {
            const trusted = (data.trusted || []);
            const active = trusted.find((k) => k.status === 'current') || trusted[0];
            if (!active) {
                line.textContent = tr('updates.keys.none',
                    'No release signing key is present — updates cannot be verified.') + ' ' + tr('updates.keys.restore', 'Restore the trusted key from a verified GADNET image or use the recovery procedure. Do not disable signature verification.');
            } else {
                const short = (active.fingerprint || '').split(' ').slice(0, 4).join(' ');
                line.textContent = tr('updates.keys.line',
                    'Trusted: {short}… · {count} key(s) · {source}')
                    .replace('{short}', short)
                    .replace('{count}', String(trusted.length))
                    .replace('{source}', data.source === 'keyset'
                        ? tr('updates.keys.fromSet', 'set #{seq}').replace('{seq}', String(data.sequence))
                        : tr('updates.keys.fromImage', 'from the image'));
            }
        }

        if (!offerBox) return;
        const offer = data.pending;
        offerBox.classList.toggle('hidden', !offer);
        if (!offer) return;

        const shown = updEl('updates-key-fingerprint-shown');
        if (shown) shown.textContent = (offer.fingerprints || []).join('\n');
        const source = updEl('updates-key-offer-source');
        if (source) {
            source.textContent = tr('updates.keys.offerSource', 'Offered by {url}')
                .replace('{url}', offer.source_url || '');
        }
    }

    async function refreshUpdatesPanel() {
        const statusRequest = updFetch('/updates/status').then((status) => {
            renderUpdateStatus(status);
            return status.data;
        });
        const [status, vulns, sbom, keys, comparison] = await Promise.all([
            statusRequest,
            updFetch('/updates/vulnerabilities'),
            updFetch('/updates/sbom/summary'),
            updFetch('/updates/keys'),
            updFetch('/updates/compare'),
        ]);
        renderCompare(comparison.data);
        sbomComponents = null;
        renderVulnerabilities(vulns.data);
        renderSbom(sbom.data);
        renderUpdateKeys(keys.data);
        const sbomDetails = updEl('updates-sbom-details');
        if (sbomDetails && sbomDetails.open) loadSbomComponents();
        return status;
    }

    async function waitForCheckToLand(previousStamp, section) {
        const deadline = Date.now() + CHECK_LAND_BUDGET_MS;
        while (Date.now() < deadline) {
            await updSleep(CHECK_LAND_POLL_MS);
            if (updEl('settings-system-updates') !== section) return null;
            const res = await updFetch('/updates/status');
            const data = res.data;
            if (data && (data.last_check_at || null) !== previousStamp) return data;
        }
        return null;
    }

    let _updateBusSubs = [];

    function _unsubscribeUpdateBus() {
        if (!window.adminEventBus) { _updateBusSubs = []; return; }
        _updateBusSubs.forEach(({ name, handler }) => {
            window.adminEventBus.off(name, handler);
        });
        _updateBusSubs = [];
    }

    function _subscribeUpdateBus() {
        const bus = window.adminEventBus;
        if (!bus || typeof bus.ensureChannels !== 'function') return;
        _unsubscribeUpdateBus();
        bus.ensureChannels(['system']);
        const handler = () => { refreshUpdatesPanel(); };
        ['update_available', 'update_state_changed', 'update_keyset_offer']
            .forEach((name) => {
                bus.on(name, handler);
                _updateBusSubs.push({ name, handler });
            });
    }

    let offlinePkgTimer = null;

    function offlineGuessPlatform() {
        const ua = navigator.userAgent || '';
        const arm = /arm64|aarch64/i.test(ua)
            || (navigator.userAgentData && /arm/i.test(navigator.userAgentData.architecture || ''));
        if (/Windows/.test(ua)) return arm ? 'windows-arm64' : 'windows-amd64';
        if (/Mac OS X|Macintosh/.test(ua)) return 'macos-arm64';
        if (/Linux|X11/.test(ua)) return arm ? 'linux-arm64' : 'linux-amd64';
        return 'windows-amd64';
    }

    function offlineMB(n) {
        return Math.max(1, Math.round((n || 0) / 1048576)) + ' MB';
    }

    function offlineSetLink(el, href) {
        if (!el) return;
        el.classList.toggle('disabled', !href);
        el.setAttribute('aria-disabled', String(!href));
        if (href) el.setAttribute('href', href); else el.removeAttribute('href');
    }

    function renderOfflinePackage(pkg) {
        const stateEl = updEl('updates-offline-pkg-state');
        const bar = updEl('updates-offline-pkg-bar');
        const prepare = updEl('updates-offline-prepare-btn');
        const select = updEl('updates-offline-platform');
        const dl = updEl('updates-offline-dl-btn');
        const dlPkg = updEl('updates-offline-dl-pkg-btn');
        const dlAlone = updEl('updates-offline-dl-alone-btn');
        const note = updEl('updates-offline-dl-note');
        const shutdown = updEl('updates-offline-shutdown-btn');
        const st = (pkg && pkg.state) || 'none';
        const ready = st === 'ready';
        if (stateEl) {
            const texts = {
                unavailable: tr('updates.offline.unavailable', 'No SD-card image is published for this release yet.'),
                none: tr('updates.offline.none', 'Not prepared yet. The router downloads about {size} while it still has internet.')
                    .replace('{size}', offlineMB(pkg && pkg.total)),
                preparing: tr('updates.offline.preparing', 'Downloading: {done} of {total}…')
                    .replace('{done}', offlineMB(pkg && pkg.done)).replace('{total}', offlineMB(pkg && pkg.total)),
                ready: tr('updates.offline.ready', 'Ready. Now download the program for your computer.'),
                failed: tr('updates.offline.failed', 'Preparing failed: {error}. Try again.')
                    .replace('{error}', (pkg && pkg.error) || '?'),
            };
            stateEl.textContent = texts[st] || '';
        }
        if (bar) {
            bar.classList.toggle('hidden', st !== 'preparing');
            const fill = bar.firstElementChild;
            if (fill && pkg && pkg.total) fill.style.width = Math.min(100, (100 * pkg.done) / pkg.total).toFixed(1) + '%';
        }
        if (prepare) {
            prepare.classList.toggle('hidden', ready);
            prepare.disabled = st === 'preparing' || st === 'unavailable';
        }
        const platform = select ? select.value : '';
        const available = (pkg && pkg.platforms) || [];
        const has = ready && available.indexOf(platform) !== -1;
        const mac = platform.indexOf('macos') === 0;
        const alone = st === 'failed' && ((pkg && pkg.programs) || []).indexOf(platform) !== -1;
        offlineSetLink(dl, has ? '/admin/api/updates/offline/package/' + platform : '');
        if (dlPkg) {
            dlPkg.classList.toggle('hidden', !mac || alone);
            offlineSetLink(dlPkg, ready && mac ? '/admin/api/updates/offline/package/package' : '');
        }
        if (dl) dl.classList.toggle('hidden', alone);
        if (dlAlone) {
            dlAlone.classList.toggle('hidden', !alone);
            offlineSetLink(dlAlone, alone ? `/admin/api/updates/offline/program/${platform}` : '');
        }
        if (note) {
            note.textContent = alone
                ? tr('updates.offline.aloneNote', 'Without the new system inside: the program downloads it itself, so the computer will need internet. Or try preparing again.')
                : !ready ? ''
                : (!has ? tr('updates.offline.noBuild', 'There is no program for this system in this release.')
                    : (mac ? tr('updates.offline.macNote', 'Download both files into the same folder (Downloads), about {size}.')
                        : tr('updates.offline.oneFile', 'One file with the new system inside, about {size}. Your browser may warn about a large or uncommon file - it comes from your router: keep it.'))
                        .replace('{size}', offlineMB(pkg.package_size)));
        }
        if (shutdown) shutdown.disabled = !ready && !alone;
        clearTimeout(offlinePkgTimer);
        if (st === 'preparing') offlinePkgTimer = setTimeout(refreshOfflinePackage, 2000);
    }

    async function refreshOfflinePackage() {
        const block = updEl('updates-offline-block');
        if (!block || block.classList.contains('hidden')) return;
        const { data } = await updFetch('/updates/offline/package');
        renderOfflinePackage(data);
    }

    function renderOfflineCard(pending) {
        const block = updEl('updates-offline-block');
        if (!block) return;
        const offline = !!(pending && pending.requires_offline_update);
        block.classList.toggle('hidden', !offline);
        if (!offline) { clearTimeout(offlinePkgTimer); return; }
        const unavailable = updEl('updates-offline-unavailable');
        if (unavailable) unavailable.classList.toggle('hidden', !!pending.offline_image_available);
        const select = updEl('updates-offline-platform');
        if (select && !select.dataset.guessed) {
            select.value = offlineGuessPlatform();
            select.dataset.guessed = '1';
        }
        refreshOfflinePackage();
    }

    function wireSystemUpdates() {
        const section = document.getElementById('settings-system-updates');
        if (!section) return;
        if (section.dataset.updatesWired === '1') return;
        section.dataset.updatesWired = '1';

        const connectBtn = updEl('updates-connect-btn');
        if (connectBtn) connectBtn.addEventListener('click', async () => {
            connectBtn.dataset.connecting = '1';
            connectBtn.disabled = true;
            const message = updEl('updates-enrollment-status');
            if (message) message.textContent = tr('updates.enrollment.connecting', 'Connecting to the update server…');
            try {
                const codeInput = updEl('updates-access-code');
                const code = codeInput?.value.trim();
                const result = await window.APIClient.post('/updates/connect', code ? { code } : {}, { timeout: 150000 });
                const registration = result?.data || result;
                if (message) message.textContent = registration.message || '';
                if (registration.success) {
                    connectBtn.classList.add('hidden');
                    updEl('updates-access-code-field')?.classList.add('hidden');
                    if (codeInput) codeInput.value = '';
                    updEl('updates-check-btn')?.click();
                }
            } catch (error) {
                if (message) message.textContent = tr('updates.enrollment.failed', 'Could not connect. Check the update server address and internet connection.');
            } finally {
                delete connectBtn.dataset.connecting;
                connectBtn.disabled = false;
            }
        });
        const checkBtn = updEl('updates-check-btn');
        const installBtn = updEl('updates-install-btn');
        const errorEl = updEl('updates-error');

        const offlineShutdownBtn = updEl('updates-offline-shutdown-btn');
        if (offlineShutdownBtn) {
            offlineShutdownBtn.addEventListener('click', () => {
                const powerBtn = document.getElementById('system-power-shutdown');
                if (powerBtn) powerBtn.click();
            });
        }
        const offlinePrepareBtn = updEl('updates-offline-prepare-btn');
        if (offlinePrepareBtn) {
            offlinePrepareBtn.addEventListener('click', async () => {
                offlinePrepareBtn.disabled = true;
                try {
                    renderOfflinePackage(await window.APIClient.post('/updates/offline/package', {}));
                } catch (err) {
                    renderOfflinePackage({ state: 'failed', error: (err && err.message) || '?' });
                }
            });
        }
        const offlinePlatform = updEl('updates-offline-platform');
        if (offlinePlatform) offlinePlatform.addEventListener('change', refreshOfflinePackage);

        function showError(message) {
            if (!errorEl) return;
            errorEl.textContent = message;
            errorEl.classList.toggle('hidden', !message);
        }

        if (checkBtn) {
            checkBtn.addEventListener('click', async () => {
                showError('');
                checkBtn.disabled = true;
                const original = checkBtn.textContent;
                checkBtn.textContent = tr('updates.checking', 'Checking…');

                const startedAt = Date.now();
                const previousStamp = lastCheckStamp;
                setServerState('pending',
                    tr('updates.contacting', 'Contacting the update server…'));
                let ticker = setInterval(() => {
                    const elapsed = Date.now() - startedAt;
                    if (elapsed < CHECK_SLOW_NOTICE_MS) return;
                    setServerState('pending', tr('updates.stillWaiting',
                        'Still waiting for the update server ({n}s)…')
                        .replace('{n}', String(Math.round(elapsed / 1000))));
                }, 1000);
                const stopTicker = () => {
                    if (ticker) { clearInterval(ticker); ticker = null; }
                };

                function reportRecorded(status) {
                    if (status && status.last_check_error) {
                        showError(tr('updates.checkFailed', 'Update check failed.')
                            + ' ' + status.last_check_error);
                        return true;
                    }
                    return false;
                }

                try {
                    const res = await window.APIClient.post('/updates/check', {}, {
                        timeout: CHECK_TIMEOUT_MS,
                    });
                    stopTicker();
                    const status = await refreshUpdatesPanel();
                    if (!reportRecorded(status) && res && res.message) {
                        showToast(res.message, 'info');
                    }
                } catch (err) {
                    if (err && err.name === 'AbortError') {
                        stopTicker();
                        return;
                    }
                    const timedOut = err && err.message === 'Request timeout';
                    if (!timedOut) {
                        stopTicker();
                        showError((err && err.message)
                            || tr('updates.checkFailed', 'Update check failed.'));
                        await refreshUpdatesPanel();
                    } else {
                        checkBtn.textContent = tr('updates.waitingServer',
                            'Waiting for the update server…');
                        const landed = await waitForCheckToLand(previousStamp, section);
                        stopTicker();
                        if (landed) {
                            renderUpdateStatus({ data: landed, error: '' });
                            reportRecorded(landed);
                        } else {
                            setServerState('down', tr('updates.serverSilent',
                                'The update server did not answer within {n} minutes — it is unreachable or down.')
                                .replace('{n}', String(Math.round(CHECK_LAND_BUDGET_MS / 60000))));
                            showError(tr('updates.checkTimedOut',
                                'No response from the update server. Check the router’s internet connection and the update server address in the settings below.'));
                        }
                    }
                } finally {
                    stopTicker();
                    checkBtn.disabled = false;
                    checkBtn.textContent = original;
                }
            });
        }

        if (installBtn) {
            installBtn.addEventListener('click', async () => {
                showError('');
                installBtn.disabled = true;
                try {
                    const { data: before } = await updFetch('/updates/status');
                    if (before && before.pending && before.pending.reboot_required) {
                        const choice = await askRebootChoice(before);
                        if (!choice) {
                            installBtn.disabled = false;
                            return;
                        }
                        if (choice.mode !== 'now') {
                            const res = await window.APIClient.post('/updates/schedule',
                                { at: choice.mode === 'at' ? choice.at : null });
                            installBtn.disabled = false;
                            if (res && res.message) showToast(res.message, 'success');
                            await refreshUpdatesPanel();
                            return;
                        }
                    }
                    await (
                        window.GadnetStepUp
                            ? window.GadnetStepUp.send('POST', '/admin/api/updates/apply', {})
                            : window.APIClient.post('/updates/apply', {})
                    );
                    showUpdateInstallView({
                        target: before && before.pending ? before.pending.version : '',
                        previous: before && before.versions ? before.versions.backend : '',
                        onDone: async () => {
                            installBtn.disabled = false;
                            await refreshUpdatesPanel();
                        },
                    });
                } catch (err) {
                    installBtn.disabled = false;
                    showError((err && err.message) || tr('updates.applyFailed', 'Could not start the update.'));
                }
            });
        }

        const scheduleCancelBtn = updEl('updates-schedule-cancel-btn');
        if (scheduleCancelBtn) {
            scheduleCancelBtn.addEventListener('click', async () => {
                showError('');
                scheduleCancelBtn.disabled = true;
                try {
                    const res = await window.APIClient.post('/updates/schedule/cancel', {});
                    if (res && res.message) showToast(res.message, 'success');
                } catch (err) {
                    showError((err && err.message) || tr('updates.schedule.cancelFailed', 'Could not cancel the scheduled update.'));
                } finally {
                    scheduleCancelBtn.disabled = false;
                    await refreshUpdatesPanel();
                }
            });
        }

        const rollbackBtn = updEl('updates-rollback-btn');
        if (rollbackBtn) {
            rollbackBtn.addEventListener('click', async () => {
                const version = rollbackBtn.dataset.version;
                if (!version || !window.confirm(tr('updates.rollback.confirm', 'Restore local release {version}? The interface will restart. Automatic updates will be paused.').replace('{version}', version))) return;
                showError('');
                rollbackBtn.disabled = true;
                try {
                    await (
                        window.GadnetStepUp
                            ? window.GadnetStepUp.send('POST', '/admin/api/updates/rollback', {})
                            : window.APIClient.post('/updates/rollback', {})
                    );
                    showUpdateInstallView({
                        target: version,
                        rollback: true,
                        onDone: async () => {
                            rollbackBtn.disabled = false;
                            await refreshUpdatesPanel();
                        },
                    });
                } catch (err) {
                    rollbackBtn.disabled = false;
                    showError((err && err.message) || tr('updates.rollback.failed', 'Could not start rollback.'));
                }
            });
        }

        const trustBtn = updEl('updates-key-trust-btn');
        const rejectBtn = updEl('updates-key-reject-btn');
        const keyError = updEl('updates-key-error');

        function showKeyError(message) {
            if (!keyError) return;
            keyError.textContent = message;
            keyError.classList.toggle('hidden', !message);
        }

        if (trustBtn) {
            trustBtn.addEventListener('click', async () => {
                showKeyError('');
                const input = updEl('updates-key-fingerprint');
                const typed = (input && input.value) || '';
                if (!typed.trim()) {
                    showKeyError(tr('updates.keys.needFingerprint',
                        'Type the fingerprint from the update site to confirm.'));
                    return;
                }
                trustBtn.disabled = true;
                try {
                    const res = await (
                        window.GadnetStepUp
                            ? window.GadnetStepUp.send('POST', '/admin/api/updates/keys/confirm', { fingerprint: typed })
                            : window.APIClient.post('/updates/keys/confirm', { fingerprint: typed })
                    );
                    if (res && res.message) showToast(res.message, 'info');
                    if (input) input.value = '';
                    await refreshUpdatesPanel();
                } catch (err) {
                    showKeyError((err && err.message) || tr('updates.keys.confirmFailed',
                        'Could not confirm that key.'));
                } finally {
                    trustBtn.disabled = false;
                }
            });
        }

        if (rejectBtn) {
            rejectBtn.addEventListener('click', async () => {
                showKeyError('');
                rejectBtn.disabled = true;
                try {
                    const res = await window.APIClient.post('/updates/keys/reject', {});
                    if (res && res.message) showToast(res.message, 'info');
                    await refreshUpdatesPanel();
                } catch (err) {
                    showKeyError((err && err.message) || tr('updates.keys.rejectFailed',
                        'Could not discard that key.'));
                } finally {
                    rejectBtn.disabled = false;
                }
            });
        }

        wireInventoryLists();
        _subscribeUpdateBus();
        const linkedControl = window.location.hash;
        const deferredTarget = linkedControl.startsWith('#updates-')
            ? document.getElementById(linkedControl.slice(1)) : null;
        refreshUpdatesPanel().then(() => {
            if (deferredTarget && section.contains(deferredTarget) && section.isConnected
                && deferredTarget.getClientRects().length && window.location.hash === linkedControl
                && document.activeElement === document.body) {
                openTabFromHash();
            }
        });
    }

    function _mtFmtTime(epoch) {
        if (!epoch) return tr('maintenance.never', 'never');
        try {
            return new Date(epoch * 1000).toLocaleString();
        } catch (e) {
            return String(epoch);
        }
    }

    function _mtFmtBytes(n) {
        if (!n && n !== 0) return '?';
        const mb = n / (1024 * 1024);
        return mb >= 1024 ? `${(mb / 1024).toFixed(1)} GB` : `${Math.round(mb)} MB`;
    }

    function _mtRow(list, label, value, tone) {
        const dt = document.createElement('dt');
        dt.textContent = label;
        const dd = document.createElement('dd');
        if (tone) {
            const badge = document.createElement('span');
            badge.className = `badge badge-sm badge-${tone}`;
            badge.textContent = value;
            dd.appendChild(badge);
        } else {
            dd.textContent = value;
        }
        list.appendChild(dt);
        list.appendChild(dd);
    }

    const _MT_THROTTLE_LABELS = {
        under_voltage: () => tr('maintenance.hw.underVoltage', 'power supply voltage too low'),
        freq_capped: () => tr('maintenance.hw.freqCapped', 'clock capped'),
        throttled: () => tr('maintenance.hw.throttled', 'processor slowed down'),
        soft_temp_limit: () => tr('maintenance.hw.softTemp', 'temperature limit reached'),
    };

    function _mtThrottleText(list) {
        return (list || []).map((k) => (_MT_THROTTLE_LABELS[k] ? _MT_THROTTLE_LABELS[k]() : k)).join(', ');
    }

    let backupView;
    let backupProgressTimer;
    const backupPhaseText = {
        prepare: ['maintenance.backup.phase.prepare', 'Preparing backup'],
        logs: ['maintenance.backup.phase.logs', 'Copying logs'],
        config: ['maintenance.backup.phase.config', 'Copying configuration'],
        keys: ['maintenance.backup.phase.keys', 'Protecting keys'],
        database: ['maintenance.backup.phase.database', 'Copying databases and data'],
        diagnostics: ['maintenance.backup.phase.diagnostics', 'Collecting diagnostics'],
        seal: ['maintenance.backup.phase.seal', 'Encrypting and saving the result'],
    };

    function updateBackupView(backups) {
        if (!backupView) return;
        const { status, progress, detail, dismiss, dock } = backupView;
        const phase = backups.progress || {};
        const label = backupPhaseText[phase.phase] || backupPhaseText.prepare;
        const failed = !!backups.run_error || (backups.nightly && backups.nightly.ok === false);
        const succeeded = backups.nightly && backups.nightly.ok === true;
        const text = backups.running ? tr(...label)
            : (failed ? tr('maintenance.backup.failed', 'Backup failed')
                : (succeeded ? tr('maintenance.backup.complete', 'Backup complete')
                    : tr('maintenance.notReported', 'Not reported')));
        status.textContent = text;
        status.classList.toggle('backup-job__error', !backups.running && failed);
        detail.textContent = backups.running
            ? tr('maintenance.backup.backgroundNote', 'You can hide this window. The backup continues on the router.')
            : (backups.run_error || (backups.nightly && backups.nightly.detail)
                || tr('maintenance.notReported', 'Not reported'));
        if (backups.running && phase.running === true && Number.isInteger(phase.completed) && phase.total === 8) {
            progress.max = phase.total;
            progress.value = phase.completed;
        } else if (!backups.running && !failed && succeeded) {
            progress.max = 8;
            progress.value = 8;
        } else {
            progress.removeAttribute('value');
        }
        progress.hidden = !backups.running && (failed || !succeeded);
        dismiss.textContent = backups.running
            ? tr('maintenance.backup.minimize', 'Hide in background')
            : tr('maintenance.backup.close', 'Close');
        dock.textContent = text;
        backupView.running = !!backups.running;
    }

    function openBackupView(backups) {
        if (!backupView) {
            const dialog = document.createElement('dialog');
            dialog.className = 'backup-job';
            dialog.setAttribute('aria-labelledby', 'backup-job-title');
            const title = document.createElement('h3');
            title.id = 'backup-job-title';
            title.textContent = tr('maintenance.backup.nightly', 'Nightly backup');
            const status = document.createElement('p');
            status.setAttribute('role', 'status');
            const progress = document.createElement('progress');
            progress.setAttribute('aria-label', tr('maintenance.backup.progress', 'Backup stages'));
            const detail = document.createElement('p');
            detail.className = 'description';
            const dismiss = document.createElement('button');
            dismiss.type = 'button';
            dismiss.className = 'btn btn-secondary btn-sm';
            const dock = document.createElement('button');
            dock.type = 'button';
            dock.className = 'btn btn-secondary backup-job-dock';
            dock.hidden = true;
            dock.setAttribute('aria-haspopup', 'dialog');
            const hide = () => {
                dialog.close();
                dock.hidden = false;
                dock.focus();
            };
            dismiss.addEventListener('click', () => {
                if (backupView.running) hide();
                else {
                    clearTimeout(backupProgressTimer);
                    dialog.close();
                    dialog.remove();
                    dock.remove();
                    backupView = null;
                }
            });
            dialog.addEventListener('cancel', (event) => { event.preventDefault(); hide(); });
            dock.addEventListener('click', () => {
                dock.hidden = true;
                dialog.showModal();
            });
            dialog.append(title, status, progress, detail, dismiss);
            document.body.append(dialog, dock);
            backupView = { dialog, status, progress, detail, dismiss, dock, running: true };
        }
        updateBackupView(backups);
        backupView.dock.hidden = true;
        if (!backupView.dialog.open) backupView.dialog.showModal();
        pollBackupProgress();
    }

    async function pollBackupProgress() {
        clearTimeout(backupProgressTimer);
        if (!backupView || !backupView.running) return;
        try {
            const backups = await apiGet('/maintenance/backup/status');
            updateBackupView(backups);
            const host = document.getElementById('maintenance-status');
            if (host && !backups.running) wireMaintenance();
        } catch (error) {
            if (backupView) backupView.detail.textContent = tr('maintenance.backup.progressUnavailable',
                'Progress is unavailable. The backup may still be running; reconnecting…');
        }
        if (backupView && backupView.running) backupProgressTimer = setTimeout(pollBackupProgress, 3000);
    }

    function renderBackupRow(list, backups, menuWasOpen) {
        const nightly = backups.nightly;
        const failed = !!backups.run_error || (nightly && nightly.ok === false);
        const succeeded = nightly && nightly.ok === true;
        const state = backups.running ? tr('maintenance.backup.running', 'Backup in progress…')
            : (failed ? tr('maintenance.failed', 'Failed')
                : (nightly && nightly.ok === true ? tr('maintenance.ok', 'OK')
                    : tr('maintenance.notReported', 'Not reported')));
        _mtRow(list, tr('maintenance.backup.nightly', 'Nightly backup'), '');
        const value = list.lastElementChild;
        value.className = 'maintenance-backup-action';
        const icon = document.createElement('span');
        icon.className = `maintenance-backup-state ${backups.running ? 'is-running' : (failed ? 'is-failed' : (succeeded ? 'is-ok' : ''))}`;
        icon.textContent = backups.running ? '◷' : (failed ? '!' : (succeeded ? '✓' : '—'));
        icon.setAttribute('role', 'img');
        icon.setAttribute('aria-label', state);
        icon.title = state;
        const menu = document.createElement('details');
        menu.className = 'maintenance-backup-menu';
        menu.open = menuWasOpen;
        const summary = document.createElement('summary');
        summary.textContent = '☰';
        summary.setAttribute('aria-label', tr('maintenance.backup.menu', 'Backup actions and details'));
        summary.title = tr('maintenance.backup.menu', 'Backup actions and details');
        const panel = document.createElement('div');
        panel.className = 'maintenance-backup-menu__panel';
        const result = document.createElement('dl');
        result.className = 'maintenance-backup-menu__meta';
        const metadata = [
            [tr('maintenance.backup.last', 'Last backup'), nightly ? _mtFmtTime(nightly.at)
                : tr('maintenance.notReported', 'Not reported')],
            [tr('maintenance.backup.status', 'Backup status'), state],
        ];
        metadata.forEach(([label, text]) => {
            const row = document.createElement('div');
            const dt = document.createElement('dt');
            dt.textContent = label;
            const dd = document.createElement('dd');
            dd.textContent = text;
            row.append(dt, dd);
            result.appendChild(row);
        });
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'btn btn-secondary btn-sm maintenance-backup-menu__run';
        button.textContent = backups.running ? tr('maintenance.backup.showProgress', 'Show progress')
            : tr('maintenance.backup.runCompact', 'Create backup');
        button.addEventListener('click', async () => {
            menu.open = false;
            if (backups.running) { openBackupView(backups); return; }
            button.disabled = true;
            try {
                await window.APIClient.post('/maintenance/backup/run', {});
                openBackupView({ running: true });
                wireMaintenance();
            } catch (error) {
                openBackupView({ running: false, run_error: error.message
                    || tr('maintenance.backup.startFailed', 'Could not start the backup.') });
            } finally { button.disabled = false; }
        });
        panel.append(button, result);
        if (nightly && nightly.detail) {
            const detail = document.createElement('p');
            detail.className = 'description';
            detail.textContent = nightly.detail;
            panel.appendChild(detail);
        }
        if (backups.run_error) {
            const error = document.createElement('p');
            error.className = 'backup-job__error';
            error.textContent = backups.run_error;
            panel.appendChild(error);
        }
        menu.append(summary, panel);
        menu.addEventListener('keydown', (event) => {
            if (event.key === 'Escape') { menu.open = false; summary.focus(); }
        });
        const completedTime = document.createElement('time');
        completedTime.className = 'maintenance-backup-time';
        completedTime.title = tr('maintenance.backup.last', 'Last backup');
        if (nightly && Number.isFinite(Number(nightly.at)) && Number(nightly.at) > 0) {
            completedTime.dateTime = new Date(Number(nightly.at) * 1000).toISOString();
            completedTime.textContent = _mtFmtTime(nightly.at);
        } else {
            completedTime.textContent = tr('maintenance.notReported', 'Not reported');
        }
        value.append(icon, completedTime, menu);
    }

    function renderMaintenance(host, data) {
        const menuWasOpen = !!host.querySelector('.maintenance-backup-menu[open]');
        host.textContent = '';
        const list = document.createElement('dl');
        list.className = 'maintenance-grid';
        const notReported = tr('maintenance.notReported', 'Not reported');

        const guard = data.service_guard || {};
        if (!guard.enabled) {
            _mtRow(list, tr('maintenance.guard', 'Service guard'), tr('maintenance.off', 'Off'), 'gray');
        } else if (!guard.available) {
            _mtRow(list, tr('maintenance.guard', 'Service guard'), notReported, 'gray');
        } else {
            const services = guard.services || {};
            const names = Object.keys(services);
            const down = names.filter((n) => ['gave_up', 'restart_failed'].includes(services[n].action));
            const restarted = names.filter((n) => (services[n].restarts_last_hour || 0) > 0);
            let text = tr('maintenance.guard.ok', 'All {count} services running', { count: names.length });
            let tone = 'green';
            if (down.length) {
                text = tr('maintenance.guard.down', 'Not recovering: {names}', { names: down.join(', ') });
                tone = 'red';
            } else if (restarted.length) {
                text = tr('maintenance.guard.restarted', 'Restarted in the last hour: {names}', { names: restarted.join(', ') });
                tone = 'yellow';
            }
            _mtRow(list, tr('maintenance.guard', 'Service guard'), text, tone);
            const reboots = guard.reboots || [];
            if (reboots.length) {
                const last = reboots[reboots.length - 1];
                _mtRow(list, tr('maintenance.guard.lastReboot', 'Last automatic restart'),
                    `${_mtFmtTime(last.at)} (${(last.services || []).join(', ')})`, 'yellow');
            }
        }

        const wd = data.watchdog || {};
        if (!wd.available) {
            _mtRow(list, tr('maintenance.watchdog', 'Hardware watchdog'), notReported, 'gray');
        } else if (wd.armed) {
            _mtRow(list, tr('maintenance.watchdog', 'Hardware watchdog'),
                tr('maintenance.watchdog.armed', 'Armed ({sec} s)', { sec: wd.timeout_sec }), 'green');
        } else {
            _mtRow(list, tr('maintenance.watchdog', 'Hardware watchdog'),
                wd.enabled ? tr('maintenance.watchdog.notRunning', 'Not running') : tr('maintenance.off', 'Off'),
                wd.enabled ? 'red' : 'gray');
        }

        const hw = data.hardware || {};
        if (hw.temperature_c !== null && hw.temperature_c !== undefined) {
            const temp = hw.temperature_c;
            const tone = temp >= hw.temperature_crit_c ? 'red' : (temp >= hw.temperature_warn_c ? 'yellow' : 'green');
            _mtRow(list, tr('maintenance.temperature', 'CPU temperature'), `${Math.round(temp)} °C`, tone);
        }
        if (hw.throttle) {
            const now = hw.throttle.now || [];
            const since = hw.throttle.since_boot || [];
            let text = tr('maintenance.power.ok', 'OK');
            let tone = 'green';
            if (now.length) {
                text = _mtThrottleText(now);
                tone = now.includes('under_voltage') ? 'red' : 'yellow';
            } else if (since.length) {
                text = tr('maintenance.power.sinceBoot', 'Since start: {list}', { list: _mtThrottleText(since) });
                tone = 'yellow';
            }
            _mtRow(list, tr('maintenance.power', 'Power and throttling'), text, tone);
        }

        const backups = data.backups || {};
        renderBackupRow(list, backups, menuWasOpen);
        const restore = backups.restore_test;
        Object.entries(backups.offsite || {}).forEach(([channel, row]) => {
            const attempt = row.attempt;
            if (!row.configured) return;
            _mtRow(list, `${tr('maintenance.backup.offsite', 'Off-device backup')} (${channel.toUpperCase()})`,
                attempt ? `${attempt.ok ? tr('maintenance.ok', 'OK') : tr('maintenance.failed', 'Failed')} · ${_mtFmtTime(attempt.at)}` : notReported,
                attempt ? (attempt.ok ? 'green' : 'red') : 'gray');
        });
        if (backups.restore_test_expected || restore) {
            _mtRow(list, tr('maintenance.backup.restore', 'Off-device restore test'),
                restore ? `${restore.ok ? tr('maintenance.ok', 'OK') : tr('maintenance.failed', 'Failed')} · ${_mtFmtTime(restore.at)}` : notReported,
                restore ? (restore.ok ? 'green' : 'red') : 'gray');
        }
        if (!backups.offsite_configured) {
            _mtRow(list, tr('maintenance.backup.offsite', 'Off-device backup'),
                tr('maintenance.backup.notConfigured', 'Not configured'), 'yellow');
        }

        const db = data.database || {};
        if (db.available) {
            const pct = db.percent;
            const tone = pct === null || pct === undefined ? 'gray'
                : (pct >= db.alert_percent ? 'yellow' : 'green');
            const text = pct === null || pct === undefined
                ? _mtFmtBytes(db.used_bytes)
                : `${pct}% · ${_mtFmtBytes(db.used_bytes)} / ${_mtFmtBytes(db.max_bytes)}`;
            _mtRow(list, tr('maintenance.database', 'Database memory'), text, tone);
        }

        const certs = (data.certificates || {}).expires || {};
        const nowSec = Date.now() / 1000;
        [['server', tr('maintenance.cert.server', 'Admin panel certificate')],
         ['household', tr('maintenance.cert.household', 'Household certificate')]].forEach(([key, label]) => {
            const exp = certs[key];
            if (!exp) return;
            const days = Math.floor((exp - nowSec) / 86400);
            const tone = days < 7 ? 'red' : (days < 30 ? 'yellow' : 'green');
            _mtRow(list, label, tr('maintenance.cert.days', 'Expires in {days} days', { days }), tone);
        });

        const persist = data.persistence || {};
        if (persist.available) {
            const ageH = (nowSec - persist.last_commit) / 3600;
            const tone = ageH > (persist.periodic_hours || 6) * 2 ? 'yellow' : 'green';
            _mtRow(list, tr('maintenance.persist', 'Configuration saved to card'), _mtFmtTime(persist.last_commit), tone);
        }

        host.appendChild(list);
    }

    let maintenancePollTimer;
    async function wireMaintenance() {
        clearTimeout(maintenancePollTimer);
        const host = document.getElementById('maintenance-status');
        if (!host || mockOn()) return;
        if (typeof window.APIClient === 'undefined') return;
        try {
            const data = await apiGet('/maintenance/status');
            renderMaintenance(host, data || {});
            if (data && data.backups && data.backups.running && !(backupView && backupView.running)) {
                maintenancePollTimer = setTimeout(() => {
                    if (host.isConnected) wireMaintenance();
                }, 3000);
            }
        } catch (e) {
            host.textContent = '';
            const p = document.createElement('p');
            p.className = 'description';
            p.textContent = tr('maintenance.loadFailed', 'Maintenance status is not available right now.');
            host.appendChild(p);
        }
    }

    async function init(ctx) {
        wireSystemPower();
        wireTabs(ctx);

        const host = document.getElementById('settings-sections-host');
        console.info('[settings] init', {
            hostFound: !!host,
            apiClient: typeof window.APIClient,
            mock: mockOn(),
            path: SECTIONS_PATH,
        });
        if (!host) return;
        if (!mockOn() && window.InstantCache) {
            window.InstantCache.hydrateFirst(
                [CATALOG_CACHE_KEY, CATALOG_SWR_KEY],
                (payload, meta) => {
                    renderCatalog(host, payload);
                    if (window.PageFreshness) window.PageFreshness.markFrom(meta);
                }
            );
        }
        if (!mockOn() && (typeof window.APIClient === 'undefined' || typeof window.APIClient.get !== 'function')) {
            console.error('[settings] APIClient unavailable - shared-auth.js did not initialize');
            showCatalogError();
            return;
        }
        if (!catalogRendered()) {
            catalogHosts().forEach((h) => { h.textContent = ''; });
        }
        try {
            const data = mockOn()
                ? await window.MockDataService.getSettingsSections()
                : await apiGet(SECTIONS_PATH, { swrKey: CATALOG_SWR_KEY });
            renderCatalog(host, data);
            if (window.PageFreshness) window.PageFreshness.mark();
            if (!mockOn() && window.InstantCache) {
                window.InstantCache.store(CATALOG_CACHE_KEY, data);
            }
        } catch (e) {
            if (catalogRendered()) {
                // eslint-disable-next-line no-console
                console.error('[settings] revalidation failed (showing cached)', e);
                return;
            }
            showCatalogError();
            // eslint-disable-next-line no-console
            console.error('[settings] init failed', e);
        }
    }

    if (window.registerPageBootstrap) {
        window.registerPageBootstrap('settings', init, function teardownSettings() {
            if (window.NetworkDiagnostics) window.NetworkDiagnostics.destroy();
            _clearPowerTimers();
            if (_powerPollTimer) { clearInterval(_powerPollTimer); _powerPollTimer = null; }
            _unsubscribeUpdateBus();
        });
    } else if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
