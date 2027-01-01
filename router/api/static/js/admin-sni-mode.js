'use strict';

(function () {
    function _(key, fallback) {
        if (typeof window.t === 'function') {
            const translated = window.t(key);
            if (translated && translated !== key) return translated;
        }
        return fallback;
    }

    const apiBase = '/admin/api/sni-mode';
    const ALLOWED_MODES = new Set(['off', 'monitor', 'hide']);
    const CACHE_KEY = 'snimode:state';
    const SWR_CACHE_KEY = 'snimode:state:resp';

    const $ = (id) => document.getElementById(id);
    function formatTimestamp(value) {
        if (!value) return '-';
        return window.GadnetFormat && window.GadnetFormat.dateTime
            ? window.GadnetFormat.dateTime(value, { dateStyle: 'medium', timeStyle: 'medium' })
            : value;
    }

    let pageSignal = undefined;

    let statMode = null;
    let statObservations = null;
    let statObsCard = null;
    let statLastVerCard = null;
    let statVerifyVerdict = null;
    let obsSection = null;
    let verifySection = null;
    let obsTbody = null;
    let feedback = null;

    let observationsTimer = null;
    let monitorActive = false;
    let globalListenersWired = false;
    let observationsInFlight = false;
    let statusInFlight = false;
    let saving = false;
    let loadedMode = null;

    function _stopObservationsTimer() {
        if (observationsTimer !== null) {
            clearInterval(observationsTimer);
            observationsTimer = null;
        }
    }

    function _startObservationsTimer() {
        _stopObservationsTimer();
        if (document.hidden) return;
        observationsTimer = setInterval(refreshObservations, 10000);
    }

    function _teardownObservations() {
        monitorActive = false;
        _stopObservationsTimer();
    }

    function _wireGlobalListeners() {
        if (globalListenersWired) return;
        globalListenersWired = true;

        document.addEventListener('visibilitychange', function () {
            if (!monitorActive) return;
            if (document.hidden) {
                _stopObservationsTimer();
            } else {
                refreshObservations();
                _startObservationsTimer();
            }
        });

        window.addEventListener('pagehide', _teardownObservations);
    }

    function setMode(mode, refresh = true) {
        const labels = {
            off: _('admin.sni.mode.off', 'Off'),
            monitor: _('admin.sni.mode.monitor', 'Monitor'),
            hide: _('admin.sni.mode.hide', 'ECH check'),
        };
        statMode.textContent = labels[mode] || '-';
        if (ALLOWED_MODES.has(mode)) {
            const selector = `input[name="sni-mode"][value="${CSS.escape(mode)}"]`;
            const radio = document.querySelector(selector);
            if (radio) radio.checked = true;
        }
        obsSection.hidden = (mode !== 'monitor');
        statObsCard.hidden = (mode !== 'monitor');
        verifySection.hidden = (mode !== 'hide');
        statLastVerCard.hidden = (mode !== 'hide');
        if (mode === 'monitor') {
            monitorActive = true;
            if (refresh) {
                refreshObservations();
                _startObservationsTimer();
            }
        } else {
            monitorActive = false;
            _stopObservationsTimer();
        }
    }

    function mockOn() {
        return !!(window.MockDataService && window.MockDataService.useMockData);
    }

    function applyStatus(data, meta) {
        loadedMode = ALLOWED_MODES.has(data.mode) ? data.mode : null;
        if (window.PageFreshness) window.PageFreshness.markFrom(meta);
        setMode(data.mode, !meta);
        statObservations.textContent = data.observations_count_recent;
        $('verify-probe-hostname').textContent = data.verify_probe_hostname || '-';
        $('verify-interval').textContent = data.verify_interval_hours || '-';
        const retentionNote = $('sni-retention-note');
        if (retentionNote) retentionNote.textContent =
            _('admin.sni.retention', 'Retention: {hours} h. Audit events: at most {rate} per device and hostname per hour.')
                .replace('{hours}', data.retention_hours ?? '-')
                .replace('{rate}', data.throttle_per_hour ?? '-');
        if (data.last_verification) {
            const lv = data.last_verification;
            const verdict = lv.intact === 'true'
                ? _('admin.sni.verdict.ok', 'OK')
                : _('admin.sni.verdict.unconfirmed', 'Not confirmed');
            statVerifyVerdict.textContent = verdict;
            $('verify-result').textContent =
                formatTimestamp(lv.ts) + ' - ' + verdict +
                (lv.ech_prefix ? ' (ech=' + lv.ech_prefix + '…)' : '');
        } else {
            statVerifyVerdict.textContent = '-';
            $('verify-result').textContent = _(
                'admin.sni.noVerification',
                'No verification recorded yet.'
            );
        }
    }

    async function loadStatus(force = false) {
        if (statusInFlight || saving) return;
        statusInFlight = true;
        const refresh = $('sni-refresh');
        const save = $('btn-save-mode');
        if (refresh) refresh.disabled = true;
        if (save) save.disabled = true;
        if (!mockOn() && window.InstantCache) {
            window.InstantCache.hydrate(CACHE_KEY, applyStatus);
        }
        try {
            let data;
            if (mockOn()) {
                data = await window.MockDataService.fetch('sni-mode-status', apiBase);
            } else if (window.APIClient && typeof window.APIClient.get === 'function') {
                data = await window.APIClient.get(apiBase, {
                    absolute: true,
                    silentError: true,
                    swrKey: SWR_CACHE_KEY,
                    swrForce: force,
                    signal: pageSignal,
                });
            } else {
                const response = await fetch(apiBase,
                    { credentials: 'same-origin', signal: pageSignal });
                if (!response.ok) throw new Error('status ' + response.status);
                data = await response.json();
            }
            applyStatus(data);
            if (save) save.disabled = false;
            if (!mockOn() && window.InstantCache) {
                window.InstantCache.store(CACHE_KEY, data);
            }
        } catch (err) {
            if (err && err.name === 'AbortError') return;
            if (window.PageFreshness) window.PageFreshness.markFailed();
            feedback.textContent = _(
                'admin.sni.loadFailed',
                'Failed to load status'
            ) + ': ' + err.message;
        } finally {
            statusInFlight = false;
            if (refresh) refresh.disabled = false;
        }
    }

    function _emptyRow(message) {
        const tr = document.createElement('tr');
        const td = document.createElement('td');
        td.colSpan = 4;
        td.className = 'empty-state';
        td.textContent = message;
        tr.appendChild(td);
        return tr;
    }

    async function refreshObservations() {
        if (observationsInFlight || document.hidden || !monitorActive) return;
        observationsInFlight = true;
        const errorBox = $('sni-observations-error');
        if (errorBox) errorBox.hidden = true;
        try {
            if (mockOn()) {
                const data = await window.MockDataService.fetch(
                    'sni-mode-observations', apiBase + '/observations?limit=50');
                if (!data.items || data.items.length === 0) {
                    obsTbody.replaceChildren(_emptyRow(
                        _('admin.sni.noObservations', 'No observations yet.')
                    ));
                    return;
                }
                obsTbody.replaceChildren();
                for (const item of data.items) {
                    const tr = document.createElement('tr');
                    ['ts', 'src_ip', 'dst_ip', 'sni'].forEach((key) => {
                        const td = document.createElement('td');
                        td.textContent = key === 'ts' ? formatTimestamp(item[key]) : item[key] || '';
                        tr.appendChild(td);
                    });
                    obsTbody.appendChild(tr);
                }
                return;
            }
            let data;
            if (window.APIClient && typeof window.APIClient.get === 'function') {
                try {
                    data = await window.APIClient.get(
                        apiBase + '/observations?limit=50',
                        { absolute: true, silentError: true, signal: pageSignal }
                    );
                } catch (apiErr) {
                    if (apiErr && (apiErr.status === 409 || apiErr.status === 400)) {
                        obsTbody.replaceChildren(_emptyRow(
                            _('admin.sni.monitorOnly', 'Observations available only in monitor mode.')
                        ));
                        return;
                    }
                    throw apiErr;
                }
            } else {
                const response = await fetch(apiBase + '/observations?limit=50', {
                    credentials: 'same-origin',
                    signal: pageSignal,
                });
                if (response.status === 409 || response.status === 400) {
                    obsTbody.replaceChildren(_emptyRow(
                        _('admin.sni.monitorOnly', 'Observations available only in monitor mode.')
                    ));
                    return;
                }
                if (!response.ok) throw new Error('status ' + response.status);
                data = await response.json();
            }
            if (!data.items || data.items.length === 0) {
                obsTbody.replaceChildren(_emptyRow(
                    _('admin.sni.noObservations', 'No observations yet.')
                ));
                return;
            }
            obsTbody.replaceChildren();
            for (const item of data.items) {
                const tr = document.createElement('tr');
                ['ts', 'src_ip', 'dst_ip', 'sni'].forEach((key) => {
                    const td = document.createElement('td');
                    td.textContent = key === 'ts' ? formatTimestamp(item[key]) : item[key] || '';
                    tr.appendChild(td);
                });
                obsTbody.appendChild(tr);
            }
        } catch (err) {
            if (err && err.name === 'AbortError') return;
            if (errorBox) errorBox.hidden = false;
            $('sni-observations-error-detail').textContent =
                _('admin.sni.obsFailed', 'Failed to load observations') + ': ' + err.message;
        } finally {
            observationsInFlight = false;
        }
    }

    async function _onSubmit(event) {
        event.preventDefault();
        if (saving || statusInFlight) return;
        const chosen = document.querySelector('input[name="sni-mode"]:checked');
        if (!chosen || !ALLOWED_MODES.has(loadedMode)) {
            feedback.textContent = _('admin.sni.chooseMode', 'Choose a mode first.');
            return;
        }
        feedback.textContent = _('admin.sni.saving', 'Saving...');
        saving = true;
        const save = $('btn-save-mode');
        save.disabled = true;
        const modeInputs = Array.from(document.querySelectorAll('input[name="sni-mode"]'));
        const previousDisabled = modeInputs.map(input => input.disabled);
        modeInputs.forEach(input => { input.disabled = true; });
        try {
            let data;
            if (mockOn()) {
                data = await window.MockDataService.setSniMode(chosen.value);
            } else {
                data = await window.APIClient.put(apiBase, { mode: chosen.value, expected_mode: loadedMode },
                    { absolute: true, silentError: true });
            }
            if (!mockOn() && window.InstantCache && window.InstantCache.invalidate) {
                window.InstantCache.invalidate(CACHE_KEY);
                window.InstantCache.invalidate(SWR_CACHE_KEY);
            }
            feedback.textContent =
                _('admin.sni.saved', 'Saved. Mode is now') + ' ' + data.mode + '.';
            setMode(data.mode, false);
            saving = false;
            await loadStatus(true);
        } catch (err) {
            feedback.textContent = err.status === 409
                ? _('settings.conflict', 'These settings changed in another page. Reload the current values, then apply your edit again.')
                : _('admin.sni.saveFailed', 'Save failed') + ': ' + err.message;
            save.disabled = false;
        } finally {
            modeInputs.forEach((input, index) => { input.disabled = previousDisabled[index]; });
            saving = false;
        }
    }

    function init(ctx) {
        pageSignal = ctx && ctx.signal;
        loadedMode = null;
        const form = $('sni-mode-form');
        if (!form) return;

        statMode = $('stat-mode');
        statObservations = $('stat-observations');
        statObsCard = $('stat-card-observations');
        statLastVerCard = $('stat-card-last-verification');
        statVerifyVerdict = $('stat-last-verification-verdict');
        obsSection = $('sni-observations-section');
        verifySection = $('sni-verification-section');
        obsTbody = $('sni-observations-tbody');
        feedback = $('sni-mode-feedback');
        const refresh = $('sni-refresh');
        if (refresh) refresh.addEventListener('click', () => loadStatus(true));

        _wireGlobalListeners();
        form.addEventListener('submit', _onSubmit);

        loadStatus();
    }

    if (window.registerPageBootstrap) {
        window.registerPageBootstrap('sni-mode', init, _teardownObservations);
    } else if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
