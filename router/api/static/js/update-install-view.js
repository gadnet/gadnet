(function () {
    'use strict';

    function tr(key, fallback, params) {
        if (typeof window.t === 'function') {
            const translated = window.t(key, fallback, params);
            if (translated && translated !== key) return translated;
        }
        return String(fallback).replace(/\{(\w+)\}/g, (m, n) => (params && n in params ? String(params[n]) : m));
    }

    function setPowerMaintenance(on) {
        try {
            const sw = navigator.serviceWorker && navigator.serviceWorker.controller;
            if (sw) sw.postMessage({ type: 'POWER_MAINTENANCE', on: !!on });
        } catch (e) { }
    }

    const UPDATE_POLL_MS = 2000;
    const UPDATE_SLOW_AFTER_MS = 8 * 60 * 1000;
    const UPDATE_STEPS = [
        { id: 'verify', phases: ['scheduled'], key: 'updates.install.stepVerify', text: 'Verifying the signed package' },
        { id: 'install', phases: ['applying_swap'], key: 'updates.install.stepInstall', text: 'Installing files' },
        { id: 'restart', phases: ['restarting'], key: 'updates.install.stepRestart', text: 'Restarting the service' },
        { id: 'probe', phases: ['probing'], key: 'updates.install.stepProbe', text: 'Checking the new version runs' },
        { id: 'commit', phases: ['awaiting_commit', 'committed'], key: 'updates.install.stepCommit', text: 'Saving to persistent storage' },
    ];
    let _updateViewTimers = [];

    function _fmtDuration(ms) {
        const total = Math.max(0, Math.floor(ms / 1000));
        const m = Math.floor(total / 60);
        const s = total % 60;
        return `${m}:${String(s).padStart(2, '0')}`;
    }

    function _updateStepIndex(phase) {
        return UPDATE_STEPS.findIndex((step) => step.phases.includes(phase));
    }

    function _buildUpdateOverlay() {
        let overlay = document.getElementById('update-install-overlay');
        if (overlay) overlay.remove();
        overlay = document.createElement('div');
        overlay.id = 'update-install-overlay';
        overlay.className = 'restart-overlay update-install';
        overlay.setAttribute('role', 'dialog');
        overlay.setAttribute('aria-modal', 'true');
        overlay.setAttribute('aria-labelledby', 'update-install-title');

        const card = document.createElement('div');
        card.className = 'restart-overlay__card update-install__card';

        const title = document.createElement('h3');
        title.id = 'update-install-title';
        const versions = document.createElement('p');
        versions.className = 'update-install__versions';

        const list = document.createElement('ol');
        list.className = 'update-install__steps';
        UPDATE_STEPS.forEach((step) => {
            const li = document.createElement('li');
            li.className = 'update-install__step';
            li.dataset.step = step.id;
            const label = document.createElement('span');
            label.className = 'update-install__label';
            label.textContent = tr(step.key, step.text);
            const time = document.createElement('span');
            time.className = 'update-install__time';
            li.append(label, time);
            list.appendChild(li);
        });

        const timer = document.createElement('p');
        timer.className = 'update-install__timer';
        timer.setAttribute('aria-live', 'off');
        const note = document.createElement('p');
        note.className = 'update-install__note';
        note.setAttribute('aria-live', 'polite');
        const error = document.createElement('p');
        error.className = 'update-install__error hidden';
        error.setAttribute('role', 'alert');
        const actions = document.createElement('div');
        actions.className = 'update-install__actions hidden';
        const reload = document.createElement('button');
        reload.type = 'button';
        reload.className = 'btn btn-secondary hub-btn hub-btn-ghost';
        reload.textContent = tr('updates.install.reload', 'Reload the page');
        reload.addEventListener('click', () => window.location.reload());
        const close = document.createElement('button');
        close.type = 'button';
        close.className = 'btn btn-primary hub-btn hub-btn-primary';
        close.textContent = tr('updates.install.close', 'Close');
        actions.append(reload, close);

        card.append(title, versions, list, timer, note, error, actions);
        overlay.appendChild(card);
        document.body.appendChild(overlay);
        return { overlay, title, versions, list, timer, note, error, actions, close };
    }

    function _clearUpdateViewTimers() {
        _updateViewTimers.forEach((t) => clearInterval(t));
        _updateViewTimers = [];
    }

    async function _readUpdateStatus() {
        try {
            const res = await fetch('/admin/api/updates/status?_=' + Date.now(), {
                credentials: 'same-origin',
                cache: 'no-store',
                redirect: 'manual',
                headers: { Accept: 'application/json' },
            });
            const type = res.headers.get('content-type') || '';
            if ((res.status === 401 || res.status === 403) && type.includes('json')) {
                const body = await res.json().catch(() => ({}));
                if (body && ['session_expired', '2fa_required', 'authentication_required'].includes(body.error)) {
                    return { sessionExpired: true, loginUrl: body.verify_url || body.login_url || '/auth/login' };
                }
            }
            if (!res.ok || res.headers.get('X-Served-By') || !type.includes('json')) return null;
            return await res.json();
        } catch (e) {
            return null;
        }
    }

    function show(opts) {
        const target = (opts && opts.target) || '';
        const previous = (opts && opts.previous) || '';
        const onDone = opts && opts.onDone;
        const ui = _buildUpdateOverlay();
        _clearUpdateViewTimers();
        setPowerMaintenance(true);

        const startedAt = Date.now();
        let clockOffset = 0;
        let applyStartedAt = startedAt;
        let stepIndex = 0;
        let stepSince = startedAt;
        let stepTimes = {};
        let unreachableSince = null;
        let lastStatus = null;
        let finished = false;
        let awaitingReboot = false;

        ui.title.textContent = target
            ? tr('updates.install.titleVersion', 'Installing update {version}').replace('{version}', target)
            : tr('updates.install.title', 'Installing update');
        if (opts && opts.rollback) {
            ui.title.textContent = tr('updates.rollback.running', 'Restoring previous release {version}…').replace('{version}', target);
        }
        ui.versions.textContent = previous && target
            ? tr('updates.install.fromTo', '{from} → {to}').replace('{from}', previous).replace('{to}', target)
            : '';
        ui.note.textContent = tr('updates.install.noteStart',
            'The network keeps working. The admin panel is briefly unavailable while the service restarts; this page follows the install and reloads when it is done.');
        ui.close.addEventListener('click', () => {
            _clearUpdateViewTimers();
            ui.overlay.remove();
            setPowerMaintenance(false);
            if (typeof onDone === 'function') onDone();
        });

        function parseServerTime(iso) {
            const t = iso ? Date.parse(iso) : NaN;
            return Number.isNaN(t) ? null : t - clockOffset;
        }

        function renderSteps(state) {
            ui.list.querySelectorAll('.update-install__step').forEach((li, i) => {
                li.classList.remove('is-done', 'is-active', 'is-failed');
                const time = li.querySelector('.update-install__time');
                if (state === 'success' || i < stepIndex) {
                    li.classList.add('is-done');
                    if (stepTimes[i] != null) time.textContent = _fmtDuration(stepTimes[i]);
                } else if (i === stepIndex) {
                    li.classList.add(state === 'failed' ? 'is-failed' : 'is-active');
                    li.setAttribute('aria-current', 'step');
                    return;
                } else {
                    time.textContent = '';
                }
                li.removeAttribute('aria-current');
            });
        }

        function moveToStep(index, since) {
            if (index <= stepIndex) return;
            const at = since && since >= stepSince ? since : Date.now();
            if (stepTimes[stepIndex] == null) stepTimes[stepIndex] = at - stepSince;
            stepIndex = index;
            stepSince = at;
        }

        function tickClock() {
            if (finished) return;
            const now = Date.now();
            const active = ui.list.querySelector('.update-install__step.is-active .update-install__time');
            if (active) active.textContent = _fmtDuration(now - stepSince);
            ui.timer.textContent = tr('updates.install.elapsed', 'Elapsed: {time}')
                .replace('{time}', _fmtDuration(now - applyStartedAt));
            if (now - startedAt > UPDATE_SLOW_AFTER_MS) {
                ui.actions.classList.remove('hidden');
                ui.note.textContent = tr('updates.install.slow',
                    'This is taking longer than usual. The install keeps running on the router; you can reload the page to check its state.');
            }
        }

        function finish(state, message) {
            finished = true;
            _clearUpdateViewTimers();
            setPowerMaintenance(false);
            if (state === 'success' && stepTimes[stepIndex] == null) {
                stepTimes[stepIndex] = Date.now() - stepSince;
            }
            renderSteps(state);
            ui.overlay.classList.add(state === 'success' ? 'is-success' : 'is-failed');
            ui.timer.textContent = tr('updates.install.took', 'Total time: {time}')
                .replace('{time}', _fmtDuration(Date.now() - applyStartedAt));
            if (state === 'success') {
                ui.note.textContent = message;
                setTimeout(() => window.location.reload(), 2500);
                return;
            }
            ui.note.textContent = '';
            ui.error.textContent = message;
            ui.error.classList.remove('hidden');
            ui.actions.classList.remove('hidden');
        }

        async function poll() {
            if (finished) return;
            const data = await _readUpdateStatus();
            if (finished) return;
            if (data && data.sessionExpired) {
                finished = true;
                _clearUpdateViewTimers();
                const back = window.location.pathname + window.location.search;
                const sep = data.loginUrl.includes('?') ? '&' : '?';
                window.location.href = data.loginUrl + sep + 'redirect=' + encodeURIComponent(back);
                return;
            }
            if (!data && awaitingReboot) {
                finished = true;
                _clearUpdateViewTimers();
                if (opts && typeof opts.onReboot === 'function') {
                    if (ui.overlay && ui.overlay.parentNode) ui.overlay.parentNode.removeChild(ui.overlay);
                    opts.onReboot();
                    return;
                }
                _followReboot(ui);
                return;
            }
            if (!data) {
                if (unreachableSince == null) unreachableSince = Date.now();
                moveToStep(_updateStepIndex('restarting'));
                ui.note.textContent = tr('updates.install.unreachable',
                    'The admin panel is not answering yet ({time}). This is expected while the service restarts.')
                    .replace('{time}', _fmtDuration(Date.now() - unreachableSince));
                renderSteps('running');
                return;
            }
            unreachableSince = null;
            lastStatus = data;
            if (data.server_time) {
                const server = Date.parse(data.server_time);
                if (!Number.isNaN(server)) clockOffset = server - Date.now();
            }
            const started = parseServerTime(data.apply_started_at);
            if (started && started <= Date.now()) applyStartedAt = Math.min(applyStartedAt, started);

            const phase = data.phase;
            const running = data.versions && data.versions.backend;
            const wanted = data.target_version || target;
            const idx = _updateStepIndex(phase);
            if (idx >= 0) {
                moveToStep(idx, parseServerTime(data.phase_since));
                ui.note.textContent = tr('updates.install.noteRunning',
                    'The network keeps working. This page follows the install and reloads when it is done.');
                renderSteps('running');
                return;
            }
            if (phase === 'rolling_back') {
                if (opts && opts.rollback) {
                    ui.note.textContent = tr('updates.rollback.running', 'Restoring previous release {version}…').replace('{version}', target);
                    return;
                }
                renderSteps('failed');
                ui.note.textContent = tr('updates.install.rollingBack',
                    'The new version did not start correctly. Restoring {version}…')
                    .replace('{version}', data.previous_version || previous || '');
                return;
            }
            if (phase === 'rolled_back') {
                if (opts && opts.rollback && running === target) {
                    finish('success', tr('updates.rollback.done', 'Release {version} restored. Automatic updates are paused.').replace('{version}', target));
                    return;
                }
                finish('failed', tr('updates.install.rolledBack',
                    'The update was not installed. The router went back to {version}. Reason: {error}')
                    .replace('{version}', data.previous_version || previous || '')
                    .replace('{error}', data.last_error || tr('updates.install.noReason', 'not reported')));
                return;
            }
            if (phase === 'failed_unrecoverable') {
                finish('failed', tr('updates.install.unrecoverable',
                    'The update failed and the previous version did not come back on its own: {error}. The network still works. Restart the router, or run "rc-service gadnet start" on its console.')
                    .replace('{error}', data.last_error || tr('updates.install.noReason', 'not reported')));
                return;
            }
            if (wanted && running === wanted && (phase === 'idle' || phase === 'committed')) {
                moveToStep(UPDATE_STEPS.length - 1, parseServerTime(data.phase_since));
                if (opts && opts.rollback) {
                    finish('success', tr('updates.rollback.done', 'Release {version} restored. Automatic updates are paused.').replace('{version}', wanted));
                    return;
                }
                if (data.reboot_pending && data.reboot_at) {
                    awaitingReboot = true;
                    const left = parseServerTime(data.reboot_at) - Date.now();
                    ui.note.textContent = tr('updates.install.rebootIn',
                        'Update installed. The router restarts in {time} to finish it - every device loses its connection for about two minutes.')
                        .replace('{time}', _fmtDuration(Math.max(0, left)));
                    renderSteps('running');
                    return;
                }
                if (data.reboot_pending) {
                    if (data.auto_reboot) {
                        awaitingReboot = true;
                        ui.note.textContent = tr('updates.install.rebootSoon',
                            'Update installed. The router restarts shortly to finish it.');
                        return;
                    }
                    finish('success', tr('updates.install.rebootManual',
                        'Update installed. Restart the router to finish it - automatic restarts are off.'));
                    return;
                }
                finish('success', tr('updates.install.done',
                    'Update installed. The router now runs {version}. Reloading…').replace('{version}', wanted));
                return;
            }
            if (phase === 'idle' || phase === 'pending_approval' || phase === 'verified') {
                finish('failed', data.last_error
                    ? tr('updates.applyRefused', 'The update was not installed: {error}').replace('{error}', data.last_error)
                    : tr('updates.applyEndedNoRestart',
                        'The update ended without restarting the interface. Check the update status below.'));
            }
        }

        renderSteps('running');
        tickClock();
        poll();
        _updateViewTimers.push(setInterval(tickClock, 1000));
        _updateViewTimers.push(setInterval(poll, UPDATE_POLL_MS));
    }

    const REBOOT_POLL_MS = 3000;
    const REBOOT_SLOW_AFTER_MS = 10 * 60 * 1000;

    function _followReboot(ui) {
        setPowerMaintenance(true);
        const since = Date.now();
        ui.title.textContent = tr('updates.install.rebootingTitle', 'The router is restarting');
        ui.note.textContent = tr('updates.install.rebootingNote',
            'The update is installed. Every device is offline for about two minutes; this page reloads when the router is back.');
        ui.list.querySelectorAll('.update-install__step').forEach((li) => {
            li.classList.remove('is-active', 'is-failed');
            li.classList.add('is-done');
            li.removeAttribute('aria-current');
        });
        const tick = () => {
            ui.timer.textContent = tr('updates.install.elapsed', 'Elapsed: {time}')
                .replace('{time}', _fmtDuration(Date.now() - since));
            if (Date.now() - since > REBOOT_SLOW_AFTER_MS) ui.actions.classList.remove('hidden');
        };
        tick();
        _updateViewTimers.push(setInterval(tick, 1000));
        const timer = setInterval(async () => {
            try {
                const res = await fetch('/api/restart-status?_=' + Date.now(), { credentials: 'same-origin', cache: 'no-store' });
                if (!res.ok || res.headers.get('X-Served-By')) return;
                const data = await res.json().catch(() => null);
                const ready = data && data.redirect_ready && !data.restart_in_progress
                    && (data.internet_ready === undefined || data.internet_ready);
                if (!ready) return;
                clearInterval(timer);
                setPowerMaintenance(false);
                window.location.reload();
            } catch (e) { }
        }, REBOOT_POLL_MS);
        _updateViewTimers.push(timer);
    }

    function isOpen() {
        return Boolean(document.getElementById('update-install-overlay'));
    }

    window.GadnetUpdateInstall = { show, isOpen };
})();
