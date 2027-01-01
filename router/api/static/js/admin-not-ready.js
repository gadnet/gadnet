(function () {
    'use strict';

    var READINESS_URL = '/admin/api/system/readiness';
    var HEAL_URL = '/admin/api/system/readiness/heal';
    var RESTART_URL = '/admin/api/system/control/restart-app';
    var FINALIZE_URL = '/registration/certificate/finalize-setup';
    var HANDOVER_URL = '/registration/certificate/service-restarting';
    var RESTART_STATUS_URL = '/api/restart-status';
    var POLL_MS = 5000;
    var RESTARTING_POLL_MS = 2000;
    var RESTART_POLL_MS = 3000;
    var RESTART_MAX_MS = 300000;

    var i18n = { titles: {}, status: {} };
    var state = { busy: false, pid: null, timer: null, last: null };

    function readJson(id) {
        var el = document.getElementById(id);
        if (!el) return null;
        try { return JSON.parse(el.textContent || 'null'); } catch (_e) { return null; }
    }

    function text(key) {
        return (i18n.status && i18n.status[key]) || key;
    }

    function titleFor(issue) {
        var titles = i18n.titles || {};
        if (issue.detail === 'certificate_not_installed' && titles.certificate_not_installed) {
            return titles.certificate_not_installed;
        }
        var base = String(issue.code || '').split(':')[0];
        return titles[base] || issue.code;
    }

    function setStatus(message) {
        var el = document.getElementById('readiness-status');
        if (el) el.textContent = message;
    }

    function showMessage(message, kind) {
        var el = document.getElementById('readiness-message');
        if (!el) return;
        el.textContent = message;
        el.className = 'portal-info-box portal-info-box--' + (kind || 'info');
        el.hidden = !message;
    }

    function render(readiness) {
        var list = document.getElementById('readiness-list');
        if (!list || !readiness) return;
        state.pid = readiness.process_pid;
        state.last = readiness;
        list.textContent = '';
        (readiness.issues || []).forEach(function (issue) {
            var li = document.createElement('li');
            li.className = 'readiness-item';
            var img = document.createElement('img');
            img.src = '/static/images/icons/24/' + (issue.blocking ? 'alert-triangle' : 'info') + '.png';
            img.alt = '';
            img.className = 'icon-png';
            var body = document.createElement('div');
            var strong = document.createElement('strong');
            strong.textContent = titleFor(issue);
            body.appendChild(strong);
            if (issue.detail && issue.detail !== 'certificate_not_installed') {
                var detail = document.createElement('span');
                detail.className = 'readiness-detail';
                detail.textContent = issue.detail;
                body.appendChild(detail);
            }
            li.appendChild(img);
            li.appendChild(body);
            list.appendChild(li);
        });
        var heal = healFor(readiness);
        var wizard = document.getElementById('readiness-wizard');
        if (wizard) wizard.hidden = heal !== 'wizard';
        var healBtn = document.getElementById('readiness-heal');
        if (healBtn) healBtn.hidden = !(heal === 'finalize' || heal === 'restart');
        var onlyRestarting = isOnlyRestarting(readiness);
        setFrame(onlyRestarting);
        if (readiness.restart_in_progress) {
            setStatus(text('restarting'));
        } else if (!readiness.ready) {
            setStatus(text('blocked'));
        }
        schedulePoll(onlyRestarting ? RESTARTING_POLL_MS : POLL_MS);
    }

    function isOnlyRestarting(readiness) {
        var blocking = (readiness.issues || []).filter(function (i) { return i.blocking; });
        return blocking.length === 1 && blocking[0].code === 'restart_in_progress';
    }

    function setFrame(onlyRestarting) {
        var frame = document.getElementById('readiness-frame');
        if (!frame) return;
        frame.className = 'portal-info-box ' + (onlyRestarting ? 'portal-info-box--info' : 'portal-info-box--warning');
        var title = document.getElementById('readiness-frame-title');
        var body = document.getElementById('readiness-frame-text');
        if (title) title.textContent = text(onlyRestarting ? 'frame_restarting_title' : 'frame_blocked_title');
        if (body) body.textContent = text(onlyRestarting ? 'frame_restarting_text' : 'frame_blocked_text');
    }

    function schedulePoll(ms) {
        if (state.timer) window.clearInterval(state.timer);
        state.timer = window.setInterval(poll, ms);
    }

    function healFor(readiness) {
        var blocking = (readiness.issues || []).filter(function (i) { return i.blocking; });
        if (blocking.some(function (i) { return i.heal === 'wizard'; })) return 'wizard';
        var found = blocking.filter(function (i) {
            return i.heal === 'finalize' || i.heal === 'restart';
        });
        return found.length ? found[0].heal : 'none';
    }

    function readCsrf() {
        var m = document.cookie.match(/(?:^|;\s*)__Host-csrf_token=([^;]+)/)
            || document.cookie.match(/(?:^|;\s*)csrf_token=([^;]+)/);
        return m ? decodeURIComponent(m[1]) : '';
    }

    function freshCsrf() {
        return fetch('/auth/csrf-token', { credentials: 'same-origin', cache: 'no-store' })
            .then(function (r) { return r.ok ? r.json() : {}; })
            .then(function (b) { return (b && b.csrf_token) || readCsrf(); })
            .catch(function () { return readCsrf(); });
    }

    function adminPost(url) {
        var send = function (token) {
            var headers = { 'Content-Type': 'application/json', 'Accept': 'application/json' };
            if (token) headers['X-CSRF-Token'] = token;
            return fetch(url, {
                method: 'POST', credentials: 'same-origin', headers: headers, body: '{}'
            });
        };
        return send(readCsrf()).then(function (resp) {
            return resp.status === 403 ? freshCsrf().then(send) : resp;
        });
    }

    function fetchReadiness() {
        return fetch(READINESS_URL, {
            credentials: 'same-origin', cache: 'no-store', headers: { 'Accept': 'application/json' }
        }).then(function (r) {
            if (!r.ok) throw new Error('readiness ' + r.status);
            return r.json();
        });
    }

    function openDashboard() {
        setStatus(text('ready'));
        window.location.replace('/admin/');
    }

    function poll() {
        if (state.busy) return;
        fetchReadiness().then(function (readiness) {
            render(readiness);
            if (readiness.ready) {
                openDashboard();
                return;
            }
            maybeAutoHeal(readiness);
        }).catch(function () {
            setStatus(text('offline'));
        });
    }

    function autoHealKey() {
        return 'gadnet-autoheal-' + String(state.pid || 'unknown');
    }

    function maybeAutoHeal(readiness) {
        var heal = healFor(readiness);
        if (readiness.restart_in_progress || (heal !== 'finalize' && heal !== 'restart')) return;
        try {
            if (sessionStorage.getItem(autoHealKey())) return;
            sessionStorage.setItem(autoHealKey(), '1');
        } catch (_e) { }
        runHeal(heal);
    }

    function runHeal(heal) {
        if (state.busy) return;
        state.busy = true;
        showMessage('', 'info');
        setStatus(text(heal === 'finalize' ? 'healing_finalize' : 'healing_restart'));
        adminPost(HEAL_URL).then(function (resp) {
            return resp.json().catch(function () { return {}; }).then(function (claim) {
                if (resp.status === 429) throw new Error('cap');
                if (!resp.ok || !claim.allowed) throw new Error('claim ' + resp.status);
                return claim.heal === 'finalize' ? runFinalize() : runRestart();
            });
        }).catch(function (err) {
            state.busy = false;
            if (err && err.message === 'cap') {
                showMessage(text('cap_reached'), 'warning');
            } else {
                showMessage(text('heal_failed') + ' ' + (err && err.message ? err.message : ''), 'error');
            }
        });
    }

    function runFinalize() {
        return fetch(FINALIZE_URL, {
            method: 'POST',
            credentials: 'same-origin',
            headers: { 'Content-Type': 'application/json', 'Accept': 'application/json' },
            body: '{}'
        }).then(function (resp) {
            return resp.json().catch(function () { return {}; }).then(function (body) {
                if (resp.ok) {
                    window.location.href = HANDOVER_URL;
                    return;
                }
                if (resp.status === 409 && body && body.error === 'certificate_not_verified') {
                    state.busy = false;
                    var wizard = document.getElementById('readiness-wizard');
                    if (wizard) wizard.hidden = false;
                    showMessage(i18n.titles.certificate_not_installed || body.message, 'warning');
                    return;
                }
                throw new Error('finalize-setup ' + resp.status);
            });
        });
    }

    function runRestart() {
        var oldPid = state.pid;
        return adminPost(RESTART_URL).then(function (resp) {
            if (resp.status !== 202 && !resp.ok) throw new Error('restart-app ' + resp.status);
            setStatus(text('restarting'));
            waitForNewInstance(oldPid, Date.now());
        });
    }

    function waitForNewInstance(oldPid, startedAt) {
        if (Date.now() - startedAt > RESTART_MAX_MS) {
            state.busy = false;
            showMessage(text('cap_reached'), 'warning');
            return;
        }
        fetch(RESTART_STATUS_URL, { cache: 'no-store', credentials: 'same-origin' })
            .then(function (r) { return r.ok ? r.json() : null; })
            .then(function (s) {
                if (s && s.handover_ready && s.startup_pid && s.startup_pid !== oldPid) {
                    state.busy = false;
                    openDashboard();
                    return;
                }
                window.setTimeout(function () { waitForNewInstance(oldPid, startedAt); }, RESTART_POLL_MS);
            })
            .catch(function () {
                window.setTimeout(function () { waitForNewInstance(oldPid, startedAt); }, RESTART_POLL_MS);
            });
    }

    function bind(id, handler) {
        var el = document.getElementById(id);
        if (el) el.addEventListener('click', handler);
    }

    function init() {
        i18n = readJson('readiness-i18n') || i18n;
        var initial = readJson('readiness-data');
        if (initial) {
            render(initial);
            maybeAutoHeal(initial);
        }
        bind('readiness-recheck', function () { setStatus(text('checking')); poll(); });
        bind('readiness-restart', function () { runHeal('restart'); });
        bind('readiness-heal', function () {
            runHeal(state.last ? healFor(state.last) : 'restart');
        });
        if (!state.timer) schedulePoll(POLL_MS);
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
