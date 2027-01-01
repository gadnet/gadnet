'use strict';

(function () {
    const main = document.querySelector('main.portal-container');
    if (!main) return;
    const d = main.dataset;
    const msg = {
        none: d.msgNone,
        noRoles: d.msgNoRoles,
        end: d.msgEnd,
        endLabel: d.msgEndLabel,
        thisDevice: d.msgThisDevice,
        endTitle: d.msgEndTitle,
        endBody: d.msgEndBody,
        endCurrent: d.msgEndCurrent,
        endConfirm: d.msgEndConfirm,
        cancel: d.msgCancel,
        ended: d.msgEnded,
        loadFailed: d.msgLoadFailed,
        endFailed: d.msgEndFailed,
        network: d.msgNetwork,
        sent: d.msgSent,
        already: d.msgAlready,
        sendFailed: d.msgSendFailed,
        noRequests: d.msgNoRequests,
        pending: d.msgStatusPending,
        approved: d.msgStatusApproved,
        expired: d.msgStatusExpired,
        denied: d.msgStatusDenied,
        signoutTitle: d.msgSignoutTitle,
        signoutBody: d.msgSignoutBody,
        signout: d.msgSignout
    };
    const errorText = {
        invalid_domain: d.msgErrInvalidDomain,
        rate_limited: d.msgErrRateLimited
    };
    const useCsrf = d.csrf !== '0';
    const signInUrl = d.signInUrl || '/auth/login';
    const POLL_MS = 20000;

    const loadError = document.getElementById('member-load-error');
    let pollTimer = null;

    function showMessage(box, text) {
        if (box.textContent === text) return;
        box.textContent = text;
        box.classList.toggle('show', Boolean(text));
    }

    function say(region, role, text = '') {
        for (const box of region.querySelectorAll('.portal-message')) {
            showMessage(box, box.getAttribute('role') === role ? text : '');
        }
    }

    function fill(template, name, value) {
        return (template || '').replace(`%(${name})s`, value);
    }

    function item(text) {
        const li = document.createElement('li');
        const span = document.createElement('span');
        span.textContent = text;
        li.appendChild(span);
        return li;
    }

    function done(el) {
        if (el) el.setAttribute('aria-busy', 'false');
    }

    function refusalText(data, fallback) {
        if (!data || typeof data !== 'object') return fallback;
        if (data.error && errorText[data.error]) return errorText[data.error];
        if (typeof data.detail === 'string') return data.detail;
        if (data.detail && typeof data.detail.message === 'string') return data.detail.message;
        if (typeof data.message === 'string') return data.message;
        return fallback;
    }

    function goToSignIn() {
        const back = location.pathname + location.search;
        location.assign(`${signInUrl}?redirect=${encodeURIComponent(back)}`);
    }

    async function csrfToken() {
        if (!useCsrf) return '';
        try {
            const r = await fetch('/auth/csrf-token', { credentials: 'same-origin' });
            if (!r.ok) return '';
            const data = await r.json();
            return data.csrf_token || '';
        } catch (_) {
            return '';
        }
    }

    let refreshing = null;

    function refreshSession() {
        if (!refreshing) {
            refreshing = fetch('/auth/refresh', {
                method: 'POST',
                credentials: 'same-origin',
                headers: { 'Content-Type': 'application/json', 'Accept': 'application/json' },
                body: '{}'
            })
                .then(r => r.ok)
                .catch(() => false)
                .finally(() => { refreshing = null; });
        }
        return refreshing;
    }

    async function api(url, { method = 'GET', body } = {}) {
        const send = async () => {
            const headers = { 'Accept': 'application/json' };
            if (body !== undefined) headers['Content-Type'] = 'application/json';
            if (method !== 'GET') {
                const token = await csrfToken();
                if (token) headers['X-CSRF-Token'] = token;
            }
            return fetch(url, {
                method,
                credentials: 'same-origin',
                headers,
                body: body === undefined ? undefined : JSON.stringify(body)
            });
        };
        let r = await send();
        if (r.status === 401 && await refreshSession()) {
            r = await send();
        }
        if (r.status === 401) {
            goToSignIn();
        }
        const data = await r.json().catch(() => ({}));
        return { ok: r.ok, status: r.status, data };
    }

    async function confirmAction(title, body, confirmText, trigger) {
        let ok;
        if (window.DOMBuilder && typeof window.DOMBuilder.confirm === 'function') {
            ok = await window.DOMBuilder.confirm(title, body, {
                confirmText,
                cancelText: msg.cancel,
                type: 'warning'
            });
        } else {
            ok = window.confirm(`${title}\n\n${body}`);
        }
        if (trigger && document.contains(trigger)) trigger.focus();
        return ok;
    }

    async function endSession(session, isCurrent, trigger) {
        const feedback = trigger.closest('.member-section').querySelector('.member-session-feedback');
        const where = session.ip_address || session.device_mac || '?';
        const body = isCurrent ? msg.endCurrent : fill(msg.endBody, 'where', where);
        if (!await confirmAction(msg.endTitle, body, msg.endConfirm, trigger)) return;
        say(feedback);
        try {
            const r = await api(
                `/member/api/sessions/${encodeURIComponent(session.device_mac)}/end`,
                { method: 'POST' }
            );
            if (!r.ok) {
                say(feedback, 'alert', refusalText(r.data, msg.endFailed));
                return;
            }
            say(feedback, 'status', msg.ended);
            await load();
        } catch (_) {
            say(feedback, 'alert', msg.network);
        }
    }

    const M = (() => {
        try {
            const node = document.getElementById('member-msgs');
            return node ? JSON.parse(node.textContent) : {};
        } catch (_) {
            return {};
        }
    })();
    const ACCESS_NAMES = {
        admin: M.accessAdmin,
        operator: M.accessOperator,
        user: M.accessUser,
        viewer: M.accessViewer
    };
    const KEY_NAMES = { tpm: M.keyTpm, keystore: M.keyKeystore, software: M.keySoftware };
    const LAN_REASONS = {
        offline: M.lanOffline,
        disabled: M.lanDisabled,
        expired: M.lanExpired,
        unknown: M.lanUnknown
    };
    const PLATFORM_NAMES = { android: 'Android', windows: 'Windows' };
    const ME_REFRESH_MS = 30000;

    function fillAll(template, values) {
        let out = template || '';
        Object.entries(values).forEach(([key, value]) => {
            out = out.split(`%(${key})s`).join(value === undefined || value === null ? '' : String(value));
        });
        return out;
    }

    function el(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined && text !== null) node.textContent = text;
        return node;
    }

    function icon(name) {
        const safe = /^[a-z0-9-]{1,40}$/.test(name || '') ? name : 'help-circle';
        const img = document.createElement('img');
        img.src = `/static/images/icons/24/${safe}.png`;
        img.alt = '';
        img.width = 24;
        img.height = 24;
        img.className = 'icon-png';
        return img;
    }

    function badge(text, kind) {
        return el('span', `member-badge${kind ? ` member-badge--${kind}` : ''}`, text);
    }

    function fact(dl, label, value) {
        if (value === undefined || value === null || value === '') return;
        const row = el('div', 'member-fact');
        row.append(el('dt', '', label), el('dd', '', value));
        dl.appendChild(row);
    }

    function normMac(mac) {
        return String(mac || '').toLowerCase().replace(/-/g, ':');
    }

    function sizeText(bytes) {
        const n = Number(bytes);
        return Number.isFinite(n) && n > 0 ? `${(n / 1048576).toFixed(1)} MB` : '';
    }

    function endButton(session, label, isCurrent) {
        const btn = el('button', 'portal-btn portal-btn--link', msg.end);
        btn.type = 'button';
        btn.setAttribute('aria-label', fill(msg.endLabel, 'where', label));
        btn.addEventListener('click', () => endSession(session, isCurrent, btn));
        return btn;
    }

    function renderAccount(data) {
        const acc = data.account && data.account.available ? data.account : null;
        const dl = document.getElementById('member-account');
        dl.replaceChildren();
        fact(dl, M.name, data.display_name);
        fact(dl, M.username, data.username);
        if (acc) {
            fact(dl, M.access, (acc.access_roles || []).map(r => ACCESS_NAMES[r] || r).join(', '));
        }
        const roles = acc ? acc.roles : data.roles;
        fact(dl, M.roles, (roles || []).length ? roles.map(r => r.name).join(', ') : msg.noRoles);
        const count = acc ? (acc.passkeys || []).length : (data.passkey_count || 0);
        const lastUse = acc && acc.last_passkey_use ? when(acc.last_passkey_use) : '';
        fact(dl, M.passkeys, count
            ? fillAll(lastUse ? M.passkeyCount : M.passkeyNever, { n: count, time: lastUse })
            : msg.none);
        if (acc && (acc.certificates || []).length) {
            const cert = acc.certificates[0];
            fact(dl, M.certificate, cert.expires_at ? fill(M.certValid, 'time', when(cert.expires_at)) : '-');
        }
        if (acc && acc.created_at) fact(dl, M.since, when(acc.created_at));
        done(dl);

        const list = document.getElementById('member-restrictions');
        list.replaceChildren();
        const r = acc && acc.restrictions;
        if (r) {
            if (r.browser_only_default) list.appendChild(item(M.restrictBrowserOnly));
            if (r.session_hours) list.appendChild(item(fill(M.restrictSession, 'hours', r.session_hours)));
            if (r.has_schedule) list.appendChild(item(M.restrictSchedule));
            if (r.guardian_ask) list.appendChild(item(M.restrictGuardian));
        }
        list.hidden = !list.children.length;
    }

    function sessionLine(s, dev) {
        const since = s.login_time ? when(s.login_time) : '';
        let text;
        if (s.mine) text = fill(M.sessionMine, 'time', since);
        else if (s.who) text = fillAll(M.sessionOther, { who: s.who, time: since });
        else text = fill(M.sessionSomeone, 'time', since);
        if (s.expires_at) text += ` (${fill(M.sessionUntil, 'time', when(s.expires_at))})`;
        const li = item(text);
        if (s.mine && s.device_mac) {
            const label = dev.name || dev.ip || s.device_mac;
            li.appendChild(endButton(
                { device_mac: s.device_mac, ip_address: dev.ip },
                label,
                Boolean(dev.this_device)
            ));
        }
        return li;
    }

    function deviceCard(dev, tag) {
        const card = el(tag || 'li', `member-card${dev.this_device ? ' member-card--here' : ''}`);
        const head = el('div', 'member-card-head');
        head.appendChild(icon(dev.icon));
        head.appendChild(el('span', 'member-card-title', dev.name || dev.ip || ''));
        card.appendChild(head);

        const meta = [];
        if (dev.zone_name) meta.push(fill(M.zone, 'zone', dev.zone_name));
        if (dev.ip) meta.push(fill(M.address, 'ip', dev.ip));
        if (meta.length) card.appendChild(el('p', 'member-card-meta', meta.join(' · ')));

        const badges = el('div', 'member-badges');
        if (dev.online !== undefined) {
            let state = dev.online ? M.online : M.offline;
            if (!dev.online && dev.last_seen) state += `, ${fill(M.lastSeen, 'time', when(dev.last_seen))}`;
            badges.appendChild(badge(state, dev.online ? 'ok' : 'off'));
        }
        if (dev.this_device) badges.appendChild(badge(M.thisDevice, 'plain'));
        if (dev.browser_only) badges.appendChild(badge(M.browserOnly, 'warn'));
        if (dev.browser_active) badges.appendChild(badge(M.browserActive, 'ok'));
        if (badges.children.length) card.appendChild(badges);

        if ((dev.sessions || []).length) {
            const ul = el('ul', 'member-card-sessions');
            dev.sessions.forEach(s => ul.appendChild(sessionLine(s, dev)));
            card.appendChild(ul);
        }
        return card;
    }

    function renderHere(data) {
        const box = document.getElementById('member-here');
        box.replaceChildren();
        const here = data.this_device;
        if (!here || !here.name) {
            box.appendChild(el('p', 'member-muted', M.hereUnknown));
            if (data.current_ip) box.appendChild(el('p', 'member-card-meta', fill(M.address, 'ip', data.current_ip)));
            if (here && here.browser_active) box.appendChild(el('p', '', M.browserHere));
        } else {
            box.appendChild(deviceCard(here.owned ? { ...here, sessions: [] } : here, 'div'));
            if (!here.owned) box.appendChild(el('p', 'member-muted', M.hereNotYours));
        }
        done(box);
    }

    function renderDevices(data) {
        const list = document.getElementById('member-devices');
        list.replaceChildren();
        const owned = new Set();
        if (data.devices_available === false) {
            (data.devices || []).forEach(mac => {
                owned.add(normMac(mac));
                list.appendChild(item(mac));
            });
            list.appendChild(item(M.devicesUnavailable));
        } else {
            (data.devices_detail || []).forEach(dev => {
                owned.add(normMac(dev.mac));
                list.appendChild(deviceCard(dev));
            });
            if (!list.children.length) list.appendChild(el('li', 'member-muted', M.noDevices));
        }
        done(list);

        const sessions = document.getElementById('member-sessions');
        sessions.replaceChildren();
        (data.sessions || []).forEach(s => {
            if (owned.has(normMac(s.device_mac))) return;
            const isCurrent = Boolean(data.current_ip) && s.ip_address === data.current_ip;
            const where = s.ip_address || '?';
            const label = isCurrent ? `${where} (${msg.thisDevice})` : `${where} (${s.device_mac})`;
            const li = item(label);
            li.appendChild(endButton(s, label, isCurrent));
            sessions.appendChild(li);
        });
        if (!sessions.children.length) sessions.appendChild(item(msg.none));
        done(sessions);
    }

    function subject(r) {
        return r.target && r.target_type && r.target_type !== 'domain' ? `${r.target} (${r.domain})` : r.domain;
    }

    function renderGrants(data) {
        const section = document.getElementById('member-grants-section');
        const list = document.getElementById('member-grants');
        list.replaceChildren();
        (data.grants || []).forEach(g => {
            const until = g.until ? ` - ${fill(M.grantUntil, 'time', when(g.until))}` : '';
            list.appendChild(item(`${subject(g)}${until}`));
        });
        section.hidden = !list.children.length;
    }

    function render(data) {
        renderAccount(data);
        renderHere(data);
        renderDevices(data);
        renderGrants(data);
    }

    let lastMe = '';
    let meTimer = null;

    function scheduleMe() {
        clearTimeout(meTimer);
        meTimer = null;
        if (document.visibilityState === 'visible') meTimer = setTimeout(load, ME_REFRESH_MS);
    }

    async function load() {
        try {
            const r = await api('/member/api/me');
            if (r.status === 401) return;
            if (!r.ok) {
                showMessage(loadError, msg.loadFailed);
                return;
            }
            showMessage(loadError, '');
            const signature = JSON.stringify(r.data);
            if (signature !== lastMe) {
                lastMe = signature;
                render(r.data);
            }
        } catch (_) {
            showMessage(loadError, msg.network);
        } finally {
            scheduleMe();
        }
    }

    function policyFacts(policy) {
        const box = document.createDocumentFragment();
        box.appendChild(el('h4', 'member-list-heading', M.policyHeading));
        if (!policy || !policy.available) {
            box.appendChild(el('p', 'member-muted', M.policyUnavailable));
            return box;
        }
        const dl = el('dl', 'member-facts');
        const onOff = v => (v ? M.on : M.off);
        const num = v => Number(v || 0).toLocaleString(document.documentElement.lang || undefined);
        fact(dl, M.safeSearch, onOff(policy.safe_search));
        fact(dl, M.categories, (policy.blocked_categories || []).length
            ? policy.blocked_categories.map(c => String(c).replace(/_/g, ' ')).join(', ')
            : msg.none);
        fact(dl, M.blockedSites, num(policy.blocked_sites));
        fact(dl, M.allowedSites, num(policy.allowed_sites));
        if (policy.keywords) fact(dl, M.keywords, num(policy.keywords));
        if (policy.url_patterns) fact(dl, M.urlPatterns, num(policy.url_patterns));
        if (policy.youtube) fact(dl, M.youtube, num(policy.youtube));
        if (policy.social_handles) fact(dl, M.social, num(policy.social_handles));
        if ((policy.lists || []).length) fact(dl, M.lists, policy.lists.join(', '));
        fact(dl, M.contentBlocking, onOff(policy.content_blocking && policy.content_blocking.enabled));
        if (policy.exceptions) fact(dl, M.exceptions, num(policy.exceptions));
        fact(dl, M.gateway, onOff(policy.gateway));
        box.appendChild(dl);
        return box;
    }

    function installBlock(install, full) {
        const box = document.createDocumentFragment();
        if (!install || !install.available) return box;
        if (install.refused) {
            if (full) box.appendChild(el('p', 'member-muted', M.downloadRefused));
            return box;
        }
        const actions = el('div', 'member-actions');
        if (full) {
            box.appendChild(el('h4', 'member-list-heading', M.getBrowser));
            if (install.platform === 'ios') box.appendChild(el('p', 'member-muted', M.iosNone));
            const apps = install.apps || {};
            const names = Object.keys(apps).sort((a, b) =>
                (b === install.platform) - (a === install.platform));
            names.forEach(name => {
                const app = apps[name];
                const link = el('a', name === install.platform ? 'portal-btn' : 'portal-btn portal-btn--link',
                    fill(M.download, 'platform', PLATFORM_NAMES[name] || name));
                link.href = app.url;
                const meta = fillAll(M.downloadMeta, { version: app.version || '?', size: sizeText(app.size) });
                link.title = meta;
                actions.appendChild(link);
            });
            if (!names.length) box.appendChild(el('p', 'member-muted', M.noInstallers));
            if (names.length && install.setup_uri && PLATFORM_NAMES[install.platform]) {
                const pair = el('a', 'portal-btn portal-btn--link', M.openInApp);
                pair.href = install.setup_uri;
                actions.appendChild(pair);
            }
        }
        if (install.onboarding_url) {
            const all = el('a', 'portal-btn portal-btn--link', M.allDownloads);
            all.href = install.onboarding_url;
            actions.appendChild(all);
        }
        box.appendChild(actions);
        return box;
    }

    function renderBrowser(data) {
        const box = document.getElementById('member-browser');
        box.replaceChildren();
        const browser = data.browser;
        if (!browser || !browser.available) {
            box.appendChild(el('p', 'member-muted', M.browserUnavailable));
            box.appendChild(installBlock(data.install, true));
            done(box);
            return;
        }
        const paired = browser.paired || [];
        let status = M.browserNone;
        if (browser.browser_here) status = M.browserHere;
        else if (paired.length) status = M.browserNotHere;
        box.appendChild(el('p', '', status));

        if (paired.length) {
            box.appendChild(el('h4', 'member-list-heading', M.browserPaired));
            const ul = el('ul', 'member-cards');
            paired.forEach(b => {
                const card = el('li', `member-card${b.on_this_device ? ' member-card--here' : ''}`);
                const head = el('div', 'member-card-head');
                head.appendChild(icon('globe'));
                head.appendChild(el('span', 'member-card-title', b.device_label || M.browserUnnamed));
                card.appendChild(head);
                const meta = [];
                if (b.created_at) meta.push(fill(M.pairedSince, 'time', when(b.created_at)));
                if (KEY_NAMES[b.key_protection]) meta.push(KEY_NAMES[b.key_protection]);
                if (meta.length) card.appendChild(el('p', 'member-card-meta', meta.join(' · ')));
                const badges = el('div', 'member-badges');
                let state = b.online ? M.online : M.offline;
                if (!b.online && b.last_seen_at) state += `, ${fill(M.lastSeen, 'time', when(b.last_seen_at))}`;
                badges.appendChild(badge(state, b.online ? 'ok' : 'off'));
                if (b.on_this_device) badges.appendChild(badge(M.thisDevice, 'plain'));
                card.appendChild(badges);
                ul.appendChild(card);
            });
            box.appendChild(ul);
        }
        box.appendChild(installBlock(data.install, !paired.length));
        box.appendChild(policyFacts(browser.policy));
        done(box);
    }

    function renderLan(data) {
        const section = document.getElementById('member-lan-section');
        const list = document.getElementById('member-lan');
        const lan = data.lan_resources;
        list.replaceChildren();
        const items = lan && lan.available ? lan.items || [] : [];
        items.forEach(res => {
            const card = el('li', 'member-card');
            const head = el('div', 'member-card-head');
            head.appendChild(icon(res.icon || 'server'));
            head.appendChild(el('span', 'member-card-title', res.label));
            card.appendChild(head);
            const meta = [fillAll(M.lanService, { service: String(res.service || '').toUpperCase(), port: res.port })];
            if (res.device) meta.push(fill(M.lanOn, 'device', res.device));
            if (res.expires_at) meta.push(fill(M.lanUntil, 'time', when(res.expires_at)));
            card.appendChild(el('p', 'member-card-meta', meta.join(' · ')));
            const badges = el('div', 'member-badges');
            badges.appendChild(res.available
                ? badge(M.lanAvailable, 'ok')
                : badge(LAN_REASONS[res.reason] || M.lanUnavailable, 'off'));
            card.appendChild(badges);
            list.appendChild(card);
        });
        if (items.length && lan && !lan.enabled) list.appendChild(el('li', 'member-muted', M.lanRemoteOff));
        section.hidden = !items.length;
    }

    async function loadBrowser() {
        try {
            const r = await api('/member/api/browser');
            if (r.status === 401) return;
            if (!r.ok) {
                renderBrowser({});
                return;
            }
            renderBrowser(r.data);
            renderLan(r.data);
        } catch (_) {
            renderBrowser({});
        }
    }

    function when(iso) {
        const date = new Date(iso);
        if (Number.isNaN(date.getTime())) return '';
        try {
            return date.toLocaleString(document.documentElement.lang || undefined, {
                dateStyle: 'medium',
                timeStyle: 'short'
            });
        } catch (_) {
            return date.toLocaleString();
        }
    }

    function statusText(r) {
        if (r.status === 'approved') {
            const until = r.granted_until ? when(r.granted_until) : '';
            const over = r.granted_until && new Date(r.granted_until).getTime() <= Date.now();
            return fill(over ? msg.expired : msg.approved, 'time', until);
        }
        return r.status === 'denied' ? msg.denied : msg.pending;
    }

    const POLL_MAX_MS = 300000;
    const POLL_MAX_FAILURES = 6;
    let pollFailures = 0;

    function schedulePoll(anyPending) {
        clearTimeout(pollTimer);
        pollTimer = null;
        if (!anyPending || document.visibilityState !== 'visible') return;
        if (pollFailures >= POLL_MAX_FAILURES) return;
        const delay = Math.min(POLL_MS * 2 ** pollFailures, POLL_MAX_MS);
        pollTimer = setTimeout(loadUnlocks, delay);
    }

    function pollFailed() {
        pollFailures += 1;
        schedulePoll(true);
    }

    let lastUnlocks = '';

    async function loadUnlocks() {
        const list = document.getElementById('member-unlocks');
        if (!list) return;
        let requests;
        try {
            const r = await api('/member/api/unlock-requests');
            if (!r.ok) {
                pollFailed();
                return;
            }
            requests = (r.data.requests || []).slice(0, 10);
        } catch (_) {
            pollFailed();
            return;
        }
        pollFailures = 0;
        const lines = requests.map(req => `${subject(req)} - ${statusText(req)}`);
        const signature = lines.join('\n');
        if (signature !== lastUnlocks || !list.children.length) {
            lastUnlocks = signature;
            list.replaceChildren();
            lines.forEach(line => list.appendChild(item(line)));
            if (!lines.length) list.appendChild(item(msg.noRequests));
        }
        done(list);
        schedulePoll(requests.some(req => req.status === 'pending'));
    }

    document.addEventListener('visibilitychange', () => {
        if (document.visibilityState === 'visible') {
            pollFailures = 0;
            loadUnlocks();
            load();
        } else {
            clearTimeout(pollTimer);
            pollTimer = null;
            clearTimeout(meTimer);
            meTimer = null;
        }
    });

    const unlockDialog = document.getElementById('member-unlock-dialog');
    const unlockOpen = document.getElementById('member-unlock-open');
    unlockOpen.addEventListener('click', () => unlockDialog.showModal());
    unlockDialog.addEventListener('close', () => unlockOpen.focus());

    const unlockForm = document.getElementById('unlock-form');
    if (unlockForm) {
        unlockForm.addEventListener('submit', async (event) => {
            event.preventDefault();
            const submit = document.getElementById('unlock-submit');
            submit.disabled = true;
            say(unlockForm);
            try {
                const r = await api('/member/api/unlock-requests', {
                    method: 'POST',
                    body: {
                        domain: document.getElementById('unlock-domain').value.trim(),
                        reason: document.getElementById('unlock-reason').value
                    }
                });
                if (r.status === 401) return;
                if (!r.ok) {
                    say(unlockForm, 'alert', refusalText(r.data, msg.sendFailed));
                    return;
                }
                say(unlockForm, 'status', r.data.created ? msg.sent : msg.already);
                unlockForm.reset();
                await loadUnlocks();
            } catch (_) {
                say(unlockForm, 'alert', msg.network);
            } finally {
                submit.disabled = false;
            }
        });
    }

    const signOutForm = document.getElementById('sign-out-form');
    const signOut = document.getElementById('sign-out');
    if (signOutForm && signOut) {
        signOutForm.addEventListener('submit', async (event) => {
            event.preventDefault();
            if (await confirmAction(msg.signoutTitle, msg.signoutBody, msg.signout, signOut)) {
                signOutForm.submit();
            }
        });
    }

    load();
    loadBrowser();
    loadUnlocks();
})();
