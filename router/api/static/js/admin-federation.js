(function (global) {
    'use strict';

    const API = '/admin/api/federation';
    let i18n = {};
    let lastData = null;
    let editing = null;
    let draft = [];

    function tr(key, fallback) {
        return (i18n && i18n[key]) || fallback;
    }

    function $(id) {
        return document.getElementById(id);
    }

    function el(tag, text, className) {
        const node = document.createElement(tag);
        if (text !== undefined && text !== null) node.textContent = String(text);
        if (className) node.className = className;
        return node;
    }

    function clear(node) {
        while (node.firstChild) node.removeChild(node.firstChild);
    }

    function wireHelp() {
        const sheet = $('fed-help');
        const open = $('fed-help-btn');
        const backdrop = $('fed-help-backdrop');
        if (!sheet || !open) return;
        const show = (on) => {
            sheet.hidden = !on;
            if (backdrop) backdrop.hidden = !on;
            open.setAttribute('aria-expanded', on ? 'true' : 'false');
            document.body.style.overflow = on ? 'hidden' : '';
            if (on) $('fed-help-close').focus();
            else open.focus();
        };
        open.addEventListener('click', () => show(true));
        $('fed-help-close').addEventListener('click', () => show(false));
        if (backdrop) backdrop.addEventListener('click', () => show(false));
        sheet.addEventListener('keydown', (event) => {
            if (event.key === 'Escape') {
                event.preventDefault();
                show(false);
                return;
            }
            if (event.key !== 'Tab') return;
            const focusable = sheet.querySelectorAll('button, [href], pre');
            const first = focusable[0];
            const last = focusable[focusable.length - 1];
            if (event.shiftKey && document.activeElement === first) {
                event.preventDefault();
                last.focus();
            } else if (!event.shiftKey && document.activeElement === last) {
                event.preventDefault();
                first.focus();
            }
        });
        if (global.location.hash === '#how-it-works') show(true);
    }

    function group(fp) {
        return fp ? String(fp).replace(/(.{4})/g, '$1 ').trim() : '-';
    }

    function when(value) {
        if (!value) return '-';
        if (global.GadnetFormat && typeof global.GadnetFormat.dateTime === 'function') {
            return global.GadnetFormat.dateTime(value);
        }
        return new Date(value).toLocaleString();
    }

    function toast(kind, message) {
        if (global.Toast && typeof global.Toast[kind] === 'function') global.Toast[kind](message);
    }

    function send(method, path, payload) {
        if (!global.GadnetStepUp) return Promise.reject(new Error('step-up helper missing'));
        return global.GadnetStepUp.send(method, API + path, payload, { prompt: tr('step_up', '') });
    }

    function badge(text, variant) {
        return el('span', text, 'badge badge-sm badge-' + (variant || 'gray'));
    }

    function showJson(id, value) {
        const out = $(id);
        out.value = JSON.stringify(value, null, 2);
        out.hidden = false;
        out.focus();
        out.select();
        if (navigator.clipboard) {
            navigator.clipboard.writeText(out.value).then(
                () => toast('success', tr('copied', 'Copied.')),
                () => {}
            );
        }
    }

    function emptyRow(body, cols) {
        const row = el('tr');
        const cell = el('td', tr('none', 'None yet.'));
        cell.colSpan = cols;
        row.appendChild(cell);
        body.appendChild(row);
    }

    function removeButton(onClick) {
        const button = el('button', tr('remove', 'Remove'), 'btn btn-secondary btn-sm');
        button.type = 'button';
        button.addEventListener('click', async () => {
            const ask = global.GadnetStepUp && global.GadnetStepUp.confirmDialog;
            const ok = ask
                ? await ask(tr('confirm_remove', 'Remove?'), tr('remove', 'Remove'), tr('remove', 'Remove'), true)
                : false;
            if (ok) onClick().catch(() => {});
        });
        return button;
    }

    function fleetBadge(item) {
        return item.official ? badge(tr('official', 'Official GADNET'), 'green') : badge(tr('own_fleet', 'Fleet you trust'), 'blue');
    }

    function renderPassports(list) {
        const body = $('fed-passports-body');
        clear(body);
        if (!list.length) return emptyRow(body, 4);
        list.forEach((p) => {
            const row = el('tr');
            const fleet = el('td');
            fleet.appendChild(el('div', p.fleet_name || p.fleet_id));
            fleet.appendChild(p.fleet_name ? fleetBadge(p) : badge(tr('unknown_fleet', 'Fleet you do not trust'), 'yellow'));
            row.appendChild(fleet);
            const role = el('td');
            role.appendChild(badge(p.role === 'guest' ? tr('guest', 'Guest') : tr('member', 'Member'), p.role === 'guest' ? 'gray' : 'green'));
            row.appendChild(role);
            row.appendChild(el('td', when(p.not_after) + (p.expired ? ' (' + tr('expired', 'expired') + ')' : '')));
            const action = el('td');
            action.appendChild(removeButton(() => mutate('/passports/remove', { fingerprint: p.fleet_fingerprint }, 'removed')));
            row.appendChild(action);
            body.appendChild(row);
        });
    }

    function revocationState(crl) {
        if (!crl) return { label: tr('crl_missing', 'Not loaded'), tone: 'yellow', hint: tr('crl_missing_hint', '') };
        const detail = tr('list_fmt', 'No. {number}')
            .replace('{number}', crl.number)
            .replace('{next}', when(crl.next_update))
            .replace('{revoked}', crl.revoked);
        const stale = crl.next_update && Date.parse(crl.next_update) < Date.now();
        return stale
            ? { label: tr('crl_stale', 'Out of date'), tone: 'yellow', hint: detail }
            : { label: tr('crl_current', 'Current'), tone: 'green', hint: detail };
    }

    function renderFleets(list) {
        const body = $('fed-fleets-body');
        clear(body);
        if (!list.length) {
            body.appendChild(el('li', tr('none', 'None yet.'), 'form-hint federation-fleet-list__empty'));
            return;
        }
        list.forEach((f) => {
            const item = el('li', null, 'federation-fleet');
            const head = el('div', null, 'federation-fleet__head');
            const name = el('div', null, 'federation-fleet__name');
            name.appendChild(el('strong', f.name));
            name.appendChild(el('span', f.fleet_id, 'est-mono form-hint'));
            name.appendChild(fleetBadge(f));
            head.appendChild(name);
            if (!f.official) {
                head.appendChild(removeButton(() => mutate('/fleets/remove', { fingerprint: f.fingerprint }, 'removed')));
            }
            item.appendChild(head);
            const facts = el('dl', null, 'federation-fleet__facts');
            facts.appendChild(el('dt', tr('fleet_fp', 'Fingerprint')));
            facts.appendChild(el('dd', group(f.fingerprint), 'est-mono'));
            facts.appendChild(el('dt', tr('fleet_crl', 'Revocation list')));
            const state = revocationState(f.revocations);
            const crl = el('dd', null, 'federation-fleet__crl');
            crl.appendChild(badge(state.label, state.tone));
            if (state.hint) crl.appendChild(el('span', state.hint, 'form-hint'));
            facts.appendChild(crl);
            item.appendChild(facts);
            body.appendChild(item);
        });
    }

    function membershipText(m) {
        const role = m.role === 'guest' ? tr('guest', 'Guest') : tr('member', 'Member');
        const status = tr('status_' + m.status, m.status);
        return (m.fleet_name || m.fleet_id) + ': ' + role + ', ' + status;
    }

    function renderRouters(list) {
        const body = $('fed-routers-body');
        clear(body);
        if (!list.length) return emptyRow(body, 4);
        list.forEach((r) => {
            const row = el('tr');
            const who = el('td');
            who.appendChild(el('div', r.label));
            if (r.suspended) {
                who.appendChild(badge(tr('suspended_badge', 'Suspended'), 'yellow'));
                if (r.suspended_reason) who.appendChild(el('div', r.suspended_reason, 'form-hint'));
            }
            if (r.passport_problem) {
                who.appendChild(badge(tr('passport_problem_' + r.passport_problem, r.passport_problem), 'yellow'));
            }
            who.appendChild(el('div', group(r.fingerprint), 'est-mono form-hint'));
            row.appendChild(who);
            const fleets = el('td');
            (r.memberships || []).forEach((m) => fleets.appendChild(el('div', membershipText(m))));
            if (!(r.memberships || []).length) fleets.textContent = tr('outside_fleet', 'Outside GADNET fleet');
            row.appendChild(fleets);
            fleets.appendChild(el('div', tr('offers_count', 'Opened to it: {out} · From it: {in}')
                .replace('{out}', (r.offered || []).length)
                .replace('{in}', r.received ? (r.received.services || []).length : 0), 'form-hint'));
            row.appendChild(el('td', when(r.trusted_at)));
            const action = el('td', null, 'federation-row-actions');
            const termsBtn = el('button', tr('terms_btn', 'Terms'), 'btn btn-secondary btn-sm');
            termsBtn.type = 'button';
            termsBtn.addEventListener('click', () => openTerms(r.fingerprint));
            action.appendChild(termsBtn);
            if (r.suspended) {
                const resumeBtn = el('button', tr('resume', 'Resume'), 'btn btn-secondary btn-sm');
                resumeBtn.type = 'button';
                resumeBtn.addEventListener('click', () =>
                    mutate('/routers/resume', { fingerprint: r.fingerprint }, 'router_resumed').catch(() => {}));
                action.appendChild(resumeBtn);
            } else {
                const suspendBtn = el('button', tr('suspend', 'Suspend'), 'btn btn-secondary btn-sm');
                suspendBtn.type = 'button';
                suspendBtn.addEventListener('click', async () => {
                    const ask = global.GadnetStepUp && global.GadnetStepUp.confirmDialog;
                    const ok = ask
                        ? await ask(tr('confirm_suspend', 'Suspend this router?'), tr('suspend', 'Suspend'), tr('suspend', 'Suspend'), true)
                        : false;
                    if (ok) mutate('/routers/suspend', { fingerprint: r.fingerprint, reason: '' }, 'router_suspended').catch(() => {});
                });
                action.appendChild(suspendBtn);
            }
            action.appendChild(removeButton(() => mutate('/routers/remove', { fingerprint: r.fingerprint }, 'removed')));
            row.appendChild(action);
            body.appendChild(row);
        });
    }

    function renderKey(key) {
        $('fed-key-custody').textContent = key.custody ? tr('custody_' + key.custody, key.custody) : '-';
        $('fed-key-since').textContent = when(key.rotated_at || key.created_at);
        $('fed-key-next').textContent = key.rotation_days ? when(key.next_rotation) : tr('rotation_off', '-');
        $('fed-key-mode').textContent = key.rotation_days
            ? tr('mode_automatic', '{days}').replace('{days}', key.rotation_days)
            : tr('mode_fixed', '-');
        if (!rotationDirty) {
            const mode = key.rotation_days ? 'automatic' : 'fixed';
            document.querySelectorAll('input[name="fed-rotation-mode"]').forEach((n) => { n.checked = n.value === mode; });
            if (key.rotation_days) $('fed-rotation-days').value = key.rotation_days;
            $('fed-rotation-agreed').checked = false;
            syncRotation();
        }
        $('fed-key-legacy').hidden = !key.legacy_exposed;
        const usable = Boolean(key.available && key.fingerprint);
        $('fed-key-rotate').disabled = !usable;
        $('fed-key-stolen').disabled = !usable;
    }

    function renderSuspended(list) {
        const box = $('fed-suspended-list');
        clear(box);
        $('fed-suspended').hidden = !list.length;
        list.forEach((x) => {
            const item = el('li');
            item.appendChild(el('div', x.label));
            item.appendChild(el('div', group(x.fingerprint), 'est-mono form-hint'));
            item.appendChild(el('div', tr('suspended_' + x.reason, x.reason)));
            item.appendChild(el('div', tr('suspended_at', '{when}').replace('{when}', when(x.at)), 'form-hint'));
            box.appendChild(item);
        });
    }

    let rotationDirty = false;

    function rotationMode() {
        const picked = document.querySelector('input[name="fed-rotation-mode"]:checked');
        return picked ? picked.value : 'fixed';
    }

    function syncRotation() {
        $('fed-rotation-auto').hidden = rotationMode() !== 'automatic';
    }

    function saveRotation() {
        const mode = rotationMode();
        const agreed = $('fed-rotation-agreed').checked;
        if (mode === 'automatic' && !agreed) {
            toast('error', tr('agree_needed', ''));
            $('fed-rotation-agreed').focus();
            return;
        }
        const days = parseInt($('fed-rotation-days').value, 10) || 0;
        mutate('/key/policy', { mode: mode, days: mode === 'automatic' ? days : 0, agreed: agreed }, 'policy_saved')
            .then(() => { rotationDirty = false; }, () => {});
    }

    async function rotateKey(reason) {
        const ask = global.GadnetStepUp && global.GadnetStepUp.confirmDialog;
        const stolen = reason === 'compromised';
        const ok = ask
            ? await ask(
                tr(stolen ? 'stolen_confirm' : 'rotate_confirm', ''),
                tr(stolen ? 'stolen_btn' : 'rotate_btn', ''),
                tr(stolen ? 'stolen_btn' : 'rotate_btn', ''),
                stolen)
            : false;
        if (ok) mutate('/key/rotate', { reason: reason }, 'rotated').catch(() => {});
    }

    function relayText(state) {
        if (!state) return tr('relay_none', 'none');
        if (state.connected) return tr('relay_connected', 'connected');
        return tr('relay_idle', 'not connected') + (state.last_error ? ' (' + state.last_error + ')' : '');
    }

    function renderCalls(calls) {
        $('fed-calls').hidden = !calls;
        if (!calls) return;
        $('fed-calls-urls').textContent = (calls.urls || []).join('\n');
        $('fed-calls-user').textContent = calls.username || '-';
        $('fed-calls-secret').textContent = calls.credential || '-';
        let state = '';
        if (!calls.enabled) state = tr('calls_off', '');
        else if (!calls.credential) state = tr('calls_secret_missing', '');
        $('fed-calls-state').textContent = state;
    }

    function serviceUrl(protocol, host, port, entryPath) {
        const defaults = { http: 80, ws: 80, https: 443, wss: 443 };
        if (!Object.prototype.hasOwnProperty.call(defaults, protocol) || !host || !port) return null;
        const displayHost = String(host).indexOf(':') >= 0 && String(host)[0] !== '[' ? '[' + host + ']' : String(host);
        const portSuffix = Number(port) === defaults[protocol] ? '' : ':' + port;
        const pathSuffix = (protocol === 'http' || protocol === 'https') && entryPath && entryPath !== '/' ? entryPath : '';
        return protocol + '://' + displayHost + portSuffix + pathSuffix;
    }

    function copyText(text, okKey) {
        if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(text).then(
                () => toast('success', tr(okKey || 'copied', 'Copied.')),
                () => {}
            );
        }
    }

    function copyLinkButton(url) {
        const btn = el('button', tr('copy_link', 'Copy link'), 'btn btn-secondary btn-sm');
        btn.type = 'button';
        btn.addEventListener('click', () => copyText(url, 'link_copied'));
        return btn;
    }

    function isHttpUrl(url) {
        return typeof url === 'string' && (url.indexOf('https://') === 0 || url.indexOf('http://') === 0);
    }

    function activePartner() {
        if (!editing || !lastData) return null;
        return (lastData.trusted_routers || []).find((x) => x.fingerprint === editing) || null;
    }

    function activeOwnPrefix() {
        const r = activePartner();
        if (r && r.own_prefix) return r.own_prefix;
        return (lastData && lastData.name_prefix) || null;
    }

    function syncServiceKind() {
        const kind = $('fed-svc-protocol').value;
        const calls = kind === 'turn';
        const web = kind === 'http' || kind === 'https';
        if ($('fed-svc-path-group')) $('fed-svc-path-group').hidden = !web;
        if ($('fed-svc-upstream-group')) $('fed-svc-upstream-group').hidden = !web;
        if ($('fed-svc-upstream-fp-group')) $('fed-svc-upstream-fp-group').hidden = kind !== 'https';
        $('fed-svc-peers-group').hidden = !calls;
        $('fed-svc-turn-hint').hidden = !calls;
        $('fed-svc-udp-hint').hidden = kind !== 'udp';
        if (calls && !valueOf('fed-svc-port')) $('fed-svc-port').value = '3478';
    }

    function renderLinks(transport) {
        const t = transport || {};
        const gw = t.gateway || {};
        const body = $('fed-links-body');
        clear(body);
        let stateText = tr('links_on', '');
        if (!gw.enabled) {
            if (gw.error === 'needs_nftables') stateText = tr('links_off_nft', '');
            else if (gw.error === 'subnet_overlaps_zone') stateText = tr('links_off_subnet', '');
            else if (gw.error) stateText = tr('links_off_other', '{code}').replace('{code}', gw.error);
        }
        $('fed-links-state').textContent = stateText;
        const routes = gw.routes || [];
        if (!routes.length) emptyRow(body, 4);
        const errors = gw.errors || {};
        routes.forEach((r) => {
            const row = el('tr');
            const svc = el('td');
            svc.appendChild(el('div', r.name));
            svc.appendChild(el('div', r.protocol + ' · ' + r.port, 'form-hint'));
            row.appendChild(svc);
            const where = el('td');
            const webUrl = (r.protocol === 'http' || r.protocol === 'https')
                ? (r.url || serviceUrl(r.protocol, r.public_name || r.address, r.port))
                : null;
            if (isHttpUrl(webUrl)) {
                const linkRow = el('div');
                const anchor = el('a', webUrl, 'est-mono');
                anchor.href = webUrl;
                anchor.target = '_blank';
                anchor.rel = 'noopener noreferrer';
                linkRow.appendChild(anchor);
                linkRow.appendChild(document.createTextNode(' '));
                linkRow.appendChild(copyLinkButton(webUrl));
                where.appendChild(linkRow);
            } else if (r.public_name) {
                where.appendChild(el('div', r.public_name, 'est-mono'));
            }
            where.appendChild(el('div', r.address + ':' + r.port, 'est-mono form-hint'));
            row.appendChild(where);
            row.appendChild(el('td', r.partner_label || group(r.partner)));
            const status = el('td');
            const failed = errors[r.partner + ':' + r.service];
            if (failed) status.appendChild(badge(tr('link_failed', '{code}').replace('{code}', failed.code), 'yellow'));
            else if (r.listening) status.appendChild(badge(tr('link_ready', 'Ready'), 'green'));
            else status.appendChild(badge(tr('link_waiting', 'Waiting'), 'gray'));
            row.appendChild(status);
            body.appendChild(row);
        });
        (gw.skipped || []).forEach((s) => {
            const row = el('tr');
            const cell = el('td', tr('links_skipped', '{name} ({reason})')
                .replace('{name}', s.service).replace('{reason}', s.reason), 'form-hint');
            cell.colSpan = 4;
            row.appendChild(cell);
            body.appendChild(row);
        });
        const partners = Object.values(t.partner_relays || {});
        const custom = partners.length
            ? partners.filter((p) => p.connected).length + '/' + partners.length
            : tr('relay_none', 'none');
        const streams = t.streams || {};
        $('fed-links-relays').textContent = tr('relay_state', '')
            .replace('{router}', relayText(t.router_relay))
            .replace('{custom}', custom)
            .replace('{open}', streams.open_streams || 0)
            .replace('{max}', streams.max_streams || 0);
    }

    function serviceLabel(svc) {
        return svc.name + ' · ' + protocolLabel(svc.protocol) + ' ' + svc.port;
    }

    function linkBadge(route, errors) {
        if (!route) return badge(tr('link_waiting', 'Waiting'), 'gray');
        const failed = errors[route.partner + ':' + route.service];
        if (failed) return badge(tr('link_failed', '{code}').replace('{code}', failed.code), 'yellow');
        if (route.listening) return badge(tr('link_ready', 'Ready'), 'green');
        return badge(tr('link_waiting', 'Waiting'), 'gray');
    }

    function mapLane(kind, items, emptyText, extra) {
        const lane = el('div', null, 'federation-map__lane federation-map__lane--' + kind);
        lane.appendChild(el('span', tr('map_' + kind, kind), 'federation-map__dir federation-map__dir--' + kind));
        const list = el('ul', null, 'federation-map__services');
        if (!items.length) list.appendChild(el('li', emptyText, 'form-hint'));
        items.forEach((node) => list.appendChild(node));
        lane.appendChild(list);
        if (extra) lane.appendChild(extra);
        return lane;
    }

    function renderMapFleets(passports) {
        const box = $('fed-map-fleets');
        clear(box);
        box.appendChild(el('span', tr('map_fleets', 'Fleets:'), 'federation-map__kicker'));
        if (!passports.length) {
            box.appendChild(el('span', tr('map_no_fleets', 'No passport.'), 'form-hint'));
            return;
        }
        passports.forEach((p) => {
            const chip = el('span', null, 'federation-map__fleet');
            chip.appendChild(el('span', p.fleet_name || p.fleet_id));
            const guest = p.role === 'guest';
            chip.appendChild(badge(guest ? tr('guest', 'Guest') : tr('member', 'Member'), guest ? 'blue' : 'green'));
            if (p.expired) chip.appendChild(badge(tr('expired', 'expired'), 'yellow'));
            else if (!p.fleet_name) chip.appendChild(badge(tr('unknown_fleet', 'Fleet you do not trust'), 'yellow'));
            box.appendChild(chip);
        });
    }

    const STEPS = ['overview', 'identity', 'connect', 'terms', 'services', 'fleets'];

    function stepFromHash() {
        const name = (global.location.hash || '').replace('#', '');
        return STEPS.indexOf(name) >= 0 ? name : null;
    }

    function showStep(name, focusPanel, keepUrl) {
        if (STEPS.indexOf(name) < 0) name = 'overview';
        STEPS.forEach((step) => {
            const tab = $('fed-tab-' + step);
            const panel = $('fed-step-' + step);
            if (!tab || !panel) return;
            const on = step === name;
            tab.setAttribute('aria-selected', on ? 'true' : 'false');
            tab.tabIndex = on ? 0 : -1;
            panel.hidden = !on;
        });
        const list = $('fed-steps');
        const chosen = $('fed-tab-' + name);
        if (list && chosen && list.scrollWidth > list.clientWidth) {
            list.scrollTo({ left: Math.max(0, chosen.offsetLeft - list.offsetLeft - 12), behavior: 'smooth' });
        }
        if (!keepUrl && stepFromHash() !== name && global.history && global.history.replaceState) {
            const url = global.location.pathname + global.location.search + '#' + name;
            global.history.replaceState(global.history.state, '', url);
        }
        if (focusPanel) {
            const panel = $('fed-step-' + name);
            panel.focus({ preventScroll: true });
            const top = $('fed-steps').getBoundingClientRect().top;
            if (top < 0) $('fed-steps').scrollIntoView({ behavior: 'smooth', block: 'start' });
        }
    }

    function wireSteps() {
        const list = $('fed-steps');
        list.addEventListener('click', (event) => {
            const tab = event.target.closest('[role="tab"]');
            if (tab) showStep(tab.dataset.step, false);
        });
        list.addEventListener('keydown', (event) => {
            const current = STEPS.findIndex((s) => $('fed-tab-' + s).getAttribute('aria-selected') === 'true');
            let next = null;
            if (event.key === 'ArrowRight' || event.key === 'ArrowDown') next = (current + 1) % STEPS.length;
            else if (event.key === 'ArrowLeft' || event.key === 'ArrowUp') next = (current - 1 + STEPS.length) % STEPS.length;
            else if (event.key === 'Home') next = 0;
            else if (event.key === 'End') next = STEPS.length - 1;
            if (next === null) return;
            event.preventDefault();
            showStep(STEPS[next], false);
            $('fed-tab-' + STEPS[next]).focus();
        });
        document.querySelectorAll('.federation-page [data-goto]').forEach((button) => {
            button.addEventListener('click', () => showStep(button.dataset.goto, true));
        });
    }

    function setStepState(step, text, state) {
        const tab = $('fed-tab-' + step);
        const line = $('fed-state-' + step);
        if (!tab || !line) return;
        line.textContent = text;
        tab.classList.toggle('is-done', state === 'done');
        tab.classList.toggle('is-warn', state === 'warn');
    }

    function renderStepStates(data) {
        const routers = data.trusted_routers || [];
        const n = routers.length;
        const offers = routers.filter((r) => r.received).length;
        const routes = ((data.transport && data.transport.gateway) || {}).routes || [];
        const ready = routes.filter((r) => r.listening).length;
        const passports = (data.passports || []).length;
        const count = (key, fallback, values) => Object.keys(values).reduce(
            (text, k) => text.replace('{' + k + '}', values[k]), tr(key, fallback));
        setStepState('overview', n ? count('state_partners', 'Partners: {n}', { n }) : tr('state_no_partners', 'No partners yet'), null);
        if (!data.router.fingerprint) setStepState('identity', tr('state_no_key', 'No key yet'), null);
        else if (!data.clock_trusted) setStepState('identity', tr('state_clock_bad', 'Clock not synchronised'), 'warn');
        else setStepState('identity', tr('state_key_ready', 'Key ready'), 'done');
        setStepState('connect', count('state_trusted', 'Trusted: {n}', { n }), n ? 'done' : null);
        setStepState('terms', n ? count('state_offers', 'Offers received: {in}/{n}', { in: offers, n }) : tr('state_after_connect', 'After step 2'),
            n && offers === n ? 'done' : null);
        setStepState('services', routes.length ? count('state_services', 'Ready: {ready}/{total}', { ready, total: routes.length }) : tr('state_nothing_yet', 'Nothing yet'),
            routes.length && ready === routes.length ? 'done' : null);
        setStepState('fleets', passports ? count('state_passports', 'Passports: {n}', { n: passports }) : tr('state_no_passports', 'No passport'),
            passports ? 'done' : null);
    }

    function renderMap(data) {
        const routers = data.trusted_routers || [];
        const gw = (data.transport && data.transport.gateway) || {};
        const routes = gw.routes || [];
        const errors = gw.errors || {};
        const zoneNames = {};
        (data.zones || []).forEach((z) => { zoneNames[z.id] = z.name; });
        $('fed-map-self-name').textContent = data.router.name || '-';
        $('fed-map-self-fp').textContent = data.router.fingerprint
            ? group(String(data.router.fingerprint).slice(0, 16)) : tr('no_key', '-');
        renderMapFleets(data.passports || []);
        const list = $('fed-map-partners');
        clear(list);
        $('fed-map').setAttribute('aria-busy', 'false');
        $('fed-map').classList.toggle('is-empty', !routers.length);
        if (!routers.length) {
            const item = el('li', null, 'federation-map__empty');
            item.appendChild(el('span', tr('map_empty', 'No partner routers yet.')));
            const link = el('button', tr('map_connect', 'Connect a new router'), 'btn btn-secondary btn-sm');
            link.type = 'button';
            link.addEventListener('click', () => showStep('connect', true));
            item.appendChild(link);
            list.appendChild(item);
            return;
        }
        routers.forEach((r) => {
            const row = el('li', null, 'federation-map__row');
            const lanes = el('div', null, 'federation-map__lanes');
            const shared = (r.offered || []).map((svc) => {
                const item = el('li');
                item.appendChild(el('span', serviceLabel(svc)));
                if (svc.target_host) item.appendChild(el('span', svc.target_host, 'est-mono form-hint'));
                const linkEntry = (r.offered_links || []).find((l) => l.id && l.id === svc.id);
                const sharedUrl = (linkEntry && linkEntry.url) || (
                    svc.public_name && r.own_prefix
                        ? serviceUrl(svc.protocol, r.own_prefix + '.' + svc.public_name, svc.port, svc.entry_path)
                        : null
                );
                if (sharedUrl && (svc.protocol === 'http' || svc.protocol === 'https')) {
                    item.appendChild(el('span', sharedUrl, 'est-mono form-hint'));
                }
                return item;
            });
            lanes.appendChild(mapLane('share', shared, tr('map_nothing_shared', 'Nothing shared')));
            const received = r.received;
            const used = ((received && received.services) || []).map((svc) => {
                const item = el('li');
                item.appendChild(el('span', serviceLabel(svc)));
                const route = routes.find((x) => x.partner === r.fingerprint
                    && (x.service === svc.id || x.name === svc.name));
                item.appendChild(linkBadge(route, errors));
                return item;
            });
            const zones = (r.allowed_zones || []).map((z) => zoneNames[z] || z);
            const zoneLine = el('p', zones.length
                ? tr('map_zones', 'For your zones: {zones}').replace('{zones}', zones.join(', '))
                : tr('map_no_zones', 'No zone of yours may use it'), 'form-hint federation-map__zones');
            lanes.appendChild(mapLane('use', used,
                received ? tr('map_no_services', 'It opens nothing to you') : tr('map_no_offer', 'Nothing used: no offer loaded'),
                received ? zoneLine : null));
            row.appendChild(lanes);
            const peer = el('div', null, 'federation-map__peer');
            peer.appendChild(el('strong', r.label || group(r.fingerprint)));
            if (r.suspended) peer.appendChild(badge(tr('suspended_badge', 'Suspended'), 'yellow'));
            if (r.passport_problem) peer.appendChild(badge(tr('passport_problem_' + r.passport_problem, r.passport_problem), 'yellow'));
            peer.appendChild(el('span', group(String(r.fingerprint).slice(0, 16)), 'est-mono form-hint'));
            (r.memberships || []).forEach((m) => peer.appendChild(el('span', membershipText(m), 'form-hint')));
            if (!(r.memberships || []).length) peer.appendChild(el('span', tr('outside_fleet', 'Outside GADNET fleet'), 'form-hint'));
            const termsBtn = el('button', tr('terms_btn', 'Terms'), 'btn btn-secondary btn-sm');
            termsBtn.type = 'button';
            termsBtn.setAttribute('aria-label', tr('terms_for', 'Terms with {name}').replace('{name}', r.label || ''));
            termsBtn.addEventListener('click', () => openTerms(r.fingerprint));
            peer.appendChild(termsBtn);
            row.appendChild(peer);
            list.appendChild(row);
        });
    }

    function renderVerdict(v) {
        const box = $('fed-verdict');
        clear(box);
        box.hidden = false;
        box.classList.toggle('is-verified', !!v.identity_verified);
        box.appendChild(el('h3', v.identity_verified ? tr('verified', 'Verified') : tr('not_verified', 'Verification failed')));
        if (v.router_fingerprint) {
            box.appendChild(el('p', group(v.router_fingerprint), 'est-mono'));
        }
        if (v.attested_name) {
            box.appendChild(el('p', tr('attested_name', 'Name signed by its fleet: {name}').replace('{name}', v.attested_name)));
        }
        if (v.router_name && v.router_name !== v.attested_name) {
            box.appendChild(el('p', tr('declared_name', 'Name it gives itself (not verified): {name}').replace('{name}', v.router_name), 'form-hint'));
        }
        const list = el('ul');
        (v.memberships || []).forEach((m) => {
            const item = el('li', membershipText(m));
            if (m.official && m.status === 'valid' && m.revocation === 'current') item.appendChild(badge(tr('official', 'Official GADNET'), 'green'));
            (m.problems || []).concat(m.warnings || []).forEach((code) => {
                item.appendChild(el('div', tr('problem_' + code, tr('warning_' + code, code)), 'form-hint'));
            });
            list.appendChild(item);
        });
        box.appendChild(list);
        (v.problems || []).forEach((code) => box.appendChild(el('p', tr('problem_' + code, code), 'form-hint')));
        (v.warnings || []).forEach((code) => box.appendChild(el('p', tr('warning_' + code, code), 'form-hint')));
        if (v.identity_verified && v.membership !== 'invalid') {
            box.appendChild(trustForm(v, box));
        }
    }

    function field(id, labelText, input, hint) {
        const wrap = el('div', null, 'form-group');
        const label = el('label', labelText);
        label.htmlFor = id;
        input.id = id;
        wrap.appendChild(label);
        wrap.appendChild(input);
        if (hint) wrap.appendChild(el('p', hint, 'form-hint'));
        return wrap;
    }

    function trustForm(v, box) {
        const form = el('div', null, 'federation-trust');
        const name = el('input');
        name.type = 'text';
        name.maxLength = 64;
        name.value = v.attested_name || v.router_name || '';
        const tail = el('input');
        tail.type = 'text';
        tail.maxLength = 128;
        tail.autocomplete = 'off';
        tail.spellcheck = false;
        tail.className = 'est-mono';
        form.appendChild(field('fed-trust-label', tr('trust_label', 'Name'), name));
        form.appendChild(field('fed-trust-confirm', tr('confirm_label', 'Last 32 characters of its fingerprint'),
            tail, tr('confirm_hint', '')));
        const button = el('button', tr('trust_btn', 'Trust this router'), 'btn btn-primary btn-sm');
        button.type = 'button';
        button.addEventListener('click', () =>
            mutate('/routers', { fingerprint: v.router_fingerprint, label: name.value, confirm: tail.value }, 'trusted')
                .then(() => { box.hidden = true; }, () => {}));
        form.appendChild(button);
        return form;
    }

    async function refresh() {
        let data;
        try {
            data = await send('GET', '');
        } catch (err) {
            toast('error', err.message);
            return;
        }
        const unavailable = !data.pq_available;
        $('fed-unavailable').hidden = !unavailable;
        $('fed-unavailable-text').textContent = unavailable ? tr('pq_missing', '') : '';
        $('fed-integrity').hidden = data.trusted_integrity !== 'invalid';
        $('fed-router-name').textContent = data.router.name;
        $('fed-router-fp').textContent = data.router.fingerprint ? group(data.router.fingerprint) : tr('no_key', '-');
        $('fed-algorithms').textContent = (data.algorithms || []).join(' + ');
        $('fed-clock').textContent = data.clock_trusted ? tr('clock_ok', 'OK') : tr('clock_bad', 'Not synchronised');
        renderKey(data.key || {});
        renderSuspended(data.suspended_routers || []);
        renderPassports(data.passports || []);
        renderFleets(data.fleets || []);
        renderRouters(data.trusted_routers || []);
        renderLinks(data.transport);
        renderCalls(data.calls);
        renderMap(data);
        renderStepStates(data);
        lastData = data;
        if (editing) {
            const still = (data.trusted_routers || []).find((r) => r.fingerprint === editing);
            if (still) renderTerms(still, false); else closeTerms();
        }
    }

    function protocolLabel(value) {
        return { https: 'HTTPS', http: 'HTTP', wss: 'WSS', ws: 'WS', tcp: 'TCP', udp: 'UDP', turn: tr('proto_turn', 'TURN') }[value] || value;
    }

    function renderDraft() {
        const body = $('fed-terms-services');
        clear(body);
        if (!draft.length) return emptyRow(body, 4);
        draft.forEach((svc, index) => {
            const row = el('tr');
            const name = el('td');
            name.appendChild(el('div', svc.name));
            name.appendChild(badge(protocolLabel(svc.protocol), 'blue'));
            row.appendChild(name);
            const where = el('td');
            where.appendChild(el('div', svc.target_host + ':' + svc.port, 'est-mono'));
            if (svc.upstream_host) {
                where.appendChild(el('div', '-> ' + svc.upstream_host, 'est-mono form-hint'));
            }
            if ((svc.peer_hosts || []).length) where.appendChild(el('div', svc.peer_hosts.join(', '), 'est-mono form-hint'));
            row.appendChild(where);
            const named = el('td');
            named.appendChild(el('div', svc.public_name || '-', 'est-mono'));
            const prefix = activeOwnPrefix();
            if (svc.public_name && prefix) {
                const published = prefix + '.' + svc.public_name;
                const url = serviceUrl(svc.protocol, published, svc.port, svc.entry_path);
                if (url) {
                    const urlRow = el('div');
                    urlRow.appendChild(el('span', url, 'est-mono form-hint'));
                    urlRow.appendChild(document.createTextNode(' '));
                    urlRow.appendChild(copyLinkButton(url));
                    named.appendChild(urlRow);
                } else {
                    named.appendChild(el('div', tr('seen_as', 'Partners type: {name}')
                        .replace('{name}', published), 'est-mono form-hint'));
                }
            } else if (svc.protocol === 'http' || svc.protocol === 'https') {
                named.appendChild(el('div', tr('no_public_name_link', 'Add a name for its devices to generate a direct link.'), 'form-hint'));
            }
            row.appendChild(named);
            const action = el('td');
            const drop = el('button', tr('remove', 'Remove'), 'btn btn-secondary btn-sm');
            drop.type = 'button';
            drop.addEventListener('click', () => { draft.splice(index, 1); renderDraft(); });
            action.appendChild(drop);
            row.appendChild(action);
            body.appendChild(row);
        });
    }

    function renderZones(allowed) {
        const box = $('fed-terms-zones');
        Array.from(box.querySelectorAll('label, p')).forEach((n) => n.remove());
        const zones = (lastData && lastData.zones) || [];
        if (!zones.length) { box.appendChild(el('p', tr('no_zones', 'No zones.'), 'form-hint')); return; }
        zones.forEach((z) => {
            const label = el('label');
            const input = el('input');
            input.type = 'checkbox';
            input.value = z.id;
            input.checked = allowed.indexOf(z.id) >= 0;
            label.appendChild(input);
            label.appendChild(document.createTextNode(' ' + z.name));
            box.appendChild(label);
        });
    }

    function relayMode() {
        const picked = document.querySelector('input[name="fed-relay-mode"]:checked');
        return picked ? picked.value : 'router';
    }

    function syncRelay() {
        $('fed-relay-custom').hidden = relayMode() !== 'custom';
    }

    function renderNames(r, box) {
        const offered = [];
        ((r.received && r.received.services) || []).forEach((svc) => {
            if (svc.public_name && offered.indexOf(svc.public_name) < 0) offered.push(svc.public_name);
        });
        if (!offered.length) return;
        const wrap = el('div', null, 'federation-trust');
        wrap.appendChild(el('h4', tr('names_title', 'Names your DNS answers for this router')));
        wrap.appendChild(el('p', tr('names_hint', ''), 'form-hint'));
        const approved = r.approved_names || [];
        const refused = r.refused_names || {};
        const list = el('ul', null, 'federation-received');
        offered.sort().forEach((name) => {
            const item = el('li');
            const label = el('label');
            const box2 = el('input');
            box2.type = 'checkbox';
            box2.value = name;
            box2.checked = approved.indexOf(name) >= 0;
            box2.disabled = !!refused[name];
            label.appendChild(box2);
            label.appendChild(el('span', ' ' + ((r.published_names || {})[name] || name), 'est-mono'));
            item.appendChild(label);
            if (refused[name]) {
                item.appendChild(el('span', ' ' + tr('name_refused_' + refused[name], refused[name]), 'form-hint'));
            } else if (!box2.checked) {
                item.appendChild(badge(tr('name_pending', 'waiting for approval'), 'yellow'));
            }
            list.appendChild(item);
        });
        wrap.appendChild(list);
        const save = el('button', tr('names_save', 'Save approved names'), 'btn btn-secondary btn-sm');
        save.type = 'button';
        save.addEventListener('click', () => {
            const names = Array.from(list.querySelectorAll('input:checked')).map((n) => n.value);
            mutate('/routers/names', { fingerprint: r.fingerprint, names }, 'names_saved')
                .then(() => {
                    const fresh = ((lastData && lastData.trusted_routers) || []).find((x) => x.fingerprint === r.fingerprint);
                    if (fresh) renderReceived(fresh);
                }, () => {});
        });
        wrap.appendChild(save);
        box.appendChild(wrap);
    }

    function renderReceived(r) {
        const received = r.received;
        const box = $('fed-terms-received');
        clear(box);
        if (!received) { box.appendChild(el('p', tr('no_offer', 'No offer yet.'), 'form-hint')); return; }
        box.appendChild(el('p', tr('offer_meta', 'Offer {number}')
            .replace('{number}', received.number)
            .replace('{issued}', when(received.issued_at))
            .replace('{relay}', (received.relay && received.relay.url) || '-'), 'form-hint'));
        const list = el('ul', null, 'federation-received');
        (received.services || []).forEach((svc) => {
            const item = el('li');
            item.appendChild(el('span', svc.name));
            item.appendChild(badge(protocolLabel(svc.protocol) + ' ' + svc.port, 'blue'));
            if (svc.public_name) item.appendChild(el('span', svc.public_name, 'est-mono'));
            list.appendChild(item);
        });
        if (!(received.services || []).length) list.appendChild(el('li', tr('no_services', 'Nothing opened.')));
        box.appendChild(list);
        renderNames(r, box);
    }

    function renderOfferLinks(r) {
        const box = $('fed-offer-links');
        if (!box) return;
        clear(box);
        const links = ((r && r.offered_links) || []).filter((item) => item && item.url);
        if (!links.length) {
            box.hidden = true;
            return;
        }
        box.hidden = false;
        box.appendChild(el('h4', tr('offer_links_title', "Links for this partner's users")));
        box.appendChild(el('p', tr('offer_links_hint', ''), 'form-hint'));
        const list = el('ul', null, 'federation-received');
        links.forEach((item) => {
            const li = el('li');
            li.appendChild(el('span', item.name || item.published_name));
            li.appendChild(el('span', item.url, 'est-mono'));
            li.appendChild(copyLinkButton(item.url));
            list.appendChild(li);
        });
        box.appendChild(list);
    }

    function renderTerms(r, reset) {
        $('fed-terms').hidden = false;
        $('fed-terms-router').textContent = tr('terms_for', 'Terms with {name}').replace('{name}', r.label)
            + ' · ' + group(r.fingerprint);
        if (reset) {
            draft = (r.offered || []).map((s) => Object.assign({}, s));
            const relay = r.relay || { mode: 'router' };
            document.querySelectorAll('input[name="fed-relay-mode"]').forEach((n) => { n.checked = n.value === (relay.mode || 'router'); });
            $('fed-relay-url').value = relay.url || '';
            $('fed-relay-fp').value = relay.certificate_sha256 || '';
            $('fed-offer-out').hidden = true;
            renderZones(r.allowed_zones || []);
        }
        syncRelay();
        syncServiceKind();
        renderDraft();
        renderOfferLinks(r);
        renderReceived(r);
    }

    function openTerms(fingerprint) {
        const r = ((lastData && lastData.trusted_routers) || []).find((x) => x.fingerprint === fingerprint);
        if (!r) return;
        showStep('terms', false);
        editing = fingerprint;
        renderTerms(r, true);
        $('fed-terms').scrollIntoView({ behavior: 'smooth', block: 'start' });
    }

    function closeTerms() {
        editing = null;
        draft = [];
        $('fed-terms').hidden = true;
        if ($('fed-offer-links')) $('fed-offer-links').hidden = true;
    }

    function addService() {
        const proto = $('fed-svc-protocol').value;
        const web = proto === 'http' || proto === 'https';
        const entryPath = web ? (valueOf('fed-svc-path') || null) : null;
        const upstreamHost = web ? (valueOf('fed-svc-upstream-host') || null) : null;
        const upstreamCert = (proto === 'https' && upstreamHost) ? (valueOf('fed-svc-upstream-fp') || null) : null;
        const svc = {
            name: valueOf('fed-svc-name'),
            protocol: proto,
            target_host: valueOf('fed-svc-host'),
            port: parseInt(valueOf('fed-svc-port'), 10),
            public_name: valueOf('fed-svc-public') || null,
            entry_path: entryPath,
            upstream_host: upstreamHost,
            upstream_cert_sha256: upstreamCert,
            peer_hosts: [],
        };
        if (!svc.name || !svc.target_host || !(svc.port >= 1 && svc.port <= 65535)) {
            toast('error', tr('svc_missing', 'Enter a name, a device address and a port.'));
            return;
        }
        if (svc.protocol === 'turn') {
            if (!svc.public_name) {
                toast('error', tr('svc_turn_name', ''));
                return;
            }
            svc.peer_hosts = valueOf('fed-svc-peers').split(',').map((h) => h.trim()).filter(Boolean);
        }
        draft.push(svc);
        ['fed-svc-name', 'fed-svc-host', 'fed-svc-port', 'fed-svc-public', 'fed-svc-path', 'fed-svc-upstream-host', 'fed-svc-upstream-fp', 'fed-svc-peers'].forEach((id) => {
            if ($(id)) $(id).value = '';
        });
        renderDraft();
    }

    function saveTerms() {
        if (!editing) return Promise.resolve();
        const zones = Array.from($('fed-terms-zones').querySelectorAll('input:checked')).map((n) => n.value);
        const relay = relayMode() === 'custom'
            ? { mode: 'custom', url: valueOf('fed-relay-url'), certificate_sha256: valueOf('fed-relay-fp') || null }
            : { mode: 'router' };
        return mutate('/routers/terms', { fingerprint: editing, services: draft, allowed_zones: zones, relay }, 'terms_saved')
            .then(() => {
                const r = ((lastData && lastData.trusted_routers) || []).find((x) => x.fingerprint === editing);
                if (r) renderTerms(r, true);
            }, () => {});
    }

    async function mutate(path, payload, okKey) {
        try {
            const result = await send('POST', path, payload);
            toast('success', tr(okKey, 'Saved.'));
            await refresh();
            return result;
        } catch (err) {
            toast('error', err.message);
            throw err;
        }
    }

    function valueOf(id) {
        return ($(id).value || '').trim();
    }

    function wire() {
        wireHelp();
        $('fed-refresh-btn').addEventListener('click', refresh);
        $('fed-request-btn').addEventListener('click', async () => {
            try {
                showJson('fed-request-out', await send('POST', '/membership-request'));
                await refresh();
            } catch (err) { toast('error', err.message); }
        });
        $('fed-passport-btn').addEventListener('click', () =>
            mutate('/passports', { document: valueOf('fed-passport-in') }, 'saved')
                .then(() => { $('fed-passport-in').value = ''; }, () => {}));
        $('fed-anchor-btn').addEventListener('click', () =>
            mutate('/fleets', { document: valueOf('fed-anchor-in'), fingerprint: valueOf('fed-anchor-fp') }, 'saved')
                .then(() => { $('fed-anchor-in').value = ''; $('fed-anchor-fp').value = ''; }, () => {}));
        $('fed-crl-btn').addEventListener('click', () =>
            mutate('/revocations', { document: valueOf('fed-crl-in') }, 'saved')
                .then(() => { $('fed-crl-in').value = ''; }, () => {}));
        $('fed-challenge-btn').addEventListener('click', async () => {
            try {
                showJson('fed-challenge-out', await send('POST', '/challenges'));
                await refresh();
            } catch (err) { toast('error', err.message); }
        });
        $('fed-verify-btn').addEventListener('click', async () => {
            try {
                renderVerdict(await send('POST', '/verify', { document: valueOf('fed-answer-in') }));
            } catch (err) { toast('error', err.message); }
        });
        $('fed-key-rotate').addEventListener('click', () => rotateKey('routine'));
        document.querySelectorAll('input[name="fed-rotation-mode"]').forEach((n) => n.addEventListener('change', () => {
            rotationDirty = true;
            syncRotation();
        }));
        ['fed-rotation-days', 'fed-rotation-agreed'].forEach((id) =>
            $(id).addEventListener('input', () => { rotationDirty = true; }));
        $('fed-rotation-save').addEventListener('click', saveRotation);
        $('fed-key-stolen').addEventListener('click', () => rotateKey('compromised'));
        $('fed-svc-add').addEventListener('click', addService);
        $('fed-svc-protocol').addEventListener('change', syncServiceKind);
        $('fed-terms-save').addEventListener('click', saveTerms);
        $('fed-terms-close').addEventListener('click', closeTerms);
        document.querySelectorAll('input[name="fed-relay-mode"]').forEach((n) => n.addEventListener('change', syncRelay));
        $('fed-offer-btn').addEventListener('click', async () => {
            if (!editing) return;
            const rotateEl = $('fed-offer-rotate');
            const rotateSecret = Boolean(rotateEl && rotateEl.checked);
            try {
                showJson('fed-offer-out', await send('POST', '/routers/offer', {
                    fingerprint: editing,
                    rotate_secret: rotateSecret,
                }));
                if (rotateEl) rotateEl.checked = false;
                await refresh();
                const currentPartner = activePartner();
                if (currentPartner) renderOfferLinks(currentPartner);
            } catch (err) { toast('error', err.message); }
        });
        $('fed-offer-load').addEventListener('click', () =>
            mutate('/offers', { document: valueOf('fed-offer-in') }, 'offer_loaded')
                .then((result) => {
                    $('fed-offer-in').value = '';
                    if (result && (result.pending_names || []).length) toast('info', tr('offer_loaded_pending', ''));
                    const r = ((lastData && lastData.trusted_routers) || []).find((x) => x.fingerprint === editing);
                    if (r) renderReceived(r);
                }, () => {}));
        $('fed-sign-btn').addEventListener('click', async () => {
            $('fed-sign-out').hidden = true;
            try {
                const preview = await send('POST', '/answer/preview', { document: valueOf('fed-their-challenge') });
                $('fed-sign-verifier').textContent = group(preview.verifier);
                $('fed-sign-tail').value = '';
                $('fed-sign-confirm').hidden = false;
                $('fed-sign-tail').focus();
            } catch (err) { toast('error', err.message); }
        });
        $('fed-sign-final').addEventListener('click', async () => {
            const tail = valueOf('fed-sign-tail');
            if (tail.replace(/[^0-9a-fA-F]/g, '').length < 32) {
                toast('error', tr('verifier_missing', 'Enter the last 32 characters of the fingerprint.'));
                return;
            }
            try {
                showJson('fed-sign-out', await send('POST', '/answer', { document: valueOf('fed-their-challenge'), confirm: tail }));
                $('fed-sign-confirm').hidden = true;
            } catch (err) { toast('error', err.message); }
        });
    }

    let wired = false;

    function start() {
        i18n = (function () {
            try { return JSON.parse(($('fed-i18n') || {}).textContent || '{}'); } catch (e) { return {}; }
        }());
        showStep(stepFromHash() || 'overview', false, true);
        if (!wired && $('fed-refresh-btn')) {
            wireSteps();
            wire();
            wired = true;
        }
        const page = document.querySelector('.federation-page');
        refresh().finally(() => { if (page) page.classList.add('is-loaded'); });
    }

    function stop() {
        wired = false;
        document.body.style.overflow = '';
        editing = null;
        draft = [];
    }

    if (global.registerPageBootstrap) {
        global.registerPageBootstrap('federation', start, stop);
    } else if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', start);
    } else {
        start();
    }
})(window);
