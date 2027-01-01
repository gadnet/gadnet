'use strict';

(function () {
    const t = (key, fallback, params) => {
        if (window.i18n && typeof window.i18n.t === 'function') return window.i18n.t(key, fallback, params);
        return String(fallback).replace(/\{(\w+)\}/g, (m, n) => (params && n in params ? String(params[n]) : m));
    };

    const $ = (id) => document.getElementById(id);

    const state = {
        profiles: [],
        rules: [],
        templates: [],
        serviceCatalog: { services: [], profile_names: {} },
        dnsLists: [],
        status: {},
        zones: [],
        roles: [],
        users: [],
        devices: [],
        editingRule: null,
        scheduleDirty: false,
        scheduleTimezone: '',
        editingProfile: null,
        suggestRule: null,
        checkSeq: 0,
        destinationSeq: 0,
    };
    let pageSignal;
    let wired = false;

    function toast(type, message) {
        if (window.Toast && typeof window.Toast[type] === 'function') window.Toast[type](message);
        else console[type === 'error' ? 'error' : 'log'](`[InternetAccess] ${message}`);
    }

    const MOCK_READS = [
        [/^\/internet-access\/preview\b/, 'internet-access-preview'],
        [/^\/internet-access$/, 'internet-access'],
        [/^\/zones$/, 'zones'],
        [/^\/roles$/, 'roles'],
        [/^\/users\b/, 'users'],
        [/^\/devices\b/, 'devices'],
    ];

    async function api(method, path, body) {
        const mock = window.MockDataService;
        if (method === 'GET' && mock && mock.useMockData) {
            const hit = MOCK_READS.find(([re]) => re.test(path));
            if (hit) return mock.fetch(hit[1], `/admin/api${path}`);
        }
        const opts = { silentError: true };
        if (body !== undefined) opts.body = body;
        if (pageSignal) opts.signal = pageSignal;
        return window.APIClient.request(method, path, opts);
    }

    function errorText(error, fallback) {
        const body = error && error.body;
        if (body && window.extractError) {
            const msg = window.extractError(body).message;
            if (msg) return msg;
        }
        return (body && body.detail) || (error && error.message) || fallback;
    }

    function el(tag, opts = {}, children = []) {
        const node = document.createElement(tag);
        if (opts.className) node.className = opts.className;
        if (opts.text !== undefined) node.textContent = String(opts.text);
        if (opts.title) node.title = opts.title;
        if (opts.attrs) Object.entries(opts.attrs).forEach(([k, v]) => node.setAttribute(k, v));
        children.forEach((c) => c && node.appendChild(c));
        return node;
    }

    function badge(text, tone) {
        return el('span', { className: `badge badge-sm badge-${tone}`, text });
    }

    function fmtTime(value) {
        if (!value) return '-';
        const d = typeof value === 'number' ? new Date(value * 1000) : new Date(value);
        if (Number.isNaN(d.getTime())) return '-';
        return d.toLocaleString([], { dateStyle: 'short', timeStyle: 'short' });
    }

    function lines(id) {
        return $(id).value.split(/[\n,]+/).map((s) => s.trim()).filter((s) => s);
    }

    function deviceLabel(d) {
        if (!d) return '';
        if (window.GadnetDeviceLabel) return window.GadnetDeviceLabel.label(d);
        return d.name || d.hostname || d.mac_address || '';
    }

    function deviceMac(d) {
        return String(d.mac_address || '').trim().toLowerCase().replace(/-/g, ':');
    }

    function profileName(id) {
        const p = state.profiles.find((x) => x.profile_id === id);
        return p ? p.name : ((state.serviceCatalog.profile_names || {})[id] || id);
    }

    function serviceChips(ids) {
        const chips = el('div', { className: 'ai-chips' });
        (ids || []).forEach((id) => {
            const service = state.serviceCatalog.services.find((s) => s.id === id);
            chips.appendChild(badge(service ? service.name : id, 'gray'));
        });
        return chips;
    }

    const MODE_LABEL = {
        games_vod: () => t('internetAccess.mode.gamesVod', 'Games and VOD'),
        allowlist: () => t('internetAccess.mode.allowlist', 'Only allowed destinations'),
        block_all: () => t('internetAccess.mode.blockAll', 'No internet'),
        allow_all: () => t('internetAccess.mode.allowAll', 'Full internet'),
    };
    const MODE_TONE = { block_all: 'red', allowlist: 'yellow', games_vod: 'yellow', allow_all: 'green' };

    const SCOPE_LABEL = {
        zone: () => t('internetAccess.scope.zone', 'Zone'),
        role: () => t('internetAccess.scope.role', 'Role'),
        user: () => t('internetAccess.scope.user', 'Person'),
        device: () => t('internetAccess.scope.device', 'Device'),
    };
    const SCOPE_ORDER = { zone: 0, role: 1, user: 2, device: 3 };

    function userLabel(u) {
        return u.display_name ? `${u.display_name} (${u.username})` : u.username;
    }

    function targetLabel(rule) {
        let name = rule.target;
        if (rule.scope === 'zone') {
            const z = state.zones.find((x) => (x.zone_id || x.id) === rule.target);
            if (z) name = z.zone_name || z.name || rule.target;
        } else if (rule.scope === 'role') {
            const r = state.roles.find((x) => x.slug === rule.target);
            if (r) name = r.name || r.slug;
        } else if (rule.scope === 'user') {
            const u = state.users.find((x) => x.username === rule.target);
            if (u) name = userLabel(u);
        } else {
            const d = state.devices.find((x) => deviceMac(x) === rule.target);
            if (d) name = deviceLabel(d);
        }
        return `${(SCOPE_LABEL[rule.scope] || SCOPE_LABEL.device)()}: ${name}`;
    }

    const DAYS = ['monday', 'tuesday', 'wednesday', 'thursday', 'friday', 'saturday', 'sunday'];

    function scheduleLabel(schedule) {
        if (!schedule) return t('internetAccess.schedule.always', 'Always');
        const short = {
            monday: t('internetAccess.day.mon', 'Mon'), tuesday: t('internetAccess.day.tue', 'Tue'),
            wednesday: t('internetAccess.day.wed', 'Wed'), thursday: t('internetAccess.day.thu', 'Thu'),
            friday: t('internetAccess.day.fri', 'Fri'), saturday: t('internetAccess.day.sat', 'Sat'),
            sunday: t('internetAccess.day.sun', 'Sun'),
        };
        const hours = DAYS.map((day) => (schedule[day] || [])
            .map((r) => (typeof r === 'string' ? r : `${r.start}-${r.end}`)).join(', '));
        const parts = [];
        for (let i = 0; i < DAYS.length; i += 1) {
            if (!hours[i]) continue;
            let j = i;
            while (j + 1 < DAYS.length && hours[j + 1] === hours[i]) j += 1;
            const days = j === i ? short[DAYS[i]] : `${short[DAYS[i]]}-${short[DAYS[j]]}`;
            parts.push(`${days} ${hours[i]}`);
            i = j;
        }
        return parts.length ? parts.join('; ') : t('internetAccess.schedule.never', 'Never');
    }

    const TARGETS_CACHE_KEY = 'internet-access:targets';
    const TARGETS_CACHE_OPTS = { storage: 'session' };

    async function loadTargets() {
        const signal = pageSignal;
        const results = await Promise.allSettled([
            api('GET', '/zones'), api('GET', '/roles'), api('GET', '/users?limit=500'), api('GET', '/devices?limit=1000'),
        ]);
        if (signal?.aborted) return;
        const targets = {};
        ['zones', 'roles', 'users', 'devices'].forEach((key, index) => {
            const result = results[index];
            if (result.status !== 'fulfilled') return;
            const items = key === 'zones' && Array.isArray(result.value) ? result.value : result.value?.[key];
            if (Array.isArray(items)) targets[key] = key === 'devices' ? items.filter(deviceMac) : items;
        });
        Object.assign(state, targets);
        if (Object.keys(targets).length === results.length && !window.MockDataService?.useMockData) {
            window.InstantCache?.store(TARGETS_CACHE_KEY, targets, TARGETS_CACHE_OPTS);
        }
    }

    const CACHE_KEY = 'internet-access:policy';

    function applyPolicy(data, meta) {
        if (!data) return;
        state.profiles = Array.isArray(data.profiles) ? data.profiles : [];
        state.rules = Array.isArray(data.rules) ? data.rules : [];
        state.templates = Array.isArray(data.templates) ? data.templates : [];
        state.serviceCatalog = data.service_catalog || { services: [], profile_names: {} };
        state.dnsLists = Array.isArray(data.dns_lists) ? data.dns_lists : [];
        state.status = data.status || {};
        state.scheduleTimezone = data.schedule_timezone || '';
        renderStats();
        renderRules();
        renderZones();
        renderProfiles();
        renderCheckOptions();
        if (meta && window.PageFreshness && typeof window.PageFreshness.markFrom === 'function') {
            window.PageFreshness.markFrom(meta);
        }
    }

    function invalidateCache() {
        if (window.InstantCache && window.InstantCache.invalidate) {
            window.InstantCache.invalidate(CACHE_KEY);
        }
    }

    async function loadPolicy() {
        const signal = pageSignal;
        const data = await api('GET', '/internet-access');
        if (signal?.aborted) return;
        applyPolicy(data);
        if (window.InstantCache && data) {
            window.InstantCache.store(CACHE_KEY, data);
        }
    }

    async function refreshAll() {
        const signal = pageSignal;
        hideError();
        try {
            await Promise.all([loadPolicy(), loadTargets()]);
        } catch (error) {
            if (error && error.name === 'AbortError') return;
            showError(errorText(error, t('internetAccess.error.load', 'Failed to load internet access settings')));
            return;
        }
        if (signal?.aborted) return;
        renderStats();
        renderRules();
        renderZones();
        renderProfiles();
        renderCheckOptions();
        runCheck();
        if (window.PageFreshness && typeof window.PageFreshness.mark === 'function') window.PageFreshness.mark();
        return true;
    }

    function showError(message) {
        $('inet-error-detail').textContent = message;
        $('inet-error').classList.remove('hidden');
    }

    function hideError() {
        const box = $('inet-error');
        if (box) box.classList.add('hidden');
    }

    function renderStats() {
        $('inet-stat-rules').textContent = String((state.status.active_rules || []).length);
        $('inet-stat-profiles').textContent = String(state.profiles.length);
        $('inet-stat-applied').textContent = fmtTime(state.status.applied_at);
    }

    function renderRules() {
        const tbody = $('inet-rules-tbody');
        tbody.replaceChildren();
        const active = new Set(state.status.active_rules || []);
        const scheduledBlocks = new Set(state.status.scheduled_blocks || []);
        const labels = Array.from($('inet-rules-table').querySelectorAll('thead th'), (header) => header.textContent.trim());
        const rules = [...state.rules].sort((a, b) =>
            ((SCOPE_ORDER[a.scope] ?? 9) - (SCOPE_ORDER[b.scope] ?? 9)) || String(a.target).localeCompare(String(b.target)));
        $('inet-rules-empty').classList.toggle('hidden', rules.length !== 0);
        $('inet-rules-table').classList.toggle('hidden', rules.length === 0);
        rules.forEach((rule) => {
            const profiles = el('td');
            if (rule.mode === 'allowlist' || rule.mode === 'games_vod') {
                profiles.appendChild(profileChips(rule.profiles));
                profiles.appendChild(serviceChips(rule.services));
            } else {
                profiles.textContent = '-';
            }
            let statusBadge;
            if (!rule.enabled) statusBadge = badge(t('internetAccess.rules.off', 'Off'), 'gray');
            else if (scheduledBlocks.has(rule.rule_id)) statusBadge = badge(t('internetAccess.rules.scheduledBlock', 'Outside its hours — internet blocked'), 'red');
            else if (active.has(rule.rule_id)) statusBadge = badge(t('internetAccess.rules.active', 'Active'), 'green');
            else statusBadge = badge(t('internetAccess.rules.waiting', 'Outside its hours'), 'yellow');

            const actions = el('div', { className: 'ai-rule-actions' });
            const edit = el('button', { className: 'btn btn-sm btn-secondary', text: t('common.edit', 'Edit'), attrs: { type: 'button' } });
            edit.addEventListener('click', () => openRuleModal(rule));
            actions.appendChild(edit);
            if (rule.learn) {
                const suggest = el('button', { className: 'btn btn-sm btn-secondary', text: t('internetAccess.rules.suggestions', 'Suggestions'), attrs: { type: 'button' } });
                suggest.addEventListener('click', () => openSuggestions(rule));
                actions.appendChild(suggest);
            }
            const del = el('button', { className: 'btn btn-sm btn-danger', text: t('common.delete', 'Delete'), attrs: { type: 'button' } });
            del.addEventListener('click', () => deleteRule(rule));
            actions.appendChild(del);

            const target = el('td', { text: targetLabel(rule) });
            if (rule.note) target.appendChild(el('div', { className: 'inet-note', text: rule.note }));
            const row = el('tr', {}, [
                target,
                el('td', {}, [badge(MODE_LABEL[rule.mode](), MODE_TONE[rule.mode])]),
                profiles,
                el('td', { text: scheduleLabel(rule.schedule) }),
                el('td', {}, [statusBadge]),
                el('td', { className: 'inet-rule-actions-cell' }, [actions]),
            ]);
            Array.from(row.children).forEach((cell, index) => cell.setAttribute('data-label', index === labels.length - 1 ? '' : (labels[index] || '')));
            tbody.appendChild(row);
        });
    }

    const zoneId = (z) => z.zone_id || z.id;
    const zoneName = (z) => z.zone_name || z.name || zoneId(z);

    function ruleById(id) {
        return state.rules.find((r) => r.rule_id === id) || null;
    }

    function profileChips(ids) {
        const chips = el('div', { className: 'ai-chips' });
        ids.forEach((id) => chips.appendChild(badge(profileName(id), 'gray')));
        return chips;
    }

    function zoneStateBadge(effective) {
        if (!effective) return document.createTextNode('-');
        if (effective.state === 'off' || effective.state === 'blocked') return badge(MODE_LABEL.block_all(), 'red');
        if (effective.state === 'allowlist') return badge(MODE_LABEL.allowlist(), 'yellow');
        return badge(MODE_LABEL.allow_all(), 'green');
    }

    function zoneDecidedBy(effective, rule) {
        const cell = el('td');
        if (!effective) return cell;
        if (effective.state === 'off') {
            cell.textContent = t('internetAccess.zones.flagOff', 'Zone setting: no internet access (Zones page)');
        } else if (rule && effective.rule_active) {
            cell.textContent = rule.schedule
                ? t('internetAccess.zones.ruleScheduled', 'Zone rule, {when}', { when: scheduleLabel(rule.schedule) })
                : t('internetAccess.zones.rule', 'Zone rule');
            if (rule.mode === 'allowlist' || rule.mode === 'games_vod') cell.appendChild(profileChips(rule.profiles));
        } else if (rule && !rule.enabled) {
            cell.textContent = t('internetAccess.zones.ruleOff', 'Zone setting (the zone rule is off)');
        } else if (rule) {
            cell.textContent = t('internetAccess.zones.ruleWaiting', 'Zone setting (the zone rule is outside its hours)');
        } else {
            cell.textContent = t('internetAccess.zones.flagOn', 'Zone setting: full internet');
        }
        return cell;
    }

    function renderZones() {
        const tbody = $('inet-zones-tbody');
        tbody.replaceChildren();
        const zones = [...state.zones].sort((a, b) => String(zoneName(a)).localeCompare(String(zoneName(b))));
        $('inet-zones-empty').classList.toggle('hidden', zones.length !== 0);
        $('inet-zones-table').classList.toggle('hidden', zones.length === 0);
        zones.forEach((zone) => {
            const effective = zone.internet_effective || null;
            const rule = effective && effective.rule_id
                ? ruleById(effective.rule_id)
                : state.rules.find((r) => r.scope === 'zone' && r.target === zoneId(zone)) || null;
            const actions = el('div', { className: 'ai-rule-actions' });
            const btn = el('button', {
                className: 'btn btn-sm btn-secondary',
                text: rule ? t('internetAccess.zones.editRule', 'Edit rule') : t('internetAccess.zones.addRule', 'Add rule'),
                attrs: { type: 'button' },
            });
            btn.addEventListener('click', () => (rule ? openRuleModal(rule) : openRuleModal(null, { scope: 'zone', target: zoneId(zone) })));
            actions.appendChild(btn);
            const canAct = !effective || effective.state !== 'off' || rule;
            tbody.appendChild(el('tr', {}, [
                el('td', { text: zoneName(zone) }),
                el('td', {}, [zoneStateBadge(effective)]),
                zoneDecidedBy(effective, rule),
                el('td', {}, [canAct ? actions : null]),
            ]));
        });
    }

    function renderCheckOptions() {
        const device = $('inet-check-device');
        const zone = $('inet-check-zone');
        const user = $('inet-check-user');
        const keep = [device.value, zone.value, user.value];
        const devices = [...state.devices].sort((a, b) => deviceLabel(a).localeCompare(deviceLabel(b)));
        fillSelect(device, devices.map((d) => [deviceMac(d), `${deviceLabel(d)} (${deviceMac(d)})`]), keep[0],
            t('internetAccess.check.chooseDevice', 'Choose a device'));
        fillSelect(zone, state.zones.map((z) => [zoneId(z), zoneName(z)]), keep[1],
            t('internetAccess.check.noZone', 'No zone'));
        fillSelect(user, state.users.map((u) => [u.username, userLabel(u)]), keep[2],
            t('internetAccess.check.nobody', 'Nobody'));
    }

    function onCheckDevice() {
        const d = state.devices.find((x) => deviceMac(x) === $('inet-check-device').value);
        const zone = d && (d.zone || d.zone_id);
        $('inet-check-zone').value = zone && state.zones.some((z) => zoneId(z) === zone) ? zone : '';
        clearDestinationCheck();
        runCheck();
    }

    async function runCheck() {
        const box = $('inet-check-result');
        const mac = $('inet-check-device').value;
        const zone = $('inet-check-zone').value;
        const username = $('inet-check-user').value;
        if (!mac && !zone) {
            box.hidden = true;
            return;
        }
        const seq = ++state.checkSeq;
        const zoneObj = state.zones.find((z) => zoneId(z) === zone);
        const params = new URLSearchParams();
        if (zone) params.set('zone_id', zone);
        if (mac) params.set('mac', mac);
        if (username) params.set('username', username);
        let data;
        try {
            data = await api('GET', `/internet-access/preview?${params}`);
        } catch (error) {
            if (error && error.name === 'AbortError') return;
            if (seq !== state.checkSeq) return;
            box.replaceChildren(el('p', { className: 'form-error', text: errorText(error, t('internetAccess.error.preview', 'Failed to check')) }));
            box.hidden = false;
            return;
        }
        if (seq !== state.checkSeq) return;
        const parts = [];
        if (zoneObj && zoneObj.internet_access === false) {
            parts.push(badge(MODE_LABEL.block_all(), 'red'));
            parts.push(el('span', { text: t('internetAccess.check.zoneOff', 'The zone {zone} has no internet access (Zones page). No rule can open it.', { zone: zoneName(zoneObj) }) }));
        } else {
            const mode = MODE_LABEL[data.mode] ? data.mode : 'allow_all';
            parts.push(badge(MODE_LABEL[mode](), MODE_TONE[mode]));
            const rule = data.rule_id ? ruleById(data.rule_id) : null;
            if (rule) {
                parts.push(el('span', { text: t('internetAccess.check.decidedBy', 'Decided by: {target}', { target: targetLabel(rule) }) }));
                const edit = el('button', { className: 'btn btn-sm btn-secondary', text: t('internetAccess.zones.editRule', 'Edit rule'), attrs: { type: 'button' } });
                edit.addEventListener('click', () => openRuleModal(rule));
                parts.push(edit);
            } else {
                parts.push(el('span', { text: t('internetAccess.check.noRule', 'No rule applies now: the zone setting stands.') }));
            }
            if (mode === 'allowlist' && Array.isArray(data.profiles) && data.profiles.length) parts.push(profileChips(data.profiles));
        }
        box.replaceChildren(...parts);
        box.hidden = false;
    }

    function clearDestinationCheck() {
        state.destinationSeq += 1;
        $('inet-destination-results').hidden = true;
        $('inet-destination-status').textContent = '';
        $('btn-check-inet-destination').disabled = false;
    }

    function showDestinationDNS(box, result) {
        const text = result.blocked ? box.dataset.blocked
            : result.whitelisted ? box.dataset.allowed : box.dataset.noMatch;
        box.appendChild(badge(text, result.blocked ? 'red' : 'green'));
        const details = [result.source, result.matched_entry].filter(Boolean);
        if (details.length) box.appendChild(el('span', { text: details.join(' · ') }));
    }

    function showDestinationFirewall(box, result) {
        const text = box.getAttribute(`data-${result.reason.replaceAll('_', '-')}`);
        const tone = { blocked: 'red', allowed: 'green', unknown: 'yellow' };
        box.appendChild(badge(text || box.dataset.unavailable, tone[result.verdict]));
        const rule = result.rule_id ? ruleById(result.rule_id) : null;
        if (rule) {
            box.appendChild(el('span', { text: t('internetAccess.check.decidedBy', 'Decided by: {target}', { target: targetLabel(rule) }) }));
            const edit = el('button', { className: 'btn btn-sm btn-secondary', text: t('internetAccess.zones.editRule', 'Edit rule'), attrs: { type: 'button' } });
            edit.addEventListener('click', () => openRuleModal(rule));
            box.appendChild(edit);
        } else if (result.rule_id) {
            box.appendChild(el('span', { text: result.rule_id }));
        }
        if (result.profile_id) box.appendChild(profileChips([result.profile_id]));
    }

    async function checkDestination(event) {
        event.preventDefault();
        clearDestinationCheck();
        const form = event.currentTarget;
        const status = $('inet-destination-status');
        const zone = $('inet-check-zone').value;
        const mac = $('inet-check-device').value;
        const domain = $('inet-destination-domain').value.trim();
        const ip = $('inet-destination-ip').value.trim();
        const port = $('inet-destination-port').value;
        if (!zone || (!domain && !ip && !port) || Boolean(ip) !== Boolean(port)) {
            status.textContent = !zone ? form.dataset.labelChooseZone
                : !domain && !ip && !port ? form.dataset.labelEmpty : form.dataset.labelMissingPort;
            return;
        }

        const queries = [];
        if (domain) {
            const params = new URLSearchParams({ domain, zone_id: zone });
            if (mac) params.set('device_uuid', mac);
            queries.push(['dns', `/dns-filter/lookup?${params}`, 'result', showDestinationDNS]);
        }
        if (ip) {
            const params = new URLSearchParams({ zone_id: zone, destination_ip: ip, destination_port: port });
            if (mac) params.set('mac', mac);
            queries.push(['firewall', `/internet-access/preview?${params}`, 'destination', showDestinationFirewall]);
        }
        const seq = state.destinationSeq;
        const button = $('btn-check-inet-destination');
        button.disabled = true;
        status.textContent = form.dataset.labelChecking;
        const results = await Promise.allSettled(queries.map(([, path]) => api('GET', path)));
        if (seq !== state.destinationSeq || !form.isConnected) return;
        status.textContent = '';
        button.disabled = false;
        for (const kind of ['dns', 'firewall']) $(`inet-destination-${kind}-row`).hidden = true;
        results.forEach((response, index) => {
            const [kind, , key, show] = queries[index];
            const box = $(`inet-destination-${kind}`);
            box.replaceChildren();
            if (response.status === 'fulfilled' && response.value?.[key]) {
                show(box, response.value[key]);
            } else {
                const error = response.status === 'rejected' ? response.reason : null;
                box.textContent = errorText(error, form.dataset.labelError);
            }
            $(`inet-destination-${kind}-row`).hidden = false;
        });
        $('inet-destination-results').hidden = false;
    }

    async function confirmAction(title, message) {
        return window.DOMBuilder && typeof window.DOMBuilder.confirm === 'function'
            ? window.DOMBuilder.confirm(title, message)
            : window.confirm(`${title}\n\n${message}`);
    }

    async function deleteRule(rule) {
        const ok = await confirmAction(
            t('internetAccess.delete.ruleTitle', 'Delete internet rule'),
            t('internetAccess.delete.ruleMessage', '{target} falls back to the next broader rule (person, role, zone) or the zone setting.', { target: targetLabel(rule) }),
        );
        if (!ok) return;
        try {
            const result = await api('DELETE', `/internet-access/rules/${encodeURIComponent(rule.rule_id)}`);
            invalidateCache();
            if (result.applied === false) {
                toast('error', t('internetAccess.error.pendingApply', 'Saved, but not applied yet. The router will retry within a minute.'));
            } else {
                toast('success', t('internetAccess.toast.ruleDeleted', 'Rule deleted'));
            }
            await refreshAll();
        } catch (error) {
            toast('error', errorText(error, t('internetAccess.error.delete', 'Failed to delete')));
        }
    }

    function fillSelect(select, options, selected, placeholder) {
        select.replaceChildren();
        if (placeholder !== undefined) select.appendChild(el('option', { text: placeholder, attrs: { value: '' } }));
        options.forEach(([value, label]) => {
            const opt = el('option', { text: label, attrs: { value } });
            if (value === selected) opt.selected = true;
            select.appendChild(opt);
        });
    }

    function targetOptions(scope) {
        if (scope === 'zone') {
            return state.zones.map((z) => [z.zone_id || z.id, z.zone_name || z.name || z.zone_id]);
        }
        if (scope === 'role') return state.roles.map((r) => [r.slug, r.name || r.slug]);
        if (scope === 'user') return state.users.map((u) => [u.username, userLabel(u)]);
        return state.devices.map((d) => [deviceMac(d), `${deviceLabel(d)} (${deviceMac(d)})`]);
    }

    function syncRuleModal() {
        const scope = $('inet-rule-scope').value;
        const target = $('inet-rule-target');
        const current = state.editingRule && state.editingRule.scope === scope
            ? state.editingRule.target : (target.dataset.scope === scope ? target.value : null);
        fillSelect($('inet-rule-target'), targetOptions(scope), current);
        target.dataset.scope = scope;
        $('inet-rule-scope-hint').hidden = scope !== 'user' && scope !== 'role';
        const gamesRadio = document.querySelector('input[name="inet-rule-mode"][value="games_vod"]');
        $('inet-games-vod-option').hidden = scope !== 'device';
        gamesRadio.disabled = scope !== 'device';
        if (scope !== 'device' && gamesRadio.checked) {
            document.querySelector('input[name="inet-rule-mode"][value="allowlist"]').checked = true;
        }
        const mode = (document.querySelector('input[name="inet-rule-mode"]:checked') || {}).value;
        const gamesVod = mode === 'games_vod';
        $('inet-rule-form').classList.toggle('inet-games-vod-active', gamesVod);
        $('inet-rule-profiles-group').hidden = mode !== 'allowlist' && !gamesVod;
        $('inet-rule-services-group').hidden = !gamesVod;
        $('inet-rule-custom-profiles').hidden = mode !== 'allowlist' && !gamesVod;
        $('inet-rule-custom-summary').hidden = !gamesVod;
        if ($('inet-rule-custom-profiles').dataset.mode !== mode) {
            $('inet-rule-custom-profiles').open = !gamesVod || !!(state.editingRule && state.editingRule.profiles.length);
            $('inet-rule-custom-profiles').dataset.mode = mode;
        }
        $('inet-games-vod-hint').hidden = !gamesVod;
        $('inet-rule-scheduled').disabled = false;
        $('inet-rule-scheduled-hint').textContent = gamesVod
            ? t('internetAccess.schedule.gamesVod', 'Only selected services work on the selected days and hours. Outside them, all internet access for this device is blocked. Times follow the displayed time zone. Changes take effect within a minute.')
            : t('internetAccess.schedule.fallback', 'Outside these hours the next broader rule (person, role, zone) or the zone setting applies. Changes take effect within a minute.');
        $('inet-rule-enabled').disabled = gamesVod;
        if (gamesVod) {
            $('inet-rule-enabled').checked = true;
        }
        $('inet-rule-schedule-fields').hidden = !$('inet-rule-scheduled').checked;
        $('inet-rule-timezone').textContent = t('internetAccess.schedule.timezone', 'Time zone: {timezone}', {
            timezone: state.editingRule?.schedule?.timezone || state.scheduleTimezone || t('internetAccess.schedule.routerTimezone', 'router time zone'),
        });
    }

    function renderProfilePicker(selected) {
        const box = $('inet-rule-profiles');
        box.replaceChildren();
        $('inet-rule-no-profiles').classList.toggle('hidden', state.profiles.length !== 0);
        const row = el('div', { className: 'checkbox-row' });
        state.profiles.forEach((p) => {
            const input = el('input', { attrs: { type: 'checkbox', value: p.profile_id } });
            input.checked = selected.includes(p.profile_id);
            const label = el('label', { className: 'checkbox-label', title: [...p.domains, ...p.cidrs].join(', ') }, [input]);
            label.appendChild(document.createTextNode(` ${p.name}`));
            row.appendChild(label);
        });
        box.appendChild(row);
    }

    function filterServices() {
        const query = $('inet-service-search').value.trim().toLocaleLowerCase();
        document.querySelectorAll('#inet-rule-services .inet-service-option').forEach((row) => {
            row.hidden = !row.dataset.search.includes(query);
        });
    }

    function renderServicePicker(selected) {
        const box = $('inet-rule-services');
        box.replaceChildren();
        $('inet-service-search').value = '';
        const known = new Set(state.serviceCatalog.services.map((s) => s.id));
        const available = [...state.serviceCatalog.services, ...(selected || []).filter((id) => !known.has(id))
            .map((id) => ({ id, name: id, category: 'gaming', description: t('internetAccess.services.unavailable', 'No longer in the catalog. Untick this service before saving.') }))];
        for (const category of ['gaming', 'vod']) {
            const section = el('section', { className: 'inet-service-section' });
            section.appendChild(el('h4', { text: category === 'gaming'
                ? t('internetAccess.services.gaming', 'Gaming platforms') : t('internetAccess.services.vod', 'Video and streaming') }));
            const grid = el('div', { className: 'inet-service-grid' });
            available.filter((s) => s.category === category).forEach((service) => {
                const input = el('input', { attrs: { type: 'checkbox', value: service.id } });
                input.checked = (selected || []).includes(service.id);
                const label = el('label', { className: 'checkbox-label inet-service-option', title: service.description }, [input]);
                label.dataset.search = `${service.name} ${service.id}`.toLocaleLowerCase();
                label.appendChild(document.createTextNode(` ${service.name}`));
                grid.appendChild(label);
            });
            section.appendChild(grid);
            box.appendChild(section);
        }
    }

    function openRuleModal(rule, preset) {
        state.editingRule = rule || null;
        $('inet-rule-modal-title').textContent = rule
            ? t('internetAccess.modal.editRule', 'Edit Rule')
            : t('internetAccess.modal.addRule', 'Add Rule');
        $('inet-rule-scope').value = rule ? rule.scope : ((preset && preset.scope) || 'zone');
        $('inet-rule-scope').disabled = !!rule;
        delete $('inet-rule-target').dataset.scope;
        const mode = rule ? rule.mode : 'allowlist';
        document.querySelectorAll('input[name="inet-rule-mode"]').forEach((r) => { r.checked = r.value === mode; });
        renderProfilePicker(rule ? rule.profiles : []);
        renderServicePicker(rule ? rule.services : []);
        fillScheduleFields(rule && rule.schedule);
        $('inet-rule-learn').checked = rule ? rule.learn === true : false;
        $('inet-rule-note').value = rule ? (rule.note || '') : '';
        $('inet-rule-enabled').checked = rule ? rule.enabled : true;
        $('inet-rule-error').classList.add('hidden');
        syncRuleModal();
        if (preset && preset.target) $('inet-rule-target').value = preset.target;
        $('inet-rule-target').disabled = !!rule;
        $('inet-rule-modal').showModal();
    }

    function rangeParts(r) {
        return typeof r === 'string' ? r.split('-') : [r.start, r.end];
    }

    function addRangeRow(start, end) {
        const box = $('inet-rule-ranges');
        const row = el('div', { className: 'inet-range-row' });
        const from = el('input', { attrs: { type: 'time', 'aria-label': t('internetAccess.schedule.from', 'From') } });
        const to = el('input', { attrs: { type: 'time', 'aria-label': t('internetAccess.schedule.to', 'To') } });
        from.value = start;
        to.value = end;
        const remove = el('button', {
            className: 'btn btn-sm btn-secondary inet-range-remove',
            attrs: { type: 'button', 'aria-label': t('internetAccess.schedule.removeRange', 'Remove these hours') },
        }, [el('img', { className: 'icon-png icon-sm', attrs: { src: '/static/images/icons/18/trash.png', alt: '', 'aria-hidden': 'true' } })]);
        remove.addEventListener('click', () => {
            row.remove();
            state.scheduleDirty = true;
            syncRangeButtons();
        });
        row.append(
            el('label', { className: 'inet-time-field' }, [
                el('span', { className: 'inet-range-label', text: t('internetAccess.schedule.from', 'From') }), from,
            ]),
            el('label', { className: 'inet-time-field' }, [
                el('span', { className: 'inet-range-label', text: t('internetAccess.schedule.to', 'To') }), to,
            ]),
            remove,
        );
        box.appendChild(row);
        syncRangeButtons();
    }

    function syncRangeButtons() {
        const rows = document.querySelectorAll('#inet-rule-ranges .inet-range-row');
        rows.forEach((row) => { row.querySelector('.inet-range-remove').hidden = rows.length < 2; });
    }

    function fillScheduleFields(schedule) {
        state.scheduleDirty = false;
        $('inet-rule-scheduled').checked = !!schedule;
        $('inet-rule-ranges').replaceChildren();
        let ranges = null;
        let mixed = false;
        document.querySelectorAll('#inet-rule-days input').forEach((cb) => {
            if (!schedule) {
                cb.checked = !['saturday', 'sunday'].includes(cb.value);
                return;
            }
            const day = (schedule[cb.value] || []).map((r) => rangeParts(r).join('-'));
            cb.checked = day.length > 0;
            if (!day.length) return;
            if (ranges === null) ranges = day;
            else if (day.join(',') !== ranges.join(',')) mixed = true;
        });
        (ranges && ranges.length ? ranges : ['22:00-23:59']).forEach((r) => {
            const [start, end] = r.split('-');
            addRangeRow(start, end);
        });
        $('inet-rule-schedule-mixed').classList.toggle('hidden', !mixed);
    }

    function readSchedule() {
        if (!$('inet-rule-scheduled').checked) return null;
        const stored = state.editingRule && state.editingRule.schedule;
        if (stored && !state.scheduleDirty) return stored;
        const ranges = [];
        document.querySelectorAll('#inet-rule-ranges .inet-range-row').forEach((row) => {
            const [from, to] = row.querySelectorAll('input[type="time"]');
            ranges.push({ start: from.value, end: to.value });
        });
        if (!ranges.length) throw new Error(t('internetAccess.error.noRanges', 'Add at least one range of hours.'));
        if (ranges.some((r) => !r.start || !r.end || r.end <= r.start)) {
            throw new Error(t('internetAccess.error.timeRangePastMidnight',
                'Each end time must be after its start time. For hours past midnight add two ranges, for example 22:00-23:59 and 00:00-06:00.'));
        }
        const schedule = {};
        let any = false;
        document.querySelectorAll('#inet-rule-days input').forEach((cb) => {
            schedule[cb.value] = cb.checked ? ranges.map((r) => ({ ...r })) : [];
            any = any || cb.checked;
        });
        if (!any) throw new Error(t('internetAccess.error.noDays', 'Choose at least one day.'));
        if (stored && stored.timezone) schedule.timezone = stored.timezone;
        return schedule;
    }

    async function saveRule(event) {
        event.preventDefault();
        const errorBox = $('inet-rule-error');
        errorBox.classList.add('hidden');
        const mode = (document.querySelector('input[name="inet-rule-mode"]:checked') || {}).value;
        const body = {
            scope: $('inet-rule-scope').value,
            target: $('inet-rule-target').value,
            mode,
            profiles: mode === 'allowlist' || mode === 'games_vod'
                ? Array.from(document.querySelectorAll('#inet-rule-profiles input:checked')).map((cb) => cb.value)
                : [],
            services: mode === 'games_vod'
                ? Array.from(document.querySelectorAll('#inet-rule-services input:checked')).map((cb) => cb.value)
                : [],
            learn: $('inet-rule-learn').checked,
            note: $('inet-rule-note').value.trim(),
            enabled: $('inet-rule-enabled').checked,
        };
        try {
            if (!body.target) throw new Error(t('internetAccess.error.noTarget', 'Choose whom the rule applies to.'));
            if (mode === 'games_vod' && !body.profiles.length && !body.services.length) {
                throw new Error(t('internetAccess.services.choose', 'Choose at least one service.'));
            }
            if (mode === 'allowlist' && !body.profiles.length) {
                throw new Error(t('internetAccess.error.noProfiles', 'Tick at least one profile, or choose "No internet".'));
            }
            body.schedule = readSchedule();
        } catch (error) {
            errorBox.textContent = error.message;
            errorBox.classList.remove('hidden');
            return;
        }
        const button = $('btn-save-inet-rule');
        button.disabled = true;
        try {
            const result = await api('PUT', '/internet-access/rules', body);
            invalidateCache();
            if (result.applied === false) {
                errorBox.textContent = t('internetAccess.error.pendingApply', 'Saved, but not applied yet. The router will retry within a minute.');
                errorBox.classList.remove('hidden');
                await refreshAll();
                return;
            }
            toast('success', t('internetAccess.toast.ruleSaved', 'Rule saved and applied.'));
            $('inet-rule-modal').close();
            switchTab('rules');
            await refreshAll();
        } catch (error) {
            errorBox.textContent = errorText(error, t('internetAccess.error.save', 'Failed to save'));
            errorBox.classList.remove('hidden');
        } finally {
            button.disabled = false;
        }
    }

    function usedBy(profileId) {
        return state.rules.filter((r) => r.profiles.includes(profileId));
    }

    function renderProfiles() {
        const tbody = $('inet-profiles-tbody');
        tbody.replaceChildren();
        $('inet-profiles-empty').classList.toggle('hidden', state.profiles.length !== 0);
        $('inet-profiles-table').classList.toggle('hidden', state.profiles.length === 0);
        [...state.profiles].sort((a, b) => a.name.localeCompare(b.name)).forEach((p) => {
            const name = el('td', {}, [el('strong', { text: p.name })]);
            if (p.description) name.appendChild(el('div', { className: 'inet-note', text: p.description }));
            const lists = (p.dns_lists || []).map((id) => {
                const dl = state.dnsLists.find((x) => x.list_id === id);
                return dl
                    ? t('internetAccess.profiles.listRef', 'list: {name}', { name: dl.name })
                    : t('internetAccess.profiles.listMissing', 'list deleted');
            });
            const dests = [...lists, ...p.domains, ...p.cidrs];
            const destCell = el('td', { className: 'ai-domains', text: dests.slice(0, 6).join(', ') });
            if (dests.length > 6) {
                destCell.appendChild(el('details', {}, [
                    el('summary', { text: `+${dests.length - 6}` }),
                    el('span', { text: dests.slice(6).join(', ') }),
                ]));
            }
            const users = usedBy(p.profile_id);
            const actions = el('div', { className: 'ai-rule-actions' });
            const edit = el('button', { className: 'btn btn-sm btn-secondary', text: t('common.edit', 'Edit'), attrs: { type: 'button' } });
            edit.addEventListener('click', () => openProfileModal(p));
            const del = el('button', { className: 'btn btn-sm btn-danger', text: t('common.delete', 'Delete'), attrs: { type: 'button' } });
            del.disabled = users.length > 0;
            if (users.length) del.title = t('internetAccess.profiles.inUse', 'Used by a rule');
            del.addEventListener('click', () => deleteProfile(p));
            actions.append(edit, del);
            tbody.appendChild(el('tr', {}, [
                name,
                destCell,
                el('td', { text: p.ports.length ? p.ports.join(', ') : t('internetAccess.profiles.anyPort', 'Any') }),
                el('td', { text: users.length ? users.map(targetLabel).join('; ') : '-' }),
                el('td', {}, [actions]),
            ]));
        });
    }

    function openProfileModal(profile) {
        state.editingProfile = profile || null;
        $('inet-profile-modal-title').textContent = profile
            ? t('internetAccess.modal.editProfile', 'Edit Profile')
            : t('internetAccess.modal.addProfile', 'Add Profile');
        $('inet-profile-template-group').hidden = !!profile || state.templates.length === 0;
        fillSelect($('inet-profile-template'), state.templates.map((tpl) => [tpl.id, tpl.name]), '',
            t('internetAccess.profiles.noTemplate', 'Empty profile'));
        $('inet-profile-name').value = profile ? profile.name : '';
        $('inet-profile-description').value = profile ? (profile.description || '') : '';
        $('inet-profile-domains').value = profile ? profile.domains.join('\n') : '';
        $('inet-profile-cidrs').value = profile ? profile.cidrs.join('\n') : '';
        $('inet-profile-ports').value = profile ? profile.ports.join(', ') : '';
        renderListPicker(profile ? (profile.dns_lists || []) : []);
        $('inet-profile-error').classList.add('hidden');
        $('inet-profile-modal').showModal();
    }

    function renderListPicker(selected) {
        const box = $('inet-profile-lists');
        box.replaceChildren();
        $('inet-profile-lists-group').hidden = state.dnsLists.length === 0;
        state.dnsLists.forEach((dl) => {
            const input = el('input', { attrs: { type: 'checkbox', value: dl.list_id } });
            input.checked = selected.includes(dl.list_id);
            const label = el('label', { className: 'checkbox-label' }, [input]);
            label.appendChild(document.createTextNode(` ${dl.name} (${dl.domain_count})`));
            box.appendChild(label);
        });
    }

    function applyTemplate() {
        const tpl = state.templates.find((x) => x.id === $('inet-profile-template').value);
        if (!tpl) return;
        $('inet-profile-name').value = tpl.name || '';
        $('inet-profile-description').value = tpl.description || '';
        $('inet-profile-domains').value = (tpl.domains || []).join('\n');
        $('inet-profile-cidrs').value = (tpl.cidrs || []).join('\n');
        $('inet-profile-ports').value = (tpl.ports || []).join(', ');
    }

    async function saveProfile(event) {
        event.preventDefault();
        const errorBox = $('inet-profile-error');
        errorBox.classList.add('hidden');
        const body = {
            name: $('inet-profile-name').value.trim(),
            description: $('inet-profile-description').value.trim(),
            domains: lines('inet-profile-domains'),
            dns_lists: Array.from(document.querySelectorAll('#inet-profile-lists input:checked')).map((cb) => cb.value),
            cidrs: lines('inet-profile-cidrs'),
            ports: lines('inet-profile-ports'),
        };
        if (!body.domains.length && !body.cidrs.length && !body.dns_lists.length) {
            errorBox.textContent = t('internetAccess.error.emptyProfile', 'Add at least one domain, list or address.');
            errorBox.classList.remove('hidden');
            return;
        }
        const button = $('btn-save-inet-profile');
        button.disabled = true;
        try {
            let result;
            if (state.editingProfile) {
                result = await api('PUT', `/internet-access/profiles/${encodeURIComponent(state.editingProfile.profile_id)}`, body);
            } else {
                result = await api('POST', '/internet-access/profiles', body);
            }
            invalidateCache();
            if (result.applied === false) {
                state.editingProfile = result.profile || state.editingProfile;
                errorBox.textContent = t('internetAccess.error.pendingApply', 'Saved, but not applied yet. The router will retry within a minute.');
                errorBox.classList.remove('hidden');
                await refreshAll();
                return;
            }
            toast('success', t('internetAccess.toast.profileStored', 'Profile saved. Use it in a rule to allow its destinations.'));
            $('inet-profile-modal').close();
            switchTab('profiles');
            await refreshAll();
        } catch (error) {
            errorBox.textContent = errorText(error, t('internetAccess.error.save', 'Failed to save'));
            errorBox.classList.remove('hidden');
        } finally {
            button.disabled = false;
        }
    }

    async function deleteProfile(profile) {
        const ok = await confirmAction(
            t('internetAccess.delete.profileTitle', 'Delete profile'),
            t('internetAccess.delete.profileMessage', 'Delete "{name}"?', { name: profile.name }),
        );
        if (!ok) return;
        try {
            await api('DELETE', `/internet-access/profiles/${encodeURIComponent(profile.profile_id)}`);
            invalidateCache();
            toast('success', t('internetAccess.toast.profileDeleted', 'Profile deleted'));
            await refreshAll();
        } catch (error) {
            toast('error', errorText(error, t('internetAccess.error.delete', 'Failed to delete')));
        }
    }

    function suggestionItem(item, kind) {
        const input = el('input', { attrs: { type: 'checkbox', value: item.value, 'data-kind': kind } });
        const label = el('label', { className: 'checkbox-label' }, [input]);
        label.appendChild(document.createTextNode(` ${item.value}`));
        return el('li', {}, [label, el('span', { className: 'ai-domains', text: fmtTime(item.last_seen) })]);
    }

    async function openSuggestions(rule) {
        state.suggestRule = rule;
        $('inet-suggest-target').textContent = targetLabel(rule);
        $('inet-suggest-error').classList.add('hidden');
        const owned = rule.profiles.length ? rule.profiles : state.profiles.map((p) => p.profile_id);
        fillSelect($('inet-suggest-profile'), state.profiles
            .slice()
            .sort((a, b) => (owned.includes(b.profile_id) - owned.includes(a.profile_id)) || a.name.localeCompare(b.name))
            .map((p) => [p.profile_id, p.name]),
        rule.profiles[0] || '');
        $('btn-add-inet-suggest').disabled = state.profiles.length === 0;
        ['domains', 'refused'].forEach((kind) => {
            $(`inet-suggest-${kind}`).replaceChildren();
            $(`inet-suggest-${kind}-empty`).classList.add('hidden');
        });
        $('inet-suggest-modal').showModal();
        try {
            const data = await api('GET', `/internet-access/rules/${encodeURIComponent(rule.rule_id)}/suggestions`);
            ['domains', 'refused'].forEach((kind) => {
                const items = Array.isArray(data[kind]) ? data[kind] : [];
                const list = $(`inet-suggest-${kind}`);
                items.slice(0, 200).forEach((item) => list.appendChild(suggestionItem(item, kind)));
                $(`inet-suggest-${kind}-empty`).classList.toggle('hidden', items.length !== 0);
            });
        } catch (error) {
            $('inet-suggest-error').textContent = errorText(error, t('internetAccess.error.suggest', 'Failed to load suggestions'));
            $('inet-suggest-error').classList.remove('hidden');
        }
    }

    async function addSuggestions() {
        const profile = state.profiles.find((p) => p.profile_id === $('inet-suggest-profile').value);
        const errorBox = $('inet-suggest-error');
        errorBox.classList.add('hidden');
        if (!profile) return;
        const ticked = Array.from(document.querySelectorAll('#inet-suggest-modal input[type="checkbox"]:checked'));
        if (!ticked.length) {
            errorBox.textContent = t('internetAccess.error.nothingTicked', 'Tick at least one entry.');
            errorBox.classList.remove('hidden');
            return;
        }
        const domains = new Set(profile.domains);
        const cidrs = new Set(profile.cidrs);
        const ports = new Set(profile.ports);
        ticked.forEach((cb) => {
            if (cb.dataset.kind === 'domains') {
                domains.add(cb.value);
                return;
            }
            const match = /^([^:]+)(?::(\d+))?/.exec(cb.value);
            if (!match) return;
            cidrs.add(match[1]);
            if (match[2] && ports.size) ports.add(Number(match[2]));
        });
        try {
            await api('PUT', `/internet-access/profiles/${encodeURIComponent(profile.profile_id)}`, {
                name: profile.name,
                description: profile.description || '',
                domains: [...domains],
                dns_lists: profile.dns_lists || [],
                cidrs: [...cidrs],
                ports: [...ports],
            });
            toast('success', t('internetAccess.toast.suggestAdded', 'Added to {name}.', { name: profile.name }));
            $('inet-suggest-modal').close();
            await refreshAll();
        } catch (error) {
            errorBox.textContent = errorText(error, t('internetAccess.error.save', 'Failed to save'));
            errorBox.classList.remove('hidden');
        }
    }

    function switchTab(name, updateHash = true) {
        document.querySelectorAll('#inet-tabs .tab-btn').forEach((btn) => {
            const on = btn.dataset.tab === name;
            btn.classList.toggle('active', on);
            btn.setAttribute('aria-selected', on ? 'true' : 'false');
            btn.tabIndex = on ? 0 : -1;
        });
        document.querySelectorAll('#inet-tabs .tab-content').forEach((panel) => {
            const on = panel.id === `inet-tab-${name}`;
            panel.classList.toggle('active', on);
            panel.hidden = !on;
        });
        if (name === 'wireguard') window.GadnetWireguard?.mount(pageSignal);
        if (updateHash) {
            const url = new URL(location.href);
            url.hash = name === 'rules' ? '' : name;
            history.replaceState(history.state?.url ? { ...history.state, url: url.href } : history.state, '', url.href);
        }
    }

    function wire() {
        if (wired) return;
        wired = true;
        document.querySelectorAll('#inet-tabs .tab-btn').forEach((btn) => {
            btn.addEventListener('click', () => switchTab(btn.dataset.tab));
            btn.addEventListener('keydown', (event) => {
                const tabs = Array.from(document.querySelectorAll('#inet-tabs .tab-btn'));
                const index = tabs.indexOf(btn);
                let next;
                if (event.key === 'ArrowRight') next = tabs[(index + 1) % tabs.length];
                else if (event.key === 'ArrowLeft') next = tabs[(index + tabs.length - 1) % tabs.length];
                else if (event.key === 'Home') next = tabs[0];
                else if (event.key === 'End') next = tabs[tabs.length - 1];
                if (next) {
                    event.preventDefault();
                    switchTab(next.dataset.tab);
                    next.focus();
                }
            });
        });
        $('btn-add-inet-rule').addEventListener('click', () => openRuleModal(null));
        $('btn-add-inet-profile').addEventListener('click', () => openProfileModal(null));
        $('btn-refresh-inet').addEventListener('click', refreshAll);
        $('inet-rule-scope').addEventListener('change', syncRuleModal);
        $('inet-service-search').addEventListener('input', filterServices);
        document.querySelectorAll('input[name="inet-rule-mode"]').forEach((r) => r.addEventListener('change', syncRuleModal));
        $('inet-rule-scheduled').addEventListener('change', syncRuleModal);
        const markScheduleDirty = () => { state.scheduleDirty = true; };
        $('inet-rule-schedule-fields').addEventListener('input', markScheduleDirty);
        $('inet-rule-schedule-fields').addEventListener('change', markScheduleDirty);
        $('btn-add-inet-range').addEventListener('click', () => {
            state.scheduleDirty = true;
            addRangeRow('00:00', '06:00');
        });
        $('inet-check-device').addEventListener('change', onCheckDevice);
        $('inet-check-zone').addEventListener('change', () => {
            clearDestinationCheck();
            runCheck();
        });
        $('inet-check-user').addEventListener('change', runCheck);
        $('inet-destination-form').addEventListener('submit', checkDestination);
        $('inet-destination-form').addEventListener('input', clearDestinationCheck);
        $('inet-rule-form').addEventListener('submit', saveRule);
        $('btn-close-inet-rule').addEventListener('click', () => $('inet-rule-modal').close());
        $('btn-cancel-inet-rule').addEventListener('click', () => $('inet-rule-modal').close());
        $('inet-profile-template').addEventListener('change', applyTemplate);
        $('inet-profile-form').addEventListener('submit', saveProfile);
        $('btn-close-inet-profile').addEventListener('click', () => $('inet-profile-modal').close());
        $('btn-cancel-inet-profile').addEventListener('click', () => $('inet-profile-modal').close());
        $('btn-close-inet-suggest').addEventListener('click', () => $('inet-suggest-modal').close());
        $('btn-cancel-inet-suggest').addEventListener('click', () => $('inet-suggest-modal').close());
        $('btn-add-inet-suggest').addEventListener('click', addSuggestions);
    }

    function init(ctx) {
        if (!$('inet-rules-tbody')) return;
        pageSignal = ctx && ctx.signal;
        wired = false;
        const go = () => {
            if (!window.APIClient) {
                showError(t('common.securityModuleMissing', 'Error: a required module did not load. Please refresh the page.'));
                return;
            }
            wire();
            const fromHash = () => {
                const hash = window.location.hash.slice(1).replace(/^inet-tab-/, '');
                switchTab(['rules', 'zones', 'profiles', 'wireguard'].includes(hash) ? hash : 'rules', false);
                if (hash === 'inet-check') $('inet-check').scrollIntoView();
            };
            if (ctx?.addEventListener) ctx.addEventListener(window, 'hashchange', fromHash);
            else window.addEventListener('hashchange', fromHash);
            fromHash();
            Object.assign(state, { zones: [], roles: [], users: [], devices: [] });
            if (window.InstantCache && !window.MockDataService?.useMockData) {
                window.InstantCache.hydrate(TARGETS_CACHE_KEY, targets => Object.assign(state, targets), TARGETS_CACHE_OPTS);
                window.InstantCache.hydrate(CACHE_KEY, applyPolicy);
            }
            const signal = pageSignal;
            refreshAll().then(loaded => {
                if (!loaded || signal?.aborted || !$('inet-rule-modal')) return;
                const params = new URLSearchParams(window.location.search);
                const scope = params.get('scope');
                let target = params.get('target');
                if (!target || !['device', 'user', 'zone'].includes(scope)) return;
                if (scope === 'device') target = target.toLowerCase();
                if (!targetOptions(scope).some(([value]) => value === target)) return;
                const rule = state.rules.find(item => item.scope === scope && item.target === target);
                openRuleModal(rule, {scope, target});
            });
        };
        if (!window.APIClient && document.readyState !== 'complete') {
            window.addEventListener('load', go, { once: true });
        } else {
            go();
        }
    }

    function teardown() {
        pageSignal = undefined;
        state.destinationSeq += 1;
    }

    if (window.registerPageBootstrap) {
        window.registerPageBootstrap('internet-access', init, teardown);
    } else if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', () => init());
    } else {
        init();
    }
})();
