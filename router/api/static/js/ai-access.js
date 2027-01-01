'use strict';

(function () {
    const t = (key, fallback, params) => {
        if (window.i18n && typeof window.i18n.t === 'function') return window.i18n.t(key, fallback, params);
        return String(fallback).replace(/\{(\w+)\}/g, (m, n) => (params && n in params ? String(params[n]) : m));
    };

    const $ = (id) => document.getElementById(id);

    const state = {
        rules: [],
        catalog: { services: [], groups: {} },
        status: {},
        usage: { enabled: true, retention_days: 7 },
        zones: [],
        roles: [],
        users: [],
        devices: [],
        editing: null,
    };
    let pageSignal;

    function toast(type, message) {
        if (window.Toast && typeof window.Toast[type] === 'function') window.Toast[type](message);
        else console[type === 'error' ? 'error' : 'log'](`[AIAccess] ${message}`);
    }

    async function api(method, path, body) {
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
        return (body && body.detail) || fallback;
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

    function appLocale() {
        return (document.documentElement && document.documentElement.lang) || undefined;
    }

    function fmtNumber(n) {
        if (window.GadnetFormat) return window.GadnetFormat.number(Number(n) || 0);
        return (Number(n) || 0).toLocaleString(appLocale());
    }

    function fmtTime(iso) {
        if (!iso) return '-';
        const d = new Date(iso);
        if (Number.isNaN(d.getTime())) return '-';
        if (window.GadnetFormat) {
            return window.GadnetFormat.dateTime(d, { dateStyle: 'short', timeStyle: 'short' });
        }
        return d.toLocaleString(appLocale(), { dateStyle: 'short', timeStyle: 'short' });
    }

    function serviceName(id) {
        const svc = state.catalog.services.find((s) => s.id === id);
        return svc ? svc.name : id;
    }

    function browserOnlyText() {
        return t('aiAccess.catalog.browserOnly', 'Inside a shared site - enforced by the GADNET Browser only');
    }

    function groupName(group) {
        return (state.catalog.groups && state.catalog.groups[group]) || group;
    }

    function deviceLabel(d) {
        if (!d) return '';
        if (window.GadnetDeviceLabel) return window.GadnetDeviceLabel.label(d);
        return d.name || d.hostname || d.mac_address || (d.device_uuid || '').slice(0, 8);
    }

    function deviceKey(d) {
        const mac = String(d.mac_address || '').trim().toLowerCase().replace(/-/g, ':');
        return mac || String(d.device_uuid || d.uuid || '').toLowerCase();
    }

    function findDevice(target) {
        return state.devices.find((x) => deviceKey(x) === target
            || String(x.device_uuid || x.uuid || '').toLowerCase() === target);
    }

    const MODE_LABEL = {
        block_all: () => t('aiAccess.mode.blockAll', 'Block all AI'),
        allow_selected: () => t('aiAccess.mode.allowSelected', 'Only chosen services'),
        allow_all: () => t('aiAccess.mode.allowAll', 'Allow all AI'),
    };
    const MODE_TONE = { block_all: 'red', allow_selected: 'yellow', allow_all: 'green' };

    const SCOPE_LABEL = {
        all: () => t('aiAccess.scope.all', 'Everyone'),
        zone: () => t('aiAccess.scope.zone', 'Zone'),
        role: () => t('aiAccess.scope.role', 'Role'),
        user: () => t('aiAccess.scope.user', 'Person'),
        device: () => t('aiAccess.scope.device', 'Device'),
    };

    function targetLabel(rule) {
        if (rule.scope === 'all') return SCOPE_LABEL.all();
        let name = rule.target;
        if (rule.scope === 'zone') {
            const z = state.zones.find((x) => (x.zone_id || x.id) === rule.target);
            if (z) name = z.zone_name || z.name || rule.target;
        } else if (rule.scope === 'role') {
            const r = state.roles.find((x) => x.slug === rule.target);
            if (r) name = r.name;
        } else if (rule.scope === 'user') {
            const u = state.users.find((x) => x.username === rule.target);
            if (u && u.display_name) name = `${u.display_name} (${u.username})`;
        } else if (rule.scope === 'device') {
            const d = findDevice(rule.target);
            name = d ? deviceLabel(d) : rule.target;
        }
        return `${SCOPE_LABEL[rule.scope]()}: ${name}`;
    }

    const DAYS = ['monday', 'tuesday', 'wednesday', 'thursday', 'friday', 'saturday', 'sunday'];

    function scheduleLabel(schedule) {
        if (!schedule) return t('aiAccess.schedule.always', 'Always');
        const short = {
            monday: t('aiAccess.day.mon', 'Mon'), tuesday: t('aiAccess.day.tue', 'Tue'),
            wednesday: t('aiAccess.day.wed', 'Wed'), thursday: t('aiAccess.day.thu', 'Thu'),
            friday: t('aiAccess.day.fri', 'Fri'), saturday: t('aiAccess.day.sat', 'Sat'),
            sunday: t('aiAccess.day.sun', 'Sun'),
        };
        const parts = [];
        DAYS.forEach((day) => {
            (schedule[day] || []).forEach((r) => {
                const range = typeof r === 'string' ? r : `${r.start}-${r.end}`;
                parts.push(`${short[day]} ${range}`);
            });
        });
        return parts.length ? parts.join(', ') : t('aiAccess.schedule.never', 'Never');
    }

    async function loadTargets() {
        const results = await Promise.allSettled([
            api('GET', '/zones'), api('GET', '/roles'), api('GET', '/users?limit=500'), api('GET', '/devices?limit=1000'),
        ]);
        const val = (i) => (results[i].status === 'fulfilled' ? results[i].value || {} : {});
        state.zones = Array.isArray(val(0).zones) ? val(0).zones : (Array.isArray(val(0)) ? val(0) : []);
        state.roles = Array.isArray(val(1).roles) ? val(1).roles : [];
        state.users = Array.isArray(val(2).users) ? val(2).users : [];
        state.devices = (Array.isArray(val(3).devices) ? val(3).devices : []).filter((d) => deviceKey(d));
    }

    const CACHE_KEY = 'ai-access:policy';

    function applyPolicy(data, meta) {
        if (!data) return;
        state.rules = Array.isArray(data.rules) ? data.rules : [];
        state.catalog = data.catalog || { services: [], groups: {} };
        state.status = data.status || {};
        state.usage = data.usage || state.usage;
        renderStats();
        renderRules();
        renderCatalog();
        if (window.PageFreshness && typeof window.PageFreshness.markFrom === 'function') {
            window.PageFreshness.markFrom(meta);
        }
    }

    function invalidateCache() {
        if (window.InstantCache && window.InstantCache.invalidate) {
            window.InstantCache.invalidate(CACHE_KEY);
        }
    }

    async function loadPolicy() {
        const data = await api('GET', '/ai-access');
        applyPolicy(data);
        if (window.InstantCache && data) {
            window.InstantCache.store(CACHE_KEY, data);
        }
    }

    async function refreshAll() {
        hideError();
        try {
            await loadPolicy();
            configurePeriods();
            if (!$('ai-tab-dashboard').hidden) await loadUsage();
            await loadTargets();
        } catch (error) {
            if (error && error.name === 'AbortError') return;
            showError(errorText(error, t('aiAccess.error.load', 'Failed to load AI access settings')));
            return;
        }
        renderStats();
        renderRules();
        renderCatalog();
        fillPreviewSelects();
        configurePeriods();
        const previewTab = $('ai-tab-preview');
        if (previewTab && !previewTab.hidden) runPreview();
        if (window.PageFreshness && typeof window.PageFreshness.mark === 'function') window.PageFreshness.mark();
    }

    function showError(message) {
        const box = $('ai-error');
        if (!box) return;
        $('ai-error-detail').textContent = message;
        box.classList.remove('hidden');
    }

    function hideError() {
        const box = $('ai-error');
        if (box) box.classList.add('hidden');
    }

    function renderStats() {
        const everyone = state.rules.find((r) => r.scope === 'all' && r.enabled);
        $('ai-stat-default').textContent = everyone
            ? MODE_LABEL[everyone.mode]()
            : t('aiAccess.stat.unrestricted', 'Unrestricted');
        $('ai-stat-rules').textContent = fmtNumber((state.status.active_rules || []).length);
        $('ai-stat-services').textContent = fmtNumber(state.catalog.services.length);
        $('ai-stat-applied').textContent = fmtTime(state.status.applied_at);
    }

    function configurePeriods() {
        const select = $('ai-usage-days');
        if (!select) return;
        const max = Number(state.usage.retention_days) || 7;
        Array.from(select.options).forEach((opt) => {
            opt.disabled = Number(opt.value) > max;
            opt.hidden = opt.disabled;
        });
        if (Number(select.value) > max) select.value = String(Math.min(7, max));
    }

    async function loadUsage() {
        const disabled = $('ai-usage-disabled');
        const body = $('ai-usage-body');
        if (!body) return;
        const days = Number(($('ai-usage-days') || {}).value) || 7;
        let data;
        try {
            data = await api('GET', `/ai-access/usage?days=${days}`);
        } catch (error) {
            if (error && error.name === 'AbortError') return;
            showError(errorText(error, t('aiAccess.error.usage', 'Failed to load AI usage')));
            return;
        }
        const enabled = data.enabled !== false;
        disabled.classList.toggle('hidden', enabled);
        body.classList.toggle('hidden', !enabled);
        if (!enabled) return;

        const s = data.summary || {};
        const queries = Number(s.queries) || 0;
        const blocked = Number(s.blocked) || 0;
        $('ai-kpi-queries').textContent = fmtNumber(queries);
        $('ai-kpi-blocked').textContent = fmtNumber(blocked);
        $('ai-kpi-rate').textContent = queries
            ? `${Math.round((100 * Math.min(blocked, queries)) / queries)}%`
            : '-';
        $('ai-kpi-services').textContent = fmtNumber(s.services_used);
        $('ai-kpi-devices').textContent = fmtNumber(s.devices);
        $('ai-usage-note').textContent = Number(data.days) === 1
            ? t('aiAccess.usage.periodToday', 'Today, kept for {keep} days.', { keep: state.usage.retention_days })
            : t('aiAccess.usage.period', 'Last {days} days, kept for {keep} days.', {
                days: data.days, keep: state.usage.retention_days,
            });

        renderTimeline(Array.isArray(data.daily) ? data.daily : []);
        const services = Array.isArray(s.top_services) ? s.top_services : [];
        renderRanked('ai-top-services', services
            .filter((x) => x.queries > 0)
            .sort((a, b) => b.queries - a.queries)
            .map((x) => ({ name: serviceName(x.service), count: x.queries })), false);
        renderRanked('ai-top-refused', services
            .filter((x) => x.blocked > 0)
            .sort((a, b) => b.blocked - a.blocked)
            .map((x) => ({ name: serviceName(x.service), count: x.blocked })), true);
        renderRanked('ai-top-devices', (Array.isArray(s.top_devices) ? s.top_devices : []).map((x) => ({
            name: x.device ? (deviceLabel(x.device) || x.ip) : x.ip,
            title: x.services.map(serviceName).join(', '),
            count: x.queries,
        })), false);
        const groups = {};
        services.forEach((x) => {
            const svc = state.catalog.services.find((c) => c.id === x.service);
            const g = svc ? svc.group : 'assistant';
            groups[g] = (groups[g] || 0) + x.queries;
        });
        renderRanked('ai-by-group', Object.entries(groups)
            .sort((a, b) => b[1] - a[1])
            .map(([g, count]) => ({ name: groupName(g), count })), false);
        renderActivity(Array.isArray(data.rows) ? data.rows : []);
    }

    function renderTimeline(daily) {
        const chart = $('ai-timeline');
        const empty = $('ai-timeline-empty');
        const panel = $('ai-tab-dashboard');
        if (!chart) return;
        const max = daily.reduce((m, p) => Math.max(m, Number(p.queries) || 0, Number(p.blocked) || 0), 0);
        chart.replaceChildren();
        chart.classList.toggle('hidden', max === 0);
        if (empty) empty.classList.toggle('hidden', max !== 0);
        if (max === 0) return;
        const template = (panel && panel.dataset.labelBar) || '{time}: {queries} / {blocked}';
        const every = Math.max(1, Math.ceil(daily.length / 7));
        daily.forEach((point, index) => {
            const q = Number(point.queries) || 0;
            const b = Number(point.blocked) || 0;
            const total = Math.max(q, b);
            const day = new Date(`${point.day}T12:00:00`).toLocaleDateString(appLocale(), { day: '2-digit', month: '2-digit' });
            const label = template.replace('{time}', day).replace('{queries}', fmtNumber(q)).replace('{blocked}', fmtNumber(b));
            const col = el('div', { className: 'qstats-col', title: label, attrs: { role: 'listitem', 'aria-label': label } });
            const stack = el('div', { className: 'qstats-stack' });
            stack.style.height = `${total ? Math.max(2, (100 * total) / max) : 0}%`;
            const blockedBar = el('div', { className: 'qstats-bar-blocked' });
            blockedBar.style.height = `${total ? (100 * b) / total : 0}%`;
            stack.appendChild(blockedBar);
            col.appendChild(stack);
            col.appendChild(el('span', {
                className: 'qstats-tick',
                text: (index % every === 0 || index === daily.length - 1) ? day : '',
            }));
            chart.appendChild(col);
        });
    }

    function renderRanked(listId, rows, isBlocked) {
        const list = $(listId);
        const empty = $(`${listId}-empty`);
        if (!list) return;
        const items = rows.slice(0, 10);
        list.replaceChildren();
        list.classList.toggle('hidden', items.length === 0);
        if (empty) empty.classList.toggle('hidden', items.length !== 0);
        const max = items.reduce((m, r) => Math.max(m, Number(r.count) || 0), 0) || 1;
        items.forEach((row) => {
            const count = Number(row.count) || 0;
            const meter = el('span', { className: `qstats-row-meter${isBlocked ? ' qstats-row-meter-blocked' : ''}` });
            meter.style.width = `${(100 * count) / max}%`;
            list.appendChild(el('li', { className: 'qstats-row' }, [
                el('span', { className: 'qstats-row-name', text: row.name, title: row.title || row.name }),
                el('span', { className: 'qstats-row-count', text: fmtNumber(count) }),
                meter,
            ]));
        });
    }

    function sourcesLabel(sources) {
        if (!sources) return '';
        const names = {
            dns: t('aiAccess.usage.source.dns', 'DNS'),
            gateway: t('aiAccess.usage.source.gateway', 'Browser gateway'),
            browser: t('aiAccess.usage.source.browser', 'GADNET Browser'),
        };
        return Object.keys(names)
            .filter((key) => Array.isArray(sources[key]))
            .map((key) => names[key])
            .join(' · ');
    }

    function renderActivity(rows) {
        const tbody = $('ai-activity-tbody');
        const empty = $('ai-activity-empty');
        if (!tbody) return;
        tbody.replaceChildren();
        const shown = rows.slice(0, 100);
        $('ai-activity-table').classList.toggle('hidden', shown.length === 0);
        if (empty) empty.classList.toggle('hidden', shown.length !== 0);
        shown.forEach((r) => {
            const device = r.device ? (deviceLabel(r.device) || r.ip) : r.ip;
            const deviceCell = el('td', {}, [el('span', { text: device })]);
            if (r.device) deviceCell.appendChild(el('div', { className: 'ai-meta', text: r.ip }));
            const refused = el('td', { className: 'num' });
            refused.appendChild(el('span', { className: r.blocked ? 'ai-refused' : '', text: fmtNumber(r.blocked) }));
            const serviceCell = el('td', { text: serviceName(r.service) });
            const seenBy = sourcesLabel(r.sources);
            if (seenBy) serviceCell.appendChild(el('div', { className: 'ai-meta', text: seenBy }));
            tbody.appendChild(el('tr', {}, [
                deviceCell,
                serviceCell,
                el('td', { className: 'num', text: fmtNumber(r.queries) }),
                refused,
                el('td', { text: fmtTime(r.last_seen) }),
            ]));
        });
    }

    const SCOPE_ORDER = { all: 0, zone: 1, role: 2, user: 3, device: 4 };

    function renderRules() {
        const tbody = $('ai-rules-tbody');
        if (!tbody) return;
        tbody.replaceChildren();
        const active = new Set(state.status.active_rules || []);
        const rules = [...state.rules].sort((a, b) =>
            (SCOPE_ORDER[a.scope] - SCOPE_ORDER[b.scope]) || String(a.target || '').localeCompare(String(b.target || '')));
        $('ai-rules-empty').classList.toggle('hidden', rules.length !== 0);
        $('ai-rules-table').classList.toggle('hidden', rules.length === 0);
        rules.forEach((rule) => {
            const services = el('td');
            if (rule.mode === 'allow_selected') {
                const chips = el('div', { className: 'ai-chips' });
                if (!rule.services.length) chips.appendChild(el('span', { text: t('aiAccess.rules.none', 'None') }));
                rule.services.forEach((id) => chips.appendChild(badge(serviceName(id), 'tag')));
                services.appendChild(chips);
            } else {
                services.textContent = rule.mode === 'allow_all'
                    ? t('aiAccess.rules.allServices', 'All')
                    : t('aiAccess.rules.none', 'None');
            }
            let statusBadge;
            if (!rule.enabled) statusBadge = badge(t('aiAccess.rules.off', 'Off'), 'gray');
            else if (active.has(rule.rule_id)) statusBadge = badge(t('aiAccess.rules.active', 'Active'), 'green');
            else statusBadge = badge(t('aiAccess.rules.waiting', 'Outside its hours'), 'yellow');

            const edit = el('button', { className: 'btn btn-sm btn-secondary', text: t('common.edit', 'Edit'), attrs: { type: 'button' } });
            edit.addEventListener('click', () => openRuleModal(rule));
            const del = el('button', { className: 'btn btn-sm btn-danger', text: t('common.delete', 'Delete'), attrs: { type: 'button' } });
            del.addEventListener('click', () => deleteRule(rule));

            tbody.appendChild(el('tr', {}, [
                el('td', { text: targetLabel(rule) }),
                el('td', {}, [badge(MODE_LABEL[rule.mode](), MODE_TONE[rule.mode])]),
                services,
                el('td', { text: scheduleLabel(rule.schedule) }),
                el('td', {}, [statusBadge]),
                el('td', {}, [el('div', { className: 'ai-rule-actions' }, [edit, del])]),
            ]));
        });
    }

    async function deleteRule(rule) {
        const title = t('aiAccess.delete.title', 'Delete AI rule');
        const message = t('aiAccess.delete.message', '{target} falls back to the next broader rule.', { target: targetLabel(rule) });
        const ok = window.DOMBuilder && typeof window.DOMBuilder.confirm === 'function'
            ? await window.DOMBuilder.confirm(title, message)
            : window.confirm(`${title}\n\n${message}`);
        if (!ok) return;
        try {
            await api('DELETE', `/ai-access/rules/${encodeURIComponent(rule.rule_id)}`);
            invalidateCache();
            toast('success', t('aiAccess.toast.deleted', 'Rule deleted'));
            await refreshAll();
        } catch (error) {
            toast('error', errorText(error, t('aiAccess.error.delete', 'Failed to delete rule')));
        }
    }

    function targetOptions(scope) {
        if (scope === 'zone') return state.zones.map((z) => [z.zone_id || z.id, z.zone_name || z.name || z.zone_id]);
        if (scope === 'role') return state.roles.map((r) => [r.slug, r.name || r.slug]);
        if (scope === 'user') return state.users.map((u) => [u.username, u.display_name ? `${u.display_name} (${u.username})` : u.username]);
        if (scope === 'device') return state.devices.map((d) => [deviceKey(d), deviceLabel(d)]);
        return [];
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

    function syncModal() {
        const scope = $('ai-rule-scope').value;
        const group = $('ai-rule-target-group');
        group.hidden = scope === 'all';
        if (scope !== 'all') {
            const current = state.editing && state.editing.scope === scope ? state.editing.target : null;
            fillSelect($('ai-rule-target'), targetOptions(scope), current);
        }
        const mode = (document.querySelector('input[name="ai-rule-mode"]:checked') || {}).value;
        $('ai-rule-services-group').hidden = mode !== 'allow_selected';
        $('ai-rule-schedule-fields').hidden = !$('ai-rule-scheduled').checked;
    }

    function renderServicePicker(selected) {
        const box = $('ai-rule-services');
        box.replaceChildren();
        const byGroup = {};
        state.catalog.services.forEach((s) => { (byGroup[s.group] = byGroup[s.group] || []).push(s); });
        Object.keys(byGroup).forEach((group) => {
            const row = el('div', { className: 'checkbox-row' });
            byGroup[group].forEach((s) => {
                const input = el('input', { attrs: { type: 'checkbox', value: s.id } });
                input.checked = selected.includes(s.id);
                const label = el('label', {
                    className: 'checkbox-label',
                    title: s.in_page ? browserOnlyText() : s.domains.join(', '),
                }, [input]);
                label.appendChild(document.createTextNode(` ${s.name}`));
                row.appendChild(label);
            });
            box.appendChild(el('div', {}, [el('h4', { text: groupName(group) }), row]));
        });
    }

    function openRuleModal(rule) {
        state.editing = rule || null;
        const modal = $('ai-rule-modal');
        $('ai-rule-modal-title').textContent = rule
            ? t('aiAccess.modal.edit', 'Edit Rule')
            : t('aiAccess.modal.add', 'Add Rule');
        const scopeSelect = $('ai-rule-scope');
        scopeSelect.value = rule ? rule.scope : (state.rules.some((r) => r.scope === 'all') ? 'zone' : 'all');
        scopeSelect.disabled = !!rule;
        const mode = rule ? rule.mode : 'block_all';
        document.querySelectorAll('input[name="ai-rule-mode"]').forEach((r) => { r.checked = r.value === mode; });
        renderServicePicker(rule ? rule.services : []);
        const schedule = rule && rule.schedule;
        $('ai-rule-scheduled').checked = !!schedule;
        if (schedule) {
            let first = null;
            document.querySelectorAll('#ai-rule-days input').forEach((cb) => {
                const ranges = schedule[cb.value] || [];
                cb.checked = ranges.length > 0;
                if (!first && ranges.length) first = ranges[0];
            });
            if (first) {
                const range = typeof first === 'string' ? first.split('-') : [first.start, first.end];
                $('ai-rule-start').value = range[0];
                $('ai-rule-end').value = range[1];
            }
        }
        $('ai-rule-enabled').checked = rule ? rule.enabled : true;
        $('ai-rule-error').classList.add('hidden');
        syncModal();
        $('ai-rule-target').disabled = !!rule;
        modal.showModal();
    }

    function closeRuleModal() {
        $('ai-rule-modal').close();
        state.editing = null;
    }

    function readSchedule() {
        if (!$('ai-rule-scheduled').checked) return null;
        const start = $('ai-rule-start').value;
        const end = $('ai-rule-end').value;
        if (!start || !end || end <= start) {
            throw new Error(t('aiAccess.error.timeRange', 'The end time must be after the start time.'));
        }
        const schedule = {};
        let any = false;
        document.querySelectorAll('#ai-rule-days input').forEach((cb) => {
            schedule[cb.value] = cb.checked ? [{ start, end }] : [];
            any = any || cb.checked;
        });
        if (!any) throw new Error(t('aiAccess.error.noDays', 'Choose at least one day.'));
        return schedule;
    }

    async function saveRule(event) {
        event.preventDefault();
        const errorBox = $('ai-rule-error');
        errorBox.classList.add('hidden');
        const scope = $('ai-rule-scope').value;
        const mode = (document.querySelector('input[name="ai-rule-mode"]:checked') || {}).value;
        const body = {
            scope,
            target: scope === 'all' ? null : $('ai-rule-target').value,
            mode,
            services: mode === 'allow_selected'
                ? Array.from(document.querySelectorAll('#ai-rule-services input:checked')).map((cb) => cb.value)
                : [],
            enabled: $('ai-rule-enabled').checked,
        };
        try {
            if (scope !== 'all' && !body.target) throw new Error(t('aiAccess.error.noTarget', 'Choose who the rule applies to.'));
            if (mode === 'allow_selected' && !body.services.length) {
                throw new Error(t('aiAccess.error.noServices', 'Tick at least one service, or choose "Block all AI".'));
            }
            body.schedule = readSchedule();
        } catch (error) {
            errorBox.textContent = error.message;
            errorBox.classList.remove('hidden');
            return;
        }
        const button = $('btn-save-ai-rule');
        button.disabled = true;
        try {
            await api('PUT', '/ai-access/rules', body);
            invalidateCache();
            toast('success', t('aiAccess.toast.saved', 'Rule saved. The router applies it within seconds.'));
            closeRuleModal();
            await refreshAll();
        } catch (error) {
            errorBox.textContent = errorText(error, t('aiAccess.error.save', 'Failed to save rule'));
            errorBox.classList.remove('hidden');
        } finally {
            button.disabled = false;
        }
    }

    function fillPreviewSelects() {
        const keep = (id) => ($(id) ? $(id).value : '');
        const zone = keep('ai-preview-zone');
        const user = keep('ai-preview-user');
        const device = keep('ai-preview-device');
        fillSelect($('ai-preview-zone'), targetOptions('zone'), zone, t('aiAccess.preview.any', 'Any'));
        fillSelect($('ai-preview-user'), targetOptions('user'), user, t('aiAccess.preview.nobody', 'Nobody signed in'));
        fillSelect($('ai-preview-device'), targetOptions('device'), device, t('aiAccess.preview.any', 'Any'));
    }

    async function runPreview(event) {
        if (event) event.preventDefault();
        const params = new URLSearchParams();
        const zone = $('ai-preview-zone').value;
        const user = $('ai-preview-user').value;
        const device = $('ai-preview-device').value;
        if (zone) params.set('zone_id', zone);
        if (user) params.set('username', user);
        if (device) params.set('device_uuid', device);
        const grid = $('ai-preview-result');
        try {
            const data = await api('GET', `/ai-access/preview?${params.toString()}`);
            const services = Array.isArray(data.services) ? data.services : [];
            const allowed = services.filter((s) => s.allowed).length;
            $('ai-preview-summary').textContent = t('aiAccess.preview.summary', '{allowed} of {total} AI services are reachable.', {
                allowed, total: services.length,
            });
            grid.replaceChildren();
            services.forEach((s) => {
                const tile = el('div', { className: `ai-service-tile ${s.allowed ? 'is-allowed' : 'is-blocked'}` }, [
                    el('span', { className: 'ai-service-tile-name', text: serviceName(s.id) }),
                    badge(s.allowed ? t('aiAccess.preview.allowed', 'Allowed') : t('aiAccess.preview.blocked', 'Blocked'),
                        s.allowed ? 'green' : 'red'),
                ]);
                if (s.rule_id) {
                    const rule = state.rules.find((r) => r.rule_id === s.rule_id);
                    if (rule) tile.title = t('aiAccess.preview.decidedBy', 'Decided by: {rule}', { rule: targetLabel(rule) });
                }
                grid.appendChild(tile);
            });
        } catch (error) {
            toast('error', errorText(error, t('aiAccess.error.preview', 'Failed to check access')));
        }
    }

    function renderCatalog() {
        const tbody = $('ai-catalog-tbody');
        if (!tbody) return;
        tbody.replaceChildren();
        $('ai-catalog-source').textContent = t('aiAccess.catalog.source', 'Catalogue {version} ({source}), {count} services.', {
            version: state.catalog.version || '-',
            source: state.catalog.source === 'operator'
                ? t('aiAccess.catalog.operator', 'operator file')
                : t('aiAccess.catalog.bundled', 'built in'),
            count: state.catalog.services.length,
        });
        state.catalog.services.forEach((s) => {
            tbody.appendChild(el('tr', {}, [
                el('td', {}, [el('strong', { text: s.name }), el('div', { className: 'ai-meta', text: s.vendor })]),
                el('td', { text: groupName(s.group) }),
                el('td', { className: s.in_page ? 'ai-meta' : 'ai-domains', text: s.in_page ? browserOnlyText() : s.domains.join(', ') }),
                el('td', { text: s.note || '' }),
            ]));
        });
    }

    function tabButtons() {
        return Array.from(document.querySelectorAll('#ai-stats ~ .tabs-container .tab-btn'));
    }

    function switchTab(name, { focus = false, initial = false } = {}) {
        tabButtons().forEach((btn) => {
            const on = btn.dataset.tab === name;
            btn.classList.toggle('active', on);
            btn.setAttribute('aria-selected', on ? 'true' : 'false');
            btn.tabIndex = on ? 0 : -1;
            if (on && focus) btn.focus();
        });
        document.querySelectorAll('#ai-stats ~ .tabs-container .tab-content').forEach((panel) => {
            const on = panel.id === `ai-tab-${name}`;
            panel.classList.toggle('active', on);
            panel.hidden = !on;
        });
        if (name === 'dashboard' && !initial) loadUsage();
        if (name === 'preview' && state.catalog.services.length && !$('ai-preview-result').childElementCount) runPreview();
        if (!initial) {
            const url = new URL(location.href);
            url.hash = name === 'dashboard' ? '' : name;
            history.replaceState(history.state?.url ? { ...history.state, url: url.href } : history.state, '', url.href);
        }
    }

    function wire() {
        const buttons = tabButtons();
        buttons.forEach((btn, idx) => {
            btn.addEventListener('click', () => switchTab(btn.dataset.tab));
            btn.addEventListener('keydown', (e) => {
                let target = null;
                if (e.key === 'ArrowRight') target = buttons[(idx + 1) % buttons.length];
                else if (e.key === 'ArrowLeft') target = buttons[(idx - 1 + buttons.length) % buttons.length];
                else if (e.key === 'Home') target = buttons[0];
                else if (e.key === 'End') target = buttons[buttons.length - 1];
                if (!target) return;
                e.preventDefault();
                switchTab(target.dataset.tab, { focus: true });
            });
        });
        $('btn-add-ai-rule').addEventListener('click', () => openRuleModal(null));
        $('btn-refresh-ai').addEventListener('click', refreshAll);
        $('ai-usage-days').addEventListener('change', loadUsage);
        $('ai-rule-scope').addEventListener('change', syncModal);
        document.querySelectorAll('input[name="ai-rule-mode"]').forEach((r) => r.addEventListener('change', syncModal));
        $('ai-rule-scheduled').addEventListener('change', syncModal);
        $('ai-rule-form').addEventListener('submit', saveRule);
        $('btn-close-ai-rule').addEventListener('click', closeRuleModal);
        $('btn-cancel-ai-rule').addEventListener('click', closeRuleModal);
        $('ai-preview-form').addEventListener('submit', runPreview);
    }

    function init(ctx) {
        if (!$('ai-rules-tbody')) return;
        pageSignal = ctx && ctx.signal;
        const go = () => {
            if (!window.APIClient) {
                showError(t('common.securityModuleMissing', 'Error: a required module did not load. Please refresh the page.'));
                return;
            }
            wire();
            const fromHash = (event) => {
                const hashTab = window.location.hash.slice(1).replace(/^ai-tab-/, '');
                const name = ['dashboard', 'rules', 'preview', 'services'].includes(hashTab) ? hashTab : 'dashboard';
                switchTab(name, { initial: true });
                if (name === 'dashboard' && event) loadUsage();
            };
            if (ctx?.addEventListener) ctx.addEventListener(window, 'hashchange', fromHash);
            else window.addEventListener('hashchange', fromHash);
            fromHash();
            if (window.InstantCache) {
                window.InstantCache.hydrate(CACHE_KEY, applyPolicy);
            }
            refreshAll();
        };
        if (!window.APIClient && document.readyState !== 'complete') {
            if (ctx && ctx.addEventListener) ctx.addEventListener(window, 'load', go, { once: true });
            else window.addEventListener('load', go, { once: true });
        } else {
            go();
        }
    }

    function teardown() {
        pageSignal = undefined;
    }

    if (window.registerPageBootstrap) {
        window.registerPageBootstrap('ai-access', init, teardown);
    } else if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', () => init());
    } else {
        init();
    }
})();
