(function () {
    'use strict';

    const PAGE_KEY = 'traffic-destinations';
    const CACHE_KEY = 'traffic-destinations';
    const CACHE_OPTS = { storage: 'session' };
    let trafficRequest;
    const MAX_CHART_ROWS = 10;
    const TABLE_PAGE_SIZE = 10;

    const COLOR_OUT = '#119DA4';
    const COLOR_IN = '#5B8DEF';
    let COLOR_TEXT = '#cdd9e5';
    let COLOR_MUTED = '#8b98a5';
    let COLOR_GRID = 'rgba(255, 255, 255, 0.08)';

    const VIEW_KEY = 'traffic_destinations_view';
    const TYPES = ['internet', 'local', 'router'];

    const state = {
        device: '',
        direction: 'both',
        mode: 'aggregate',
        hours: 24,
        types: ['internet'],
        chart: 'time',
        search: '',
        sort: 'total',
        page: 0,
        series: [],
        items: [],
        resizeHandler: null,
        moveHandler: null,
        leaveHandler: null,
        rowRects: [],
    };

    function fmtBytes(n) {
        let v = Number(n) || 0;
        if (typeof window.formatBytes === 'function') {
            return window.formatBytes(v, { binary: true });
        }
        if (v < 1024) { return v + ' B'; }
        const units = ['KiB', 'MiB', 'GiB', 'TiB', 'PiB'];
        let i = -1;
        do {
            v /= 1024;
            i += 1;
        } while (v >= 1024 && i < units.length - 1);
        return (v >= 100 ? v.toFixed(0) : v.toFixed(1)) + ' ' + units[i];
    }

    function destLabel(item) {
        return item.domain || item.ip || '?';
    }

    function el(id) { return document.getElementById(id); }

    function tt(key, fallback) {
        if (typeof window.t === 'function') {
            const v = window.t(key);
            if (v && v !== key) { return v; }
        }
        return fallback;
    }

    function applyMode(mode) {
        const m = (mode === 'off' || mode === 'per-device') ? mode : 'aggregate';
        state.mode = m;
        const banner = el('td-disabled-banner');
        if (banner) { banner.classList.toggle('hidden', m !== 'off'); }
        const note = el('td-aggregate-note');
        if (note) { note.classList.toggle('hidden', m !== 'aggregate'); }
        const dev = el('td-device');
        if (dev) {
            Array.from(dev.options).forEach(function (opt) {
                opt.disabled = m === 'aggregate' && opt.value !== '' && opt.value !== '__router__';
            });
        }
        if (m === 'aggregate' && state.device && state.device !== '__router__') {
            state.device = '';
            if (dev) { dev.value = ''; }
        }
        const sel = el('td-mode');
        if (sel) { sel.textContent = sel.getAttribute('data-label-' + m) || m; }
    }

    function dirLabels() {
        const canvas = el('td-chart');
        const card = canvas && canvas.closest ? canvas.closest('.td-chart-card') : null;
        return {
            up: (card && card.getAttribute('data-label-upload')) || 'Upload',
            down: (card && card.getAttribute('data-label-download')) || 'Download',
        };
    }

    function loadDevices() {
        const mock = window.MockDataService && window.MockDataService.useMockData;
        const p = mock
            ? window.MockDataService.fetch('devices', '/devices?limit=1000')
            : APIClient.get('/devices?limit=1000', { silentError: true });
        return p
            .then(function (data) {
                const select = el('td-device');
                if (!select || !data || !Array.isArray(data.devices)) { return; }
                const keep = Array.from(select.options).filter(function (o) {
                    return o.value === '' || o.value === '__router__';
                });
                DOMBuilder.replaceContent(select, keep);
                data.devices.forEach(function (d) {
                    const mac = d.mac_address || d.mac;
                    if (!mac) { return; }
                    const name = window.GadnetDeviceLabel
                        ? window.GadnetDeviceLabel.label(d)
                        : (d.name || d.hostname || d.ip_address || mac);
                    const opt = DOMBuilder.createElement('option', { value: mac }, name + ' (' + mac + ')');
                    select.appendChild(opt);
                });
                select.value = state.device;
                applyMode(state.mode);
            })
            .catch(function () { });
    }

    function buildQuery() {
        const params = [
            'direction=' + encodeURIComponent(state.direction),
            'limit=50',
            'hours=' + encodeURIComponent(String(state.hours)),
            'types=' + encodeURIComponent(state.types.join(',')),
        ];
        if (state.device === '__router__') {
            params.push('source=router');
        } else if (state.device) {
            params.push('device_mac=' + encodeURIComponent(state.device));
        }
        return '/traffic-destinations?' + params.join('&');
    }

    function loadView() {
        try {
            const raw = localStorage.getItem(VIEW_KEY);
            const v = raw ? JSON.parse(raw) : null;
            if (!v) { return; }
            if (Number(v.hours) > 0) { state.hours = Number(v.hours); }
            if (Array.isArray(v.types)) {
                const t = v.types.filter(function (x) { return TYPES.indexOf(x) >= 0; });
                if (t.length) { state.types = t; }
            }
            if (v.chart === 'time' || v.chart === 'dest') { state.chart = v.chart; }
        } catch (e) { }
    }

    function saveView() {
        try {
            localStorage.setItem(VIEW_KEY, JSON.stringify({
                hours: state.hours, types: state.types, chart: state.chart,
            }));
        } catch (e) { }
    }

    function loadTraffic() {
        const mock = window.MockDataService && window.MockDataService.useMockData;
        trafficRequest?.abort();
        trafficRequest = new AbortController();
        const signal = trafficRequest.signal;
        const query = buildQuery();
        const cacheKey = CACHE_KEY + ':' + (state.device || 'all') + ':' + state.direction
            + ':' + state.hours + 'h:' + state.types.join('+');
        if (!mock) {
            InstantCache.hydrate(cacheKey, function (payload, meta) {
                render(payload);
                if (window.PageFreshness) window.PageFreshness.markFrom(meta);
            }, CACHE_OPTS);
        }

        const p = mock
            ? window.MockDataService.fetch('traffic-destinations', query)
            : APIClient.get(query, { silentError: true, signal, cache: 'no-store' });
        return p
            .then(function (data) {
                if (!data || signal.aborted) { return; }
                if (!mock) { InstantCache.store(cacheKey, data, CACHE_OPTS); }
                render(data);
                if (window.PageFreshness) window.PageFreshness.mark();
            })
            .catch(function (err) {
                if (signal.aborted || err?.name === 'AbortError') return;
                if (window.PageFreshness) window.PageFreshness.markFailed();
                const status = err && err.status ? err.status : null;
                renderNotice(
                    tt('traffic.load.failed', 'Could not load traffic destinations.')
                    + (status ? ' (HTTP ' + status + ')' : '')
                );
            });
    }

    function render(data) {
        if (!data) { return; }
        applyMode(data.mode || (data.enabled === false ? 'off' : 'aggregate'));
        const warn = el('td-acct-warning');
        if (warn) { warn.classList.toggle('hidden', !data.conntrack_acct_warning); }

        const summary = data.summary || {};
        setStat('td-total-out', fmtBytes(summary.total_bytes_out));
        setStat('td-total-in', fmtBytes(summary.total_bytes_in));
        setStat('td-unique-dests', String(summary.unique_destinations || 0));
        setStat('td-total-conns', String(summary.total_connections || 0));

        state.items = Array.isArray(data.items) ? data.items : [];
        state.series = Array.isArray(data.series) ? data.series : [];
        limitPeriods(data.window);
        renderScope(data);
        renderBreakdown(data.by_class);
        setPeriodUpdated(data);
        renderTable(state.items);
        redrawChart();
    }

    function typeName(cls) {
        if (cls === 'internet') { return tt('traffic.type.internet', 'Internet'); }
        if (cls === 'local') { return tt('traffic.type.local', 'Local network'); }
        if (cls === 'router') { return tt('traffic.type.router', 'To the router'); }
        return cls || '';
    }

    function whoLabel(data) {
        if (data.source === 'router' || state.device === '__router__') {
            return tt('traffic.who.router', 'the router itself');
        }
        if (data.source === 'device' && state.device) {
            const sel = el('td-device');
            const opt = sel ? sel.options[sel.selectedIndex] : null;
            return opt ? opt.textContent : state.device;
        }
        if (data.mode === 'aggregate') {
            return tt('traffic.who.network', 'the whole network (not per device)');
        }
        return tt('traffic.who.devices', 'all household devices');
    }

    function renderScope(data) {
        const node = el('td-period-scope');
        const win = data.window || {};
        const classes = Array.isArray(data.classes) && data.classes.length ? data.classes : state.types;
        const typeText = classes.length === TYPES.length
            ? tt('traffic.type.all', 'All traffic')
            : classes.map(typeName).join(' + ');
        if (node) {
            let text = tr2('traffic.scope', '%1 · %2', typeText, whoLabel(data));
            if (win.since) {
                text += ' · ' + tr2('traffic.scope.period', '%1 – %2',
                    fmtWhen(win.since), fmtWhen(win.until || data.aggregated_at));
            }
            node.textContent = text + '.';
        }
        const warn = el('td-period-partial');
        if (warn) {
            let msg = '';
            if (win.since && !win.history_since && data.mode !== 'off') {
                msg = tt('traffic.scope.noHistory',
                    'No traffic history is recorded yet: period figures stay at zero until the collector records new traffic.');
            } else if (win.since && win.history_since
                    && Date.parse(win.history_since) > Date.parse(win.since)) {
                msg = tr2('traffic.scope.partial',
                    'Recording started at %1 - the period before that is not covered.',
                    fmtWhen(win.history_since));
            }
            warn.textContent = msg;
            warn.classList.toggle('hidden', !msg);
        }
    }

    function tr2(key, fallback, a, b) {
        return tt(key, fallback).replace('%1', a).replace('%2', b === undefined ? '' : b);
    }

    function renderBreakdown(byClass) {
        const node = el('td-breakdown');
        if (!node) { return; }
        const parts = TYPES.map(function (cls) {
            const t = (byClass && byClass[cls]) || {};
            const total = (Number(t.bytes_out) || 0) + (Number(t.bytes_in) || 0);
            const on = state.types.indexOf(cls) >= 0;
            return DOMBuilder.createElement('span', {
                className: 'td-breakdown-item' + (on ? ' td-breakdown-on' : ''),
            }, typeName(cls) + ': ' + fmtBytes(total));
        });
        DOMBuilder.replaceContent(node, [
            DOMBuilder.createElement('span', { className: 'td-breakdown-label' },
                tt('traffic.breakdown', 'Period volume by type')),
        ].concat(parts));
    }

    function limitPeriods(win) {
        const max = Number(win && win.retention_hours) || 0;
        if (!max) { return; }
        const buttons = Array.from(document.querySelectorAll('#td-period-group [data-hours]'));
        buttons.forEach(function (b) {
            b.disabled = Number(b.getAttribute('data-hours')) > max;
        });
        const shown = Number(win && win.hours) || 0;
        if (shown && state.hours > max) {
            const fit = buttons
                .map(function (b) { return Number(b.getAttribute('data-hours')); })
                .filter(function (h) { return h <= shown; });
            if (fit.length) {
                state.hours = Math.max.apply(null, fit);
                syncButtons();
                saveView();
            }
        }
    }

    function setPeriodUpdated(data) {
        const node = el('td-period-updated');
        if (!node) { return; }
        const parts = [];
        if (data.aggregated_at) {
            const updated = (typeof tr === 'function'
                ? tr('traffic.period.updated', 'updated %s')
                : 'updated %s').replace('%s', fmtWhen(data.aggregated_at));
            parts.push(updated);
        }
        node.textContent = parts.length ? ' · ' + parts.join(' · ') : '';
    }

    function fmtWhen(iso) {
        const d = new Date(iso);
        if (isNaN(d.getTime())) { return String(iso); }
        try {
            return d.toLocaleString(undefined, {
                month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit',
            });
        } catch (e) {
            return d.toISOString().slice(0, 16).replace('T', ' ');
        }
    }

    function setStat(id, text) {
        const node = el(id);
        if (node) { node.textContent = text; }
    }

    function renderNotice(msg) {
        const body = el('td-table-body');
        if (!body) { return; }
        DOMBuilder.replaceContent(body, [
            DOMBuilder.createElement('tr', {}, [
                DOMBuilder.createElement('td', { colspan: '7', className: 'td-loading' }, msg),
            ]),
        ]);
    }

    function emptyMessage(mode) {
        if (mode === 'off') {
            return tt('traffic.empty.off',
                'Collection is off — no destinations are being recorded.');
        }
        if (mode === 'per-device') {
            return tt('traffic.empty.perDevice',
                'No destinations recorded yet. After a collection-mode change the '
                + 'first data appears within one poll interval.');
        }
        return tt('traffic.empty.none', 'No traffic data yet for this selection.');
    }

    function countryLabel(item) {
        if (item['class'] === 'internet' && (!item.country_name || item.country_name === 'Local / Private')) {
            return tt('traffic.country.unknown', 'Unknown');
        }
        if (item.country_source === 'registered' && item.country_name) {
            return tt('geoip.country.registered', '{country} (IP registration)').replace('{country}', item.country_name);
        }
        return item.country_name || tt('traffic.country.unknown', 'Unknown');
    }

    function tableItems(items) {
        const query = state.search.trim().toLocaleLowerCase();
        return items.filter(function (item) {
            return !query || [destLabel(item), item.ip, countryLabel(item)].join(' ').toLocaleLowerCase().includes(query);
        }).sort(function (a, b) {
            if (state.sort === 'destination') { return destLabel(a).localeCompare(destLabel(b)); }
            if (state.sort === 'last_seen') { return (Date.parse(b.last_seen) || 0) - (Date.parse(a.last_seen) || 0); }
            const value = function (it) {
                return state.sort === 'total'
                    ? (Number(it.bytes_out) || 0) + (Number(it.bytes_in) || 0)
                    : Number(it[state.sort]) || 0;
            };
            return value(b) - value(a);
        });
    }

    function renderTable(items) {
        const body = el('td-table-body');
        if (!body) { return; }
        const filtered = tableItems(items);
        state.page = Math.min(state.page, Math.max(0, Math.ceil(filtered.length / TABLE_PAGE_SIZE) - 1));
        const start = state.page * TABLE_PAGE_SIZE;
        const count = el('td-table-count');
        if (count) {
            count.textContent = tr2('traffic.table.count', '%1 of %2 loaded destinations',
                filtered.length ? (start + 1) + '–' + Math.min(start + TABLE_PAGE_SIZE, filtered.length) : '0', filtered.length);
        }
        const prev = el('td-prev');
        const next = el('td-next');
        if (prev) { prev.disabled = state.page === 0; }
        if (next) { next.disabled = start + TABLE_PAGE_SIZE >= filtered.length; }
        if (!filtered.length) {
            renderNotice(items.length ? tt('traffic.search.empty', 'No loaded destinations match your search.') : emptyMessage(state.mode));
            return;
        }
        const rows = filtered.slice(start, start + TABLE_PAGE_SIZE).map(function (item) {
            const country = countryLabel(item);
            const destCell = DOMBuilder.createElement('td', {}, [
                DOMBuilder.createElement('span', { className: 'td-dest-name' }, destLabel(item)),
                item.domain
                    ? DOMBuilder.createElement('span', { className: 'td-dest-ip' }, item.ip)
                    : document.createTextNode(''),
            ]);
            return DOMBuilder.createElement('tr', {}, [
                destCell,
                DOMBuilder.createElement('td', {}, typeName(item['class'])),
                DOMBuilder.createElement('td', {}, country),
                DOMBuilder.createElement('td', { className: 'td-num' }, fmtBytes(item.bytes_out)),
                DOMBuilder.createElement('td', { className: 'td-num' }, fmtBytes(item.bytes_in)),
                DOMBuilder.createElement('td', { className: 'td-num' }, String(item.conn_count || 0)),
                DOMBuilder.createElement('td', {}, item.last_seen ? fmtWhen(item.last_seen) : ''),
            ]);
        });
        DOMBuilder.replaceContent(body, rows);
    }

    function redrawChart() {
        const light = document.documentElement && document.documentElement.getAttribute('data-theme') === 'light';
        COLOR_TEXT = light ? '#263344' : '#cdd9e5';
        COLOR_MUTED = light ? '#536273' : '#8b98a5';
        COLOR_GRID = light ? 'rgba(0, 0, 0, 0.1)' : 'rgba(255, 255, 255, 0.08)';
        const title = el('td-chart-title');
        if (title) {
            const t = title.getAttribute(state.chart === 'time' ? 'data-title-time' : 'data-title-dest');
            if (t) { title.textContent = t; }
        }
        const note = el('td-chart-note');
        if (note) {
            note.textContent = state.chart === 'time'
                ? tt('traffic.chart.period', 'Upload and download recorded in the selected period.')
                : tt('traffic.chart.cumulative', 'Top 10 loaded destinations. Volume since first seen, not just the selected period.');
        }
        onChartLeave();
        if (state.chart === 'time') {
            drawTimeChart(state.series);
        } else {
            drawChart(state.items);
        }
    }

    function drawTimeChart(series) {
        const canvas = el('td-chart');
        const empty = el('td-chart-empty');
        if (!canvas) { return; }
        const rows = Array.isArray(series) ? series : [];
        const any = rows.some(function (p) { return (p.bytes_out || 0) + (p.bytes_in || 0) > 0; });
        if (empty) { empty.classList.toggle('hidden', any); }
        canvas.classList.toggle('hidden', !any);
        state.rowRects = [];
        state.colRects = [];
        if (!any) { return; }

        const wrap = canvas.parentElement;
        const avail = wrap ? wrap.clientWidth : 0;
        const cssW = avail > 0 ? avail : 600;
        const cssH = 240;
        const padL = 64;
        const padR = 8;
        const padT = 10;
        const padB = 26;
        const dpr = window.devicePixelRatio || 1;
        canvas.width = Math.round(cssW * dpr);
        canvas.height = Math.round(cssH * dpr);
        canvas.style.width = cssW + 'px';
        canvas.style.height = cssH + 'px';
        const ctx = canvas.getContext('2d');
        ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
        ctx.clearRect(0, 0, cssW, cssH);
        ctx.font = '11px system-ui, -apple-system, "Segoe UI", sans-serif';

        let maxVal = 1;
        rows.forEach(function (p) { maxVal = Math.max(maxVal, (p.bytes_out || 0) + (p.bytes_in || 0)); });
        const plotW = cssW - padL - padR;
        const plotH = cssH - padT - padB;
        const slot = plotW / rows.length;
        const barW = Math.max(1, slot - Math.min(4, slot * 0.25));

        ctx.strokeStyle = COLOR_GRID;
        ctx.fillStyle = COLOR_MUTED;
        ctx.textAlign = 'right';
        ctx.textBaseline = 'middle';
        [0, 0.5, 1].forEach(function (f) {
            const y = padT + plotH - f * plotH;
            ctx.beginPath();
            ctx.moveTo(padL, y);
            ctx.lineTo(cssW - padR, y);
            ctx.stroke();
            ctx.fillText(fmtBytes(maxVal * f), padL - 6, y);
        });

        const multiDay = rows.length > 1
            && (Date.parse(rows[rows.length - 1].start) - Date.parse(rows[0].start)) >= 86400000;
        const labelW = multiDay ? 110 : 70;
        const labelEvery = Math.max(1, Math.ceil(rows.length / Math.max(2, Math.floor(plotW / labelW))));
        rows.forEach(function (p, i) {
            const x = padL + i * slot;
            const hOut = p.bytes_out > 0 ? Math.max(1, p.bytes_out / maxVal * plotH) : 0;
            const hIn = p.bytes_in > 0 ? Math.max(1, p.bytes_in / maxVal * plotH) : 0;
            const base = padT + plotH;
            if (hOut > 0) {
                ctx.fillStyle = COLOR_OUT;
                ctx.fillRect(x, base - hOut, barW, hOut);
            }
            if (hIn > 0) {
                ctx.fillStyle = COLOR_IN;
                ctx.fillRect(x, base - hOut - hIn, barW, hIn);
            }
            if (i % labelEvery === 0) {
                ctx.fillStyle = COLOR_MUTED;
                ctx.textAlign = 'left';
                ctx.textBaseline = 'top';
                ctx.fillText(multiDay ? fmtDayTime(p.start) : fmtTime(p.start), x, base + 6);
            }
            state.colRects.push({ x: x, w: slot, item: p });
        });
    }

    function fmtTime(iso) {
        const d = new Date(iso);
        if (isNaN(d.getTime())) { return ''; }
        try {
            return d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });
        } catch (e) {
            return d.toISOString().slice(11, 16);
        }
    }

    function fmtDayTime(iso) {
        const d = new Date(iso);
        if (isNaN(d.getTime())) { return ''; }
        try {
            return d.toLocaleString(undefined, {
                day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit',
            });
        } catch (e) {
            return d.toISOString().slice(5, 16).replace('T', ' ');
        }
    }

    function drawChart(items) {
        const canvas = el('td-chart');
        const empty = el('td-chart-empty');
        if (!canvas) { return; }
        state.colRects = [];

        const rows = items.slice(0, MAX_CHART_ROWS);
        if (empty) { empty.classList.toggle('hidden', rows.length > 0); }
        canvas.classList.toggle('hidden', rows.length === 0);
        if (!rows.length) { return; }

        const wrap = canvas.parentElement;
        const avail = wrap ? wrap.clientWidth : 0;
        const cssW = avail > 0 ? avail : 600;
        const rowH = 48;
        const cssH = 12 + rows.length * rowH;
        const dpr = window.devicePixelRatio || 1;
        canvas.width = Math.round(cssW * dpr);
        canvas.height = Math.round(cssH * dpr);
        canvas.style.width = cssW + 'px';
        canvas.style.height = cssH + 'px';
        const ctx = canvas.getContext('2d');
        ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
        ctx.clearRect(0, 0, cssW, cssH);
        ctx.font = '12px system-ui, -apple-system, "Segoe UI", sans-serif';
        ctx.textBaseline = 'middle';
        const total = function (it) { return (Number(it.bytes_out) || 0) + (Number(it.bytes_in) || 0); };
        const maxVal = Math.max(1, ...rows.map(total));
        const plotW = Math.max(1, cssW - 8);
        state.rowRects = [];
        rows.forEach(function (it, i) {
            const y = 6 + i * rowH;
            const value = fmtBytes(total(it));
            ctx.fillStyle = COLOR_TEXT;
            ctx.textAlign = 'left';
            ctx.fillText(ellipsize(ctx, destLabel(it), Math.max(30, plotW - ctx.measureText(value).width - 16)), 0, y + 10);
            ctx.fillStyle = COLOR_MUTED;
            ctx.textAlign = 'right';
            ctx.fillText(value, plotW, y + 10);
            ctx.fillStyle = COLOR_GRID;
            ctx.fillRect(0, y + 26, plotW, 8);
            const wOut = (Number(it.bytes_out) || 0) / maxVal * plotW;
            const wIn = (Number(it.bytes_in) || 0) / maxVal * plotW;
            ctx.fillStyle = COLOR_OUT;
            ctx.fillRect(0, y + 26, wOut, 8);
            ctx.fillStyle = COLOR_IN;
            ctx.fillRect(wOut, y + 26, wIn, 8);
            state.rowRects.push({ y: y, h: rowH, item: it });
        });
    }

    function ellipsize(ctx, text, maxW) {
        if (ctx.measureText(text).width <= maxW) { return text; }
        let s = text;
        while (s.length > 1 && ctx.measureText(s + '…').width > maxW) {
            s = s.slice(0, -1);
        }
        return s + '…';
    }

    function ensureTooltip() {
        let tip = el('td-tooltip');
        if (!tip) {
            tip = DOMBuilder.createElement('div', { id: 'td-tooltip', className: 'td-tooltip hidden' });
            const wrap = el('td-chart');
            if (wrap && wrap.parentElement) { wrap.parentElement.appendChild(tip); }
        }
        return tip;
    }

    function onChartMove(ev) {
        const canvas = el('td-chart');
        const tip = ensureTooltip();
        if (!canvas) { return; }
        const rect = canvas.getBoundingClientRect();
        const y = ev.clientY - rect.top;
        if (state.chart === 'time') {
            const x = ev.clientX - rect.left;
            const col = (state.colRects || []).find(function (c) { return x >= c.x && x < c.x + c.w; });
            if (!col) { tip.classList.add('hidden'); return; }
            const lab = dirLabels();
            DOMBuilder.replaceContent(tip, [
                DOMBuilder.createElement('div', { className: 'td-tip-title' }, fmtWhen(col.item.start)),
                DOMBuilder.createElement('div', { className: 'td-tip-row' }, lab.up + ': ' + fmtBytes(col.item.bytes_out)),
                DOMBuilder.createElement('div', { className: 'td-tip-row' }, lab.down + ': ' + fmtBytes(col.item.bytes_in)),
            ]);
            positionTooltip(tip, rect, x, y);
            return;
        }
        let hit = null;
        for (let i = 0; i < state.rowRects.length; i += 1) {
            const r = state.rowRects[i];
            if (y >= r.y && y < r.y + r.h) { hit = r.item; break; }
        }
        if (!hit) { tip.classList.add('hidden'); return; }
        const labels = dirLabels();
        DOMBuilder.replaceContent(tip, [
            DOMBuilder.createElement('div', { className: 'td-tip-title' }, destLabel(hit)),
            DOMBuilder.createElement('div', { className: 'td-tip-row' }, labels.up + ': ' + fmtBytes(hit.bytes_out)),
            DOMBuilder.createElement('div', { className: 'td-tip-row' }, labels.down + ': ' + fmtBytes(hit.bytes_in)),
        ]);
        positionTooltip(tip, rect, ev.clientX - rect.left, y);
    }

    function positionTooltip(tip, rect, x, y) {
        tip.classList.remove('hidden');
        tip.style.left = Math.max(8, Math.min(x + 12, rect.width - tip.offsetWidth - 8)) + 'px';
        tip.style.top = Math.max(0, Math.min(y + 8, rect.height - tip.offsetHeight)) + 'px';
    }

    function onChartLeave() {
        const tip = el('td-tooltip');
        if (tip) { tip.classList.add('hidden'); }
    }

    function wireControls() {
        const device = el('td-device');
        if (device) {
            device.addEventListener('change', function () {
                state.device = device.value || '';
                loadTraffic();
            });
        }

        const segBtns = document.querySelectorAll('.td-seg-btn[data-direction]');
        segBtns.forEach(function (btn) {
            btn.addEventListener('click', function () {
                state.direction = btn.getAttribute('data-direction') || 'both';
                segBtns.forEach(function (b) {
                    const active = b === btn;
                    b.classList.toggle('active', active);
                    b.setAttribute('aria-pressed', active ? 'true' : 'false');
                });
                loadTraffic();
            });
        });

        const periodBtns = document.querySelectorAll('.td-seg-btn[data-hours]');
        periodBtns.forEach(function (btn) {
            btn.addEventListener('click', function () {
                state.hours = Number(btn.getAttribute('data-hours')) || 24;
                syncButtons();
                saveView();
                loadTraffic();
            });
        });

        document.querySelectorAll('.td-seg-btn[data-type]').forEach(function (btn) {
            btn.addEventListener('click', function () {
                const type = btn.getAttribute('data-type');
                const on = state.types.indexOf(type) >= 0;
                if (on && state.types.length === 1) { return; }
                state.types = on
                    ? state.types.filter(function (x) { return x !== type; })
                    : TYPES.filter(function (x) { return x === type || state.types.indexOf(x) >= 0; });
                syncButtons();
                saveView();
                loadTraffic();
            });
        });

        document.querySelectorAll('.td-seg-btn[data-chart]').forEach(function (btn) {
            btn.addEventListener('click', function () {
                state.chart = btn.getAttribute('data-chart') === 'time' ? 'time' : 'dest';
                syncButtons();
                saveView();
                redrawChart();
            });
        });
        syncButtons();

        const search = el('td-search');
        if (search) {
            search.addEventListener('input', function () {
                state.search = search.value;
                state.page = 0;
                renderTable(state.items);
            });
        }
        const sort = el('td-sort');
        if (sort) {
            sort.addEventListener('change', function () {
                state.sort = sort.value;
                state.page = 0;
                renderTable(state.items);
            });
        }
        ['td-prev', 'td-next'].forEach(function (id) {
            const button = el(id);
            if (button) {
                button.addEventListener('click', function () {
                    state.page += id === 'td-next' ? 1 : -1;
                    renderTable(state.items);
                });
            }
        });
        const refresh = el('td-refresh');
        if (refresh) {
            refresh.addEventListener('click', function () { loadTraffic(); });
        }

        const canvas = el('td-chart');
        if (canvas) {
            state.moveHandler = onChartMove;
            state.leaveHandler = onChartLeave;
            canvas.addEventListener('mousemove', state.moveHandler);
            canvas.addEventListener('mouseleave', state.leaveHandler);
        }

        if (state.resizeHandler) { window.removeEventListener('resize', state.resizeHandler); }
        state.resizeHandler = debounce(redrawChart, 150);
        window.addEventListener('resize', state.resizeHandler);
    }

    function syncButtons() {
        function mark(sel, isOn) {
            document.querySelectorAll(sel).forEach(function (b) {
                const on = isOn(b);
                b.classList.toggle('active', on);
                b.setAttribute('aria-pressed', on ? 'true' : 'false');
            });
        }
        mark('.td-seg-btn[data-hours]', function (b) {
            return Number(b.getAttribute('data-hours')) === state.hours;
        });
        mark('.td-seg-btn[data-type]', function (b) {
            return state.types.indexOf(b.getAttribute('data-type')) >= 0;
        });
        mark('.td-seg-btn[data-chart]', function (b) {
            return b.getAttribute('data-chart') === state.chart;
        });
    }

    function debounce(fn, ms) {
        let timer = null;
        return function () {
            if (timer) { clearTimeout(timer); }
            timer = setTimeout(fn, ms);
        };
    }

    function wireForensic() {
        const section = document.getElementById('td-forensic-section');
        if (!section) { return; }
        const btn = document.getElementById('td-forensic-run');
        if (btn) { btn.addEventListener('click', runForensic); }
        const since = document.getElementById('td-forensic-since');
        const until = document.getElementById('td-forensic-until');
        if (since && until) {
            const now = new Date();
            const dayAgo = new Date(now.getTime() - 86400000);
            until.value = toLocalInput(now);
            since.value = toLocalInput(dayAgo);
        }

        const retentionDays = parseInt(section.getAttribute('data-retention-days'), 10);
        const retentionHours = (retentionDays > 0 ? retentionDays : 30) * 24;
        document.querySelectorAll('.td-preset-btn').forEach(function (pbtn) {
            const hours = parseInt(pbtn.getAttribute('data-hours'), 10) || 24;
            if (hours > retentionHours) { pbtn.classList.add('hidden'); return; }
            pbtn.addEventListener('click', function () {
                if (!since || !until) { return; }
                const end = new Date();
                const start = new Date(end.getTime() - hours * 3600000);
                until.value = toLocalInput(end);
                since.value = toLocalInput(start);
                runForensic();
            });
        });
    }

    function toLocalInput(d) {
        const pad = function (n) { return n < 10 ? '0' + n : '' + n; };
        return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate())
            + 'T' + pad(d.getHours()) + ':' + pad(d.getMinutes());
    }

    async function runForensic() {
        const mac = (document.getElementById('td-forensic-device') || {}).value || '';
        const sinceStr = (document.getElementById('td-forensic-since') || {}).value || '';
        const untilStr = (document.getElementById('td-forensic-until') || {}).value || '';
        const tbody = document.getElementById('td-forensic-table-body');
        if (!tbody) { return; }
        if (!mac || !sinceStr || !untilStr) {
            tbody.innerHTML = '<tr><td colspan="6" class="td-empty">' + escapeHtml(
                (typeof tr === 'function' ? tr('traffic.forensic.missing', 'MAC + window required.')
                    : 'MAC + window required.')
            ) + '</td></tr>';
            return;
        }
        const sinceTs = Math.floor(new Date(sinceStr).getTime() / 1000 / 3600);
        const untilTs = Math.floor(new Date(untilStr).getTime() / 1000 / 3600);
        const url = '/traffic-destinations/flows'
            + '?device_mac=' + encodeURIComponent(mac)
            + '&since_ts=' + sinceTs
            + '&until_ts=' + untilTs
            + '&direction=both&limit=200';
        tbody.innerHTML = '<tr><td colspan="6" class="td-loading">…</td></tr>';
        try {
            const resp = await (window.APIClient && window.APIClient.get
                ? window.APIClient.get(url)
                : fetch(url, { credentials: 'include' }).then(function (r) { return r.json(); }));
            renderForensicRows(resp);
        } catch (err) {
            tbody.innerHTML = '<tr><td colspan="6" class="td-empty">' + escapeHtml(
                (err && err.message) || 'Error'
            ) + '</td></tr>';
        }
    }

    function renderForensicRows(resp) {
        const tbody = document.getElementById('td-forensic-table-body');
        if (!tbody) { return; }
        const items = (resp && resp.items) || [];
        if (!items.length) {
            tbody.innerHTML = '<tr><td colspan="6" class="td-empty">' + escapeHtml(
                (typeof tr === 'function' ? tr('traffic.forensic.empty', 'No flow records in this window.')
                    : 'No flow records in this window.')
            ) + '</td></tr>';
            return;
        }
        const rows = items.map(function (it) {
            return '<tr>'
                + '<td>' + escapeHtml(fmtDayTime(it.bucket_start) || it.bucket_start || '') + '</td>'
                + '<td>' + escapeHtml(it.domain || it.ip || '?') + '</td>'
                + '<td>' + escapeHtml(it.country_source === 'registered' ? countryLabel(it) : (it.country_code || 'XX')) + '</td>'
                + '<td class="td-num">' + escapeHtml(fmtBytes(it.bytes_out)) + '</td>'
                + '<td class="td-num">' + escapeHtml(fmtBytes(it.bytes_in)) + '</td>'
                + '<td class="td-num">' + escapeHtml(String(it.conn_count || 0)) + '</td>'
                + '</tr>';
        }).join('');
        tbody.innerHTML = rows;
    }

    function escapeHtml(s) {
        return window.HTMLSecurity.escapeHtml(s == null ? '' : String(s));
    }

    function init() {
        if (!el('td-chart')) { return; }
        state.device = '';
        state.direction = 'both';
        state.items = [];
        state.series = [];
        state.search = '';
        state.sort = 'total';
        state.page = 0;
        state.chart = 'time';
        loadView();
        const modeSel = el('td-mode');
        applyMode(modeSel ? modeSel.getAttribute('data-current') : 'aggregate');
        wireControls();
        loadTraffic();
        loadDevices();
        wireForensic();
    }

    document.addEventListener('themechange', redrawChart);

    if (typeof registerPageBootstrap === 'function') {
        registerPageBootstrap(PAGE_KEY, init, () => trafficRequest?.abort());
    } else {
        document.addEventListener('DOMContentLoaded', init);
    }
})();
