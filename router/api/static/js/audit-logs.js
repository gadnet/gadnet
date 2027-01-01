(function() {
    'use strict';

    const DEFAULT_LIMIT = 50;
    const state = { offset: 0, limit: DEFAULT_LIMIT, total: 0 };
    let rowSeq = 0;

    let pageSignal = undefined;
    let loadSequence = 0;

    const HUMANIZE_SEP_RE = /[._:]+/g;
    const HUMANIZE_WORD_RE = /\S+/g;

    const NS_PER_MS = 1_000_000;

    const CACHE_KEY = 'audit:recent';
    const CACHE_OPTS = { storage: 'session' };
    const DEFAULT_VIEW_PATH = '/admin/api/audit/logs?limit=50&offset=0';

    const PERSIST_KEY = 'gadnet_audit_hidden_filters';
    const MAX_HIDDEN_EVENTS = 32;

    const FILTER_FIELDS = [
        { id: 'filter-status', param: 'status', key: 'audit.filter.severity', label: 'Severity' },
        { id: 'filter-event', param: 'event', key: 'audit.filter.event', label: 'Event type' },
        { id: 'filter-source', param: 'source', key: 'audit.filter.source', label: 'Source' },
        { id: 'filter-destination', param: 'destination', key: 'audit.filter.destination', label: 'Destination' },
        { id: 'filter-time-start', param: 'time_start', key: 'audit.filter.from', label: 'From', time: true },
        { id: 'filter-time-end', param: 'time_end', key: 'audit.filter.to', label: 'To', time: true },
        { id: 'filter-exclude-event', param: 'exclude_events', key: 'audit.filter.hideEvents', label: 'Hidden events', list: true, persist: true },
        { id: 'filter-exclude-status', param: 'exclude_statuses', key: 'audit.filter.hideSeverity', label: 'Hidden severity', list: true, persist: true }
    ];

    function mockOn() {
        return !!(window.MockDataService && window.MockDataService.useMockData);
    }

    function el(id) { return document.getElementById(id); }
    function setText(node, text) { if (node) node.textContent = text; }

    function show(node) { if (node) node.hidden = false; }
    function hide(node) { if (node) node.hidden = true; }

    function _(key, fallback) {
        if (typeof window.t === 'function') {
            const translated = window.t(key);
            if (translated && translated !== key) return translated;
        }
        return fallback;
    }

    function fmtDateTime(ts) {
        if (!ts) return '';
        const fmt = window.GadnetFormat;
        if (fmt && typeof fmt.dateTime === 'function') {
            return fmt.dateTime(ts, { dateStyle: 'medium', timeStyle: 'medium' });
        }
        try { return new Date(ts).toLocaleString(); } catch (_e) { return String(ts); }
    }

    function pickDetailsObject(parsed) {
        if (!parsed) return null;
        const d = parsed.details || parsed.additional_context;
        if (d && typeof d === 'object') return d;
        if (typeof d === 'string') {
            try {
                const inner = JSON.parse(d);
                if (inner && typeof inner === 'object') return inner;
            } catch (_e) { }
        }
        return null;
    }

    function eventLabel(parsed) {
        const type = parsed.event_type || parsed.event;
        if (type === 'security.traffic_destinations_viewed') {
            return _('audit.traffic.destinations', 'Viewed traffic destinations');
        }
        if (type === 'security.traffic_flows_viewed') {
            return _('audit.traffic.flows', 'Viewed device connections');
        }
        if (type === 'security.sni_observations_viewed') {
            return _('audit.traffic.sni', 'Viewed observed TLS server names');
        }
        const plain = window.GadnetHubEvents && window.GadnetHubEvents.describe(type, parsed.details);
        if (plain && plain.known) return plain.title[isPolish() ? 0 : 1];
        return humanizeEvent(type);
    }

    function isPolish() {
        return String(document.documentElement.lang || '').toLowerCase().indexOf('pl') === 0;
    }

    function isMonitoringRead(parsed) {
        return ['security.traffic_destinations_viewed', 'security.traffic_flows_viewed',
            'security.sni_observations_viewed'].includes(parsed.event_type || parsed.event);
    }

    function trafficValue(key, value) {
        if (key === 'device_mac' && (value === null || value === '')) {
            return _('audit.traffic.allDevices', 'All devices');
        }
        if (key === 'direction') {
            if (value === 'both') return _('audit.traffic.both', 'Upload and download');
            if (value === 'upload') return _('audit.traffic.upload', 'Upload');
            if (value === 'download') return _('audit.traffic.download', 'Download');
        }
        if (key === 'source') {
            if (value === 'devices') return _('audit.traffic.devices', 'Device traffic');
            if (value === 'router') return _('audit.traffic.routerTraffic', 'Router traffic');
        }
        if (key === 'hours') {
            if (value === null) return _('audit.traffic.retention', 'Entire retained history');
            if (Number.isFinite(value)) {
                return _('audit.traffic.hours', 'Last {hours} h').replace('{hours}', String(value));
            }
        }
        if (key === 'types' && Array.isArray(value)) {
            return value.map(function(type) {
                if (type === 'internet') return _('audit.traffic.internet', 'Internet');
                if (type === 'local') return _('audit.traffic.local', 'Local network');
                if (type === 'router') return _('audit.traffic.router', 'Router');
                return String(type);
            }).join(', ');
        }
        return value;
    }

    function monitoringSummary(parsed, compact = false) {
        if (!isMonitoringRead(parsed)) return '';
        const obj = pickDetailsObject(parsed);
        if (!obj) return '';
        const parts = [];
        if (obj.source === 'router') {
            parts.push(trafficValue('source', obj.source));
        } else if (Object.prototype.hasOwnProperty.call(obj, 'device_mac')) {
            parts.push(trafficValue('device_mac', obj.device_mac));
        }
        if (!compact && Object.prototype.hasOwnProperty.call(obj, 'hours')) {
            parts.push(trafficValue('hours', obj.hours));
        }
        if (!compact && obj.direction) parts.push(trafficValue('direction', obj.direction));
        if (Number.isFinite(obj.count_returned)) {
            parts.push(_('audit.traffic.results', 'Returned {count} results')
                .replace('{count}', String(obj.count_returned)));
        }
        if (!compact && Number.isFinite(obj.limit)) {
            parts.push(_('audit.traffic.limit', 'Limit: {limit}')
                .replace('{limit}', String(obj.limit)));
        }
        if (!compact && Array.isArray(obj.types) && obj.types.length) parts.push(trafficValue('types', obj.types));
        return parts.join(' · ');
    }

    function destinationCountry(parsed) {
        const geo = parsed.destination_geoip;
        if (!geo?.country_name) return null;
        const label = geo.country_source === 'registered'
            ? _('geoip.country.registered', '{country} (IP registration)').replace('{country}', geo.country_name)
            : geo.country_name;
        return [_('audit.destinationCountry', 'Destination country (GeoIP)'), label];
    }

    function buildPreview(parsed) {
        const summary = monitoringSummary(parsed, true);
        if (summary) return document.createTextNode(summary);
        const fields = Object.entries(pickDetailsObject(parsed) || {});
        const country = destinationCountry(parsed);
        if (country) fields.unshift(country);
        if (fields.length) {
            const frag = document.createDocumentFragment();
            let shown = 0;
            for (const [label, v] of fields) {
                if (shown >= 5) break;
                if (v === null || v === undefined || v === '') continue;
                if (shown > 0) {
                    const sep = document.createElement('span');
                    sep.className = 'audit-kv-sep';
                    sep.textContent = '·';
                    frag.appendChild(sep);
                }
                const k = document.createElement('span');
                k.className = 'audit-kv-key';
                k.textContent = label + ':';
                frag.appendChild(k);
                const val = document.createElement('span');
                val.className = 'audit-kv-val';
                val.textContent = (typeof v === 'object') ? '…' : String(v);
                frag.appendChild(val);
                shown++;
            }
            if (shown > 0) return frag;
        }
        const msg = (typeof parsed.message === 'string' && parsed.message) ? parsed.message
                : (typeof parsed.details === 'string' ? parsed.details : '');
        return msg ? document.createTextNode(msg) : null;
    }

    function kvRow(label, value) {
        const row = document.createElement('div');
        row.className = 'kv-row';
        const lab = document.createElement('span');
        lab.className = 'kv-row__label';
        lab.textContent = label.replace(/:\s*$/, '') + ':';
        row.appendChild(lab);
        const val = document.createElement('span');
        if (value === null || value === undefined || value === '') {
            val.className = 'kv-row__value kv-row__value--empty';
            val.textContent = '-';
        } else if (typeof value === 'object') {
            val.className = 'kv-row__value kv-row__value--code';
            try { val.textContent = JSON.stringify(value, null, 2); }
            catch (_e) { val.textContent = String(value); }
        } else {
            val.className = 'kv-row__value';
            val.textContent = String(value);
        }
        row.appendChild(val);
        return row;
    }

    function humanizeEvent(raw) {
        const s = String(raw || '').replace(HUMANIZE_SEP_RE, ' ').trim();
        if (!s) return '';
        return s.replace(HUMANIZE_WORD_RE, function(w) {
            return w.charAt(0).toUpperCase() + w.slice(1);
        });
    }

    function severityBadge(sev) {
        const key = String(sev || '').toLowerCase();
        let cls = 'badge-gray';
        if (key === 'critical' || key === 'high') cls = 'badge-red';
        else if (key === 'medium') cls = 'badge-yellow';
        else if (key === 'low') cls = 'badge-green';
        const span = document.createElement('span');
        span.className = 'badge badge-sm ' + cls;
        const labels = {
            low: _('admin.anomaly.sev.low', 'Low'),
            medium: _('admin.anomaly.sev.medium', 'Medium'),
            high: _('admin.anomaly.sev.high', 'High'),
            critical: _('admin.anomaly.sev.critical', 'Critical')
        };
        span.textContent = labels[key] || (key ? key.toUpperCase() : '-');
        return span;
    }

    function buildDetailContent(parsed) {
        const wrap = document.createElement('div');
        wrap.className = 'audit-detail-inner';
        const summary = monitoringSummary(parsed);
        if (summary) wrap.appendChild(kvRow(_('audit.summary', 'Summary'), summary));
        if (isMonitoringRead(parsed)) {
            wrap.appendChild(kvRow(_('audit.meaning', 'Meaning'), _('audit.traffic.readNotice',
                'Records access to monitoring data. This entry alone does not indicate a detected threat.')));
        }
        wrap.appendChild(kvRow(_('audit.time', 'Time'), fmtDateTime(parsed.timestamp || parsed.time)));
        if (parsed.event_type || parsed.event) {
            wrap.appendChild(kvRow(_('audit.event', 'Event'), eventLabel(parsed)));
            wrap.appendChild(kvRow(_('audit.eventType', 'Technical event type'), parsed.event_type || parsed.event));
        }
        if (parsed.severity) wrap.appendChild(kvRow(_('audit.severity', 'Severity'), parsed.severity));
        if (parsed.ip_address) {
            wrap.appendChild(kvRow(_('audit.source', 'Source'), parsed.ip_address));
        }
        if (parsed.username) {
            wrap.appendChild(kvRow(_('audit.user', 'User'), parsed.username));
        }
        if (parsed.outcome) {
            wrap.appendChild(kvRow(_('audit.outcome', 'Outcome'), parsed.outcome === 'success'
                ? _('audit.outcome.success', 'Succeeded')
                : _('audit.outcome.failure', 'Failed')));
        }

        const extras = [
            ['audit.eventId', 'Event ID', parsed.event_id || parsed.attempt_id],
            ['audit.authMethod', 'Auth method', parsed.auth_method],
            ['audit.failureReason', 'Failure reason', parsed.failure_reason],
            ['audit.userAgent', 'User agent', parsed.user_agent],
            ['audit.userUuid', 'User UUID', parsed.user_uuid],
            ['audit.correlationId', 'Correlation ID', parsed.correlation_id],
            ['audit.requestId', 'Request ID', parsed.request_id],
        ];
        extras.forEach(function(entry) {
            if (entry[2]) wrap.appendChild(kvRow(_(entry[0], entry[1]), entry[2]));
        });

        if (typeof parsed.chained === 'boolean') {
            wrap.appendChild(kvRow(
                _('audit.chained', 'Tamper-evident chain'),
                parsed.chained
                    ? _('audit.chained.yes', 'Linked (hash-chained)')
                    : _('audit.chained.no', 'Not chained (authentication attempt)')
            ));
        }

        const country = destinationCountry(parsed);
        if (country) wrap.appendChild(kvRow(...country));

        const detailsObj = pickDetailsObject(parsed);
        if (detailsObj) {
            const subtitle = document.createElement('div');
            subtitle.className = 'kv-row__label';
            subtitle.textContent = _('audit.details', 'Details');
            subtitle.style.marginTop = '12px';
            subtitle.style.marginBottom = '8px';
            wrap.appendChild(subtitle);
            Object.keys(detailsObj).forEach(function(k) {
                const labels = {
                    device_mac: _('audit.traffic.field.device', 'Device scope'),
                    direction: _('audit.traffic.field.direction', 'Traffic direction'),
                    hours: _('audit.traffic.field.hours', 'Time range'),
                    types: _('audit.traffic.field.types', 'Destination types'),
                    source: _('audit.traffic.field.source', 'Traffic scope'),
                    limit: _('audit.traffic.field.limit', 'Maximum results requested'),
                    count_returned: _('audit.traffic.field.count', 'Results returned')
                };
                wrap.appendChild(kvRow(isMonitoringRead(parsed) && labels[k] ? labels[k] : k,
                    isMonitoringRead(parsed) ? trafficValue(k, detailsObj[k]) : detailsObj[k]));
            });
        } else if (typeof parsed.details === 'string' && parsed.details) {
            wrap.appendChild(kvRow(_('audit.details', 'Details'), parsed.details));
        } else if (typeof parsed.message === 'string' && parsed.message) {
            wrap.appendChild(kvRow(_('audit.message', 'Message'), parsed.message));
        }
        return wrap;
    }

    function rowFromPayload(raw) {
        let parsed;
        try { parsed = typeof raw === 'string' ? JSON.parse(raw) : raw; }
        catch (_e) { parsed = { details: String(raw) }; }
        if (!parsed || typeof parsed !== 'object') parsed = { details: String(raw) };

        const detailId = 'audit-detail-' + (++rowSeq);
        const tr = document.createElement('tr');
        tr.className = 'audit-row';

        const tdToggle = document.createElement('td');
        tdToggle.className = 'audit-row-toggle';
        tdToggle.setAttribute('data-label', '');
        const toggle = document.createElement('button');
        toggle.type = 'button';
        toggle.className = 'audit-toggle';
        toggle.setAttribute('aria-expanded', 'false');
        toggle.setAttribute('aria-controls', detailId);
        toggle.setAttribute('aria-label', _('audit.toggleDetails', 'Show details'));
        const toggleMark = document.createElement('span');
        toggleMark.className = 'audit-toggle-mark';
        toggleMark.setAttribute('aria-hidden', 'true');
        toggleMark.textContent = '▸';
        toggle.appendChild(toggleMark);
        tdToggle.appendChild(toggle);
        tr.appendChild(tdToggle);

        const tdTime = document.createElement('td');
        tdTime.className = 'audit-event-time';
        tdTime.setAttribute('data-label', '');
        tdTime.textContent = fmtDateTime(parsed.timestamp || parsed.time);
        tr.appendChild(tdTime);

        const tdEvent = document.createElement('td');
        tdEvent.className = 'audit-event-cell';
        const heading = document.createElement('div');
        heading.className = 'audit-event-heading';
        tdEvent.appendChild(heading);
        if (parsed.outcome === 'success' || parsed.outcome === 'failure') {
            const icon = document.createElement('img');
            icon.className = 'audit-outcome-icon icon-png';
            icon.src = parsed.outcome === 'success'
                ? '/static/images/icons/16/check.png'
                : '/static/images/icons/16/x.png';
            icon.alt = parsed.outcome === 'success'
                ? _('audit.outcome.success', 'Succeeded')
                : _('audit.outcome.failure', 'Failed');
            icon.loading = 'lazy';
            heading.appendChild(icon);
        }
        const name = document.createElement('span');
        name.className = 'audit-event-name';
        name.textContent = eventLabel(parsed) || '-';
        heading.appendChild(name);
        const tdActions = document.createElement('td');
        tdActions.className = 'audit-row-actions';
        tdActions.setAttribute('data-label', '');
        const rawType = String(parsed.event_type || parsed.event || '').trim();
        if (rawType) {
            const hideBtn = document.createElement('button');
            hideBtn.type = 'button';
            hideBtn.className = 'audit-event-hide';
            hideBtn.dataset.eventType = rawType;
            hideBtn.textContent = '\u00d7';
            const hideLabel = _('audit.hideEventAction', 'Hide {event} events')
                .replace('{event}', rawType);
            hideBtn.setAttribute('aria-label', hideLabel);
            hideBtn.setAttribute('title', hideLabel);
            hideBtn.addEventListener('click', function(ev) {
                ev.stopPropagation();
                const outcome = addHiddenEvent(rawType);
                if (outcome === 'added') {
                    state.offset = 0;
                    load();
                } else if (outcome === 'full') {
                    announceTransition(_('audit.hideLimit',
                        'The hide list is full. Remove an entry before hiding another event type.'));
                }
            });
            tdActions.appendChild(hideBtn);
        }
        const previewNode = buildPreview(parsed);
        if (previewNode) {
            const prevSpan = document.createElement('span');
            prevSpan.className = 'audit-event-preview';
            prevSpan.appendChild(previewNode);
            tdEvent.appendChild(prevSpan);
        }
        tr.appendChild(tdEvent);

        const tdSeverity = document.createElement('td');
        tdSeverity.appendChild(severityBadge(parsed.severity));
        tr.appendChild(tdSeverity);

        const tdSource = document.createElement('td');
        const sourceText = parsed.ip_address || '';
        const userText = parsed.username || '';
        if (userText && sourceText) {
            tdSource.textContent = userText + ' (' + sourceText + ')';
        } else {
            tdSource.textContent = userText || sourceText || '-';
        }
        tr.appendChild(tdSource);
        tr.appendChild(tdActions);

        const detailTr = document.createElement('tr');
        detailTr.className = 'audit-detail-row';
        detailTr.id = detailId;
        detailTr.hidden = true;
        const detailTd = document.createElement('td');
        detailTd.colSpan = 6;
        detailTr.appendChild(detailTd);

        let built = false;
        function toggleDetail() {
            const willOpen = detailTr.hidden;
            if (willOpen && !built) {
                detailTd.appendChild(buildDetailContent(parsed));
                built = true;
            }
            detailTr.hidden = !willOpen;
            tr.classList.toggle('audit-row--expanded', willOpen);
            toggleMark.textContent = willOpen ? '▾' : '▸';
            toggle.setAttribute('aria-expanded', willOpen ? 'true' : 'false');
            toggle.setAttribute('aria-label',
                willOpen ? _('audit.toggleHide', 'Hide details') : _('audit.toggleDetails', 'Show details'));
        }
        toggle.addEventListener('click', function(ev) { ev.stopPropagation(); toggleDetail(); });
        tr.addEventListener('click', toggleDetail);

        return [tr, detailTr];
    }

    function announceTransition(text) {
        const live = el('audit-table-live');
        if (live) live.textContent = text;
    }

    const EXPORT_PAGE = 100;
    const EXPORT_MAX = 2000;

    const EXPORT_COLUMNS = [
        'timestamp', 'event_type', 'severity', 'outcome', 'username',
        'ip_address', 'user_agent', 'record_kind', 'correlation_id',
        'request_id', 'event_id', 'attempt_id', 'auth_method',
        'failure_reason', 'chained', 'details'
    ];

    async function collectForExport() {
        const rows = [];
        const filters = currentFilterParams().toString();

        for (let offset = 0; offset < EXPORT_MAX; offset += EXPORT_PAGE) {
            const params = new URLSearchParams(filters);
            params.append('limit', String(EXPORT_PAGE));
            params.append('offset', String(offset));

            const res = await window.APIClient.get(
                '/admin/api/audit/logs?' + params.toString(),
                { absolute: true, silentError: true, signal: pageSignal }
            );
            const batch = (res && res.logs) || [];
            rows.push.apply(rows, batch);

            if (batch.length < EXPORT_PAGE) {
                return { rows: rows, truncated: false };
            }
        }
        return { rows: rows.slice(0, EXPORT_MAX), truncated: true };
    }

    function csvCell(value) {
        if (value === null || value === undefined) return '';
        const text = (typeof value === 'object')
            ? JSON.stringify(value)
            : String(value);
        const guarded = /^[=+\-@]/.test(text) ? "'" + text : text;
        return /[",\r\n]/.test(guarded)
            ? '"' + guarded.replace(/"/g, '""') + '"'
            : guarded;
    }

    function toCsv(rows) {
        const lines = [EXPORT_COLUMNS.join(',')];
        rows.forEach(function (row) {
            lines.push(EXPORT_COLUMNS.map(function (key) {
                return csvCell(row[key]);
            }).join(','));
        });
        return lines.join('\r\n');
    }

    function downloadBlob(content, mime, filename) {
        const blob = new Blob([content], { type: mime });
        const url = URL.createObjectURL(blob);
        const anchor = document.createElement('a');
        anchor.href = url;
        anchor.download = filename;
        anchor.rel = 'noopener';
        document.body.appendChild(anchor);
        anchor.click();
        document.body.removeChild(anchor);
        setTimeout(function () { URL.revokeObjectURL(url); }, 0);
    }

    async function exportAudit(format) {
        const buttons = [el('audit-export-csv'), el('audit-export-json')];
        buttons.forEach(function (b) { if (b) b.disabled = true; });
        try {
            const result = await collectForExport();
            const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-');

            if (format === 'json') {
                downloadBlob(
                    JSON.stringify({
                        exported_at: new Date().toISOString(),
                        filters: currentFilterParams().toString(),
                        truncated: result.truncated,
                        count: result.rows.length,
                        logs: result.rows
                    }, null, 2),
                    'application/json',
                    'gadnet-audit-' + stamp + '.json'
                );
            } else {
                downloadBlob(toCsv(result.rows), 'text/csv;charset=utf-8',
                    'gadnet-audit-' + stamp + '.csv');
            }

            if (window.Toast) {
                if (result.truncated) {
                    window.Toast.warning(_('audit.exportTruncated',
                        'Exported the newest {n} events (cap reached) - narrow the filters for a complete set.')
                        .replace('{n}', String(result.rows.length)));
                } else {
                    window.Toast.success(_('audit.exported', 'Exported {n} events')
                        .replace('{n}', String(result.rows.length)));
                }
            }
        } catch (error) {
            if (error && error.name === 'AbortError') return;
            if (window.Toast) {
                window.Toast.error(_('audit.exportFailed', 'Export failed.'));
            }
        } finally {
            buttons.forEach(function (b) { if (b) b.disabled = false; });
        }
    }

    function currentFilterParams() {
        const params = new URLSearchParams();
        activeFilters().forEach(function(entry) {
            const field = entry.field;
            if (field.time) {
                params.append(field.param, new Date(entry.value).getTime() * NS_PER_MS);
            } else if (field.list) {
                const values = parseCommaList(entry.value);
                if (values.length) params.append(field.param, values.join(','));
            } else {
                params.append(field.param, entry.value);
            }
        });
        if (isServerDefaultExclusion()) {
            params.delete('exclude_events');
        } else if (!params.has('exclude_events')) {
            params.append('exclude_events', '');
        }
        return params;
    }

    function isDefaultView() {
        if (state.offset !== 0) return false;
        if (!isServerDefaultExclusion()) return false;
        if (state.limit !== DEFAULT_LIMIT) return false;
        return activeFilters().length === 0;
    }

    let serverExcludedDefault = [];

    let exclusionChosen = false;

    function parseCommaList(value) {
        return String(value || '').split(',')
            .map(function(part) { return part.trim(); })
            .filter(function(part) { return part; });
    }

    function sameEventSet(a, b) {
        if (a.length !== b.length) return false;
        const lower = b.map(function(part) { return part.toLowerCase(); });
        return a.every(function(part) {
            return lower.indexOf(part.toLowerCase()) !== -1;
        });
    }

    function isServerDefaultExclusion() {
        const node = el('filter-exclude-event');
        if (!node) return true;
        return sameEventSet(parseCommaList(node.value), serverExcludedDefault);
    }

    function seedExclusionDefault(data) {
        serverExcludedDefault = data.excluded_default || [];
        const node = el('filter-exclude-event');
        if (!node || exclusionChosen || node.value.trim()) return false;
        if (!serverExcludedDefault.length) return false;
        node.value = serverExcludedDefault.join(', ');
        return true;
    }

    function activeFilters() {
        const active = [];
        FILTER_FIELDS.forEach(function(field) {
            const node = el(field.id);
            const value = node && node.value ? node.value.trim() : '';
            if (value) active.push({ field: field, value: value });
        });
        return active;
    }

    function addHiddenEvent(rawType) {
        const value = String(rawType || '').trim();
        const node = el('filter-exclude-event');
        if (!value || !node) return 'noop';
        const current = String(node.value || '').split(',')
            .map(function(part) { return part.trim(); })
            .filter(function(part) { return part; });
        const lower = value.toLowerCase();
        if (current.some(function(part) { return part.toLowerCase() === lower; })) {
            return 'duplicate';
        }
        if (current.length >= MAX_HIDDEN_EVENTS) return 'full';
        current.push(value);
        node.value = current.join(', ');
        exclusionChosen = true;
        return 'added';
    }

    function savePersistedFilters() {
        if (linkedView) return;
        const stored = {};
        FILTER_FIELDS.forEach(function(field) {
            if (!field.persist) return;
            const node = el(field.id);
            const value = node && node.value ? node.value.trim() : '';
            if (field.id === 'filter-exclude-event') {
                if (exclusionChosen) stored[field.id] = value;
                return;
            }
            if (value) stored[field.id] = value;
        });
        try {
            if (Object.keys(stored).length) {
                window.localStorage.setItem(PERSIST_KEY, JSON.stringify(stored));
            } else {
                window.localStorage.removeItem(PERSIST_KEY);
            }
        } catch (_e) { }
    }

    let linkedView = false;

    function localMinute(iso, addMinutes) {
        const at = new Date(iso);
        if (!iso || !Number.isFinite(at.getTime())) return '';
        const pad = function(n) { return String(n).padStart(2, '0'); };
        at.setMinutes(at.getMinutes() + addMinutes);
        return at.getFullYear() + '-' + pad(at.getMonth() + 1) + '-' + pad(at.getDate())
            + 'T' + pad(at.getHours()) + ':' + pad(at.getMinutes());
    }

    function applyLinkFilters() {
        const params = new URLSearchParams((window.location && window.location.search) || '');
        const values = {
            'filter-event': (params.get('event') || '').slice(0, 100),
            'filter-time-start': localMinute(params.get('from'), 0),
            'filter-time-end': localMinute(params.get('to'), 1)
        };
        linkedView = false;
        Object.keys(values).forEach(function(id) {
            const node = el(id);
            if (!node || !values[id]) return;
            node.value = values[id];
            linkedView = true;
        });
        return linkedView;
    }

    function restorePersistedFilters() {
        let stored;
        try {
            stored = JSON.parse(window.localStorage.getItem(PERSIST_KEY) || '{}');
        } catch (_e) { return; }
        if (!stored || typeof stored !== 'object') return;
        FILTER_FIELDS.forEach(function(field) {
            if (!field.persist) return;
            const node = el(field.id);
            const value = stored[field.id];
            if (!node || typeof value !== 'string') return;
            if (field.id === 'filter-exclude-event') {
                exclusionChosen = true;
                node.value = value.trim();
                return;
            }
            if (value.trim()) node.value = value.trim();
        });
    }

    function fieldLabel(field) {
        return _(field.key, field.label);
    }

    function renderChips() {
        const container = el('audit-active-filters');
        if (!container) return;
        container.replaceChildren();
        activeFilters().forEach(function(entry) {
            const chip = document.createElement('span');
            chip.className = 'filter-chip';
            chip.setAttribute('role', 'listitem');
            chip.dataset.filter = entry.field.id;
            chip.textContent = fieldLabel(entry.field) + ': ' + entry.value;

            const remove = document.createElement('button');
            remove.type = 'button';
            remove.className = 'chip-remove';
            remove.textContent = '×';
            remove.setAttribute(
                'aria-label',
                _('audit.filter.remove', 'Remove filter {name}')
                    .replace('{name}', fieldLabel(entry.field))
            );
            remove.addEventListener('click', function() {
                const node = el(entry.field.id);
                if (node) node.value = '';
                if (entry.field.id === 'filter-exclude-event') {
                    exclusionChosen = true;
                }
                state.offset = 0;
                load();
            });
            chip.appendChild(remove);
            container.appendChild(chip);
        });
    }

    function updateClearState() {
        const anyActive = activeFilters().length > 0;
        const clear = el('filter-clear');
        if (clear) clear.disabled = !anyActive;
        return anyActive;
    }

    function renderCount(data) {
        const node = el('audit-count');
        if (!node) return;
        node.replaceChildren();

        const total = data.total || 0;
        const exact = data.truncated !== true;
        const hidden = data.hidden || 0;
        const shown = exact ? String(total) : total + '+';

        const main = document.createElement('span');
        main.textContent = activeFilters().length
            ? _('audit.count.matching', '{n} matching').replace('{n}', shown)
            : _('audit.count.entries', '{n} entries').replace('{n}', shown);
        node.appendChild(main);

        if (hidden > 0) {
            const sep = document.createElement('span');
            sep.textContent = ' · ';
            node.appendChild(sep);
            const hiddenNode = document.createElement('span');
            hiddenNode.className = 'audit-count__hidden';
            hiddenNode.textContent =
                _('audit.count.hidden', '{n} hidden').replace('{n}', hidden);
            node.appendChild(hiddenNode);
        }

        if (exact) {
            node.removeAttribute('title');
        } else {
            node.setAttribute('title', _('audit.count.capped',
                'Counting stopped at the server scan limit, so there may be more. Narrow the time range for an exact count.'));
        }
    }

    function applyAuditData(data, meta) {
        const loading = el('audit-loading');
        const empty = el('audit-empty');
        const emptyFiltered = el('audit-empty-filtered');
        const errorBox = el('audit-error');
        const table = el('audit-table');
        const tbody = el('audit-tbody');
        const pageInfo = el('audit-page-info');
        const prev = el('audit-prev');
        const next = el('audit-next');
        if (!tbody) return;

        state.total = data.total || 0;
        state.totalExact = data.truncated !== true;
        if (seedExclusionDefault(data)) {
            renderChips();
            updateClearState();
        }
        tbody.replaceChildren();
        const filtered = activeFilters().length > 0;
        renderCount(data);
        const logs = data.logs || [];
        if (logs.length === 0 && state.offset === 0) {
            hide(loading); hide(errorBox); hide(table);
            if (filtered) { hide(empty); show(emptyFiltered); }
            else { hide(emptyFiltered); show(empty); }
            setText(pageInfo, '');
            if (prev) prev.disabled = true;
            if (next) next.disabled = true;
            let emptyMsg;
            if (filtered) {
                emptyMsg = _('admin.audit.announceNoMatch',
                    'No entries match these filters.');
            } else if ((data.hidden || 0) > 0) {
                emptyMsg = _('audit.emptyAllHidden',
                    'No events to show - all {n} events here match your exclusions.')
                    .replace('{n}', String(data.hidden));
                setText(empty, emptyMsg);
            } else {
                emptyMsg = _('admin.audit.announceEmpty',
                    'No audit events recorded yet.');
            }
            announceTransition(emptyMsg);
            return;
        }
        logs.forEach(function(raw) {
            rowFromPayload(raw).forEach(function(node) { tbody.appendChild(node); });
        });
        hide(loading); hide(errorBox); hide(empty); hide(emptyFiltered); show(table);
        const endIdx = state.offset + logs.length;
        setText(pageInfo, (state.offset + 1) + '–' + endIdx + ' / '
            + (state.totalExact ? state.total : state.total + '+'));
        if (prev) prev.disabled = state.offset <= 0;
        const mayHaveMore = !state.totalExact && logs.length >= state.limit;
        if (next) next.disabled = endIdx >= state.total && !mayHaveMore;
        if (window.PageFreshness) window.PageFreshness.markFrom(meta);
        announceTransition(
            _('admin.audit.announceLoaded', 'Loaded {n} entries').replace('{n}', logs.length)
        );
    }

    function openLinkedEntry(data) {
        if (!linkedView || (data.logs || []).length !== 1) return;
        const toggle = document.querySelector('#audit-tbody .audit-toggle');
        if (toggle) toggle.click();
    }

    async function load(force = false) {
        const sequence = ++loadSequence;
        const loading = el('audit-loading');
        const empty = el('audit-empty');
        const emptyFiltered = el('audit-empty-filtered');
        const errorBox = el('audit-error');
        const errorDetail = el('audit-error-detail');
        const table = el('audit-table');

        renderChips();
        updateClearState();
        savePersistedFilters();

        const defaultView = isDefaultView();
        let painted = false;
        if (defaultView && !mockOn() && window.InstantCache) {
            const entry = window.InstantCache.readEntry(CACHE_KEY, CACHE_OPTS);
            const cached = entry && entry.payload;
            if (cached) {
                applyAuditData(cached, entry);
                painted = true;
                if (!force) {
                    const floorSec = window.InstantCache.swrFloorSeconds();
                    const fresh = window.InstantCache.read(
                        CACHE_KEY,
                        Object.assign({}, CACHE_OPTS, { maxAgeSeconds: floorSec })
                    );
                    const cachedDefault = (cached.excluded_default || []).join(',');
                    const cachedApplied = (cached.excluded_events || []).join(',');
                    if (fresh && cachedDefault === cachedApplied) return;
                }
            }
        }
        if (!painted) { show(loading); }
        hide(empty); hide(emptyFiltered); hide(errorBox); hide(table);
        try {
            const params = currentFilterParams();
            params.append('limit', state.limit);
            params.append('offset', state.offset);

            const url = defaultView
                ? DEFAULT_VIEW_PATH
                : '/admin/api/audit/logs?' + params.toString();
            let data;
            if (mockOn()) {
                data = await window.MockDataService.fetch('audit-logs', url);
            } else {
                const opts = {
                    absolute: true,
                    silentError: true,
                    signal: pageSignal
                };
                if (defaultView) {
                    opts.swrKey = CACHE_KEY;
                    opts.swrStorage = CACHE_OPTS.storage;
                    opts.swrForce = force;
                }
                data = await window.APIClient.get(url, opts);
            }
            if (sequence !== loadSequence || (pageSignal && pageSignal.aborted)) return;
            applyAuditData(data);
            openLinkedEntry(data);
        } catch (err) {
            if (sequence !== loadSequence) return;
            if (err && err.name === 'AbortError') return;
            if (window.PageFreshness) window.PageFreshness.markFailed();
            hide(loading);
            setText(errorDetail, err && err.message ? err.message : String(err));
            show(errorBox);
            announceTransition(_('admin.audit.announceError', 'Failed to load audit logs.'));
        }
    }

    async function loadEventTypes() {
        const datalist = el('audit-events-list');
        if (!datalist) return;
        try {
            const data = await window.APIClient.get('/admin/api/audit/event-types', {
                absolute: true,
                silentError: true,
                signal: pageSignal
            });
            if (data && data.event_types) {
                datalist.replaceChildren();
                data.event_types.forEach(function(evType) {
                    const option = document.createElement('option');
                    option.value = evType;
                    datalist.appendChild(option);
                });
            }
        } catch (e) {
        }
    }

    function init(ctx) {
        const refresh = el('audit-refresh');
        const limit = el('audit-limit');
        const prev = el('audit-prev');
        const next = el('audit-next');
        if (!refresh || !limit || !prev || !next) {
            return;
        }
        pageSignal = ctx && ctx.signal;
        state.offset = 0;
        state.limit = parseInt(limit.value, 10) || DEFAULT_LIMIT;
        refresh.addEventListener('click', function() { state.offset = 0; load(true); });

        const exportCsv = el('audit-export-csv');
        if (exportCsv) exportCsv.addEventListener('click', function () { exportAudit('csv'); });
        const exportJson = el('audit-export-json');
        if (exportJson) exportJson.addEventListener('click', function () { exportAudit('json'); });
        limit.addEventListener('change', function(ev) {
            state.limit = parseInt(ev.target.value, 10) || DEFAULT_LIMIT;
            state.offset = 0;
            load(true);
        });
        prev.addEventListener('click', function() {
            state.offset = Math.max(0, state.offset - state.limit);
            load();
        });
        next.addEventListener('click', function() {
            state.offset = state.offset + state.limit;
            load();
        });

        const filterForm = el('audit-filter-form');
        const filterClear = el('filter-clear');
        if (filterForm) {
            filterForm.addEventListener('submit', function(e) {
                e.preventDefault();
                state.offset = 0;
                load();
            });
        }
        function clearAll() {
            FILTER_FIELDS.forEach(function(field) {
                const node = el(field.id);
                if (node) node.value = '';
            });
            exclusionChosen = false;
            const hideNode = el('filter-exclude-event');
            if (hideNode && serverExcludedDefault.length) {
                hideNode.value = serverExcludedDefault.join(', ');
            }
            state.offset = 0;
            load();
        }
        if (filterClear) {
            filterClear.addEventListener('click', clearAll);
        }
        const clearInline = el('audit-clear-inline');
        if (clearInline) {
            clearInline.addEventListener('click', clearAll);
        }

        if (!applyLinkFilters()) restorePersistedFilters();
        load();
        loadEventTypes();
    }

    if (window.registerPageBootstrap) {
        window.registerPageBootstrap('audit-logs', init);
    } else {
        document.addEventListener('DOMContentLoaded', init);
    }
})();
