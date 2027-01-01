'use strict';

(function () {
    const _ = (key, fallback) =>
        (window.i18n && typeof window.i18n.t === 'function') ? window.i18n.t(key, fallback) : fallback;

    const BASE = '/dns-filter/catalog';
    const $ = (id) => document.getElementById(id);
    let pageSignal = undefined;

    function setStatus(text, kind) {
        const el = $('policy-catalog-status');
        if (!el) return;
        el.textContent = text || '';
        el.className = 'form-feedback' + (kind ? ` form-feedback-${kind}` : '');
    }

    function badge(text, tone) {
        const span = document.createElement('span');
        span.className = `badge badge-${tone}`;
        span.textContent = text;
        return span;
    }

    function metaLine(text, cls = 'catalog-meta') {
        const div = document.createElement('div');
        div.className = cls;
        div.textContent = text;
        return div;
    }

    function descriptionDetails(text) {
        const details = document.createElement('details');
        details.className = 'catalog-more admin-disclosure';
        const summary = document.createElement('summary');
        summary.textContent = _('dnsFilter.catalog.more', 'Details');
        const body = document.createElement('p');
        body.textContent = text;
        details.append(summary, body);
        return details;
    }

    function nameCell(entry, showDescription = true) {
        const td = document.createElement('td');
        td.className = 'catalog-cell-name';
        const title = document.createElement('div');
        title.className = 'catalog-title';
        const strong = document.createElement('strong');
        strong.textContent = entry.name;
        title.appendChild(strong);
        if (entry.recommended) {
            title.appendChild(document.createTextNode(' '));
            title.appendChild(badge(_('dnsFilter.catalog.recommended', 'recommended'), 'green'));
        }
        td.appendChild(title);
        if (entry.description && showDescription) td.appendChild(descriptionDetails(entry.description));
        return td;
    }

    function actionsCell(...children) {
        const cell = document.createElement('td');
        cell.className = 'actions-cell';
        const wrap = document.createElement('div');
        wrap.className = 'catalog-actions';
        wrap.append(...children);
        cell.appendChild(wrap);
        return cell;
    }

    function installButton(kind, entry, onDone) {
        const btn = document.createElement('button');
        btn.type = 'button';
        if (entry.installed) {
            btn.className = 'btn btn-secondary btn-sm catalog-install';
            btn.disabled = true;
            btn.textContent = _('dnsFilter.catalog.installed', 'Installed');
            return btn;
        }
        btn.className = 'btn btn-primary btn-sm catalog-install';
        btn.textContent = _('dnsFilter.catalog.install', 'Install');
        btn.addEventListener('click', async () => {
            btn.disabled = true;
            try {
                await window.APIClient.post(
                    `${BASE}/${kind}/${encodeURIComponent(entry.id)}/install`, {}, { signal: pageSignal }
                );
                if (window.Toast) {
                    window.Toast.success(`${entry.name}: ${_('dnsFilter.catalog.installedToast', 'installed')}`);
                }
                onDone();
            } catch (err) {
                btn.disabled = false;
                if (window.Toast) window.Toast.error((window.extractError ? window.extractError(err).message : null) || String(err));
            }
        });
        return btn;
    }

    const INTERVALS = [
        [360, 'dnsFilter.catalog.every6h', 'every 6 h'],
        [720, 'dnsFilter.catalog.every12h', 'every 12 h'],
        [1440, 'dnsFilter.catalog.every24h', 'every 24 h'],
        [4320, 'dnsFilter.catalog.every3d', 'every 3 days'],
        [10080, 'dnsFilter.catalog.everyWeek', 'every week'],
    ];

    function intervalLabel(minutes) {
        const hit = INTERVALS.find(([m]) => m === minutes);
        return hit ? _(hit[1], hit[2]) : `${minutes} min`;
    }

    function errorText(err) {
        return (window.extractError ? window.extractError(err).message : null) || String(err);
    }

    async function act(fn, okText, reload) {
        try {
            const result = await fn();
            if (result && result.success === false) {
                if (window.Toast) {
                    window.Toast.warning(
                        `${_('dnsFilter.catalog.refused', 'Not downloaded, previous list kept')}: ${result.message || ''}`
                    );
                }
            } else if (okText && window.Toast) {
                window.Toast.success(okText);
            }
        } catch (err) {
            if (window.Toast) window.Toast.error(errorText(err));
        }
        reload();
        window.dnsFilterManager?._loadSources(true);
    }

    function smallButton(text, tone, onClick) {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = `btn btn-${tone} btn-sm`;
        btn.textContent = text;
        btn.addEventListener('click', async () => {
            btn.disabled = true;
            await onClick();
            btn.disabled = false;
        });
        return btn;
    }

    function scheduleSelect(current, onChange) {
        const select = document.createElement('select');
        select.className = 'form-select form-select-sm';
        select.setAttribute('aria-label', _('dnsFilter.catalog.schedule', 'Download schedule'));
        const values = INTERVALS.map(([m]) => m);
        if (!values.includes(current)) values.push(current);
        values.sort((a, b) => a - b).forEach(minutes => {
            const opt = document.createElement('option');
            opt.value = String(minutes);
            opt.textContent = intervalLabel(minutes);
            opt.selected = minutes === current;
            select.appendChild(opt);
        });
        select.addEventListener('change', () => onChange(Number(select.value)));
        return select;
    }

    function sourceActions(entry, reload) {
        const local = entry.local;
        if (!entry.installed || !local) {
            const schedule = scheduleSelect(entry.refresh_interval_minutes || 1440, () => {});
            const install = smallButton(_('dnsFilter.catalog.subscribe', 'Subscribe'), 'primary', () => act(
                () => window.APIClient.post(
                    `${BASE}/sources/${encodeURIComponent(entry.id)}/install`,
                    { refresh_interval_minutes: Number(schedule.value) },
                    { signal: pageSignal }
                ),
                `${entry.name}: ${_('dnsFilter.catalog.installedToast', 'subscribed, downloading')}`,
                reload
            ));
            return actionsCell(schedule, install);
        }
        const sourceUrl = `/dns-filter/sources/${encodeURIComponent(entry.local_id)}`;
        return actionsCell(
            scheduleSelect(local.refresh_interval_minutes, minutes => act(
                () => window.APIClient.put(sourceUrl, { refresh_interval_minutes: minutes }, { signal: pageSignal }),
                _('dnsFilter.catalog.scheduleSaved', 'Schedule saved'),
                reload
            )),
            smallButton(_('dnsFilter.catalog.downloadNow', 'Download now'), 'secondary', () => act(
                () => window.APIClient.post(`${sourceUrl}/refresh`, {}, { signal: pageSignal }),
                _('dnsFilter.catalog.downloaded', 'Download finished'),
                reload
            )),
            smallButton(local.enabled
                ? _('dnsFilter.catalog.pause', 'Pause')
                : _('dnsFilter.catalog.resume', 'Resume'), 'secondary', () => act(
                () => window.APIClient.put(sourceUrl, { enabled: !local.enabled }, { signal: pageSignal }),
                null,
                reload
            )),
            smallButton(_('dnsFilter.catalog.assign', 'Assign'), 'secondary', () =>
                window.dnsFilterManager?._invokeCustom('_openListAssignmentModal', { sourceId: entry.local_id })),
            smallButton(_('dnsFilter.catalog.cancel', 'Cancel subscription'), 'danger', () => act(
                () => window.APIClient.delete(`${BASE}/installed/${encodeURIComponent(entry.id)}`, { signal: pageSignal }),
                `${entry.name}: ${_('dnsFilter.catalog.cancelled', 'subscription cancelled')}`,
                reload
            ))
        );
    }

    function sourceStatus(entry) {
        const cell = document.createElement('td');
        const local = entry.local;
        if (!entry.installed || !local) {
            cell.appendChild(badge(_('dnsFilter.catalog.available', 'Available'), 'gray'));
            return cell;
        }
        if (!local.enabled) {
            cell.appendChild(badge(_('dnsFilter.catalog.paused', 'Paused'), 'gray'));
        } else if (local.last_error) {
            cell.appendChild(badge(_('dnsFilter.catalog.error', 'Error'), 'red'));
        } else {
            cell.appendChild(badge(_('dnsFilter.catalog.subscribed', 'Subscribed'), 'green'));
        }
        cell.appendChild(metaLine(`${local.domain_count} ${_('dnsFilter.catalog.domains', 'domains')}`));
        cell.appendChild(metaLine(local.last_refresh
            ? `${_('dnsFilter.catalog.lastDownload', 'downloaded')} ${new Date(local.last_refresh).toLocaleString()}`
            : _('dnsFilter.catalog.notDownloaded', 'not downloaded yet')));
        if (entry.origin === 'gadnet' && local.last_refresh && !local.current) {
            cell.appendChild(metaLine(_('dnsFilter.catalog.newSnapshot', 'newer snapshot waiting')));
        }
        if (local.last_error) {
            const err = metaLine(local.last_error, 'catalog-error');
            err.title = local.last_error;
            cell.appendChild(err);
        }
        return cell;
    }

    function providerLabel(entry) {
        if (entry.provider) return entry.provider;
        try {
            return new URL(entry.url).host;
        } catch (_e) {
            return '';
        }
    }

    function sourceRow(entry, reload) {
        const tr = document.createElement('tr');
        const name = document.createElement('td');
        const strong = document.createElement('strong');
        strong.textContent = entry.name;
        name.appendChild(strong);
        if (entry.recommended) {
            name.appendChild(document.createTextNode(' '));
            name.appendChild(badge(_('dnsFilter.catalog.recommended', 'recommended'), 'green'));
        }
        const who = [providerLabel(entry), entry.license].filter(Boolean).join(' · ');
        if (who) name.appendChild(metaLine(who));
        if (entry.description) name.appendChild(descriptionDetails(entry.description));
        tr.appendChild(name);
        const cat = document.createElement('td');
        cat.textContent = entry.category;
        tr.appendChild(cat);
        const type = document.createElement('td');
        if (entry.origin === 'gadnet') {
            type.appendChild(badge(_('dnsFilter.catalog.signedBadge', 'Signed by GADNET'), 'blue'));
            type.appendChild(metaLine(`${entry.mirror ? entry.mirror.entries : 0} ${_('dnsFilter.catalog.domains', 'domains')}`));
        } else {
            type.appendChild(badge(_('dnsFilter.catalog.externalBadge', 'External'), 'yellow'));
            type.appendChild(metaLine(`${entry.format}` +
                (entry.sha256 ? ` · ${_('dnsFilter.catalog.pinned', 'pinned')}` : '')));
        }
        tr.appendChild(type);
        tr.appendChild(sourceStatus(entry));
        tr.appendChild(sourceActions(entry, reload));
        return tr;
    }

    function fillSourceTable(tbodyId, rows, emptyKey, emptyText, reload) {
        const tbody = $(tbodyId);
        if (!tbody) return;
        tbody.replaceChildren();
        if (!rows.length) {
            const tr = document.createElement('tr');
            const td = document.createElement('td');
            td.colSpan = 5;
            td.className = 'text-muted';
            td.textContent = _(emptyKey, emptyText);
            tr.appendChild(td);
            tbody.appendChild(tr);
            return;
        }
        rows.forEach(entry => tbody.appendChild(sourceRow(entry, reload)));
    }

    function renderSources(rows, reload) {
        fillSourceTable('catalog-gadnet-tbody', rows.filter(r => r.origin === 'gadnet'),
            'dnsFilter.catalog.noGadnet', 'The update server publishes no signed lists yet.', reload);
        fillSourceTable('catalog-external-tbody', rows.filter(r => r.origin !== 'gadnet'),
            'dnsFilter.catalog.noExternal', 'No external providers in the catalogue.', reload);
    }

    function showPresetDetails(entry) {
        const dialog = $('catalog-policy-details');
        const body = $('catalog-policy-details-body');
        $('catalog-policy-details-title').textContent = entry.name;
        body.replaceChildren();
        if (entry.description) body.appendChild(metaLine(entry.description, 'form-info'));

        const addList = (title, items) => {
            if (!items.length) return;
            const heading = document.createElement('h3');
            heading.className = 'form-section-title';
            heading.textContent = title;
            const list = document.createElement('ul');
            items.forEach(text => {
                const item = document.createElement('li');
                item.textContent = text;
                list.appendChild(item);
            });
            body.append(heading, list);
        };
        const blocked = (entry.category_rules || []).filter(r => r.action === 'block').map(r => r.category.replace(/_/g, ' '));
        addList(_('dnsFilter.catalog.blockedCategories', 'Categories to block'), blocked);
        addList(_('dnsFilter.catalog.categoryLists', 'Category lists added on install'), (entry.category_sources || []).map(c => c.name));
        if (entry.safe_search) body.appendChild(metaLine(_('dnsFilter.catalog.safeSearch', 'Search engines and YouTube in safe versions'), 'form-info'));
        const custom = [
            [(entry.custom_blacklist || []).length, _('dnsFilter.catalog.blockedDomains', 'blocked domains')],
            [(entry.custom_whitelist || []).length, _('dnsFilter.catalog.allowedDomains', 'allowed domains')],
        ].filter(([count]) => count > 0).map(([count, label]) => `${count} ${label}`);
        if (custom.length) body.appendChild(metaLine(custom.join(' · ')));
        dialog.showModal();
    }

    function presetDetailsButton(entry) {
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'btn btn-secondary btn-icon catalog-preset-info';
        const label = _('dnsFilter.catalog.more', 'Details');
        button.setAttribute('aria-label', `${label}: ${entry.name}`);
        button.setAttribute('aria-haspopup', 'dialog');
        button.setAttribute('aria-controls', 'catalog-policy-details');
        button.title = label;
        const icon = document.createElement('img');
        icon.src = '/static/images/icons/18/info.png';
        icon.alt = '';
        icon.className = 'icon-png icon-sm';
        button.appendChild(icon);
        button.addEventListener('click', () => showPresetDetails(entry));
        return button;
    }

    function renderPolicies(rows, reload) {
        const tbody = $('catalog-policies-tbody');
        if (!tbody) return;
        tbody.replaceChildren();
        if (!rows.length) {
            const tr = document.createElement('tr');
            const td = document.createElement('td');
            td.colSpan = 3;
            td.className = 'text-muted';
            td.textContent = _('dnsFilter.catalog.noPolicies', 'No policy presets in the catalogue.');
            tr.appendChild(td);
            tbody.appendChild(tr);
            return;
        }
        rows.forEach(entry => {
            const tr = document.createElement('tr');
            tr.setAttribute('role', 'row');
            tr.appendChild(nameCell(entry, false));
            const status = document.createElement('td');
            status.className = 'catalog-cell-status';
            status.appendChild(entry.installed
                ? badge(_('dnsFilter.catalog.installed', 'Installed'), 'green')
                : badge(_('dnsFilter.catalog.available', 'Available'), 'gray'));
            tr.appendChild(status);
            const actions = [presetDetailsButton(entry)];
            if (!entry.installed) actions.push(installButton('policies', entry, reload));
            tr.appendChild(actionsCell(...actions));
            Array.from(tr.cells).forEach(cell => cell.setAttribute('role', 'cell'));
            tbody.appendChild(tr);
        });
    }

    function domainDetails(label, domains) {
        const details = document.createElement('details');
        details.className = 'admin-disclosure';
        const summary = document.createElement('summary');
        summary.textContent = `${label} (${domains.length})`;
        details.appendChild(summary);
        const list = document.createElement('div');
        list.className = 'text-muted catalog-domain-list';
        list.textContent = domains.join(', ');
        details.appendChild(list);
        return details;
    }

    function renderConditional(rows, reload) {
        const tbody = $('catalog-conditional-tbody');
        if (!tbody) return;
        tbody.replaceChildren();
        if (!rows.length) {
            const tr = document.createElement('tr');
            const td = document.createElement('td');
            td.colSpan = 4;
            td.className = 'text-muted';
            td.textContent = _('dnsFilter.catalog.noConditional', 'No conditional rules in the catalogue.');
            tr.appendChild(td);
            tbody.appendChild(tr);
            return;
        }
        rows.forEach(entry => {
            const tr = document.createElement('tr');
            tr.appendChild(nameCell(entry));

            const domains = document.createElement('td');
            domains.className = 'catalog-cell-rules';
            domains.appendChild(domainDetails(
                _('dnsFilter.catalog.triggerDomains', 'Trigger domains'), entry.trigger_domains || []));
            domains.appendChild(domainDetails(
                _('dnsFilter.catalog.blockedWhileActive', 'Blocked while active'), entry.blocked_domains || []));
            const minutes = entry.local ? entry.local.timeout_minutes : entry.timeout_minutes;
            domains.appendChild(metaLine(
                _('dnsFilter.catalog.blockMinutes', 'blocks for {n} min').replace('{n}', minutes) +
                (entry.block_remote_desktop_ports
                    ? ` · ${_('dnsFilter.catalog.closesPorts', 'also closes remote-desktop ports')}`
                    : '')));
            tr.appendChild(domains);

            const status = document.createElement('td');
            status.className = 'catalog-cell-status';
            if (!entry.installed) {
                status.appendChild(badge(_('dnsFilter.catalog.available', 'Available'), 'gray'));
            } else if (entry.local && !entry.local.enabled) {
                status.appendChild(badge(_('dnsFilter.catalog.paused', 'Paused'), 'gray'));
            } else {
                status.appendChild(badge(_('dnsFilter.catalog.active', 'Active'), 'green'));
            }
            tr.appendChild(status);

            tr.appendChild(actionsCell(entry.installed
                ? smallButton(_('dnsFilter.catalog.cancel', 'Cancel subscription'), 'danger', () => act(
                    () => window.APIClient.delete(`${BASE}/installed/${encodeURIComponent(entry.id)}`, { signal: pageSignal }),
                    `${entry.name}: ${_('dnsFilter.catalog.cancelled', 'subscription cancelled')}`,
                    reload
                ))
                : installButton('conditional', entry, reload)));
            tbody.appendChild(tr);
        });
    }

    function renderMeta(data) {
        const meta = $('policy-catalog-meta');
        if (!meta) return;
        if (!data.available) {
            meta.textContent = _('dnsFilter.catalog.notFetched', 'No catalogue fetched yet');
            return;
        }
        const when = data.fetched_at ? new Date(data.fetched_at).toLocaleString() : '';
        meta.textContent = `${_('dnsFilter.catalog.fetched', 'Fetched')} ${when}` +
            (data.verified_by ? ` · ${_('dnsFilter.catalog.signedBy', 'signed by')} ${String(data.verified_by).slice(0, 19)}…` : '');
    }

    async function load() {
        if (!window.APIClient) return;
        try {
            const data = await window.APIClient.get(BASE, { signal: pageSignal, silentError: true });
            renderMeta(data);
            renderSources(data.sources || [], load);
            renderPolicies(data.policies || [], load);
            renderConditional(data.conditional_rules || [], load);
            if (!data.available) {
                setStatus(_('dnsFilter.catalog.hint', 'Click "Refresh catalogue" to fetch it from the update server (requires UPDATE_ENABLED).'), '');
            } else if (data.skipped_entries > 0) {
                setStatus(_('dnsFilter.catalog.skipped',
                    '{n} catalogue entries need a newer router version and are hidden. Install the latest update to see them.')
                    .replace('{n}', data.skipped_entries), 'warning');
            } else {
                setStatus('', '');
            }
        } catch (err) {
            setStatus((window.extractError ? window.extractError(err).message : null) || String(err), 'error');
        }
    }

    async function refresh() {
        const btn = $('btn-refresh-catalog');
        if (btn) btn.disabled = true;
        setStatus(_('dnsFilter.catalog.refreshing', 'Fetching and verifying the catalogue…'), '');
        try {
            await window.APIClient.post(`${BASE}/refresh`, {}, { signal: pageSignal });
            await load();
            if (window.Toast) window.Toast.success(_('dnsFilter.catalog.refreshed', 'Catalogue refreshed'));
        } catch (err) {
            setStatus((window.extractError ? window.extractError(err).message : null) || String(err), 'error');
        } finally {
            if (btn) btn.disabled = false;
        }
    }

    function init(ctx) {
        pageSignal = ctx && ctx.signal;
        const panel = $('policy-catalog-panel')?.closest('.tab-content');
        if (!panel) return;
        $('btn-refresh-catalog')?.addEventListener('click', refresh);
        if (!panel.hidden) load();
        else panel.addEventListener('dns:tab-open', load, { once: true });
    }

    if (window.registerPageBootstrap) {
        window.registerPageBootstrap('dns-filter', init);
    } else if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
