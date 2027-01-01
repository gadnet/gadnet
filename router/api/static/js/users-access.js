'use strict';
(function (global) {
    const t = (key, fallback, params) => typeof global.t === 'function'
        ? global.t(key, fallback, params) : String(fallback).replace(/\{(\w+)\}/g, (m, k) => params?.[k] ?? m);
    const h = value => global.HTMLSecurity.escapeHtml(String(value ?? ''));
    const $ = id => document.getElementById(id);
    let users = [], person = '', generation = 0, mounted = false, busy = false;
    let assignments = [], details = new Map(), internet = { rules: [], profiles: [] };
    let rows = [], pageSize = 50, approvals = [], messageKey = '', timer = null, polling = null;
    let messagesLoading = false, messagesGeneration = 0;
    const api = () => global.APIClient;
    const marker = (username, action) => `users-access:${username}:${action}`;
    const label = username => users.find(u => u.username === username)?.display_name || username;
    const status = (id, text) => { if ($(id)) $(id).textContent = text; };
    const error = (id, err) => status(id, err?.message || t('common.error', 'Error'));

    function activateTab(tab, updateHash = false) {
        if (!mounted) return;
        for (const name of ['accounts', 'access', 'messages']) {
            const selected = name === tab;
            const button = $('users-tab-' + name);
            if (button) {
                button.classList.toggle('active', selected);
                button.setAttribute('aria-selected', String(selected));
                button.tabIndex = selected ? 0 : -1;
            }
            if ($('users-' + name + '-panel')) $('users-' + name + '-panel').hidden = !selected;
        }
        const refresh = $('btn-refresh');
        if (refresh) refresh.hidden = tab !== 'accounts';
        if (tab === 'accounts') $('users-accounts-panel')?.dispatchEvent(new Event('users:accounts-open'));
        if (tab === 'access' && person && !busy) loadPerson(person);
        if (tab === 'messages') refreshMessages();
        if (updateHash) {
            const url = new URL(location.href);
            url.hash = tab === 'accounts' ? '' : tab === 'messages' ? 'guardian' : 'users-access-panel';
            const state = history.state?.url ? { ...history.state, url: url.href } : history.state;
            history.replaceState(state, '', url.href);
        }
    }

    function setPendingCount(count) {
        if (!$('users-pending-count')) return;
        $('users-pending-count').hidden = count === 0;
        $('users-pending-count').textContent = String(count);
        $('users-no-requests').hidden = count !== 0;
    }

    function setUsers(next) {
        users = next || [];
        const picker = $('users-access-person');
        if (!picker) return;
        const signature = JSON.stringify(users.map(u => [u.username, u.display_name, u.policy_roles]));
        if (picker.dataset.users === signature) return;
        picker.dataset.users = signature;
        if (!users.some(u => u.username === person)) person = users[0]?.username || '';
        picker.replaceChildren(...users.map(user => {
            const option = document.createElement('option');
            option.value = user.username;
            option.textContent = `${user.display_name || user.username} (${user.username})`;
            option.selected = user.username === person;
            return option;
        }));
        if (!person) { generation++; rows = []; renderRows(); return; }
        if (!$('users-access-panel').hidden) loadPerson(person);
    }

    async function loadPerson(username) {
        if (!mounted || busy) return;
        const seq = ++generation;
        person = username;
        $('users-access-mode').disabled = true;
        $('users-access-devtools').disabled = true;
        $('users-site-form').querySelector('button').disabled = true;
        rows = []; renderRows();
        ['users-access-summary', 'users-access-creators', 'users-access-words'].forEach(id => $(id).replaceChildren());
        status('users-access-status', t('common.loading', 'Loading...'));
        const user = users.find(u => u.username === username);
        const roleSlugs = user?.policy_roles || [];
        try {
            const [own, access, all, ...roles] = await Promise.all([
                api().get(`/dns-filter/users/${encodeURIComponent(username)}/lists`),
                api().get('/internet-access'),
                api().get('/dns-filter/list-assignments'),
                ...roleSlugs.map(slug => api().get(`/dns-filter/roles/${encodeURIComponent(slug)}/lists`))
            ]);
            const combined = [...(own.assignments || []), ...roles.flatMap(r => r.assignments || []),
                ...(all.assignments || []).filter(a => a.scope === 'all')];
            const personalRule = (access.rules || []).find(r => r.scope === 'user' && r.target === username);
            const applicableRules = personalRule?.enabled ? [personalRule]
                : (access.rules || []).filter(r => r.scope === 'role' && roleSlugs.includes(r.target) && r.enabled);
            const profileIds = new Set(applicableRules.filter(r => r.mode === 'allowlist').flatMap(r => r.profiles || []));
            const profiles = (access.profiles || []).filter(p => profileIds.has(p.profile_id));
            const ids = [...new Set([...combined.filter(a => a.list_id && (!a.entry_type || a.entry_type === 'domain')).map(a => a.list_id),
                ...profiles.flatMap(p => p.dns_lists || [])])];
            const lists = await Promise.all(ids.map(id => api().get(`/dns-filter/lists/${encodeURIComponent(id)}`)));
            if (!mounted || seq !== generation) return;
            assignments = combined;
            details = new Map(ids.map((id, i) => [id, lists[i].list]));
            internet = access;
            rows = [];
            for (const assignment of combined) {
                if (assignment.entry_type && assignment.entry_type !== 'domain') continue;
                const list = details.get(assignment.list_id);
                const source = assignment.scope === 'user' ? t('users.access.thisUser', 'This user')
                    : assignment.scope === 'role' ? `${t('users.access.role', 'Role')}: ${assignment.role}`
                        : t('users.access.everyone', 'Everyone');
                const editable = assignment.enabled && assignment.scope === 'user' && assignment.username === username
                    && list?.description === marker(username, assignment.action);
                if (list) {
                    for (const domain of list.domains || []) rows.push({ domain, action: assignment.action, source,
                        listId: assignment.list_id, editable, enabled: assignment.enabled, listName: list.name });
                } else if (assignment.source_id) {
                    rows.push({ domain: assignment.list_name || assignment.source_id, action: assignment.action,
                        source, enabled: assignment.enabled, feed: true, count: assignment.domain_count });
                }
            }
            for (const profile of profiles) {
                const source = `${t('users.access.profile', 'Internet profile')}: ${profile.name}`;
                const destinations = [...(profile.domains || []), ...(profile.cidrs || []),
                    ...(profile.dns_lists || []).flatMap(id => details.get(id)?.domains || [])];
                for (const domain of new Set(destinations)) rows.push({ domain, action: 'allow', source, enabled: true, editable: false });
            }
            pageSize = 50;
            renderRows();
            const rule = (access.rules || []).find(r => r.scope === 'user' && r.target === username);
            $('users-access-mode').value = rule?.enabled ? rule.mode : 'inherit';
            const emptyAllowlist = rule?.mode === 'allowlist' && rule.enabled && !profiles.some(p =>
                p.domains?.length || p.cidrs?.length || p.dns_lists?.some(id => details.get(id)?.domains?.length));
            status('users-access-mode-hint', emptyAllowlist
                ? t('users.access.emptyAllowlist', 'The allowlist is empty. This mode blocks every internet destination while the rule is active.') : rule?.schedule
                ? t('users.access.scheduled', 'This rule has a schedule; changing its mode preserves that schedule.')
                : rule?.mode === 'allowlist' ? t('users.access.onlyAllowed', 'Only destinations in the selected allowlist profiles can be opened. Other network restrictions still apply.')
                    : t('users.access.inherits', 'Role, network and device restrictions still apply.'));
            $('users-access-summary').replaceChildren();
            global.PolicySummary?.mount($('users-access-summary'), { username });
            global.CreatorLists?.mount($('users-access-creators'), { scope: 'user', target: username });
            global.BlockedWords?.mount($('users-access-words'), { scope: 'user', target: username });
            const tools = await api().get(`/users/${encodeURIComponent(username)}/browser-devtools`);
            if (!mounted || seq !== generation) return;
            $('users-access-devtools').checked = !!tools.enabled;
            $('users-access-devtools').disabled = false;
            status('users-access-status', '');
            $('users-access-mode').disabled = false;
            $('users-site-form').querySelector('button').disabled = false;
        } catch (err) {
            if (mounted && seq === generation) {
                rows = []; renderRows();
                error('users-access-status', err);
            }
        }
    }

    function renderRows() {
        if (!$('users-site-rows')) return;
        const query = $('users-site-search').value.trim().toLowerCase();
        const filtered = rows.filter(row => `${row.domain} ${row.source} ${row.listName || ''}`.toLowerCase().includes(query));
        $('users-site-rows').innerHTML = filtered.slice(0, pageSize).map(row => `<tr><td>${h(row.domain)}${row.feed ? ` (${h(row.count || 0)})` : ''}</td>
            <td><span class="badge badge-${row.action === 'allow' ? 'green' : 'red'}">${h(row.action === 'allow' ? t('users.access.allow', 'Allow') : t('users.access.block', 'Block'))}</span>${!row.enabled ? ` · ${h(t('users.access.disabled', 'Disabled'))}` : ''}</td>
            <td>${h(row.source)}${row.listName ? `<div class="form-hint">${h(row.listName)}</div>` : ''}</td>
            <td>${row.editable ? `<button type="button" class="btn btn-sm btn-secondary" data-site-remove="${h(row.listId)}" data-site-domain="${h(row.domain)}">${h(t('users.access.remove', 'Remove'))}</button>`
                : row.action === 'block' && !row.feed && row.enabled ? `<button type="button" class="btn btn-sm btn-secondary" data-site-exception="${h(row.domain)}">${h(t('users.access.addException', 'Add exception'))}</button>` : ''}</td></tr>`).join('')
            || `<tr><td colspan="4">${h(t('users.access.noSites', 'No matching site entries.'))}</td></tr>`;
        $('users-sites-more').hidden = filtered.length <= pageSize;
    }

    async function managedList(username, action) {
        for (const assignment of assignments) {
            const list = details.get(assignment.list_id);
            if (assignment.enabled && assignment.scope === 'user' && assignment.username === username
                && assignment.action === action && list?.description === marker(username, action)) return list;
        }
        const created = await api().post('/dns-filter/lists', { name: `${action === 'allow' ? 'Allowed sites' : 'Blocked sites'} - ${username}`.slice(0, 100),
            description: marker(username, action), entry_type: 'domain', list_type: action === 'allow' ? 'whitelist' : 'blacklist', domains: [] });
        if (!created.list?.list_id) throw new Error(t('users.access.createFailed', 'Could not create the site list.'));
        await api().post('/dns-filter/list-assignments', { list_id: created.list.list_id, scope: 'user', username,
            action, priority: 1, enabled: true });
        return created.list;
    }

    async function updateDomains(username, listId, mutate) {
        const [references, data] = await Promise.all([api().get('/dns-filter/list-assignments'), api().get(`/dns-filter/lists/${encodeURIComponent(listId)}`)]);
        if ((references.assignments || []).some(a => a.list_id === listId && (a.scope !== 'user' || a.username !== username))) {
            throw new Error(t('users.access.shared', 'This list is shared. Edit it in Domain Filtering.'));
        }
        const result = await api().put(`/dns-filter/lists/${encodeURIComponent(listId)}`, { domains: mutate(data.list?.domains || []) });
        if (result.list?.rejected_domains?.length) throw new Error(t('users.access.invalidDomain', 'Enter a valid domain such as example.com.'));
    }

    async function addSite(event) {
        event.preventDefault();
        if (busy || !person) return;
        const lifecycle = messagesGeneration;
        const username = person, value = $('users-site-value').value.trim(), action = $('users-site-action').value;
        let domain;
        try {
            domain = new URL(value.includes('://') ? value : 'https://' + value).hostname.toLowerCase().replace(/\.$/, '');
            if (!/^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z0-9-]{2,}$/i.test(domain)) throw new Error();
        } catch (_) { status('users-access-status', t('users.access.invalidDomain', 'Enter a valid domain such as example.com.')); return; }
        busy = true; $('users-access-person').disabled = true;
        $('users-site-form').querySelector('button').disabled = true;
        let failure = null;
        try {
            const list = await managedList(username, action);
            await updateDomains(username, list.list_id, domains => [...new Set([...domains, domain])]);
            const opposite = action === 'allow' ? 'block' : 'allow';
            for (const assignment of assignments) {
                const other = details.get(assignment.list_id);
                if (assignment.scope === 'user' && assignment.username === username && assignment.action === opposite
                    && other?.description === marker(username, opposite) && other.domains?.includes(domain)) {
                    await updateDomains(username, assignment.list_id, domains => domains.filter(value => value !== domain));
                }
            }
            if (mounted && lifecycle === messagesGeneration) $('users-site-value').value = '';
        } catch (err) { failure = err; }
        finally { if (mounted && lifecycle === messagesGeneration) { busy = false; $('users-access-person').disabled = false; await loadPerson(username); if (failure) error('users-access-status', failure); } }
    }

    async function changeMode() {
        if (busy || !person) return;
        const lifecycle = messagesGeneration;
        const username = person, mode = $('users-access-mode').value;
        const rule = (internet.rules || []).find(r => r.scope === 'user' && r.target === username);
        busy = true; $('users-access-mode').disabled = true; $('users-access-person').disabled = true;
        const confirmed = await global.DOMBuilder.confirm(t('users.access.changeMode', 'Change site access mode'),
            t('users.access.confirmMode', 'Change access for {user}? Allowlist mode blocks every destination outside the allowlist profiles. Existing schedules and other network restrictions still apply.', { user: label(username) }));
        if (lifecycle !== messagesGeneration) return;
        if (!confirmed || username !== person || !mounted) {
            busy = false;
            if (mounted) { $('users-access-person').disabled = false; await loadPerson(person); }
            return;
        }
        let failure = null;
        try {
            if (mode === 'inherit') {
                if (rule) await api().delete(`/internet-access/rules/${encodeURIComponent(rule.rule_id)}`);
            } else {
                let profiles = [];
                if (mode === 'allowlist') {
                    const list = await managedList(username, 'allow');
                    const description = marker(username, 'internet-profile');
                    let profile = (internet.profiles || []).find(p => p.description === description
                        && p.dns_lists?.length === 1 && p.dns_lists[0] === list.list_id && !p.domains?.length && !p.cidrs?.length && !p.ports?.length);
                    if (!profile) {
                        const created = await api().post('/internet-access/profiles', { name: `Allowed sites - ${username}`.slice(0, 64),
                            description, dns_lists: [list.list_id], domains: [], cidrs: [], ports: [] });
                        profile = created.profile;
                    }
                    if (!profile?.profile_id) throw new Error(t('users.access.profileFailed', 'Could not create the allowlist profile.'));
                    profiles = [profile.profile_id];
                }
                await api().put('/internet-access/rules', { scope: 'user', target: username, mode, profiles,
                    schedule: rule?.schedule || null, learn: !!rule?.learn, enabled: true, note: rule?.note || '' });
            }
        } catch (err) { failure = err; }
        finally {
            if (mounted && lifecycle === messagesGeneration) { busy = false; $('users-access-person').disabled = false; await loadPerson(username); if (failure) error('users-access-status', failure); }
        }
    }

    function subject(row) { return row.target_type && row.target_type !== 'domain' ? `${row.target} (${row.domain})` : row.domain; }
    function countdown(until) {
        const seconds = Math.max(0, Math.ceil((Date.parse(until) - Date.now()) / 1000));
        return [Math.floor(seconds / 3600), Math.floor(seconds / 60) % 60, seconds % 60].map(v => String(v).padStart(2, '0')).join(':');
    }
    function renderMessages(data) {
        approvals = data.requests || [];
        const key = JSON.stringify(approvals);
        if (key === messageKey) return;
        messageKey = key;
        const active = approvals.filter(r => r.active && Date.parse(r.granted_until) > Date.now());
        $('users-active-grants').innerHTML = active.map(row => `<article class="users-approval" data-grant-id="${h(row.request_id)}">
            <div class="people-section-header"><div><h3>${h(subject(row))}</h3><p>${h(label(row.username))}</p><p class="form-hint">${h(t('users.grants.approvedBy', 'Approved by {user}', { user: row.decided_by || '-' }))}</p></div>
            <div><span class="form-hint">${h(t('users.grants.remaining', 'Time remaining'))}</span><div class="users-grant-clock" data-grant-until="${h(row.granted_until)}">${countdown(row.granted_until)}</div></div></div>
            <div class="users-grant-actions"><label>${h(t('users.grants.extendBy', 'Extend by'))} <select data-grant-duration="${h(row.request_id)}">${[...new Set([15, 30, 60, data.max_grant_minutes || 1440])].filter(m => m <= (data.max_grant_minutes || 1440)).map(m => `<option value="${m}" ${m === 30 ? 'selected' : ''}>${m} min</option>`).join('')}</select></label>
            <button type="button" class="btn btn-secondary" data-grant-extend="${h(row.request_id)}">${h(t('users.grants.extend', 'Extend'))}</button>
            <button type="button" class="btn btn-danger" data-grant-revoke="${h(row.request_id)}">${h(t('users.grants.end', 'End now'))}</button></div></article>`).join('')
            || `<p class="form-hint">${h(t('users.grants.none', 'No active approvals.'))}</p>`;
        $('users-grant-history').innerHTML = approvals.filter(r => r.status !== 'pending').slice(0, 100).map(row => {
            const state = row.revoked_at ? t('users.grants.ended', 'Ended') : row.status === 'denied'
                ? t('users.grants.denied', 'Denied') : row.active ? t('users.grants.active', 'Active') : t('users.grants.expired', 'Expired or superseded');
            return `<div class="users-history-row"><span>${h(label(row.username))} · ${h(subject(row))}</span><span>${h(state)}</span></div>`;
        }).join('') || `<p class="form-hint">${h(t('users.grants.noHistory', 'No decisions yet.'))}</p>`;
    }

    async function refreshMessages() {
        if (!mounted || messagesLoading) return;
        messagesLoading = true;
        const seq = messagesGeneration;
        try {
            const data = await api().get('/guardian/requests?status=all');
            if (!mounted || seq !== messagesGeneration) return;
            renderMessages(data); status('users-grants-status', '');
        } catch (err) { if (mounted && seq === messagesGeneration) error('users-grants-status', err); }
        finally { if (seq === messagesGeneration) messagesLoading = false; }
    }

    async function changeApproval(button) {
        const lifecycle = messagesGeneration;
        const id = button.dataset.grantExtend || button.dataset.grantRevoke;
        const row = approvals.find(r => r.request_id === id);
        if (!row || !row.active) return;
        const end = !!button.dataset.grantRevoke;
        if (end && !await global.DOMBuilder.confirm(t('users.grants.end', 'End now'),
            t('users.grants.confirmEnd', 'End approval for {user} on {site}? The normal blocks will apply again.', { user: label(row.username), site: subject(row) }))) return;
        if (!mounted || lifecycle !== messagesGeneration) return;
        button.disabled = true;
        try {
            const select = document.querySelector(`[data-grant-duration="${id}"]`);
            await api().post(`/guardian/requests/${encodeURIComponent(id)}/${end ? 'revoke' : 'extend'}`, end ? {} : { minutes: Number(select.value) });
            if (mounted && lifecycle === messagesGeneration) { messageKey = ''; await refreshMessages(); }
        } catch (err) { if (mounted && lifecycle === messagesGeneration) { error('users-grants-status', err); if (button.isConnected) button.disabled = false; } }
    }

    function init() {
        destroy(); mounted = true;
        const tabs = ['accounts', 'access', 'messages'];
        tabs.forEach((name, index) => {
            const button = $('users-tab-' + name);
            if (!button) return;
            button.onclick = () => activateTab(name, true);
            button.onkeydown = event => {
                if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
                event.preventDefault();
                const next = event.key === 'Home' ? 0 : event.key === 'End' ? 2 : (index + (event.key === 'ArrowRight' ? 1 : -1) + 3) % 3;
                $('users-tab-' + tabs[next]).focus(); activateTab(tabs[next], true);
            };
        });
        $('users-access-person').onchange = event => loadPerson(event.target.value);
        $('users-site-form').onsubmit = addSite;
        $('users-access-mode').onchange = changeMode;
        $('users-site-search').oninput = () => { pageSize = 50; renderRows(); };
        $('users-sites-more').onclick = () => { pageSize += 50; renderRows(); };
        $('users-site-rows').onclick = async event => {
            const button = event.target.closest('button');
            if (!button || busy) return;
            if (button.dataset.siteException) {
                $('users-site-value').value = button.dataset.siteException;
                $('users-site-action').value = 'allow'; $('users-site-value').focus(); return;
            }
            const username = person, lifecycle = messagesGeneration;
            busy = true; button.disabled = true; $('users-access-person').disabled = true;
            let failure = null;
            try { await updateDomains(username, button.dataset.siteRemove, values => values.filter(v => v !== button.dataset.siteDomain)); }
            catch (err) { failure = err; }
            finally { if (mounted && lifecycle === messagesGeneration) { busy = false; $('users-access-person').disabled = false; await loadPerson(username); if (failure) error('users-access-status', failure); } }
        };
        $('users-access-devtools').onchange = async event => {
            const checkbox = event.target, username = person, wanted = checkbox.checked, lifecycle = messagesGeneration;
            checkbox.disabled = true;
            try { await api().put(`/users/${encodeURIComponent(username)}/browser-devtools`, { enabled: wanted }); }
            catch (err) { if (mounted && lifecycle === messagesGeneration) { checkbox.checked = !wanted; error('users-access-status', err); } }
            finally { if (mounted && lifecycle === messagesGeneration && checkbox.isConnected && username === person) checkbox.disabled = false; }
        };
        $('users-active-grants').onclick = event => {
            const button = event.target.closest('button[data-grant-extend],button[data-grant-revoke]');
            if (button) changeApproval(button);
        };
        timer = setInterval(() => {
            if (!mounted || document.hidden || $('users-messages-panel').hidden) return;
            let expired = false;
            document.querySelectorAll('[data-grant-until]').forEach(el => {
                el.textContent = countdown(el.dataset.grantUntil);
                if (Date.parse(el.dataset.grantUntil) <= Date.now() && !el.dataset.expired) {
                    el.dataset.expired = 'true';
                    expired = true;
                }
            });
            if (expired) { messageKey = ''; refreshMessages(); }
        }, 1000);
        polling = setInterval(() => {
            if (!document.hidden && !$('users-messages-panel').hidden) refreshMessages();
        }, 30000);
        global.addEventListener('hashchange', openLinkedTab);
        openLinkedTab();
    }
    function openLinkedTab() {
        const linked = /^#users-(accounts|access|messages)-panel$/.exec(location.hash);
        activateTab(linked?.[1] ?? (location.hash === '#guardian' ? 'messages' : 'accounts'));
    }
    function destroy() {
        global.removeEventListener('hashchange', openLinkedTab);
        mounted = false; generation++; messagesGeneration++; messagesLoading = false; busy = false;
        clearInterval(timer); clearInterval(polling); timer = polling = null;
        messageKey = ''; approvals = []; rows = []; assignments = []; details = new Map(); person = '';
    }
    global.UsersAccess = { init, destroy, setUsers, setPendingCount, refreshMessages, activateTab };
})(window);
